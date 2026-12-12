"""Credentials a caller gives a request stay with its host across redirects.

wafer follows redirects itself and reuses the request's kwargs on each hop.
wreq turns ``auth=``, ``bearer_auth=``, ``basic_auth=`` and ``cookies=`` into
headers on every request they reach, so until 2026-12-09 they, and a
``Cookie`` in ``headers=``, went to whatever host a redirect named. Two
loopback servers stand in for the two origins: 127.0.0.1 redirects to
localhost, which records what it was sent.
"""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from wafer import AsyncSession, SyncSession
from wafer._base import BaseSession


def _serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def origins():
    """(start URL on 127.0.0.1, list of header dicts localhost received)."""
    received: list[dict[str, str]] = []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(
                {**{k.lower(): v for k, v in self.headers.items()}, "path": self.path}
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    target = _serve(Target)
    target_url = f"http://localhost:{target.server_address[1]}/landed"

    class Start(BaseHTTPRequestHandler):
        def do_GET(self):
            location = target_url
            if self.path.startswith("/backslash"):
                # http://localhost:T\@127.0.0.1:S/x: urllib reads the host as
                # 127.0.0.1, a browser (and wreq) as localhost.
                location = target_url.replace(
                    "/landed", "\\@" + self.headers["Host"] + "/landed"
                )
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    start = _serve(Start)
    try:
        yield f"http://127.0.0.1:{start.server_address[1]}/start", received
    finally:
        start.shutdown()
        start.server_close()
        target.shutdown()
        target.server_close()


_CREDENTIALS = {
    "auth": "Bearer kwarg-token",
    "cookies": {"sid": "kwarg-cookie"},
    "query": {"api_key": "query-secret"},
    "headers": {
        "Authorization": "Bearer header-token",
        "Cookie": "hc=header-cookie",
        "Proxy-Authorization": "Basic proxy-secret",
    },
}


def _assert_no_credentials(received):
    assert len(received) == 1
    headers = received[0]
    assert "authorization" not in headers
    assert "proxy-authorization" not in headers
    assert "kwarg-cookie" not in headers.get("cookie", "")
    assert "header-cookie" not in headers.get("cookie", "")
    assert "session-cookie" not in headers.get("cookie", "")
    assert "query-secret" not in headers["path"]


def test_sync_redirect_to_another_host_carries_no_credentials(origins):
    url, received = origins
    resp = SyncSession(max_retries=0).get(url, **_CREDENTIALS)
    assert resp.status_code == 200
    _assert_no_credentials(received)


async def test_async_redirect_to_another_host_carries_no_credentials(origins):
    url, received = origins
    resp = await AsyncSession(max_retries=0).get(url, **_CREDENTIALS)
    assert resp.status_code == 200
    _assert_no_credentials(received)


def test_session_credentials_stay_behind(origins):
    url, received = origins
    session = SyncSession(
        max_retries=0,
        headers={"Authorization": "Bearer session-token", "Cookie": "s=session-cookie"},
    )
    resp = session.get(url)
    assert resp.status_code == 200
    _assert_no_credentials(received)


def test_a_backslash_location_is_read_as_the_client_reads_it(origins):
    url, received = origins
    resp = SyncSession(max_retries=0).get(
        url.replace("/start", "/backslash"), **_CREDENTIALS
    )
    assert resp.status_code == 200
    _assert_no_credentials(received)


@pytest.mark.parametrize(
    ("old", "new", "drops"),
    [
        ("https://a.example/x", "http://a.example/y", True),  # cleartext downgrade
        ("https://a.example/x", "https://b.example/y", True),
        ("http://a.example/x", "https://a.example/y", False),  # upgrade
        ("https://a.example/x", "https://a.example:8443/y", True),  # other service
        ("https://a.example/x", "https://a.example:443/y", False),
        # Another scheme on the same port: cleartext all the same.
        ("https://a.example/x", "ws://a.example:443/y", True),
    ],
)
def test_which_hops_drop_credentials(old, new, drops):
    assert BaseSession._redirect_drops_credentials(old, new) is drops


def test_opera_mini_redirect_to_another_host_carries_no_credentials(origins):
    # Opera Mini goes out over urllib, whose own redirect handler copied
    # every header to the next hop.
    from wafer import Profile

    url, received = origins
    session = SyncSession(profile=Profile.OPERA_MINI)
    resp = session.get(
        url,
        bearer_auth="kwarg-token",
        headers={"Authorization": "Bearer header-token", "Cookie": "hc=header-cookie"},
    )
    assert resp.status_code == 200
    headers = received[0]
    assert "authorization" not in headers
    assert "header-cookie" not in headers.get("cookie", "")


def test_native_tls_redirect_to_another_host_carries_no_credentials(origins):
    # The OpenSSL transport (Imperva-pinned hosts) follows redirects itself.
    from wafer._native_tls import NativeTLSTransport

    url, received = origins
    transport = NativeTLSTransport()
    status, *_ = transport.request(
        "GET",
        url,
        {"Authorization": "Bearer header-token", "Proxy-Authorization": "Basic p"},
        cookie="sid=kwarg-cookie",
    )
    assert status == 200
    headers = received[0]
    assert "authorization" not in headers
    assert "proxy-authorization" not in headers
    assert "kwarg-cookie" not in headers.get("cookie", "")


def _akamai_pair(redirect: bool):
    """A host serving Akamai's recorded bm-verify interstitial, optionally
    behind a redirect from another host. Returns (start url, verify POSTs)."""
    import pathlib

    fixtures = pathlib.Path(__file__).parent / "fixtures"
    page = (fixtures / "amazon_akamai_interstitial_2026-11-03.html").read_bytes()
    posts: list[dict[str, str]] = []
    served = {"n": 0}

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            served["n"] += 1
            body = page if served["n"] == 1 else b"<html><body>real page</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            posts.append({k.lower(): v for k, v in self.headers.items()})
            answer = b'{"reload": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args):
            pass

    target = _serve(Target)
    servers = [target]
    target_url = f"http://localhost:{target.server_address[1]}/s?k=x"
    url = target_url
    if redirect:
        class Start(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", target_url)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        start = _serve(Start)
        servers.append(start)
        url = f"http://127.0.0.1:{start.server_address[1]}/start"
    return url, posts, servers


@pytest.mark.parametrize("redirect", [False, True])
def test_wafers_own_challenge_answer_follows_the_credential_rule(redirect):
    url, posts, servers = _akamai_pair(redirect)
    try:
        session = SyncSession(
            max_retries=0, headers={"Authorization": "Bearer session-token"}
        )
        session.get(url)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    assert len(posts) == 1
    # Same host: the session's credentials go with its own request. After a
    # redirect left their origin, not even wafer's answer to the page sends
    # them.
    assert ("authorization" in posts[0]) is (not redirect)


def test_a_native_tls_host_after_a_redirect_gets_no_session_credentials(origins):
    # The native transport added the session's credentials whatever the
    # redirect had decided.
    url, received = origins
    session = SyncSession(
        max_retries=0,
        headers={"Authorization": "Bearer session-token", "Cookie": "s=session-cookie"},
    )
    session._native_tls_domains.add("localhost")
    resp = session.get(url)
    assert resp.status_code == 200
    _assert_no_credentials(received)


def test_amazons_captcha_answer_after_a_redirect_gets_no_session_credentials():
    # A redirect to Amazon, its error page, the homepage's "Continue shopping"
    # captcha: the captcha answer is wafer's own request and must follow the
    # chain's decision too.
    seen: dict[str, str | None] = {}
    error = (
        b"<!doctype html><html><head><title>Amazon.ca Something Went Wrong</title>"
        b'</head><body><img src="https://m.media-amazon.com/images/G/15/error/'
        b'500-title._TTD_.png"></body></html>'
    )
    captcha = (
        b'<html><body><form method="get" action="/errors/validateCaptcha">'
        b'<input type="hidden" name="amzn" value="abc">'
        b"<button>Continue shopping</button></form></body></html>"
    )

    class Amazon(BaseHTTPRequestHandler):
        def do_GET(self):
            seen[self.path.split("?")[0]] = self.headers.get("Authorization")
            if self.path.startswith("/s"):
                status, body = 503, error
            elif self.path == "/":
                status, body = 200, captcha
            else:
                status, body = 200, b"<html><body>ok</body></html>"
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    amazon = _serve(Amazon)
    target = f"http://www.amazon.ca:{amazon.server_address[1]}/s?k=x"

    class Start(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    start = _serve(Start)
    try:
        session = SyncSession(
            max_retries=0,
            resolve={"www.amazon.ca": ["127.0.0.1"], "127.0.0.1": ["127.0.0.1"]},
            headers={"Authorization": "Bearer session-token"},
        )
        session.get(f"http://127.0.0.1:{start.server_address[1]}/go")
    finally:
        start.shutdown()
        start.server_close()
        amazon.shutdown()
        amazon.server_close()
    assert "/errors/validateCaptcha" in seen
    assert all(value is None for value in seen.values())
