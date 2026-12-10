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
            received.append({k.lower(): v for k, v in self.headers.items()})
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
            self.send_response(302)
            self.send_header("Location", target_url)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    start = _serve(Start)
    try:
        yield f"http://127.0.0.1:{start.server_address[1]}/start", received
    finally:
        start.shutdown()
        target.shutdown()


_CREDENTIALS = {
    "auth": "Bearer kwarg-token",
    "cookies": {"sid": "kwarg-cookie"},
    "headers": {"Authorization": "Bearer header-token", "Cookie": "hc=header-cookie"},
}


def _assert_no_credentials(received):
    assert len(received) == 1
    headers = received[0]
    assert "authorization" not in headers
    assert "kwarg-cookie" not in headers.get("cookie", "")
    assert "header-cookie" not in headers.get("cookie", "")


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


@pytest.mark.parametrize(
    ("old", "new", "drops"),
    [
        ("https://a.example/x", "http://a.example/y", True),  # cleartext downgrade
        ("https://a.example/x", "https://b.example/y", True),
        ("http://a.example/x", "https://a.example/y", False),
        ("https://a.example/x", "https://a.example:8443/y", False),
    ],
)
def test_which_hops_drop_credentials(old, new, drops):
    assert BaseSession._redirect_drops_credentials(old, new) is drops
