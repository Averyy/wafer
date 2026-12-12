"""wafer's own follow-up requests leave through the request's proxy=.

A per-request ``proxy=`` used to reach only wreq's main request and its
redirect hops; the requests wafer makes for it (an inline challenge answer, a
warm-up, a browser solve) left from the session's egress, so they showed the
address the caller was hiding and earned IP-bound clearance on another IP.
"""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest
from wreq import Proxy

from tests.conftest import MockResponse, make_sync_session
from tests.test_browser import MockBrowserSolver
from wafer import AsyncSession, ChallengeDetected, SyncSession
from wafer.browser import SolveResult

_PAGE = (
    Path(__file__).parent / "fixtures" / "amazon_akamai_interstitial_2026-11-03.html"
).read_bytes()


@pytest.fixture
def two_proxies():
    """Two loopback forward proxies, the session's and the request's. Each
    answers absolute-form requests as the site itself: Akamai's recorded
    bm-verify interstitial first, then the real page."""
    log: list[tuple[str, str]] = []
    served = {"n": 0}
    servers = []

    def proxy(tag):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                log.append((tag, "GET"))
                served["n"] += 1
                body = _PAGE if served["n"] == 1 else b"<html><body>real page"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                log.append((tag, "POST"))
                answer = b'{"reload": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        yield proxy("session"), proxy("request"), log
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()


def _as(kind, url):
    return Proxy.all(url) if kind == "wreq.Proxy" else url


@pytest.mark.parametrize("kind", ["wreq.Proxy", "str"])
def test_wafers_own_answer_leaves_through_the_request_proxy(two_proxies, kind):
    session_proxy, request_proxy, log = two_proxies
    session = SyncSession(max_retries=0, proxy=session_proxy)
    resp = session.get("http://site.test/s?k=x", proxy=_as(kind, request_proxy))
    assert resp.status_code == 200
    assert "real page" in resp.text
    assert log == [("request", "GET"), ("request", "POST"), ("request", "GET")]


@pytest.mark.parametrize("kind", ["wreq.Proxy", "str"])
async def test_async_wafers_own_answer_leaves_through_the_request_proxy(
    two_proxies, kind
):
    session_proxy, request_proxy, log = two_proxies
    session = AsyncSession(max_retries=0, proxy=session_proxy)
    resp = await session.get("http://site.test/s?k=x", proxy=_as(kind, request_proxy))
    assert resp.status_code == 200
    assert "real page" in resp.text
    assert log == [("request", "GET"), ("request", "POST"), ("request", "GET")]


def test_a_proxy_of_another_type_is_refused_before_anything_is_sent():
    session, client = make_sync_session([MockResponse(200, body="ok")])
    with pytest.raises(TypeError, match="proxy="):
        session.get("https://example.com/", proxy=8080)
    assert client.request_count == 0


@pytest.mark.parametrize("where", ["session", "request"])
@pytest.mark.parametrize("scheme", ["SOCKS5", "ftp"])
def test_a_proxy_scheme_wreq_does_not_match_never_goes_direct(where, scheme):
    # wreq.Proxy.all takes any scheme, and with one it does not match (one
    # it knows, in capitals, included) wreq sent every request direct, from
    # the address the proxy was meant to hide.
    import socket

    greetings: list[bytes] = []
    hits: list[str] = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)

    def accept():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    greetings.append(conn.recv(16)[:1])
                except OSError:
                    pass

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    proxy = f"{scheme}://127.0.0.1:{listener.getsockname()[1]}"
    url = f"http://127.0.0.1:{origin.server_address[1]}/direct"
    on_session = {"proxy": proxy} if where == "session" else {}
    on_request = {"proxy": proxy} if where == "request" else {}
    try:
        with patch("time.sleep"):
            if scheme == "ftp":
                with pytest.raises(ValueError, match="proxy="):
                    SyncSession(max_retries=0, **on_session).get(url, **on_request)
            else:
                session = SyncSession(max_retries=0, max_rotations=0, **on_session)
                with pytest.raises(Exception):
                    session.get(url, timeout=3, **on_request)
                assert greetings == [b"\x05"]  # the proxy got a SOCKS5 greeting
        assert hits == []
    finally:
        listener.close()
        origin.shutdown()
        origin.server_close()


def _cf():
    return MockResponse(
        403,
        {"cf-mitigated": "challenge", "content-type": "text/html"},
        "<html>Just a moment...</html>",
    )


def _cleared():
    return SolveResult(
        cookies=[
            {
                "name": "cf_clearance",
                "value": "earned",
                "domain": ".example.com",
                "path": "/",
                "expires": -1,
            }
        ],
        user_agent="Chrome/158",
    )


@pytest.mark.parametrize(
    "request_proxy",
    [
        Proxy.all("http://127.0.0.1:9"),  # its URL cannot be read back
        "http://127.0.0.1:9",  # not the browser's
    ],
)
@patch("time.sleep")
def test_a_browser_solve_is_not_run_from_another_proxy(_sleep, request_proxy):
    # The solver is not proxied, so a solve would earn the clearance from the
    # address the request's proxy= was hiding, and replay it from another IP.
    solver = MockBrowserSolver(_cleared())
    solver.proxy_server = None
    session, _ = make_sync_session(
        [_cf()] * 3, max_rotations=1, browser_solver=solver
    )
    with pytest.raises(ChallengeDetected) as exc:
        session.get("https://example.com/page", proxy=request_proxy)
    assert exc.value.browser_outcome == "failed"
    assert solver.solve_calls == []


def test_a_browser_solve_runs_when_the_request_proxy_is_the_browsers():
    solver = MockBrowserSolver(_cleared())
    solver.proxy_server = "http://127.0.0.1:9"
    session, _ = make_sync_session(
        [_cf(), MockResponse(200, body="<html>ok</html>")],
        max_rotations=0,
        browser_solver=solver,
    )
    resp = session.get("https://example.com/page", proxy="http://127.0.0.1:9")
    assert resp.status_code == 200
    assert len(solver.solve_calls) == 1
