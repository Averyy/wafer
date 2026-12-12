"""Tests for increment 8: referer chain, auto Host, embed mode, logging."""

import logging
from unittest.mock import patch

import pytest

from tests.conftest import (
    MockResponse,
    make_async_session,
    make_sync_session,
)

# ---------------------------------------------------------------------------
# Referer chain tests
# ---------------------------------------------------------------------------


class TestRefererChain:
    @patch("time.sleep")
    def test_referer_set_on_second_request_same_domain(self, mock_sleep):
        """After fetching URL A, fetching URL B on the same domain
        should have Referer: A."""
        session, mock = make_sync_session([
            MockResponse(200, body="page A"),
            MockResponse(200, body="page B"),
        ])
        session.get("https://example.com/a")
        session.get("https://example.com/b")

        # Second request should have Referer set to first URL
        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Referer") == "https://example.com/a"

    @patch("time.sleep")
    def test_an_idn_is_not_folded_into_another_host(self, mock_sleep):
        # Python's IDNA 2003 codec made straße.test strasse.test, so that
        # host got the page's full URL as its Referer. wreq and Chrome (UTS 46)
        # connect to xn--strae-oqa.test for it: another host.
        html = {"content-type": "text/html"}
        session, mock = make_sync_session(
            [MockResponse(200, headers=html, body="page")] * 3
        )
        session.get("http://straße.test/account?session=SECRET")
        session.get("http://strasse.test/")
        assert "Referer" not in mock.last_kwargs["headers"]
        session.get("http://xn--strae-oqa.test/next")
        assert mock.last_kwargs["headers"]["Referer"] == (
            "http://xn--strae-oqa.test/account?session=SECRET"
        )

    @pytest.mark.parametrize(
        ("page", "referer"),
        [
            ("/a b?c d", "/a%20b?c%20d"),
            ("/crème?q=é'", "/cr%C3%A8me?q=%C3%A9%27"),
            ("/x?", "/x?"),
        ],
    )
    @patch("time.sleep")
    def test_the_referer_is_the_page_url_as_chrome_writes_it(
        self, mock_sleep, page, referer
    ):
        # Chrome 159's Referer for these pages (loopback, 2026-12-10); wafer
        # sent a raw space, raw UTF-8 and quote, and "/x" for "/x?".
        html = {"content-type": "text/html"}
        session, mock = make_sync_session(
            [MockResponse(200, headers=html, body="page")] * 2
        )
        session.get(f"https://example.com{page}")
        session.get("https://example.com/next")
        assert mock.last_kwargs["headers"]["Referer"] == f"https://example.com{referer}"

    @pytest.mark.parametrize("status", [503, 500, 403, 429])
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    @patch("time.sleep")
    @patch("asyncio.sleep")
    def test_an_error_page_returned_is_the_next_referer(
        self, mock_async_sleep, mock_sleep, make, status
    ):
        # Chrome 159 (loopback, 2026-12-10) names a 503 page with a body as
        # the Referer of a link clicked on it, as it does a 404's; wafer kept
        # the page before it when a 5xx, 403 or 429 was returned.
        import asyncio
        import inspect

        html = {"content-type": "text/html"}
        session, mock = make(
            [
                MockResponse(200, headers=html, body="<html>a</html>"),
                MockResponse(status, headers=html, body="<html>error page</html>"),
                MockResponse(200, headers=html, body="<html>next</html>"),
            ],
            max_retries=0,
            max_rotations=0,
        )

        async def run():
            await session.get("https://example.com/a")
            return [
                await session.get("https://example.com/err"),
                await session.get("https://example.com/next"),
            ]

        if inspect.iscoroutinefunction(session.get):
            err, _ = asyncio.run(run())
        else:
            session.get("https://example.com/a")
            err = session.get("https://example.com/err")
            session.get("https://example.com/next")
        assert err.status_code == status
        assert mock.last_kwargs["headers"]["Referer"] == "https://example.com/err"

    @pytest.mark.parametrize("status", [404, 204])
    @patch("time.sleep")
    def test_a_host_that_answered_with_no_page_is_still_a_requested_one(
        self, mock_sleep, status
    ):
        # _requested_hosts is every host a request was answered from, pages
        # or not: a host-only cookie's attribution (Reddit's session check
        # among them) reads it. An empty 404 or a 204 left it out.
        session, mock = make_sync_session(
            [MockResponse(status, body="")], max_retries=0, max_rotations=0
        )
        session.get("https://www.example.com/x")
        assert "www.example.com" in session._requested_hosts
        assert session._last_url == {}

    @patch("time.sleep")
    def test_no_referer_on_first_request(self, mock_sleep):
        """First request to a domain should not have an auto-Referer."""
        session, mock = make_sync_session([
            MockResponse(200, body="page A"),
        ])
        session.get("https://example.com/a")

        headers = mock.last_kwargs.get("headers", {})
        assert "Referer" not in headers

    @patch("time.sleep")
    def test_no_referer_cross_domain(self, mock_sleep):
        """Request to a different domain should not inherit Referer."""
        session, mock = make_sync_session([
            MockResponse(200, body="page A"),
            MockResponse(200, body="page B"),
        ])
        session.get("https://example.com/a")
        session.get("https://other.com/b")

        headers = mock.last_kwargs.get("headers", {})
        assert "Referer" not in headers

    @patch("time.sleep")
    def test_referer_chain_updates(self, mock_sleep):
        """Referer should update to the most recent URL each time."""
        session, mock = make_sync_session([
            MockResponse(200, body="page 1"),
            MockResponse(200, body="page 2"),
            MockResponse(200, body="page 3"),
        ])
        session.get("https://example.com/1")
        session.get("https://example.com/2")
        session.get("https://example.com/3")

        # Third request should reference second URL
        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Referer") == "https://example.com/2"

    @patch("time.sleep")
    def test_referer_suppressed_by_empty_string(self, mock_sleep):
        """Setting Referer to empty string suppresses auto-Referer."""
        session, mock = make_sync_session([
            MockResponse(200, body="page A"),
            MockResponse(200, body="page B"),
        ])
        session.get("https://example.com/a")
        session.get("https://example.com/b", headers={"Referer": ""})

        headers = mock.last_kwargs.get("headers", {})
        assert "Referer" not in headers

    @patch("time.sleep")
    def test_explicit_referer_overrides_auto(self, mock_sleep):
        """Per-request Referer should override auto-Referer."""
        session, mock = make_sync_session([
            MockResponse(200, body="page A"),
            MockResponse(200, body="page B"),
        ])
        session.get("https://example.com/a")
        session.get(
            "https://example.com/b",
            headers={"Referer": "https://google.com"},
        )

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Referer") == "https://google.com"

    @patch("time.sleep")
    def test_an_api_response_never_becomes_a_referer(self, mock_sleep):
        # fetchaller's grocery logs, 2026-12-09: a GraphQL / JSON call's URL,
        # query and API key went out as the next page's Referer.
        html = {"content-type": "text/html; charset=utf-8"}
        session, mock = make_sync_session([
            MockResponse(200, headers=html, body="page"),
            MockResponse(200, headers={"content-type": "application/json"}, body="{}"),
            MockResponse(200, headers=html, body="next page"),
        ])
        session.get("https://example.com/page")
        session.get("https://example.com/api?key=secret")
        session.get("https://example.com/next")
        referers = [kw["headers"].get("Referer") for _, _, kw in mock.request_log]
        assert referers == [None, "https://example.com/page", "https://example.com/page"]

    @pytest.mark.parametrize(
        ("second", "referer"),
        [
            ("http://example.com/b", None),
            ("https://example.com:8443/b", "https://example.com/"),
        ],
        ids=["https-to-http", "other-port"],
    )
    @patch("time.sleep")
    def test_a_page_goes_to_another_scheme_or_port_as_a_browser_sends_it(
        self, mock_sleep, second, referer
    ):
        # The automatic Referer matched on the host alone and went in full,
        # query included, even over plain http. A browser's default policy
        # sends nothing from https to http and the origin alone to another
        # origin.
        html = {"content-type": "text/html"}
        session, mock = make_sync_session([
            MockResponse(200, headers=html, body="a"),
            MockResponse(200, headers=html, body="b"),
        ])
        session.get("https://example.com/a?token=1")
        session.get(second)
        assert mock.last_kwargs["headers"].get("Referer") == referer

    @patch("time.sleep")
    def test_a_redirect_hop_keeps_the_first_requests_referer(self, mock_sleep):
        # A browser keeps the referrer across redirects, cut to the origin
        # for another host; the redirecting URL is never the Referer.
        html = {"content-type": "text/html"}
        session, mock = make_sync_session([
            MockResponse(200, headers=html, body="page"),
            MockResponse(302, headers={"location": "https://example.com/final"}),
            MockResponse(302, headers={"location": "https://other.example/landed"}),
            MockResponse(200, headers=html, body="landed"),
        ])
        session.get("https://example.com/page")
        session.get("https://example.com/go")
        referers = [kw["headers"].get("Referer") for _, _, kw in mock.request_log]
        assert referers == [
            None,
            "https://example.com/page",
            "https://example.com/page",
            "https://example.com/",
        ]

    @patch("time.sleep")
    def test_a_hop_trims_from_what_the_last_hop_sent(self, mock_sleep):
        # Once cut to an origin for another host, it stays cut on the way back.
        html = {"content-type": "text/html"}
        session, mock = make_sync_session([
            MockResponse(200, headers=html, body="page"),
            MockResponse(302, headers={"location": "https://sso.example/login"}),
            MockResponse(302, headers={"location": "https://example.com/final"}),
            MockResponse(200, headers=html, body="final"),
        ])
        session.get("https://example.com/page?secret=1")
        session.get("https://example.com/go")
        referers = [kw["headers"].get("Referer") for _, _, kw in mock.request_log]
        assert referers[-2:] == ["https://example.com/", "https://example.com/"]

    def test_a_session_referer_on_a_hop_matches_its_sec_fetch_site(self):
        # The session's Referer sat on the wreq client, where a hop could not
        # leave it out; the hop then sent it beside Sec-Fetch-Site: none.
        # Here the hop also drops from https to http, so it sends no Referer
        # and stays cross-site, as Chrome does.
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import SyncSession

        seen = []

        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(
                    (self.headers.get("Referer"), self.headers.get("Sec-Fetch-Site"))
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        target = HTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=target.serve_forever, daemon=True).start()

        class Start(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header(
                    "Location", f"http://localhost:{target.server_address[1]}/b"
                )
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        start = HTTPServer(("127.0.0.1", 0), Start)
        threading.Thread(target=start.serve_forever, daemon=True).start()
        try:
            session = SyncSession(
                max_retries=0,
                headers={
                    "Accept": "text/html",
                    "Accept-Language": "en",
                    "Accept-Encoding": "gzip",
                    "Referer": "https://search.example/",
                },
            )
            session.get(f"http://127.0.0.1:{start.server_address[1]}/a")
        finally:
            start.shutdown()
            target.shutdown()
            start.server_close()
            target.server_close()
        assert seen == [(None, "cross-site")]

    @patch("time.sleep")
    def test_the_recorded_referer_is_what_a_browser_sends(self, mock_sleep):
        # A 304 shows the cached page; credentials and the fragment never go.
        html = {"content-type": "text/html"}
        session, mock = make_sync_session([
            MockResponse(304, headers=html),
            MockResponse(200, headers=html, body="next"),
        ])
        session.get("https://user:secret@example.com/page#section")
        session.get("https://example.com/next")
        assert mock.last_kwargs["headers"].get("Referer") == "https://example.com/page"

    @pytest.mark.parametrize(
        ("first", "second", "referer"),
        [
            # Chrome reports an IDN in punycode (a rendered page); the caller
            # names it in Unicode, and the reverse. A browser sends punycode.
            (
                "https://xn--bcher-kva.example/a",
                "https://bücher.example/b",
                "https://xn--bcher-kva.example/a",
            ),
            (
                "https://bücher.example/a",
                "https://xn--bcher-kva.example/b",
                "https://xn--bcher-kva.example/a",
            ),
            ("https://Example.COM/a", "https://example.com/b", "https://example.com/a"),
            # Another origin to Chrome, but wafer requests example.com. as
            # example.com (Host, SNI, cookies), so its pages are that host's.
            ("https://Example.com./a", "https://example.com/b", "https://example.com/a"),
        ],
        ids=["punycode-then-unicode", "unicode-then-punycode", "case", "trailing-dot"],
    )
    @patch("time.sleep")
    def test_the_page_is_found_however_the_host_is_spelled(
        self, mock_sleep, first, second, referer
    ):
        html = {"content-type": "text/html"}
        session, mock = make_sync_session(
            [MockResponse(200, headers=html, body="page")] * 2
        )
        session.get(first)
        session.get(second)
        headers = mock.last_kwargs["headers"]
        assert headers.get("Referer") == referer
        if referer.endswith("/a"):
            # The same page's origin, so a same-origin link click.
            assert headers["Sec-Fetch-Site"] == "same-origin"

    @patch("time.sleep")
    def test_a_callers_own_referer_is_trimmed_on_a_hop_too(self, mock_sleep):
        session, mock = make_sync_session([
            MockResponse(302, headers={"location": "https://other.example/b"}),
            MockResponse(200, headers={"content-type": "text/html"}, body="b"),
        ])
        session.get(
            "https://example.com/a",
            headers={"Referer": "https://example.com/page?token=1"},
        )
        assert mock.last_kwargs["headers"].get("Referer") == "https://example.com/"

    @patch("time.sleep")
    def test_an_empty_or_redirect_answer_is_no_referer(self, mock_sleep):
        html = {"content-type": "text/html"}
        session, mock = make_sync_session(
            [
                MockResponse(200, headers=html, body="page"),
                MockResponse(204),
                MockResponse(302, headers={"location": "/elsewhere"}),
                MockResponse(200, headers=html, body="next"),
            ],
            follow_redirects=False,
        )
        session.get("https://example.com/page")
        session.get("https://example.com/beacon")
        session.get("https://example.com/moved")
        session.get("https://example.com/next")
        assert mock.last_kwargs["headers"].get("Referer") == "https://example.com/page"

    @patch("time.sleep")
    def test_the_log_names_the_referer_actually_sent(self, mock_sleep, caplog):
        html = {"content-type": "text/html"}
        session, mock = make_sync_session([
            MockResponse(200, headers=html, body="page"),
            MockResponse(200, headers=html, body="other"),
        ])
        session.get("https://example.com/page?key=secret")
        with caplog.at_level(logging.DEBUG, logger="wafer"):
            session.get("https://example.com/other", headers={"Referer": ""})
        assert "Referer" not in mock.last_kwargs["headers"]
        assert "Auto-Referer: https://example.com/page?key=secret" not in caplog.text
        assert "Referer: (suppressed) (caller's; auto would have been" in caplog.text

    @patch("time.sleep")
    def test_referer_chain_is_a_same_origin_link_click(self, mock_sleep):
        """A navigation with a Referer came from that page: Chrome never
        sends Sec-Fetch-Site: none beside a Referer."""
        session, mock = make_sync_session([
            MockResponse(200, body="page A"),
            MockResponse(200, body="page B"),
        ])
        session.get("https://example.com/a")
        assert "Sec-Fetch-Site" not in mock.last_kwargs["headers"]
        session.get("https://example.com/b")
        headers = mock.last_kwargs["headers"]
        assert headers["Referer"] == "https://example.com/a"
        assert headers["Sec-Fetch-Site"] == "same-origin"

    @pytest.mark.parametrize(
        ("referer", "site"),
        [
            ("https://www.example.com/x", "same-site"),
            ("https://google.com/", "cross-site"),
            ("http://api.example.com/", "cross-site"),
            ("https://api.example.com:8443/", "same-site"),
            ("https://api.example.com/y", "same-origin"),
        ],
    )
    def test_caller_referer_sets_the_site_relation(self, referer, site):
        session, _ = make_sync_session([])
        headers = session._build_headers(
            "https://api.example.com/", {"Referer": referer}
        )
        assert headers["Sec-Fetch-Site"] == site

    def test_caller_sec_fetch_site_is_kept(self):
        session, _ = make_sync_session([])
        headers = session._build_headers(
            "https://example.com/",
            {"Referer": "https://google.com/", "sec-fetch-site": "none"},
        )
        assert headers["sec-fetch-site"] == "none"
        assert "Sec-Fetch-Site" not in headers

    def test_session_sec_fetch_site_is_kept(self):
        from wafer import SyncSession

        with SyncSession(headers={"Sec-Fetch-Site": "cross-site"}) as s:
            s._last_url["example.com"] = "https://example.com/a"
            headers = s._build_headers("https://example.com/b")
        assert headers["Referer"] == "https://example.com/a"
        assert "Sec-Fetch-Site" not in headers  # the client-level value stands

    def test_safari_identity_replaces_its_client_level_none(self):
        from wafer import Profile

        session, _ = make_sync_session([], profile=Profile.IOS_SAFARI)
        assert session._client_headers["Sec-Fetch-Site"] == "none"
        headers = session._build_headers(
            "https://example.com/b", {"Referer": "https://example.com/a"}
        )
        assert headers["Sec-Fetch-Site"] == "same-origin"

    @pytest.mark.parametrize("profile", ["dart", "okhttp"])
    def test_clients_without_fetch_metadata_get_none_added(self, profile):
        from wreq import Emulation

        from wafer import Profile, SyncSession

        kwargs = (
            {"profile": Profile.DART}
            if profile == "dart"
            else {"emulation": Emulation.OkHttp4_12}
        )
        with SyncSession(**kwargs) as s:
            headers = s._build_headers(
                "https://example.com/b", {"Referer": "https://example.com/a"}
            )
        assert not any(k.lower() == "sec-fetch-site" for k in headers)

    @pytest.mark.asyncio
    async def test_async_referer_chain(self):
        """Async session should also track referer chain."""
        session, mock = make_async_session([
            MockResponse(200, body="page A"),
            MockResponse(200, body="page B"),
        ])
        await session.get("https://example.com/a")
        await session.get("https://example.com/b")

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Referer") == "https://example.com/a"

    async def test_async_redirect_hop_keeps_the_first_requests_referer(self):
        html = {"content-type": "text/html"}
        session, mock = make_async_session([
            MockResponse(200, headers=html, body="page"),
            MockResponse(302, headers={"location": "https://other.example/landed"}),
            MockResponse(200, headers=html, body="landed"),
        ])
        await session.get("https://example.com/page")
        await session.get("https://example.com/go")
        referers = [kw["headers"].get("Referer") for _, _, kw in mock.request_log]
        assert referers == [None, "https://example.com/page", "https://example.com/"]

    @pytest.mark.parametrize(
        ("body", "referer"),
        [("", "https://example.com/page"), (" ", "https://example.com/missing")],
        ids=["empty", "one-space"],
    )
    @pytest.mark.parametrize("mode", ["sync", "async"])
    async def test_an_empty_http_error_is_no_referer(self, mode, body, referer):
        # Chrome shows its own error page (chrome-error://chromewebdata/) for
        # a 4xx/5xx with no body, and nothing there links on; a body of one
        # space is the site's page (loopback, Chrome 159, 2026-12-10).
        html = {"content-type": "text/html"}
        responses = [
            MockResponse(200, headers=html, body="page"),
            MockResponse(404, headers=html, body=body),
            MockResponse(200, headers=html, body="next"),
        ]
        if mode == "sync":
            session, mock = make_sync_session(responses)
            for path in ("page", "missing", "next"):
                session.get(f"https://example.com/{path}")
        else:
            session, mock = make_async_session(responses)
            for path in ("page", "missing", "next"):
                await session.get(f"https://example.com/{path}")
        assert mock.last_kwargs["headers"].get("Referer") == referer

    def test_an_empty_http_error_render_is_no_referer(self):
        from wafer.browser import SolveResult
        from wafer.browser._solver import CapturedResponse

        def rendered(url, status, body):
            return SolveResult(
                cookies=[],
                user_agent="Chrome/159",
                response=CapturedResponse(
                    url=url, status=status,
                    headers={"content-type": "text/html"}, body=body,
                ),
                challenge_absent=True,
            )

        class Renderer:
            def __init__(self):
                self.results = [
                    rendered("https://example.com/page", 200, b"<html>page</html>"),
                    # What render() returns for Chrome's error page.
                    rendered("https://example.com/missing", 404, b""),
                ]

            def render(self, url, timeout=None, max_size=None):
                return self.results.pop(0)

            def close(self):
                pass

        html = {"content-type": "text/html"}
        session, mock = make_sync_session(
            [MockResponse(200, headers=html, body="next")], browser_solver=Renderer()
        )
        session.render("https://example.com/page")
        assert session.render("https://example.com/missing").status_code == 404
        session.get("https://example.com/next")
        assert mock.last_kwargs["headers"].get("Referer") == "https://example.com/page"

    @patch("time.sleep")
    def test_a_browser_page_is_the_referer_at_the_address_it_shows(self, _sleep):
        # The bytes answered /product?token=..., and the page's script then
        # took the token off its address: Chrome's next navigation sends that
        # address (loopback, Chrome 159, 2026-12-10). resp.url stays the URL
        # the bytes answered.
        from tests.test_browser import MockBrowserSolver
        from wafer.browser import SolveResult
        from wafer.browser._solver import CapturedResponse

        html = {"content-type": "text/html"}
        tokened = "https://example.com/product?token=abc"
        solver = MockBrowserSolver(
            SolveResult(
                cookies=[],
                user_agent="Chrome/159",
                response=CapturedResponse(
                    url=tokened,
                    status=200,
                    headers=html,
                    body=b"<html>" + b"product " * 200 + b"</html>",
                    history=[(302, "https://example.com/start")],
                    _page_url="https://example.com/product",
                ),
                challenge_absent=True,
            )
        )
        session, mock = make_sync_session(
            [
                MockResponse(
                    403,
                    {"cf-mitigated": "challenge", "content-type": "text/html"},
                    "<html>Just a moment...</html>",
                ),
                MockResponse(200, headers=html, body="next"),
            ],
            browser_solver=solver,
        )
        assert session.get("https://example.com/start").url == tokened
        session.get("https://example.com/next")
        assert mock.last_kwargs["headers"].get("Referer") == (
            "https://example.com/product"
        )


# ---------------------------------------------------------------------------
# Auto Host header tests
# ---------------------------------------------------------------------------


class TestAutoHost:
    @patch("time.sleep")
    def test_no_auto_host(self, mock_sleep):
        """Host should NOT be auto-set (wreq handles it from the URL).

        Sending Host per-request duplicates it in HTTP/2 frames, which
        strict WAFs like Cloudflare detect as non-browser behavior.
        """
        session, mock = make_sync_session([
            MockResponse(200, body="ok"),
        ])
        session.get("https://example.com/path")

        headers = mock.last_kwargs.get("headers", {})
        assert "Host" not in headers

    @patch("time.sleep")
    def test_explicit_host_per_request(self, mock_sleep):
        """Per-request Host override should be in delta."""
        session, mock = make_sync_session([
            MockResponse(200, body="ok"),
        ])
        session.get(
            "https://example.com/path",
            headers={"Host": "other.com"},
        )

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Host") == "other.com"


# ---------------------------------------------------------------------------
# Embed mode tests
# ---------------------------------------------------------------------------


class TestEmbedMode:
    """XHR embed mode: Seaway page JS fetching MarineTraffic tile API."""

    MT_TILE_URL = (
        "https://www.marinetraffic.com/getData/get_data_json_4"
        "/z:11/X:285/Y:374/station:0"
    )
    SEAWAY_ORIGIN = "https://seaway-greatlakes.com"
    SEAWAY_REFERER = (
        "https://seaway-greatlakes.com/marine_traffic"
        "/en/marineTraffic_stCatherine.html"
    )

    @patch("time.sleep")
    def test_embed_sets_origin(self, mock_sleep):
        """Embed mode should set Origin header."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Origin") == self.SEAWAY_ORIGIN

    @patch("time.sleep")
    def test_xhr_embed_no_x_requested_with(self, mock_sleep):
        """XHR embed mode should NOT set X-Requested-With (fetch never does)."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        headers = mock.last_kwargs.get("headers", {})
        assert "X-Requested-With" not in headers

    @patch("time.sleep")
    def test_xhr_embed_accept_star(self, mock_sleep):
        """XHR embed mode should send Accept: */* (not navigation Accept)."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        # Accept is set at client level (not per-request) to avoid
        # HTTP/2 header duplication.
        assert session._client_headers.get("Accept") == "*/*"

    @patch("time.sleep")
    def test_jquery_xhr_sends_x_requested_with(self, mock_sleep):
        """embed='xhr-jquery' should send X-Requested-With: XMLHttpRequest."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="xhr-jquery",
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        # X-Requested-With is set at client level (avoids H2 duplication).
        assert (
            session._client_headers.get("X-Requested-With")
            == "XMLHttpRequest"
        )

    @patch("time.sleep")
    def test_jquery_xhr_sends_jquery_accept(self, mock_sleep):
        """embed='xhr-jquery' should send the jQuery $.ajax Accept."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="xhr-jquery",
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        assert session._client_headers.get("Accept") == (
            "application/json, text/javascript, */*; q=0.01"
        )

    @patch("time.sleep")
    def test_jquery_xhr_keeps_xhr_sec_fetch_and_origin(self, mock_sleep):
        """jQuery XHR keeps the same CORS Sec-Fetch-* / Origin as plain xhr."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="xhr-jquery",
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Origin") == self.SEAWAY_ORIGIN
        assert headers.get("Sec-Fetch-Site") == "cross-site"
        assert headers.get("Sec-Fetch-Mode") == "cors"
        assert headers.get("Sec-Fetch-Dest") == "empty"
        # No navigation-only headers in jQuery XHR mode.
        assert "Cache-Control" not in session._client_headers
        assert "Upgrade-Insecure-Requests" not in session._client_headers

    @patch("time.sleep")
    def test_plain_xhr_has_no_jquery_headers(self, mock_sleep):
        """Plain embed='xhr' must NOT send X-Requested-With or jQuery Accept."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="xhr",
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        assert "X-Requested-With" not in session._client_headers
        assert session._client_headers.get("Accept") == "*/*"

    @patch("time.sleep")
    def test_iframe_embed_has_no_jquery_headers(self, mock_sleep):
        """Iframe embed mode is unchanged: no X-Requested-With, nav Accept."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="iframe",
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        assert "X-Requested-With" not in session._client_headers
        # Iframe is a navigation: keeps the navigation Accept (not */* or
        # the jQuery Accept).
        assert "application/json, text/javascript" not in (
            session._client_headers.get("Accept", "")
        )

    @pytest.mark.asyncio
    async def test_async_jquery_xhr(self):
        """Async jQuery XHR embed should set the same headers as sync."""
        session, mock = make_async_session(
            [MockResponse(200, body="ok")],
            embed="xhr-jquery",
            embed_origin=self.SEAWAY_ORIGIN,
        )
        await session.get(self.MT_TILE_URL)

        assert (
            session._client_headers.get("X-Requested-With")
            == "XMLHttpRequest"
        )
        assert session._client_headers.get("Accept") == (
            "application/json, text/javascript, */*; q=0.01"
        )

    @patch("time.sleep")
    def test_embed_sets_sec_fetch_headers(self, mock_sleep):
        """Embed mode should set cross-site Sec-Fetch headers."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Sec-Fetch-Site") == "cross-site"
        assert headers.get("Sec-Fetch-Mode") == "cors"
        assert headers.get("Sec-Fetch-Dest") == "empty"

    @patch("time.sleep")
    def test_embed_referer_is_trimmed_as_the_browser_trims_it(self, mock_sleep):
        """The page's URL goes in full to its own origin and as the origin
        alone to another (strict-origin-when-cross-origin, Chrome and
        Firefox's default); wafer sent the full URL cross-origin too."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok"), MockResponse(200, body="ok")],
            embed_origin=self.SEAWAY_ORIGIN,
            embed_referers=[self.SEAWAY_REFERER],
        )
        session.get(self.MT_TILE_URL)
        assert mock.last_kwargs["headers"].get("Referer") == (
            self.SEAWAY_ORIGIN + "/"
        )
        session.get(self.SEAWAY_ORIGIN + "/api/data")
        assert mock.last_kwargs["headers"].get("Referer") == self.SEAWAY_REFERER

    @patch("time.sleep")
    def test_embed_no_referer_without_pool(self, mock_sleep):
        """Embed mode without referer pool should not set Referer."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed_origin=self.SEAWAY_ORIGIN,
        )
        session.get(self.MT_TILE_URL)

        headers = mock.last_kwargs.get("headers", {})
        # Embed mode sets Origin but no Referer when pool is empty
        assert "Referer" not in headers

    @patch("time.sleep")
    def test_embed_referer_overrides_chain(self, mock_sleep):
        """Embed mode Referer should override normal referer chain."""
        session, mock = make_sync_session(
            [
                MockResponse(200, body="first"),
                MockResponse(200, body="second"),
            ],
            embed_origin=self.SEAWAY_ORIGIN,
            embed_referers=[self.SEAWAY_REFERER],
        )
        # First request -- auto-referer tracking would normally set
        # the referer for second request to the first URL.
        session.get(self.MT_TILE_URL)
        session.get(
            "https://www.marinetraffic.com/getData/get_data_json_4"
            "/z:11/X:286/Y:375/station:0"
        )

        headers = mock.last_kwargs.get("headers", {})
        # Should use embed referer pool, not auto-referer chain (its page's
        # origin alone, cross-origin)
        assert headers.get("Referer") == self.SEAWAY_ORIGIN + "/"

    @patch("time.sleep")
    def test_non_embed_mode_no_origin(self, mock_sleep):
        """Normal (non-embed) mode should not set Origin."""
        session, mock = make_sync_session([
            MockResponse(200, body="ok"),
        ])
        session.get("https://www.marinetraffic.com/")

        headers = mock.last_kwargs.get("headers", {})
        assert "Origin" not in headers
        assert "X-Requested-With" not in headers

    @pytest.mark.asyncio
    async def test_async_embed_mode(self):
        """Async session embed mode should work identically."""
        session, mock = make_async_session(
            [MockResponse(200, body="ok")],
            embed_origin=self.SEAWAY_ORIGIN,
            embed_referers=[self.SEAWAY_REFERER],
        )
        await session.get(self.MT_TILE_URL)

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Origin") == self.SEAWAY_ORIGIN
        assert "X-Requested-With" not in headers
        # The referring page's origin alone, cross-origin
        assert headers.get("Referer") == self.SEAWAY_ORIGIN + "/"


# ---------------------------------------------------------------------------
# Logging tests
# ---------------------------------------------------------------------------


class TestLogging:
    @patch("time.sleep")
    def test_request_debug_log_redacts_path_and_query(self, mock_sleep, caplog):
        """Request diagnostics expose method/host but never signed URL data."""
        session, _ = make_sync_session([
            MockResponse(200, body="ok"),
        ])
        with caplog.at_level(logging.DEBUG, logger="wafer"):
            session.get("https://user:pass@example.com/secret?sign=token")

        assert any(
            "GET host=example.com" in r.message
            for r in caplog.records
        )
        assert "secret" not in caplog.text
        assert "sign=token" not in caplog.text
        assert "user:pass" not in caplog.text

    @pytest.mark.parametrize("profile", [None, "OPERA_MINI"])
    def test_url_secrets_stay_out_of_logs_and_error_messages(self, profile, caplog):
        # Opera Mini logged the request URL whole, and every ConnectionFailed
        # message carried the URL's password. Its query stays in the message,
        # as in wreq's own errors.
        import socket

        from wafer import ConnectionFailed, Profile, SyncSession

        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        lookup = socket.getaddrinfo

        def loopback_only(host, *args, **kwargs):
            if host not in ("127.0.0.1", "localhost"):
                raise OSError(f"no lookup of {host!r} here")
            return lookup(host, *args, **kwargs)

        options = {"profile": getattr(Profile, profile)} if profile else {}
        url = f"http://user:PASSWORD@127.0.0.1:{port}/p?key=TOKEN"
        with patch("socket.getaddrinfo", loopback_only), caplog.at_level(
            logging.DEBUG, logger="wafer"
        ), pytest.raises(ConnectionFailed) as failed:
            SyncSession(max_retries=0, max_rotations=0, **options).get(url)
        assert "PASSWORD" not in caplog.text
        assert "PASSWORD" not in str(failed.value)
        assert "TOKEN" in str(failed.value)

    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    @patch("time.sleep")
    def test_a_redirects_query_values_stay_out_of_the_log(
        self, mock_sleep, make, caplog
    ):
        # The site chose the Location, and its query can carry a token: the
        # redirect line logged it whole.
        import asyncio
        import inspect

        session, _ = make([
            MockResponse(
                302, {"location": "/landing?reset_token=SECRET-TOKEN"}, ""
            ),
            MockResponse(200, body="ok"),
        ])
        with caplog.at_level(logging.DEBUG, logger="wafer"):
            result = session.get("https://example.com/start?sid=SECRET-SID")
            if inspect.isawaitable(result):
                asyncio.run(result)
        assert any("302 redirect" in r.message for r in caplog.records)
        assert "SECRET" not in caplog.text
        assert "reset_token" in caplog.text

    @patch("time.sleep")
    def test_auto_referer_debug_log(self, mock_sleep, caplog):
        """Auto-Referer should log at DEBUG level."""
        session, _ = make_sync_session([
            MockResponse(200, body="page A"),
            MockResponse(200, body="page B"),
        ])
        with caplog.at_level(logging.DEBUG, logger="wafer"):
            session.get("https://example.com/a")
            session.get("https://example.com/b")

        assert any(
            "Auto-Referer" in r.message for r in caplog.records
        )

    @patch("time.sleep")
    def test_embed_mode_debug_log(self, mock_sleep, caplog):
        """Embed mode should log Origin at DEBUG level."""
        session, _ = make_sync_session(
            [MockResponse(200, body="ok")],
            embed_origin="https://seaway-greatlakes.com",
        )
        with caplog.at_level(logging.DEBUG, logger="wafer"):
            session.get(
                "https://www.marinetraffic.com/getData/get_data_json_4"
                "/z:11/X:285/Y:374/station:0"
            )

        assert any(
            "Embed mode" in r.message for r in caplog.records
        )

    def test_session_embed_info_log(self, caplog):
        """Session creation in embed mode should log at INFO level."""
        from wafer import SyncSession

        with caplog.at_level(logging.INFO, logger="wafer"):
            SyncSession(
                embed_origin="https://seaway-greatlakes.com",
            )

        assert any(
            "embed mode" in r.message.lower() for r in caplog.records
        )


# ---------------------------------------------------------------------------
# _build_headers unit tests (no I/O)
# ---------------------------------------------------------------------------


class TestBuildHeaders:
    def test_sec_ch_ua_at_client_level(self):
        """sec-ch-ua headers should be in client-level kwargs (not delta)."""
        session, _ = make_sync_session([])
        client_kwargs = session._build_client_kwargs()
        assert "sec-ch-ua" in client_kwargs["headers"]
        assert "sec-ch-ua-mobile" in client_kwargs["headers"]
        assert "sec-ch-ua-platform" in client_kwargs["headers"]
        # Delta should NOT include them (already at client level)
        delta = session._build_headers("https://example.com")
        assert "sec-ch-ua" not in delta

    def test_session_headers_at_client_level(self):
        """Session-level headers are at client level, not in delta."""
        session, _ = make_sync_session([])
        client_kwargs = session._build_client_kwargs()
        assert (
            client_kwargs["headers"]["Accept-Language"]
            == "en-US,en;q=0.9"
        )
        # Delta should NOT include them
        delta = session._build_headers("https://example.com")
        assert "Accept-Language" not in delta

    def test_per_request_headers_override(self):
        """Per-request headers that differ from client appear in delta."""
        session, _ = make_sync_session([])
        headers = session._build_headers(
            "https://example.com",
            {"Accept-Language": "fr-FR"},
        )
        assert headers["Accept-Language"] == "fr-FR"

    def test_empty_string_suppresses_header(self):
        """Setting a header to empty string should suppress it."""
        session, _ = make_sync_session([])
        headers = session._build_headers(
            "https://example.com",
            {"Accept-Language": ""},
        )
        assert "Accept-Language" not in headers

    @pytest.mark.parametrize(
        "sent,canonical",
        [
            ("accept", "Accept"),
            ("ACCEPT", "Accept"),
            ("accept-language", "Accept-Language"),
            ("ACCEPT-LANGUAGE", "Accept-Language"),
        ],
    )
    def test_differently_cased_override_does_not_duplicate_on_the_wire(
        self, sent, canonical
    ):
        """HTTP header names are case-insensitive; wreq's are not.

        A per-request ``accept`` beside the client-level ``Accept`` puts two
        Accept fields in the HTTP/2 frame, which strict WAFs read as
        non-browser. The delta must carry the client's spelling so wreq
        overrides the existing field instead of adding a second one.
        """
        session, _ = make_sync_session([])
        client_headers = session._client_headers
        assert canonical in client_headers

        delta = session._build_headers(
            "https://example.com", {sent: "application/json"}
        )

        assert delta[canonical] == "application/json"
        # Exactly one spelling of the header, and it is the client's.
        matches = [k for k in delta if k.lower() == canonical.lower()]
        assert matches == [canonical]

    def test_differently_cased_suppression_still_works(self):
        """Empty-string suppression must survive the case folding."""
        session, _ = make_sync_session([])
        assert "Accept-Language" not in session._build_headers(
            "https://example.com", {"accept-language": ""}
        )

    def test_unknown_header_keeps_caller_casing(self):
        """Only headers that exist at client level get re-spelled."""
        session, _ = make_sync_session([])
        delta = session._build_headers("https://example.com", {"X-Custom": "1"})
        assert delta["X-Custom"] == "1"


# ---------------------------------------------------------------------------
# Proxy tests
# ---------------------------------------------------------------------------


class TestProxy:
    def test_no_proxy_by_default(self):
        """Session created without proxy should have _proxy=None and
        no 'proxies' key in _build_client_kwargs()."""
        session, _ = make_sync_session([])
        assert session._proxy is None
        kwargs = session._build_client_kwargs()
        assert "proxies" not in kwargs

    def test_proxy_in_client_kwargs(self):
        """Setting _proxy on a session should produce a 'proxies' key
        in _build_client_kwargs()."""
        session, _ = make_sync_session([])
        session._proxy = "fake-proxy-object"
        kwargs = session._build_client_kwargs()
        assert kwargs["proxies"] == ["fake-proxy-object"]


# ---------------------------------------------------------------------------
# Iframe embed mode tests
# ---------------------------------------------------------------------------


class TestIframeEmbedMode:
    @patch("time.sleep")
    def test_iframe_sets_sec_fetch_headers(self, mock_sleep):
        """Iframe embed mode should set cross-site navigate/iframe
        Sec-Fetch headers."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="iframe",
            embed_origin="https://seaway-greatlakes.com",
        )
        session.get("https://www.marinetraffic.com/widget")

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Sec-Fetch-Site") == "cross-site"
        assert headers.get("Sec-Fetch-Mode") == "navigate"
        assert headers.get("Sec-Fetch-Dest") == "iframe"

    @patch("time.sleep")
    def test_iframe_no_origin(self, mock_sleep):
        """Iframe GET navigations should NOT send Origin."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="iframe",
            embed_origin="https://seaway-greatlakes.com",
        )
        session.get("https://www.marinetraffic.com/widget")

        headers = mock.last_kwargs.get("headers", {})
        assert "Origin" not in headers

    @patch("time.sleep")
    def test_iframe_referer_origin_only(self, mock_sleep):
        """Iframe embed mode should strip path from Referer
        (origin-only per strict-origin-when-cross-origin)."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="iframe",
            embed_origin="https://seaway-greatlakes.com",
            embed_referers=[
                "https://seaway-greatlakes.com/marine_traffic"
                "/en/marineTraffic_stCatherine.html"
            ],
        )
        session.get("https://www.marinetraffic.com/widget")

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Referer") == "https://seaway-greatlakes.com/"

    @patch("time.sleep")
    def test_iframe_keeps_navigation_accept(self, mock_sleep):
        """Iframe embed mode should keep the full navigation Accept
        header (text/html,...), NOT '*/*'."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="iframe",
            embed_origin="https://seaway-greatlakes.com",
        )
        session.get("https://www.marinetraffic.com/widget")

        headers = mock.last_kwargs.get("headers", {})
        # Accept should NOT be overridden to */* (that's XHR mode)
        assert headers.get("Accept", "") != "*/*"

    @patch("time.sleep")
    def test_iframe_keeps_upgrade_insecure_requests(self, mock_sleep):
        """Iframe embed mode should keep Upgrade-Insecure-Requests
        (navigation header)."""
        session, _ = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="iframe",
            embed_origin="https://seaway-greatlakes.com",
        )
        # Check via _build_headers that UIR is NOT removed
        # (it's a client-level header, so if iframe mode doesn't
        # pop it, it stays at client level — not in delta)
        client_kwargs = session._build_client_kwargs()
        assert (
            client_kwargs["headers"].get("Upgrade-Insecure-Requests")
            == "1"
        )
        # Also verify it's not in delta (meaning it's at client level,
        # which is correct — it's still sent)
        delta = session._build_headers(
            "https://www.marinetraffic.com/widget"
        )
        # UIR should NOT be popped (unlike XHR mode which removes it)
        assert "Upgrade-Insecure-Requests" not in delta

    @patch("time.sleep")
    def test_iframe_post_sends_origin(self, mock_sleep):
        """Iframe POST navigations should send Origin (Fetch spec)."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="iframe",
            embed_origin="https://seaway-greatlakes.com",
        )
        session.post("https://www.marinetraffic.com/submit")

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Origin") == "https://seaway-greatlakes.com"

    @patch("time.sleep")
    def test_iframe_no_x_requested_with(self, mock_sleep):
        """Iframe embed mode should NOT set X-Requested-With."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed="iframe",
            embed_origin="https://seaway-greatlakes.com",
        )
        session.get("https://www.marinetraffic.com/widget")

        headers = mock.last_kwargs.get("headers", {})
        assert "X-Requested-With" not in headers


# ---------------------------------------------------------------------------
# Embed mode owns its full header set (wreq's navigation headers are off)
# ---------------------------------------------------------------------------


class TestEmbedOwnedHeaders:
    """In embed mode wafer turns off wreq's per-profile header set, which is a
    top-level navigation (it carries Upgrade-Insecure-Requests and, since wreq
    0.12.2, Sec-Fetch-User), and supplies every header plus the captured
    browser order itself."""

    @staticmethod
    def _session(embed, **kwargs):
        from wafer import SyncSession

        return SyncSession(
            embed=embed, embed_origin="https://widget-host.example", **kwargs
        )

    @pytest.mark.parametrize(
        "embed,expected", [(None, True), ("xhr", False), ("iframe", False)]
    )
    def test_wreq_header_set_off_only_in_embed(self, monkeypatch, embed, expected):
        import wafer._base as base

        seen = []
        real = base.wreq_emulation

        def recording(profile, *, default_headers=True):
            seen.append(default_headers)
            return real(profile, default_headers=default_headers)

        monkeypatch.setattr(base, "wreq_emulation", recording)
        from wafer import SyncSession

        if embed is None:
            SyncSession()._build_client_kwargs()
        else:
            self._session(embed)._build_client_kwargs()
        assert seen and seen[-1] is expected

    def test_navigation_keeps_wreq_default_headers(self):
        from wreq import Emulation

        from wafer import SyncSession
        from wafer._fingerprint import chromium_navigation_order

        kwargs = SyncSession()._build_client_kwargs()
        assert isinstance(kwargs["emulation"], Emulation)
        # wreq's header set stays on; wafer only fixes Chrome's order.
        assert kwargs["orig_headers"] == chromium_navigation_order()

    @pytest.mark.parametrize("embed", ["xhr", "xhr-jquery"])
    def test_xhr_sends_no_navigation_headers(self, embed):
        kwargs = self._session(embed)._build_client_kwargs()
        names = {k.lower() for k in kwargs["headers"]}
        assert "upgrade-insecure-requests" not in names
        assert "cache-control" not in names
        assert "sec-fetch-user" not in names
        assert kwargs["headers"]["Priority"] == "u=1, i"

    def test_xhr_supplies_what_wreq_used_to(self):
        from wafer import SyncSession
        from wafer._base import DEFAULT_EMULATION
        from wafer._fingerprint import emulation_user_agent

        headers = self._session("xhr")._build_client_kwargs()["headers"]
        assert headers["User-Agent"] == emulation_user_agent(DEFAULT_EMULATION)
        assert headers["Accept"] == "*/*"
        assert headers["Accept-Encoding"] == "gzip, deflate, br, zstd"
        # A session whose headers= left out Accept-Encoding still sends one.
        bare = SyncSession(
            headers={"Accept-Language": "fr-FR"},
            embed="xhr",
            embed_origin="https://widget-host.example",
        )
        filled = bare._build_client_kwargs()["headers"]
        assert filled["Accept-Encoding"] == "gzip, deflate, br, zstd"
        assert filled["Accept-Language"] == "fr-FR"

    def test_chrome_fetch_order(self):
        order = self._session("xhr")._build_client_kwargs()["orig_headers"]
        # Google Chrome 153 fetch(), captured 2026-09-24; Host and Connection
        # lead on HTTP/1.1 only (Chrome 159, 2026-12-10).
        assert order[:10] == [
            "Host", "Connection",
            "Content-Length", "sec-ch-ua-platform", "User-Agent", "sec-ch-ua",
            "Content-Type", "sec-ch-ua-mobile", "Accept", "Origin",
        ]
        assert order[-3:] == ["Accept-Language", "Cookie", "Priority"]

    def test_chrome_jquery_order_puts_x_requested_with_second(self):
        order = self._session("xhr-jquery")._build_client_kwargs()["orig_headers"]
        # After the HTTP/1.1-only Host and Connection.
        assert order[3:5] == ["sec-ch-ua-platform", "X-Requested-With"]

    def test_iframe_is_an_unactivated_frame_load(self):
        kwargs = self._session("iframe")._build_client_kwargs()
        names = {k.lower() for k in kwargs["headers"]}
        assert kwargs["headers"]["Upgrade-Insecure-Requests"] == "1"
        assert kwargs["headers"]["Priority"] == "u=0, i"
        assert "sec-fetch-user" not in names
        assert "Sec-Fetch-Storage-Access" in kwargs["orig_headers"]

    def test_iframe_storage_access_only_cross_site(self):
        session = self._session("iframe")
        cross = session._build_headers("https://other-site.example/w")
        same = session._build_headers("https://www.widget-host.example/w")
        assert cross["Sec-Fetch-Storage-Access"] == "active"
        assert "Sec-Fetch-Storage-Access" not in same

    @pytest.mark.parametrize("embed", ["xhr", "xhr-jquery"])
    @pytest.mark.parametrize(
        ("emulation", "expected"),
        [("Chrome154", "active"), ("Edge148", "active"), ("Firefox152", "none")],
    )
    def test_xhr_storage_access_only_cross_site(self, embed, emulation, expected):
        # wafer's XHR modes send the jar's cookies, i.e. a fetch() with
        # credentials "include". Chrome reports "active" and Firefox "none" on
        # every such cross-site request, cookie or not, and neither sends it
        # same-site or same-origin (captured 2026-10-05, Chrome 154 and
        # Firefox 153). Cookies without the header are a pairing no browser
        # sends.
        import wreq

        session = self._session(embed, emulation=getattr(wreq.Emulation, emulation))
        for method in ("GET", "POST"):
            cross = session._build_headers(
                "https://api.other-site.example/x", method=method
            )
            same_site = session._build_headers(
                "https://api.widget-host.example/x", method=method
            )
            same_origin = session._build_headers(
                "https://widget-host.example/x", method=method
            )
            assert cross["Sec-Fetch-Storage-Access"] == expected
            assert "Sec-Fetch-Storage-Access" not in same_site
            assert "Sec-Fetch-Storage-Access" not in same_origin

    def test_xhr_storage_access_yields_to_the_caller(self):
        session = self._session("xhr")
        url = "https://api.other-site.example/x"
        overridden = session._build_headers(
            url, extra={"Sec-Fetch-Storage-Access": "inactive"}
        )
        suppressed = session._build_headers(url, extra={"Sec-Fetch-Storage-Access": ""})
        assert overridden["Sec-Fetch-Storage-Access"] == "inactive"
        assert "Sec-Fetch-Storage-Access" not in suppressed

    @pytest.mark.parametrize("embed", ["xhr", "xhr-jquery"])
    def test_safari_xhr_never_sends_storage_access(self, embed):
        # WebKit has no Sec-Fetch-Storage-Access; wafer's Safari identity
        # keeps its own header set in embed mode.
        from wafer import Profile

        session = self._session(embed, profile=Profile.SAFARI)
        cross = session._build_headers("https://api.other-site.example/x")
        assert "Sec-Fetch-Storage-Access" not in cross

    @pytest.mark.parametrize(
        ("embed", "emulation", "before", "after"),
        [
            # Chrome: right after Sec-Fetch-Dest, before Referer.
            ("xhr", None, "Sec-Fetch-Dest", ["Referer"]),
            ("xhr-jquery", None, "Sec-Fetch-Dest", ["Referer"]),
            # Firefox: right after Origin, then its HTTP/1.1-only Connection
            # (2026-12-10), then Cookie (fetch) or Referer (XHR).
            ("xhr", "Firefox152", "Origin", ["Connection", "Cookie"]),
            ("xhr-jquery", "Firefox152", "Origin", ["Connection", "Referer"]),
        ],
    )
    def test_xhr_storage_access_wire_slot(self, embed, emulation, before, after):
        import wreq

        kwargs = {}
        if emulation:
            kwargs["emulation"] = getattr(wreq.Emulation, emulation)
        order = self._session(embed, **kwargs)._build_client_kwargs()["orig_headers"]
        slot = order.index("Sec-Fetch-Storage-Access")
        assert order[slot - 1] == before
        assert order[slot + 1 : slot + 1 + len(after)] == after

    def test_firefox_rung_uses_firefox_shape(self):
        from wreq import Emulation

        xhr = self._session("xhr", emulation=Emulation.Firefox151)
        kwargs = xhr._build_client_kwargs()
        assert kwargs["headers"]["TE"] == "trailers"
        assert kwargs["headers"]["Priority"] == "u=4"
        assert "Firefox/151.0" in kwargs["headers"]["User-Agent"]
        assert kwargs["orig_headers"][:2] == ["Host", "User-Agent"]
        # Spelled as Gecko spells it, among Title-Case names on HTTP/1.1.
        assert kwargs["orig_headers"][-1] == "TE"
        # Firefox sends no Priority header on an XMLHttpRequest.
        jq = self._session("xhr-jquery", emulation=Emulation.Firefox151)
        assert "Priority" not in jq._build_client_kwargs()["headers"]
        frame = self._session("iframe", emulation=Emulation.Firefox151)
        cross = frame._build_headers("https://other-site.example/w")
        assert cross["Sec-Fetch-Storage-Access"] == "none"

    def test_session_headers_win(self):
        session = self._session(
            "xhr", headers={"User-Agent": "custom-ua", "Priority": "u=3"}
        )
        headers = session._build_client_kwargs()["headers"]
        assert headers["User-Agent"] == "custom-ua"
        assert headers["Priority"] == "u=3"

    @pytest.mark.parametrize("embed", [None, "xhr"])
    def test_empty_session_header_never_reaches_wreq(self, embed):
        # wreq would send "" as an empty header; a session "" means "leave it
        # off", and it still suppresses the auto-Referer.
        from wafer import SyncSession
        from wafer._base import DEFAULT_HEADERS

        headers = dict(DEFAULT_HEADERS, **{"Cache-Control": "", "Referer": ""})
        session = (
            self._session(embed, headers=headers)
            if embed
            else SyncSession(headers=headers)
        )
        sent = session._build_client_kwargs()["headers"]
        assert "Cache-Control" not in sent
        assert "Referer" not in sent
        session._record_url("https://example.com/a")
        assert "Referer" not in session._build_headers("https://example.com/b")

    def test_safari_profile_keeps_its_own_headers(self):
        from wafer import Profile

        kwargs = self._session("xhr", profile=Profile.SAFARI)._build_client_kwargs()
        assert "emulation" not in kwargs
        # Its own headers in their own order, not a captured embed order;
        # Host leads it for an https server that answers only HTTP/1.1.
        order = kwargs["orig_headers"]
        assert order[0] == "Host"
        assert [name for name in order if name in kwargs["headers"]] == list(
            kwargs["headers"]
        )

    def test_suspended_embed_restores_navigation_headers(self):
        from wafer._fingerprint import chromium_navigation_order, embed_header_order

        session = self._session("xhr")
        with session._embed_suspended():
            assert (
                session._build_client_kwargs()["orig_headers"]
                == chromium_navigation_order()
            )
        assert session._build_client_kwargs()["orig_headers"] == embed_header_order(
            "chromium", "xhr"
        )


# ---------------------------------------------------------------------------
# Client Hints and Cache-Control as Chrome sends them
# ---------------------------------------------------------------------------


class TestClientHintsAndRevalidation:
    """Chrome 153, captured 2026-09-27: a navigation carries only the
    low-entropy hints until the origin sends Accept-CH, Critical-CH makes it
    resend once, and only a form POST revalidates with Cache-Control."""

    _HIGH = {
        "sec-ch-ua-arch",
        "sec-ch-ua-bitness",
        "sec-ch-ua-full-version",
        "sec-ch-ua-full-version-list",
        "sec-ch-ua-model",
        "sec-ch-ua-platform-version",
    }

    def test_first_navigation_has_low_entropy_hints_and_no_cache_control(self):
        from wafer import SyncSession

        s = SyncSession()
        client = {k.lower() for k in s._build_client_kwargs()["headers"]}
        assert {"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"} <= client
        assert not client & self._HIGH
        assert "cache-control" not in client
        built = {k.lower() for k in s._build_headers("https://example.com/")}
        assert not built & self._HIGH
        assert "cache-control" not in built

    @patch("time.sleep")
    def test_accept_ch_scopes_requested_hints_to_its_origin(self, mock_sleep):
        session, _ = make_sync_session(
            [
                MockResponse(
                    200,
                    {"accept-ch": "Sec-CH-UA-Full-Version-List, Sec-CH-UA-Arch"},
                    "<html>a</html>",
                )
            ]
        )
        session.get("https://a.example/")
        same = {k.lower() for k in session._build_headers("https://a.example/x")}
        other = {k.lower() for k in session._build_headers("https://b.example/")}
        assert same & self._HIGH == {"sec-ch-ua-full-version-list", "sec-ch-ua-arch"}
        assert not other & self._HIGH

    @patch("time.sleep")
    def test_accept_ch_outside_a_secure_context_is_ignored(self, mock_sleep):
        session, _ = make_sync_session(
            [MockResponse(200, {"accept-ch": "Sec-CH-UA-Arch"}, "<html>a</html>")]
        )
        session.get("http://a.example/")
        assert session._accept_ch == {}

    @patch("time.sleep")
    def test_critical_ch_resends_once_with_the_hint(self, mock_sleep):
        critical = {
            "accept-ch": "Sec-CH-UA-Full-Version-List",
            "critical-ch": "Sec-CH-UA-Full-Version-List",
        }
        session, mock = make_sync_session(
            [
                MockResponse(200, critical, "<html>first</html>"),
                MockResponse(200, critical, "<html>second</html>"),
                MockResponse(200, critical, "<html>third</html>"),
            ]
        )
        resp = session.get("https://a.example/")
        assert resp.text == "<html>second</html>"
        assert mock.request_count == 2
        sent = {k.lower() for k in mock.last_kwargs["headers"]}
        assert "sec-ch-ua-full-version-list" in sent

    def test_only_a_post_navigation_revalidates(self):
        from wafer import SyncSession

        s = SyncSession()
        assert s._build_headers("https://a.example/", method="POST")[
            "Cache-Control"
        ] == "max-age=0"
        assert "Cache-Control" not in s._build_headers("https://a.example/")
        kept = s._build_headers(
            "https://a.example/", {"Cache-Control": "no-cache"}, method="POST"
        )
        assert kept["Cache-Control"] == "no-cache"

    def test_firefox_navigation_sends_no_hints_in_its_own_order(self):
        from wreq import Emulation

        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.Firefox151)
        s._accept_ch["https://a.example:443"] = frozenset(self._HIGH)
        # Firefox 157's measured order (2026-12-10, docs/ref-sec-fetch.md):
        # its HTTP/2 order, with Host first and Connection after Origin, which
        # it sends only over HTTP/1.1, where it sends no TE. wreq's own put
        # Referer, Cookie and a form's headers after TE.
        assert s._build_client_kwargs()["orig_headers"] == [
            "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
            "Content-Type", "Content-Length", "Origin", "Connection", "Referer",
            "Cookie", "Upgrade-Insecure-Requests", "Sec-Fetch-Dest",
            "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User", "Priority", "TE",
        ]
        built = {k.lower() for k in s._build_headers("https://a.example/")}
        assert not built & self._HIGH

    @staticmethod
    def _embed(mode):
        from wafer import SyncSession

        return SyncSession(embed=mode, embed_origin="https://www.site.example")

    def test_same_origin_fetch_get_has_no_origin(self):
        s = self._embed("xhr")
        assert "Origin" not in s._build_headers("https://www.site.example/api")
        assert (
            s._build_headers("https://www.site.example/api", method="POST")["Origin"]
            == "https://www.site.example"
        )
        assert (
            s._build_headers("https://api.other.example/x")["Origin"]
            == "https://www.site.example"
        )

    def test_iframe_form_post_revalidates(self):
        s = self._embed("iframe")
        assert "Cache-Control" not in s._build_headers("https://w.other.example/")
        posted = s._build_headers("https://w.other.example/", method="POST")
        assert posted["Cache-Control"] == "max-age=0"

    def test_embed_requests_carry_no_high_entropy_hints(self):
        s = self._embed("xhr")
        s._accept_ch["https://www.site.example:443"] = frozenset(self._HIGH)
        built = {k.lower() for k in s._build_headers("https://www.site.example/api")}
        assert not built & self._HIGH

    @pytest.mark.parametrize(
        "name", ["Opera131", "OkHttp5", "Safari26_4", "SafariIos26_2"]
    )
    def test_embed_refuses_emulations_without_a_captured_shape(self, name):
        from wreq import Emulation

        from wafer import SyncSession

        with pytest.raises(ValueError, match="Embed mode needs"):
            SyncSession(
                emulation=getattr(Emulation, name),
                embed="xhr",
                embed_origin="https://www.site.example",
            )

    def test_embed_refuses_an_unshaped_pool_entry(self):
        from wreq import Emulation

        from wafer import SyncSession

        with pytest.raises(ValueError, match="Opera131"):
            SyncSession(
                fingerprint_pool=[Emulation.Chrome153, Emulation.Opera131],
                embed="iframe",
                embed_origin="https://www.site.example",
            )

    def test_embed_accepts_shaped_emulations_and_safari_profile(self):
        from wreq import Emulation

        from wafer import Profile, SyncSession

        for kwargs in (
            {"emulation": Emulation.Edge148},
            {"fingerprint_pool": [Emulation.Chrome153, Emulation.Firefox151]},
            {"profile": Profile.SAFARI},
        ):
            SyncSession(embed="xhr", embed_origin="https://www.site.example", **kwargs)


class TestEmbedSuspendKeepsTheJar:
    """Suspending embed mode (reCAPTCHA v3 mint) rebuilds twice on one jar.

    Both rebuilds started an empty jar, so minting a token in an embed session
    dropped every in-memory cookie for the site it was minted for.
    """

    def test_cookies_survive_suspend_and_restore(self):
        from wafer import SyncSession

        session = SyncSession(
            cache_dir=None, embed="xhr", embed_origin="https://www.shop.test"
        )
        session.add_cookie("sid=abc; Path=/", "https://www.shop.test/")
        with session._embed_suspended():
            assert session.get_cookie("sid", "https://www.shop.test/") == "abc"
            session.add_cookie("NID=g; Domain=.google.com; Path=/", "https://www.google.com/")
        assert session._embed == "xhr"
        assert session.get_cookie("sid", "https://www.shop.test/") == "abc"
        assert session.get_cookie("NID", "https://www.google.com/") == "g"


class TestSecureContext:
    """Chrome 159 and Firefox 157, measured 2026-12-10 over loopback: Fetch
    Metadata, UA Client Hints and br/zstd go only to a potentially
    trustworthy URL (https, localhost, *.localhost, 127.0.0.0/8, [::1]),
    decided again on every redirect hop. wafer sent its https set
    everywhere. ``plain.example`` is pinned to 127.0.0.1 with ``resolve=``."""

    _PIN = {"plain.example": ["127.0.0.1"]}

    @staticmethod
    def _server(redirects=None):
        """A recording HTTP/1.1 server: (port, [(path, [(name, value)])])."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        seen = []
        routes = redirects if redirects is not None else {}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, list(self.headers.items())))
                if self.path in routes:
                    self.send_response(302)
                    self.send_header("Location", routes[self.path])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"<html><body>page</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "sid=abc; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, seen

    @staticmethod
    def _names(headers):
        return [name for name, _ in headers if name.lower() != "host"]

    @staticmethod
    def _value(headers, name):
        return next((v for k, v in headers if k.lower() == name.lower()), None)

    @staticmethod
    def _secure_only(headers):
        return [
            name for name, _ in headers
            if name.lower().startswith(("sec-fetch-", "sec-ch-ua"))
        ]

    @pytest.mark.parametrize(
        ("emulation", "first", "second"),
        [
            (
                None,
                ["Host", "Connection", "Upgrade-Insecure-Requests", "User-Agent",
                 "Accept", "Accept-Encoding", "Accept-Language"],
                ["Host", "Connection", "Upgrade-Insecure-Requests", "User-Agent",
                 "Accept", "Referer", "Accept-Encoding", "Accept-Language",
                 "Cookie"],
            ),
            (
                "Firefox152",
                ["Host", "User-Agent", "Accept", "Accept-Language",
                 "Accept-Encoding", "Connection", "Upgrade-Insecure-Requests",
                 "Priority"],
                ["Host", "User-Agent", "Accept", "Accept-Language",
                 "Accept-Encoding", "Connection", "Referer", "Cookie",
                 "Upgrade-Insecure-Requests", "Priority"],
            ),
        ],
        ids=["chrome", "firefox"],
    )
    def test_plain_http_sends_what_the_browser_sends(self, emulation, first, second):
        import wreq

        from wafer import SyncSession

        srv, seen = self._server()
        base = f"http://plain.example:{srv.server_address[1]}"
        kwargs = {"emulation": getattr(wreq.Emulation, emulation)} if emulation else {}
        try:
            session = SyncSession(max_retries=0, resolve=self._PIN, **kwargs)
            session.get(f"{base}/a")
            session.get(f"{base}/b")
        finally:
            srv.shutdown()
            srv.server_close()
        (_, one), (_, two) = seen
        # Both browsers' orders, names and case as captured on HTTP/1.1, Host
        # and "Connection: keep-alive" included (wreq wrote a lowercase host
        # last and no Connection until 2026-12-10).
        assert [name for name, _ in one] == first
        assert [name for name, _ in two] == second
        for headers in (one, two):
            assert self._secure_only(headers) == []
            assert self._value(headers, "Accept-Encoding") == "gzip, deflate"
            assert self._value(headers, "Upgrade-Insecure-Requests") == "1"
            assert self._value(headers, "Connection") == "keep-alive"
        assert self._value(two, "Referer") == f"{base}/a"
        assert self._value(two, "Cookie") == "sid=abc"
        if emulation:
            assert self._value(two, "Priority") == "u=0, i"

    @pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
    def test_loopback_is_a_secure_context(self, host, monkeypatch):
        from wafer import SyncSession

        # Unpinned, so a proxy in the environment would carry the request.
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
            monkeypatch.delenv(var.lower(), raising=False)
        srv, seen = self._server()
        try:
            SyncSession(max_retries=0).get(f"http://{host}:{srv.server_address[1]}/")
        finally:
            srv.shutdown()
            srv.server_close()
        [(_, headers)] = seen
        names = {name.lower() for name, _ in headers}
        assert {"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"} <= names
        assert {"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"} <= names
        assert "br" in self._value(headers, "Accept-Encoding")
        # Still HTTP/1.1 (Chrome 159, 2026-12-10): Host first, then
        # Connection, and no Priority, which Chrome sends only over HTTP/2.
        assert [name for name, _ in headers][:2] == ["Host", "Connection"]
        assert self._value(headers, "Priority") is None

    @staticmethod
    def _chain_through_plain_http(session_cls):
        """127.0.0.1/a -> plain.example/b -> 127.0.0.1/c, as the server saw it."""
        import asyncio
        import inspect

        routes: dict[str, str] = {}
        srv, seen = TestSecureContext._server(routes)
        port = srv.server_address[1]
        routes["/a"] = f"http://plain.example:{port}/b"
        routes["/b"] = f"http://127.0.0.1:{port}/c"
        session = session_cls(max_retries=0, resolve=TestSecureContext._PIN)
        url = f"http://127.0.0.1:{port}/a"
        try:
            if inspect.iscoroutinefunction(session.get):
                asyncio.run(session.get(url))
            else:
                session.get(url)
        finally:
            srv.shutdown()
            srv.server_close()
        return seen

    @pytest.mark.parametrize("session_cls", ["SyncSession", "AsyncSession"])
    def test_every_redirect_hop_is_decided_again(self, session_cls):
        import wafer

        seen = self._chain_through_plain_http(getattr(wafer, session_cls))
        assert [path for path, _ in seen] == ["/a", "/b", "/c"]
        (_, a), (_, b), (_, c) = seen
        assert self._secure_only(b) == []
        assert self._value(b, "Accept-Encoding") == "gzip, deflate"
        for headers in (a, c):
            assert "sec-ch-ua" in {name.lower() for name in self._secure_only(headers)}
            assert self._value(headers, "Sec-Fetch-Mode") == "navigate"
            assert "br" in self._value(headers, "Accept-Encoding")
        # Back in a secure context after a plain-http hop, Chrome appends the
        # hints after Sec-Fetch-Dest (measured); they lead on a first hop.
        names = [name.lower() for name in self._names(a)]
        assert names.index("sec-ch-ua") < names.index("sec-fetch-dest")
        names = [name.lower() for name in self._names(c)]
        assert names.index("sec-ch-ua") > names.index("sec-fetch-dest")

    @pytest.mark.parametrize(
        ("method", "order"),
        [
            ("GET", ["User-Agent", "Accept", "X-Requested-With"]),
            ("POST", ["X-Requested-With", "User-Agent", "Accept", "Content-Type"]),
        ],
    )
    def test_a_jquery_xhr_on_plain_http_is_in_chromes_order(self, method, order):
        # Chrome 159's jQuery-style XHR to http://plain.test (no client
        # hints), loopback, 2026-12-10: with no Content-Type, X-Requested-With
        # comes after Accept; with one, before User-Agent, as over https.
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import SyncSession

        seen = []

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                seen.append([name for name, _ in self.headers.items()])
                self.send_response(204)
                self.end_headers()

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://plain.example:{srv.server_address[1]}"
        body = {"form": {"a": "1"}} if method == "POST" else {}
        try:
            SyncSession(
                max_retries=0,
                resolve=self._PIN,
                embed="xhr-jquery",
                embed_origin=base,
            ).request(method, f"{base}/api", **body)
        finally:
            srv.shutdown()
            srv.server_close()
        [names] = seen
        assert [n for n in names if n in order] == order

    @pytest.mark.parametrize(
        ("kwargs", "headers", "first", "connection"),
        [
            # A caller's own Connection is sent as given, and only it.
            ({}, {"Connection": "close"}, ["Host", "Connection"], "close"),
            # Chrome's iframe navigation over HTTP/1.1: Host, then Connection.
            (
                {"embed": "iframe", "embed_origin": "http://shop.example"},
                None,
                ["Host", "Connection"],
                "keep-alive",
            ),
        ],
        ids=["callers-connection", "chrome-iframe"],
    )
    def test_the_connection_header_on_plain_http(
        self, kwargs, headers, first, connection
    ):
        from wafer import SyncSession

        srv, seen = self._server()
        try:
            SyncSession(max_retries=0, resolve=self._PIN, **kwargs).get(
                f"http://plain.example:{srv.server_address[1]}/", headers=headers
            )
        finally:
            srv.shutdown()
            srv.server_close()
        [(_, sent)] = seen
        assert [name for name, _ in sent][:2] == first
        assert [v for k, v in sent if k.lower() == "connection"] == [connection]

    def test_embed_on_plain_http_keeps_its_shape_without_fetch_metadata(self):
        from wafer import SyncSession

        srv, seen = self._server()
        try:
            SyncSession(
                max_retries=0,
                resolve=self._PIN,
                embed="xhr",
                embed_origin="http://shop.example",
            ).get(f"http://plain.example:{srv.server_address[1]}/api")
        finally:
            srv.shutdown()
            srv.server_close()
        [(_, headers)] = seen
        assert self._secure_only(headers) == []
        assert self._value(headers, "Origin") == "http://shop.example"
        assert self._value(headers, "Accept") == "*/*"
        assert self._value(headers, "Accept-Encoding") == "gzip, deflate"
        assert self._value(headers, "Upgrade-Insecure-Requests") is None

    def test_a_callers_own_fetch_metadata_is_kept(self):
        from wafer import SyncSession

        srv, seen = self._server()
        try:
            SyncSession(max_retries=0, resolve=self._PIN).get(
                f"http://plain.example:{srv.server_address[1]}/",
                headers={"Sec-Fetch-Site": "same-origin"},
            )
        finally:
            srv.shutdown()
            srv.server_close()
        [(_, headers)] = seen
        assert self._secure_only(headers) == ["Sec-Fetch-Site"]
        assert self._value(headers, "Sec-Fetch-Site") == "same-origin"

    def test_a_callers_own_header_order_is_kept(self):
        from wafer import SyncSession

        srv, seen = self._server()
        order = ["Accept-Language", "Accept", "User-Agent"]
        try:
            SyncSession(max_retries=0, resolve=self._PIN).get(
                f"http://plain.example:{srv.server_address[1]}/", orig_headers=order
            )
        finally:
            srv.shutdown()
            srv.server_close()
        [(_, headers)] = seen
        assert self._names(headers)[:3] == order

    @patch("time.sleep")
    def test_amazons_captcha_answer_says_where_it_came_from(self, mock_sleep):
        # The answer went with its Referer and the client-level
        # "Sec-Fetch-Site: none", a pairing no browser sends.
        error = (
            "<!doctype html><html><head><title>Amazon.ca Something Went Wrong"
            '</title></head><body><img src="https://m.media-amazon.com/images/G/'
            '15/error/500-title._TTD_.png"></body></html>'
        )
        captcha = (
            '<html><body><form method="get" action="/errors/validateCaptcha">'
            '<input type="hidden" name="amzn" value="abc">'
            "<button>Continue shopping</button></form></body></html>"
        )
        html = {"content-type": "text/html"}
        session, mock = make_sync_session(
            [
                MockResponse(503, headers=html, body=error),
                MockResponse(200, headers=html, body=captcha),
                MockResponse(200, headers=html, body="<html>ok</html>"),
                MockResponse(200, headers=html, body="<html>results</html>"),
            ],
            max_retries=0,
        )
        session.get("https://www.amazon.ca/s?k=x")
        [answer] = [
            kwargs["headers"] for _, url, kwargs in mock.request_log
            if "/errors/validateCaptcha" in url
        ]
        assert answer["Referer"] == "https://www.amazon.ca/"
        assert answer["Sec-Fetch-Site"] == "same-origin"


class TestNavigationOrigin:
    """Chrome 159 and Firefox 157, measured 2026-12-10 on loopback over
    HTTP/2 and HTTP/1.1: every form POST navigation carries Origin, the origin
    of the page it was submitted from, "null" when that page is https and the
    target is not, and across a 307 Chrome sends "null" once a hop changes
    origin where Firefox keeps the page's (Fetch's tainted-origin rule).
    wafer's navigation POST sent no Origin. ``plain.example`` and
    ``other.example`` are pinned to 127.0.0.1."""

    _PIN = {"plain.example": ["127.0.0.1"], "other.example": ["127.0.0.1"]}

    @staticmethod
    def _server(redirects=None):
        """A recording HTTP/1.1 server answering GET and POST (307 for the
        paths in *redirects*): (server, [(method, path, [(name, value)])])."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        seen = []
        routes = redirects if redirects is not None else {}

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                seen.append((self.command, self.path, list(self.headers.items())))
                if self.path in routes:
                    self.send_response(307)
                    self.send_header("Location", routes[self.path])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"<html><body>page</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, seen

    @staticmethod
    def _names(headers):
        return [
            name for name, _ in headers if name.lower() not in ("host", "connection")
        ]

    @staticmethod
    def _value(headers, name):
        return next((v for k, v in headers if k.lower() == name.lower()), None)

    @pytest.mark.parametrize(
        ("emulation", "before", "after"),
        [(None, "User-Agent", "Accept"), ("Firefox152", "Content-Length", "Referer")],
        ids=["chrome", "firefox"],
    )
    def test_a_form_post_names_the_page_it_came_from(self, emulation, before, after):
        import wreq

        from wafer import SyncSession

        srv, seen = self._server()
        base = f"http://plain.example:{srv.server_address[1]}"
        kwargs = {"emulation": getattr(wreq.Emulation, emulation)} if emulation else {}
        try:
            session = SyncSession(max_retries=0, resolve=self._PIN, **kwargs)
            session.get(f"{base}/form")
            session.post(f"{base}/submit", form={"a": "1"})
        finally:
            srv.shutdown()
            srv.server_close()
        _, _, posted = seen[-1]
        assert self._value(posted, "Origin") == base
        names = self._names(posted)
        # The measured slot (Chrome: User-Agent, Origin, Accept; Firefox:
        # Content-Length, Origin, then Referer).
        assert names[names.index("Origin") - 1] == before
        assert names[names.index("Origin") + 1] == after

    @pytest.mark.parametrize(
        ("first", "post", "headers", "origin"),
        [
            # No page before it: a browser cannot send this POST at all.
            (None, "https://example.com/submit", None, None),
            # The page's origin, before the Referer policy cuts the Referer.
            (
                None,
                "https://pay.example/submit",
                {"Referer": "https://shop.example/cart?id=1"},
                "https://shop.example",
            ),
            # From an https page down to http: no Referer, Origin "null".
            ("https://example.com/form", "http://example.com/submit", None, "null"),
            # The caller's own Origin is theirs.
            (
                "https://example.com/form",
                "https://example.com/submit",
                {"Origin": "https://partner.example"},
                "https://partner.example",
            ),
        ],
        ids=["cold", "callers-referer", "https-to-http", "callers-origin"],
    )
    @patch("time.sleep")
    def test_the_origin_a_post_carries(self, mock_sleep, first, post, headers, origin):
        html = {"content-type": "text/html"}
        session, mock = make_sync_session(
            [MockResponse(200, headers=html, body="page")] * 2, max_retries=0
        )
        if first:
            session.get(first)
        session.post(post, form={"a": "1"}, headers=headers)
        assert mock.last_kwargs["headers"].get("Origin") == origin

    @pytest.mark.parametrize(
        ("emulation", "origin"),
        [(None, "null"), ("Firefox152", "page")],
        ids=["chrome", "firefox"],
    )
    @pytest.mark.parametrize("session_cls", ["SyncSession", "AsyncSession"])
    def test_a_307_to_another_origin(self, session_cls, emulation, origin):
        import asyncio
        import inspect

        import wreq

        import wafer

        routes: dict[str, str] = {}
        srv, seen = self._server(routes)
        port = srv.server_address[1]
        page = f"http://plain.example:{port}"
        routes["/go"] = f"http://other.example:{port}/submit"
        kwargs = {"emulation": getattr(wreq.Emulation, emulation)} if emulation else {}
        session = getattr(wafer, session_cls)(
            max_retries=0, resolve=self._PIN, **kwargs
        )

        async def run():
            await session.get(f"{page}/form")
            await session.post(f"{page}/go", form={"a": "1"})

        try:
            if inspect.iscoroutinefunction(session.get):
                asyncio.run(run())
            else:
                session.get(f"{page}/form")
                session.post(f"{page}/go", form={"a": "1"})
        finally:
            srv.shutdown()
            srv.server_close()
        posts = [h for method, _, h in seen if method == "POST"]
        assert [self._value(h, "Origin") for h in posts] == [
            page,
            page if origin == "page" else "null",
        ]
        if emulation:
            # Firefox's redirected POST puts Referer just before Origin.
            names = self._names(posts[1])
            assert names.index("Referer") + 1 == names.index("Origin")

    @staticmethod
    def _mock_session(responses, emulation=None, **kwargs):
        import wreq

        from tests.conftest import MockClient, MockJar
        from wafer import SyncSession

        if emulation:
            kwargs["emulation"] = getattr(wreq.Emulation, emulation)
        session = SyncSession(max_retries=0, max_rotations=0, **kwargs)
        session._client = MockClient(responses, cookie_jar=MockJar())
        session._rebuild_client = lambda **_: None
        return session, session._client

    @pytest.mark.parametrize(
        ("session_headers", "headers", "origin"),
        [
            # The session's own Referer names the page.
            (
                {"Referer": "https://shop.example/cart?id=1"},
                None,
                "https://shop.example",
            ),
            # A page with no origin of its own.
            (None, {"Referer": "file:///tmp/form.html"}, "null"),
        ],
        ids=["session-referer", "no-origin-page"],
    )
    @patch("time.sleep")
    def test_where_the_origin_comes_from(
        self, mock_sleep, session_headers, headers, origin
    ):
        html = {"content-type": "text/html"}
        session, mock = self._mock_session(
            [MockResponse(200, headers=html, body="ok")],
            **({"headers": session_headers} if session_headers else {}),
        )
        session.post("https://pay.example/submit", form={"a": "1"}, headers=headers)
        assert mock.last_kwargs["headers"].get("Origin") == origin

    @pytest.mark.parametrize(
        ("target", "origin"),
        [
            ("https://example.com/next", "https://example.com"),
            # Firefox: https page to an http URL is "null" on a hop too.
            ("http://example.com/next", "null"),
        ],
        ids=["https", "https-to-http"],
    )
    @patch("time.sleep")
    def test_a_firefox_307_over_https(self, mock_sleep, target, origin):
        # Firefox 157 (2026-12-10): a redirected form POST puts Referer just
        # before Origin; only the http hop was tested.
        html = {"content-type": "text/html"}
        session, mock = self._mock_session(
            [
                MockResponse(307, {"location": target}, ""),
                MockResponse(200, headers=html, body="ok"),
            ],
            emulation="Firefox152",
        )
        session.post(
            "https://example.com/submit",
            form={"a": "1"},
            headers={"Referer": "https://example.com/form"},
        )
        _, _, hop = mock.request_log[1]
        assert hop["headers"].get("Origin") == origin
        names = [n.lower() for n in hop["orig_headers"]]
        assert names.index("referer") + 1 == names.index("origin")

    def test_a_firefox_post_a_302_makes_a_get_is_a_plain_navigation(self):
        # The GET after a 302 is no redirected POST: no Origin, and
        # Firefox's usual order (Connection before Referer on HTTP/1.1).
        import wreq

        from wafer import SyncSession

        routes: dict = {}
        srv, seen = TestRedirectHops._server(routes)
        base = f"http://plain.example:{srv.server_address[1]}"
        routes["/submit"] = (302, f"{base}/done")
        try:
            session = SyncSession(
                max_retries=0,
                resolve=self._PIN,
                emulation=wreq.Emulation.Firefox152,
            )
            session.get(f"{base}/form")
            session.post(f"{base}/submit", form={"a": "1"})
        finally:
            srv.shutdown()
            srv.server_close()
        method, path, headers = seen[-1]
        assert (method, path) == ("GET", "/done")
        names = [name.lower() for name, _ in headers]
        assert "origin" not in names
        assert names.index("connection") < names.index("referer")

    @patch("time.sleep")
    def test_amazons_post_captcha_answer_carries_its_origin(self, mock_sleep):
        error = (
            "<!doctype html><html><head><title>Amazon.ca Something Went Wrong"
            '</title></head><body><img src="https://m.media-amazon.com/images/G/'
            '15/error/500-title._TTD_.png"></body></html>'
        )
        captcha = (
            '<html><body><form method="post" action="/errors/validateCaptcha">'
            '<input type="hidden" name="amzn" value="abc">'
            "<button>Continue shopping</button></form></body></html>"
        )
        html = {"content-type": "text/html"}
        session, mock = make_sync_session(
            [
                MockResponse(503, headers=html, body=error),
                MockResponse(200, headers=html, body=captcha),
                MockResponse(200, headers=html, body="<html>ok</html>"),
                MockResponse(200, headers=html, body="<html>results</html>"),
            ],
            max_retries=0,
        )
        session.get("https://www.amazon.ca/s?k=x")
        [(method, answer)] = [
            (method, kwargs["headers"]) for method, url, kwargs in mock.request_log
            if "/errors/validateCaptcha" in url
        ]
        assert method == "POST"
        assert answer["Origin"] == "https://www.amazon.ca"
        assert answer["Sec-Fetch-Site"] == "same-origin"


class TestRedirectHops:
    """Chrome 159 over loopback HTTP/1.1 and HTTP/2, 2026-12-10: on every
    redirect hop of a navigation, secure or not, the client hints come after
    Sec-Fetch-Dest, and a form POST that a 301/302/303 turns into a GET keeps
    its ``Cache-Control: max-age=0``. 127.0.0.1 and localhost are secure
    contexts."""

    @staticmethod
    def _server(routes):
        """A recording HTTP/1.1 server: *routes* maps a path to (status,
        Location). (server, [(method, path, [(name, value)])])."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        seen = []

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                seen.append((self.command, self.path, list(self.headers.items())))
                if self.path in routes:
                    status, location = routes[self.path]
                    self.send_response(status)
                    self.send_header("Location", location)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"<html><body>page</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, seen

    @staticmethod
    def _run(session_cls, calls):
        import asyncio
        import inspect

        import wafer

        session = getattr(wafer, session_cls)(max_retries=0)

        async def run_async():
            for name, url, kwargs in calls:
                await getattr(session, name)(url, **kwargs)

        if inspect.iscoroutinefunction(session.get):
            asyncio.run(run_async())
        else:
            for name, url, kwargs in calls:
                getattr(session, name)(url, **kwargs)

    @staticmethod
    def _names(headers):
        return [name.lower() for name, _ in headers]

    @pytest.mark.parametrize("session_cls", ["SyncSession", "AsyncSession"])
    def test_every_hop_sends_the_hints_after_fetch_metadata(
        self, session_cls, monkeypatch
    ):
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
            monkeypatch.delenv(var.lower(), raising=False)
        routes: dict = {}
        srv, seen = self._server(routes)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        routes["/a"] = (302, f"{base}/b")
        routes["/b"] = (302, f"http://localhost:{srv.server_address[1]}/c")
        try:
            self._run(session_cls, [("get", f"{base}/a", {})])
        finally:
            srv.shutdown()
            srv.server_close()
        assert [path for _, path, _ in seen] == ["/a", "/b", "/c"]
        first = self._names(seen[0][2])
        assert first.index("sec-ch-ua") < first.index("sec-fetch-dest")
        for _, _, headers in seen[1:]:
            names = self._names(headers)
            hints = [n for n in names if n.startswith("sec-ch-ua")]
            at = names.index("sec-fetch-dest") + 1
            assert names[at : at + len(hints)] == hints

    @pytest.mark.parametrize("status", [301, 302, 303])
    @pytest.mark.parametrize("session_cls", ["SyncSession", "AsyncSession"])
    def test_a_form_post_turned_into_a_get_still_revalidates(
        self, session_cls, status, monkeypatch
    ):
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
            monkeypatch.delenv(var.lower(), raising=False)
        routes: dict = {}
        srv, seen = self._server(routes)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        routes["/submit"] = (status, f"{base}/done")
        try:
            self._run(
                session_cls,
                [
                    ("get", f"{base}/form", {}),
                    ("post", f"{base}/submit", {"form": {"a": "1"}}),
                    ("get", f"{base}/next", {}),
                ],
            )
        finally:
            srv.shutdown()
            srv.server_close()
        cache = {
            path: dict((k.lower(), v) for k, v in headers).get("cache-control")
            for method, path, headers in seen
        }
        assert seen[2][0] == "GET" and seen[2][1] == "/done"
        assert cache == {
            "/form": None,
            "/submit": "max-age=0",
            "/done": "max-age=0",
            "/next": None,
        }
        names = self._names(seen[2][2])
        # In the slot of a revalidating navigation: Connection, then it.
        assert names[names.index("connection") + 1] == "cache-control"


class TestRequestTarget:
    """The request line's target as the browser writes it: dot segments
    resolved and anything past ASCII percent-encoded as UTF-8, with Chrome's
    or Firefox's escapes (Chrome 159, Firefox 157, loopback, 2026-12-10).
    wreq sent the path as given: raw UTF-8 bytes, ``/../`` unresolved."""

    @staticmethod
    def _request_line(session_cls, path, **kwargs):
        import asyncio
        import inspect
        import socket
        import threading

        import wafer

        server = socket.create_server(("127.0.0.1", 0))
        lines = []

        def serve():
            conn, _ = server.accept()
            with conn:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    buf += conn.recv(65536)
                lines.append(buf.split(b"\r\n", 1)[0])
                conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

        threading.Thread(target=serve, daemon=True).start()
        url = f"http://127.0.0.1:{server.getsockname()[1]}{path}"
        session = getattr(wafer, session_cls)(max_retries=0, **kwargs)
        try:
            if inspect.iscoroutinefunction(session.get):
                asyncio.run(session.get(url))
            else:
                session.get(url)
        finally:
            server.close()
        return lines[0]

    @pytest.mark.parametrize(
        ("emulation", "target"),
        [
            (None, b"/b/cr%C3%A8me%5E%7C?q=%C3%A9^|%27"),
            ("Firefox152", b"/b/cr%C3%A8me%5E|?q=%C3%A9^|%27"),
        ],
        ids=["chrome", "firefox"],
    )
    @pytest.mark.parametrize("session_cls", ["SyncSession", "AsyncSession"])
    def test_the_path_and_query_go_as_the_browser_writes_them(
        self, session_cls, emulation, target, monkeypatch
    ):
        import wreq

        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
            monkeypatch.delenv(var.lower(), raising=False)
        kwargs = {"emulation": getattr(wreq.Emulation, emulation)} if emulation else {}
        line = self._request_line(
            session_cls, "/a/../b/./crème^|?q=é^|'#top", **kwargs
        )
        assert line == b"GET " + target + b" HTTP/1.1"


    def test_opera_mini_sends_it_as_well(self, monkeypatch):
        # urllib raised UnicodeEncodeError (a bare ValueError) on any path
        # past ASCII.
        from wafer import Profile

        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
            monkeypatch.delenv(var.lower(), raising=False)
        line = self._request_line(
            "SyncSession", "/a/../crème?q=é", profile=Profile.OPERA_MINI
        )
        assert line == b"GET /cr%C3%A8me?q=%C3%A9 HTTP/1.1"


@pytest.mark.asyncio
async def test_amazons_async_captcha_answer_is_a_post_from_its_page():
    # The async twin of TestNavigationOrigin's Amazon test: no test sent an
    # async session through this answer, whose every exception is caught
    # (its pacing: tests/test_ratelimit.py).
    error = (
        "<!doctype html><html><head><title>Amazon.ca Something Went Wrong"
        '</title></head><body><img src="https://m.media-amazon.com/images/G/'
        '15/error/500-title._TTD_.png"></body></html>'
    )
    captcha = (
        '<html><body><form method="post" action="/errors/validateCaptcha">'
        '<input type="hidden" name="amzn" value="abc">'
        "<button>Continue shopping</button></form></body></html>"
    )
    html = {"content-type": "text/html"}
    session, mock = make_async_session(
        [
            MockResponse(503, headers=html, body=error),
            MockResponse(200, headers=html, body=captcha),
            MockResponse(200, headers=html, body="<html>ok</html>"),
            MockResponse(200, headers=html, body="<html>results</html>"),
        ],
        max_retries=0,
    )
    await session.get("https://WWW.Amazon.ca:443/s?k=x")
    [(method, answer)] = [
        (method, kwargs["headers"]) for method, url, kwargs in mock.request_log
        if "/errors/validateCaptcha" in url
    ]
    assert method == "POST"
    # The page as the browser writes it, not the URL as it was asked for.
    assert answer["Origin"] == "https://www.amazon.ca"
    assert answer["Referer"] == "https://www.amazon.ca/"
    assert answer["Sec-Fetch-Site"] == "same-origin"


class TestThroughAnHttpProxy:
    """An http:// URL through an HTTP proxy goes in absolute form. Chrome 159
    sends "Proxy-Connection: keep-alive" in Connection's slot there; Firefox
    157 keeps "Connection: keep-alive" (loopback, 2026-12-10)."""

    @staticmethod
    def _proxy():
        import socket
        import threading

        server = socket.create_server(("127.0.0.1", 0))
        heads: list[list[str]] = []

        def serve(conn):
            with conn:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        return
                    buf += chunk
                head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
                heads.append(head.split("\r\n"))
                body = b"<html>ok</html>"
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                    b"Content-Length: %d\r\n\r\n" % len(body) + body
                )

        def accept():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                threading.Thread(target=serve, args=(conn,), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()
        return server, heads

    @pytest.mark.parametrize(
        ("emulation", "connection"),
        [(None, "Proxy-Connection"), ("Firefox152", "Connection")],
        ids=["chrome", "firefox"],
    )
    @pytest.mark.parametrize("where", ["session", "request"])
    def test_the_connection_header_is_the_browsers(self, emulation, connection, where):
        import wreq

        from wafer import SyncSession

        server, heads = self._proxy()
        proxy = f"http://127.0.0.1:{server.getsockname()[1]}"
        kwargs = {"emulation": getattr(wreq.Emulation, emulation)} if emulation else {}
        if where == "session":
            kwargs["proxy"] = proxy
        per_request = {"proxy": proxy} if where == "request" else {}
        try:
            session = SyncSession(max_retries=0, **kwargs)
            session.get("http://plain.test/a", **per_request)
        finally:
            server.close()
        [head] = heads
        assert head[0] == "GET http://plain.test/a HTTP/1.1"
        names = [line.split(":", 1)[0] for line in head[1:]]
        assert f"{connection}: keep-alive" in head
        assert not ({"Connection", "Proxy-Connection"} - {connection}) & set(names)
        if connection == "Proxy-Connection":
            # In Connection's slot, right after Host.
            assert names[:2] == ["Host", connection]


class TestCallersOwnHeaderOrder:
    """wreq sorts a request by ``orig_headers`` with a swap-remove, then
    drains every unlisted header in the order that leaves: a caller's own
    X-Custom, X-Other, Authorization went out reversed or scrambled whenever
    wafer set an order (Chrome always; Firefox from 2026-12-10). They go in
    the caller's order, after the browser's own headers."""

    @staticmethod
    def _tls_server(tmp_path):
        """An HTTPS (HTTP/1.1 only) recorder on 127.0.0.1, its CA's PEM, and
        the heads it saw. Its certificate also names ``tls.test``, for a
        request that should carry SNI (pin it with ``resolve=``), and
        ``localhost``, a name the system resolves."""
        import datetime
        import socket
        import ssl
        import threading

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test CA")])
        ca = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        key = ec.generate_private_key(ec.SECP256R1())
        leaf = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lo")]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                        x509.DNSName("tls.test"),
                        x509.DNSName("localhost"),
                    ]
                ),
                critical=False,
            )
            .add_extension(
                # OpenSSL's strict verification (native TLS) requires it.
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_key.public_key()
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        pem = serialization.Encoding.PEM
        (tmp_path / "leaf.pem").write_bytes(leaf.public_bytes(pem))
        (tmp_path / "leaf.key").write_bytes(
            key.private_bytes(
                pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")
        context.set_alpn_protocols(["http/1.1"])
        server = socket.create_server(("127.0.0.1", 0))
        heads: list[list[str]] = []

        def serve(raw):
            try:
                conn = context.wrap_socket(raw, server_side=True)
            except OSError:
                return
            with conn:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        return
                    buf += chunk
                head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
                heads.append(head.split("\r\n"))
                conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

        def accept():
            while True:
                try:
                    raw, _ = server.accept()
                except OSError:
                    return
                threading.Thread(target=serve, args=(raw,), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()
        return server, ca.public_bytes(pem), heads

    @pytest.mark.parametrize("scheme", ["https", "http"])
    @pytest.mark.parametrize(
        "emulation", [None, "Firefox152"], ids=["chrome", "firefox"]
    )
    def test_a_callers_headers_go_in_the_callers_order(
        self, emulation, scheme, tmp_path, monkeypatch
    ):
        import wreq

        import wafer._base as base
        from wafer import SyncSession

        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
            monkeypatch.delenv(var.lower(), raising=False)
        server, ca, heads = self._tls_server(tmp_path)
        if scheme == "http":
            server.close()
            srv, seen = TestSecureContext._server()
            port = srv.server_address[1]
        else:
            store = wreq.CertStore.from_pem_stack(ca)
            monkeypatch.setattr(base, "_SYSTEM_CERT_STORE", store)
            port = server.getsockname()[1]
        kwargs = {"emulation": getattr(wreq.Emulation, emulation)} if emulation else {}
        session = SyncSession(max_retries=0, headers={"X-Session": "s"}, **kwargs)
        try:
            session.get(
                f"{scheme}://127.0.0.1:{port}/a",
                headers={"X-Custom": "1", "X-Other": "2", "Authorization": "Bearer t"},
            )
        finally:
            if scheme == "http":
                srv.shutdown()
                srv.server_close()
            else:
                server.close()
        if scheme == "http":
            names = [name for name, _ in seen[0][1]]
        else:
            names = [line.split(":", 1)[0] for line in heads[0][1:]]
        callers = ["X-Session", "X-Custom", "X-Other", "Authorization"]
        assert [n for n in names if n in callers] == callers
        # After every header the browser itself sends.
        assert names[-len(callers):] == callers

    @pytest.mark.parametrize("emulation", ["Firefox152", None])
    def test_the_browsers_own_headers_keep_its_values_under_a_callers_set(
        self, emulation, tmp_path, monkeypatch
    ):
        # A caller's headers= replaces wafer's envelope, and wreq's own set
        # fills in the names it leaves out with its values: Firefox 152's
        # "Accept-Language: en-US,en;q=0.9" (Firefox sends q=0.5), and for
        # the default Chrome, presented as 159, an Accept without image/jxl.
        # Until 2026-12-11 those went.
        import wreq

        import wafer._base as base
        from wafer import SyncSession

        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
            monkeypatch.delenv(var.lower(), raising=False)
        server, ca, heads = self._tls_server(tmp_path)
        store = wreq.CertStore.from_pem_stack(ca)
        monkeypatch.setattr(base, "_SYSTEM_CERT_STORE", store)
        url = f"https://127.0.0.1:{server.getsockname()[1]}/a"
        kwargs = {"emulation": getattr(wreq.Emulation, emulation)} if emulation else {}
        try:
            for headers in (None, {"X-Me": "1"}):
                with SyncSession(max_retries=0, headers=headers, **kwargs) as session:
                    session.get(url)
        finally:
            server.close()
        own, callers = (
            {k.lower(): v for k, v in (line.split(": ", 1) for line in head[1:])}
            for head in heads
        )
        names = ("accept", "accept-language", "accept-encoding")
        assert {n: callers.get(n) for n in names} == {n: own[n] for n in names}
        assert callers["x-me"] == "1"


@pytest.mark.parametrize(
    ("emulation", "after"),
    [(None, "Host"), ("Firefox152", "Accept-Encoding")],
    ids=["chrome", "firefox"],
)
def test_an_https_server_on_http1_gets_the_browsers_connection(
    emulation, after, tmp_path, monkeypatch
):
    # Chrome 159 and Firefox 157 send "Connection: keep-alive" on every
    # HTTP/1.1 request, https too: Chrome right after Host, Firefox after the
    # headers it opens the request with. Until 2026-12-11 wafer sent it only
    # to http:// URLs, so an https server answering only HTTP/1.1 got none.
    import wreq

    import wafer._base as base
    from wafer import SyncSession

    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(var, raising=False)
        monkeypatch.delenv(var.lower(), raising=False)
    server, ca, heads = TestCallersOwnHeaderOrder._tls_server(tmp_path)
    monkeypatch.setattr(base, "_SYSTEM_CERT_STORE", wreq.CertStore.from_pem_stack(ca))
    kwargs = {"emulation": getattr(wreq.Emulation, emulation)} if emulation else {}
    try:
        SyncSession(max_retries=0, **kwargs).get(
            f"https://127.0.0.1:{server.getsockname()[1]}/a"
        )
    finally:
        server.close()
    [head] = heads
    names = [line.split(":", 1)[0] for line in head[1:]]
    assert "Connection: keep-alive" in head
    assert names[names.index("Connection") - 1] == after


class TestTrailingDotHost:
    """``https://example.com./`` names the same host as ``example.com``.
    Chrome 159 checks the certificate against the name without its dot and
    loads the page; wreq and OpenSSL checked it against ``example.com.``,
    which no certificate names, so every such request failed verification
    (fetchaller, 2026-12-11). wafer requests the host without the dot."""

    @pytest.mark.parametrize("transport", ["wreq", "native"])
    def test_the_host_connects_and_is_named_without_the_dot(
        self, transport, tmp_path, monkeypatch
    ):
        import wreq

        import wafer._base as base
        from wafer import SyncSession
        from wafer._native_tls import NativeTLSTransport

        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
            monkeypatch.delenv(var.lower(), raising=False)
        server, ca, heads = TestCallersOwnHeaderOrder._tls_server(tmp_path)
        port = server.getsockname()[1]
        url = f"https://localhost.:{port}/a"
        try:
            if transport == "wreq":
                monkeypatch.setattr(
                    base, "_SYSTEM_CERT_STORE", wreq.CertStore.from_pem_stack(ca)
                )
                with SyncSession(max_retries=0) as session:
                    status = session.get(url).status_code
            else:
                status = NativeTLSTransport(extra_ca_pems=[ca]).request(
                    "GET", url, {}
                )[0]
        finally:
            server.close()
        assert status == 204
        assert f"Host: localhost:{port}" in heads[0]
