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
    def test_embed_uses_full_referer(self, mock_sleep):
        """Embed mode should send full Referer URL (not origin-only)."""
        session, mock = make_sync_session(
            [MockResponse(200, body="ok")],
            embed_origin=self.SEAWAY_ORIGIN,
            embed_referers=[self.SEAWAY_REFERER],
        )
        session.get(self.MT_TILE_URL)

        headers = mock.last_kwargs.get("headers", {})
        assert headers.get("Referer") == self.SEAWAY_REFERER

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
        # Should use embed referer pool, not auto-referer chain
        assert headers.get("Referer") == self.SEAWAY_REFERER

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
        # Full Referer URL
        assert headers.get("Referer") == self.SEAWAY_REFERER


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
        assert headers.get("Referer") == (
            "https://seaway-greatlakes.com/marine_traffic"
            "/en/marineTraffic_stCatherine.html"
        )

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
        # Google Chrome 153 fetch(), captured 2026-09-24.
        assert order[:8] == [
            "Content-Length", "sec-ch-ua-platform", "User-Agent", "sec-ch-ua",
            "Content-Type", "sec-ch-ua-mobile", "Accept", "Origin",
        ]
        assert order[-3:] == ["Accept-Language", "Cookie", "Priority"]

    def test_chrome_jquery_order_puts_x_requested_with_second(self):
        order = self._session("xhr-jquery")._build_client_kwargs()["orig_headers"]
        assert order[1:3] == ["sec-ch-ua-platform", "X-Requested-With"]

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
            ("xhr", None, "Sec-Fetch-Dest", "Referer"),
            ("xhr-jquery", None, "Sec-Fetch-Dest", "Referer"),
            # Firefox: right after Origin (fetch: before Cookie; XHR: Referer).
            ("xhr", "Firefox152", "Origin", "Cookie"),
            ("xhr-jquery", "Firefox152", "Origin", "Referer"),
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
        assert order[slot + 1] == after

    def test_firefox_rung_uses_firefox_shape(self):
        from wreq import Emulation

        xhr = self._session("xhr", emulation=Emulation.Firefox151)
        kwargs = xhr._build_client_kwargs()
        assert kwargs["headers"]["TE"] == "trailers"
        assert kwargs["headers"]["Priority"] == "u=4"
        assert "Firefox/151.0" in kwargs["headers"]["User-Agent"]
        assert kwargs["orig_headers"][0] == "User-Agent"
        assert kwargs["orig_headers"][-1] == "te"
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
        assert "orig_headers" not in kwargs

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

    def test_firefox_navigation_is_left_to_wreq(self):
        from wreq import Emulation

        from wafer import SyncSession

        s = SyncSession(emulation=Emulation.Firefox151)
        s._accept_ch["https://a.example:443"] = frozenset(self._HIGH)
        assert "orig_headers" not in s._build_client_kwargs()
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
