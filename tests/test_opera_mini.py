"""Tests for Opera Mini profile and identity generation."""

import re

import pytest

from tests.test_native_tls import wreq_only_options
from wafer._opera_mini import (
    _LOCALE_ACCEPT_LANG,
    _LOCALES,
    _OM_VERSIONS,
    _SERVER_VERSIONS,
    OperaMiniIdentity,
    _stock_chrome_ua,
)
from wafer._profiles import Profile


class TestProfile:
    def test_opera_mini_value(self):
        assert Profile.OPERA_MINI.value == "opera_mini"

    def test_profile_is_enum(self):
        assert Profile.OPERA_MINI.name == "OPERA_MINI"


class TestOmVersionPool:
    def test_all_versions_match_format(self):
        """All versions follow the X.{0,1}.2254 format."""
        for v in _OM_VERSIONS:
            parts = v.split(".")
            assert len(parts) == 3, f"Bad format: {v}"
            assert int(parts[0]) >= 83, f"Major too low: {v}"
            assert parts[1] in ("0", "1"), f"Bad minor: {v}"
            assert parts[2] == "2254", f"Bad product line: {v}"

    def test_has_enough_versions(self):
        assert len(_OM_VERSIONS) >= 15

    def test_has_both_minor_variants(self):
        """Pool includes both .0 and .1 minor versions."""
        minors = {v.split(".")[1] for v in _OM_VERSIONS}
        assert "0" in minors
        assert "1" in minors


class TestServerVersionPool:
    def test_all_server_versions_match_format(self):
        for v in _SERVER_VERSIONS:
            parts = v.split(".")
            assert len(parts) == 2, f"Bad format: {v}"
            assert parts[0] == "191", f"Bad prefix: {v}"
            assert int(parts[1]) >= 300, f"Build too low: {v}"

    def test_has_enough_versions(self):
        assert len(_SERVER_VERSIONS) >= 5


class TestStockChromeUa:
    def test_contains_chrome(self):
        ua = _stock_chrome_ua("SM-A515F", 13, 3)
        assert "Chrome/" in ua

    def test_contains_model(self):
        ua = _stock_chrome_ua("SM-A515F", 13, 3)
        assert "SM-A515F" in ua

    def test_contains_android_version(self):
        ua = _stock_chrome_ua("SM-A515F", 13, 3)
        assert "Android 13" in ua

    def test_valid_ua_format(self):
        ua = _stock_chrome_ua("Nokia C22", 13, 7)
        assert ua.startswith("Mozilla/5.0")
        assert "AppleWebKit/537.36" in ua
        assert "Mobile Safari/537.36" in ua

    def test_lag_produces_older_chrome(self):
        """More lag months produce older Chrome version."""
        ua_3mo = _stock_chrome_ua("SM-A515F", 13, 3)
        ua_12mo = _stock_chrome_ua("SM-A515F", 13, 12)
        chrome_re = re.compile(r"Chrome/(\d+)")
        ver_3 = int(chrome_re.search(ua_3mo).group(1))
        ver_12 = int(chrome_re.search(ua_12mo).group(1))
        assert ver_3 > ver_12


class TestOperaMiniIdentity:
    def test_user_agent_contains_opera_mini(self):
        identity = OperaMiniIdentity()
        assert "Opera Mini" in identity.user_agent

    def test_user_agent_contains_presto(self):
        identity = OperaMiniIdentity()
        assert "Presto/" in identity.user_agent

    def test_user_agent_format(self):
        identity = OperaMiniIdentity()
        assert identity.user_agent.startswith("Opera/9.80")
        assert "Version/12.16" in identity.user_agent

    def test_headers_returns_dict(self):
        identity = OperaMiniIdentity()
        h = identity.headers()
        assert isinstance(h, dict)

    def test_headers_has_all_required_keys(self):
        identity = OperaMiniIdentity()
        h = identity.headers()
        required_keys = [
            "User-Agent",
            "Accept",
            "Accept-Language",
            "Accept-Encoding",
            "Connection",
            "X-OperaMini-Features",
            "X-OperaMini-Phone",
            "X-OperaMini-Phone-UA",
            "Device-Stock-UA",
        ]
        for key in required_keys:
            assert key in h, f"Missing required header: {key}"

    def test_headers_user_agent_is_opera_mini(self):
        identity = OperaMiniIdentity()
        h = identity.headers()
        assert "Opera Mini" in h["User-Agent"]
        assert "Presto/" in h["User-Agent"]

    def test_headers_stock_ua_matches(self):
        identity = OperaMiniIdentity()
        h = identity.headers()
        assert h["X-OperaMini-Phone-UA"] == identity.stock_ua
        assert h["Device-Stock-UA"] == identity.stock_ua

    def test_identity_binding_stable_except_server_ver(self):
        """Device, features, phone headers are stable across calls."""
        identity = OperaMiniIdentity()
        h1 = identity.headers()
        h2 = identity.headers()
        # These are bound per-session and must not change
        assert h1["X-OperaMini-Phone"] == h2["X-OperaMini-Phone"]
        assert h1["X-OperaMini-Features"] == h2["X-OperaMini-Features"]
        assert h1["Device-Stock-UA"] == h2["Device-Stock-UA"]
        assert h1["Accept-Encoding"] == h2["Accept-Encoding"]
        assert h1["Connection"] == h2["Connection"]

    def test_accept_encoding_opera_mini_style(self):
        """Accept-Encoding matches Opera Mini's proxy format."""
        identity = OperaMiniIdentity()
        h = identity.headers()
        assert "deflate" in h["Accept-Encoding"]
        assert "x-gzip" in h["Accept-Encoding"]

    def test_connection_keep_alive(self):
        identity = OperaMiniIdentity()
        h = identity.headers()
        assert h["Connection"] == "Keep-Alive"

    def test_features_is_valid(self):
        """Features header contains known capability strings."""
        identity = OperaMiniIdentity()
        h = identity.headers()
        features = h["X-OperaMini-Features"]
        assert "advanced" in features
        assert "secure" in features
        assert "touch" in features

    def test_different_identities_may_differ(self):
        """Two independent identities are unlikely to be identical."""
        identities = [OperaMiniIdentity() for _ in range(20)]
        phones = {i.phone_header for i in identities}
        assert len(phones) > 1

    def test_user_agent_has_real_server_version(self):
        """Server version in UA must be from real observed values."""
        identity = OperaMiniIdentity()
        ua = identity.user_agent
        match = re.search(r"Opera Mini/[\d.]+/(\d+\.\d+)", ua)
        assert match, f"No server version in UA: {ua}"
        assert match.group(1) in _SERVER_VERSIONS

    def test_server_version_varies_across_calls(self):
        """Server version should vary across many calls."""
        identity = OperaMiniIdentity()
        server_versions = set()
        for _ in range(200):
            ua = identity.user_agent
            match = re.search(r"Opera Mini/[\d.]+/(\d+\.\d+)", ua)
            server_versions.add(match.group(1))
        # With 10 server versions (weighted), 200 calls should hit at least 3
        assert len(server_versions) >= 3

    def test_locale_in_ua(self):
        """UA contains a locale code (not always 'en')."""
        identity = OperaMiniIdentity()
        ua = identity.user_agent
        match = re.search(r"; U; ([a-z]+)\)", ua)
        assert match, f"No locale in UA: {ua}"
        assert match.group(1) in _LOCALES

    def test_accept_language_matches_locale(self):
        """Accept-Language should reflect the locale in the UA."""
        identity = OperaMiniIdentity()
        h = identity.headers()
        assert h["Accept-Language"] == _LOCALE_ACCEPT_LANG[identity._locale]

    def test_accept_language_no_duplicate_tags(self):
        """Accept-Language must not repeat the same tag at different q-values."""
        for locale, al in _LOCALE_ACCEPT_LANG.items():
            tags = [t.split(";")[0].strip() for t in al.split(",")]
            assert len(tags) == len(set(tags)), (
                f"Duplicate tags for {locale}: {al}"
            )

    def test_ua_full_format_regex(self):
        """UA matches the documented Opera Mini format."""
        identity = OperaMiniIdentity()
        ua = identity.user_agent
        pattern = (
            r"Opera/9\.80 \(Android( \d+)?; Opera Mini/"
            r"\d+\.[01]\.2254/\d+\.\d+; U; [a-z]+\) "
            r"Presto/2\.12\.423 Version/12\.16"
        )
        assert re.match(pattern, ua), f"UA doesn't match format: {ua}"

    def test_om_version_from_confirmed_pool(self):
        """Client version must come from the confirmed version pool."""
        identity = OperaMiniIdentity()
        assert identity.om_version in _OM_VERSIONS

    def test_locale_diversity(self):
        """Multiple identities should produce diverse locales."""
        locales = set()
        for _ in range(100):
            identity = OperaMiniIdentity()
            locales.add(identity._locale)
        assert len(locales) >= 3


class TestFollowRedirects:
    def test_follow_redirects_false_returns_302(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "https://example.com/")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        t = Thread(target=server.handle_request, daemon=True)
        t.start()
        try:
            identity = OperaMiniIdentity()
            status, headers, body, final_url, _ = identity.request(
                f"http://127.0.0.1:{port}/redir",
                follow_redirects=False,
                timeout=5,
            )
            assert status == 302
            assert headers.get("location") == "https://example.com/"
            assert final_url == f"http://127.0.0.1:{port}/redir"
        finally:
            server.server_close()
            t.join(timeout=2)

    def test_follow_redirects_true_follows(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread

        call_count = 0

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                nonlocal call_count
                call_count += 1
                if self.path == "/redir":
                    self.send_response(302)
                    port = self.server.server_address[1]
                    self.send_header(
                        "Location",
                        f"http://127.0.0.1:{port}/dest",
                    )
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html>ok</html>")

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        def _serve_two():
            server.handle_request()
            server.handle_request()

        t = Thread(target=_serve_two, daemon=True)
        t.start()
        try:
            identity = OperaMiniIdentity()
            status, headers, body, final_url, _ = identity.request(
                f"http://127.0.0.1:{port}/redir",
                follow_redirects=True,
                timeout=5,
            )
            assert status == 200
            assert call_count == 2
        finally:
            server.server_close()
            t.join(timeout=2)

    def test_sync_session_follow_redirects_false(self):
        from wafer import SyncSession

        session = SyncSession(
            profile=Profile.OPERA_MINI,
            follow_redirects=False,
        )

        def fake_request(url, *, headers=None, timeout=30.0,
                         max_size=None, **kw):
            assert kw.get("follow_redirects") is False
            return (302, {"location": "https://dest/"}, b"", url, [])

        session._om_identity.request = fake_request
        resp = session.get("https://example.com/redir")
        assert resp.status_code == 302
        assert resp.headers.get("location") == "https://dest/"


class TestTimeoutClassification:
    def test_connect_timeout_raises_wafer_timeout(self):
        """urllib wraps CONNECT-phase timeouts in URLError(reason=
        TimeoutError); they must surface as WaferTimeout (total-budget
        rule), not ConnectionFailed."""
        import urllib.error

        import pytest

        from wafer._errors import WaferTimeout

        identity = OperaMiniIdentity()

        class TimingOutOpener:
            def open(self, req, timeout=None):
                raise urllib.error.URLError(TimeoutError("timed out"))

        identity._opener = TimingOutOpener()
        with pytest.raises(WaferTimeout):
            identity.request("http://example.com/")

    def test_non_timeout_urlerror_raises_connection_failed(self):
        import urllib.error

        import pytest

        from wafer._errors import ConnectionFailed

        identity = OperaMiniIdentity()

        class RefusingOpener:
            def open(self, req, timeout=None):
                raise urllib.error.URLError(
                    ConnectionRefusedError("connection refused")
                )

        identity._opener = RefusingOpener()
        with pytest.raises(ConnectionFailed):
            identity.request("http://example.com/")


class TestApplyParams:
    """Test BaseSession._apply_params (params= kwarg support)."""

    def test_adds_params_to_url(self):
        from wafer._base import BaseSession
        result = BaseSession._apply_params(
            "https://example.com/search", {"q": "test", "page": "1"}
        )
        assert "?" in result
        assert "q=test" in result
        assert "page=1" in result

    def test_appends_to_existing_query(self):
        from wafer._base import BaseSession
        result = BaseSession._apply_params(
            "https://example.com/search?hl=en", {"q": "test"}
        )
        assert "&q=test" in result
        assert result.startswith("https://example.com/search?hl=en&")

    def test_none_params_returns_url_unchanged(self):
        from wafer._base import BaseSession
        url = "https://example.com/search"
        assert BaseSession._apply_params(url, None) == url

    def test_empty_params_returns_url_unchanged(self):
        from wafer._base import BaseSession
        url = "https://example.com/search"
        assert BaseSession._apply_params(url, {}) == url

    def test_special_characters_encoded(self):
        from wafer._base import BaseSession
        result = BaseSession._apply_params(
            "https://example.com/search", {"q": "hello world"}
        )
        assert "q=hello+world" in result


class TestProfileImport:
    def test_import_from_wafer(self):
        """Profile is importable from the top-level wafer package."""
        from wafer import Profile
        assert Profile.OPERA_MINI.value == "opera_mini"


class TestOperaMiniSetCookie:
    """Opera Mini responses must preserve every Set-Cookie value."""

    def test_identity_request_returns_set_cookie_list(self):
        """End-to-end over loopback HTTP: the urllib path returns the
        individual Set-Cookie values as the 5th tuple element."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html>hi</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Set-Cookie", "a=1; Path=/")
                self.send_header("Set-Cookie", "b=2; Path=/; HttpOnly")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            identity = OperaMiniIdentity()
            status, headers, body_bytes, final_url, set_cookies = (
                identity.request(f"http://127.0.0.1:{port}/x")
            )
            assert status == 200
            assert set_cookies == ["a=1; Path=/", "b=2; Path=/; HttpOnly"]
            # the flat dict joins duplicates instead of last-wins overwrite
            assert headers["set-cookie"] == "a=1; Path=/; b=2; Path=/; HttpOnly"
            assert b"hi" in body_bytes
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=5)

    def test_sync_session_cookies_all_preserved(self):
        from wafer import SyncSession

        session = SyncSession(profile=Profile.OPERA_MINI)

        def fake_request(url, *, headers=None, timeout=30.0, max_size=None, **_kw):
            return (
                200,
                {"set-cookie": "a=1; Path=/; b=2; Path=/"},
                b"<html>ok</html>",
                url,
                ["a=1; Path=/", "b=2; Path=/"],
            )

        session._om_identity.request = fake_request
        resp = session.get("https://example.com")
        assert resp.cookies == {"a": "1", "b": "2"}
        assert resp.get_all("set-cookie") == ["a=1; Path=/", "b=2; Path=/"]

    @pytest.mark.parametrize("cls", ["SyncSession", "AsyncSession"])
    def test_a_render_that_solved_a_challenge_returns_its_page(self, cls):
        """It rebuilt a client the profile does not have, and raised."""
        import asyncio

        import wafer
        from wafer.browser import CapturedResponse, SolveResult

        class Solver:
            solve = None

            def render(self, url, timeout=None, max_size=None):
                return SolveResult(
                    cookies=[], user_agent="Chrome/158", challenge_absent=False,
                    response=CapturedResponse(
                        url=url, status=200, headers={"content-type": "text/html"},
                        body=b"<html>page</html>",
                    ),
                )

        session = getattr(wafer, cls)(
            profile=Profile.OPERA_MINI, browser_solver=Solver()
        )
        answer = session.render("https://example.com/", timeout=5)
        if asyncio.iscoroutine(answer):
            answer = asyncio.run(answer)
        assert answer.text == "<html>page</html>"

    def test_sync_session_legacy_charset_decoded(self):
        from wafer import SyncSession

        session = SyncSession(profile=Profile.OPERA_MINI)
        body = "<html>привет</html>".encode("windows-1251")

        def fake_request(url, *, headers=None, timeout=30.0, max_size=None, **_kw):
            return (
                200,
                {"content-type": "text/html; charset=windows-1251"},
                body,
                url,
                [],
            )

        session._om_identity.request = fake_request
        resp = session.get("https://example.com")
        # content is the true body bytes, not a lossy utf-8 re-encode
        assert resp.content == body
        # text resolves the declared charset instead of hardcoding utf-8
        assert "привет" in resp.text

    def test_sync_session_binary_body_byte_exact(self):
        from wafer import SyncSession

        session = SyncSession(profile=Profile.OPERA_MINI)
        body = bytes(range(256)) * 4

        def fake_request(url, *, headers=None, timeout=30.0, max_size=None, **_kw):
            return (
                200,
                {"content-type": "application/octet-stream"},
                body,
                url,
                [],
            )

        session._om_identity.request = fake_request
        resp = session.get("https://example.com/blob")
        assert resp.content == body

    def test_async_session_cookies_all_preserved(self):
        import asyncio

        from wafer import AsyncSession

        session = AsyncSession(profile=Profile.OPERA_MINI)

        def fake_request(url, *, headers=None, timeout=30.0, max_size=None, **_kw):
            return (
                200,
                {"set-cookie": "a=1; Path=/; b=2; Path=/"},
                b"<html>ok</html>",
                url,
                ["a=1; Path=/", "b=2; Path=/"],
            )

        session._om_identity.request = fake_request
        resp = asyncio.run(session.get("https://example.com"))
        assert resp.cookies == {"a": "1", "b": "2"}
        assert resp.get_all("set-cookie") == ["a=1; Path=/", "b=2; Path=/"]


class TestOperaMiniProxy:
    """proxy= reaches the Opera Mini transport (urllib), which went direct."""

    def test_http_proxy_carries_the_request(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import SyncSession

        seen = []

        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            s = SyncSession(
                profile=Profile.OPERA_MINI,
                proxy=f"http://127.0.0.1:{srv.server_address[1]}",
            )
            resp = s.get("http://target.invalid/page")
        finally:
            srv.shutdown()
            srv.server_close()
        assert resp.status_code == 200
        assert seen == ["http://target.invalid/page"]

    def test_url_credentials_go_in_authorization_not_the_url(self):
        # urllib kept a URL's userinfo in its host: the request line to the
        # proxy carried the password, and without a proxy the local resolver
        # was asked for "user:password@host". wreq sends it as Basic
        # credentials, percent-decoded.
        import base64
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import SyncSession

        seen = []

        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            SyncSession(
                profile=Profile.OPERA_MINI,
                proxy=f"http://127.0.0.1:{srv.server_address[1]}",
            ).get("http://user:p%40ss@target.invalid/page")
        finally:
            srv.shutdown()
            srv.server_close()
        basic = "Basic " + base64.b64encode(b"user:p@ss").decode()
        assert seen == [("http://target.invalid/page", basic)]

    def test_a_proxy_urllib_cannot_reach_is_refused(self):
        from wafer import SyncSession

        with pytest.raises(ValueError, match="http:// proxies"):
            SyncSession(profile=Profile.OPERA_MINI, proxy="socks5://127.0.0.1:1080")

    def test_all_proxy_carries_an_opera_mini_request(self, monkeypatch):
        # wreq honours ALL_PROXY; urllib, which Opera Mini goes out over,
        # does not, so the request left from the address it was hiding.
        import os
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import SyncSession

        seen = []

        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        for name in [n for n in os.environ if "proxy" in n.lower()]:
            monkeypatch.delenv(name)
        monkeypatch.setenv("ALL_PROXY", f"http://127.0.0.1:{srv.server_address[1]}")
        try:
            resp = SyncSession(profile=Profile.OPERA_MINI).get(
                "http://target.invalid/page"
            )
        finally:
            srv.shutdown()
            srv.server_close()
        assert resp.status_code == 200
        assert seen == ["http://target.invalid/page"]

    def test_proxy_credentials_stay_on_their_own_hop(self, monkeypatch):
        # urllib copied the HTTP proxy's Proxy-Authorization onto the https
        # hop of an upgrade redirect, which went to the HTTPS proxy, or with
        # none straight to the site (loopback, 2026-12-10).
        import os
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import ConnectionFailed, SyncSession

        seen = {"http": [], "connect": []}

        class HttpProxy(BaseHTTPRequestHandler):
            def do_GET(self):
                seen["http"].append(self.headers.get("Proxy-Authorization"))
                self.send_response(301)
                self.send_header("Location", "https://target.invalid/page")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        class HttpsProxy(BaseHTTPRequestHandler):
            def do_CONNECT(self):
                seen["connect"].append(self.headers.get("Proxy-Authorization"))
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        servers = [
            HTTPServer(("127.0.0.1", 0), HttpProxy),
            HTTPServer(("127.0.0.1", 0), HttpsProxy),
        ]
        for srv in servers:
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        for name in [n for n in os.environ if "proxy" in n.lower()]:
            monkeypatch.delenv(name)
        http_port, https_port = (srv.server_address[1] for srv in servers)
        monkeypatch.setenv("HTTP_PROXY", f"http://alice:s3cret@127.0.0.1:{http_port}")
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{https_port}")
        try:
            with pytest.raises(ConnectionFailed):
                SyncSession(profile=Profile.OPERA_MINI, max_retries=0).get(
                    "http://target.invalid/page"
                )
        finally:
            for srv in servers:
                srv.shutdown()
                srv.server_close()
        assert seen["http"] == ["Basic YWxpY2U6czNjcmV0"]
        assert seen["connect"] == [None]


class TestOperaMiniTransportLimits:
    def test_a_file_url_is_refused(self):
        from wafer import SyncSession
        from wafer._errors import ConnectionFailed

        with pytest.raises(ConnectionFailed):
            SyncSession(profile=Profile.OPERA_MINI).get("file:///etc/hosts")

    @pytest.mark.parametrize("kind", ["sync", "async"])
    @pytest.mark.parametrize(
        "name", [*wreq_only_options(), "json", "form", "body"]
    )
    def test_an_option_urllib_cannot_apply_is_refused(self, kind, name):
        # urllib never applies one: a bound request left from the default
        # address while the caller believed it bound, as a per-request
        # proxy= did; the HTTP version, redirect policy, emulation, header
        # order, cookie jar, encodings and read timeout asked for were
        # dropped, and so was the body of a GET (the only method it sends).
        import asyncio
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import AsyncSession, SyncSession

        value = {"json": {"a": 1}, "form": {"a": "1"}, "body": b"x"}.get(
            name
        ) or wreq_only_options()[name]
        hits = []

        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}/bound"
        try:
            with pytest.raises(ValueError, match=f"{name}="):
                if kind == "sync":
                    SyncSession(profile=Profile.OPERA_MINI).get(url, **{name: value})
                else:
                    session = AsyncSession(profile=Profile.OPERA_MINI)
                    asyncio.run(session.get(url, **{name: value}))
            assert hits == []
        finally:
            srv.shutdown()
            srv.server_close()

    def test_the_session_proxy_ignores_no_proxy(self, monkeypatch):
        # urllib skips its proxy for any host NO_PROXY lists; the request then
        # left from the real address.
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import SyncSession

        seen = []

        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        monkeypatch.setenv("NO_PROXY", "target.invalid")
        try:
            s = SyncSession(
                profile=Profile.OPERA_MINI,
                proxy=f"http://127.0.0.1:{srv.server_address[1]}",
            )
            resp = s.get("http://target.invalid/page")
        finally:
            srv.shutdown()
            srv.server_close()
        assert resp.status_code == 200
        assert seen == ["http://target.invalid/page"]

    def test_a_username_only_proxy_gets_its_credentials(self):
        # wreq sends "token:" to a proxy given as http://token@host; urllib
        # sent nothing without a password, and the proxy answered 407
        # (loopback, wreq 0.13, 2026-12-10).
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wafer import SyncSession

        seen = []

        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get("Proxy-Authorization"))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            SyncSession(
                profile=Profile.OPERA_MINI,
                proxy=f"http://token@127.0.0.1:{srv.server_address[1]}",
            ).get("http://target.invalid/page")
        finally:
            srv.shutdown()
            srv.server_close()
        assert seen == ["Basic dG9rZW46"]
