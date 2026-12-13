"""Tests for inline challenge solvers (ACW, PoW, Amazon, TMD, Radware)."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse, urlsplit

import pytest

from tests.conftest import (
    MockResponse,
    make_async_session,
    make_sync_session,
)
from wafer._cookies import CookieCache
from wafer._errors import ChallengeDetected
from wafer._solvers import (
    _is_amazon_domain,
    akamai_interstitial_next,
    is_akamai_interstitial,
    is_pow_challenge,
    parse_akamai_interstitial,
    parse_amazon_captcha,
    parse_pow_challenge,
    solve_acw,
    solve_cookie_gate,
    solve_pow,
    tmd_homepage_url,
)

# ---------------------------------------------------------------------------
# ACW Solver
# ---------------------------------------------------------------------------


class TestSolveACW:
    def test_known_arg1_produces_expected_cookie(self):
        arg1 = "0123456789abcdef0123456789abcdef01234567"
        body = f"<html><script>var arg1='{arg1}'</script></html>"
        result = solve_acw(body)
        assert result == "d2c7186598ab1a508a4f6064e4fa746323ab17c6"

    def test_arg1_with_spaces_around_equals(self):
        arg1 = "aabbccddeeff00112233445566778899aabbccdd"
        body = (
            f"<html><script>var arg1 = '{arg1}'"
            f"</script></html>"
        )
        result = solve_acw(body)
        assert result is not None
        assert len(result) == 40

    def test_result_is_40_char_hex(self):
        arg1 = "aabbccddeeff00112233445566778899aabbccddee"
        body = f"<html><script>var arg1='{arg1}'</script></html>"
        result = solve_acw(body)
        assert result is not None
        assert len(result) == 40
        int(result, 16)  # must be valid hex

    def test_no_arg1_returns_none(self):
        body = "<html><script>acw_sc__v2 stuff</script></html>"
        assert solve_acw(body) is None

    def test_arg1_too_short_returns_none(self):
        body = "<html><script>var arg1='aabb'</script></html>"
        assert solve_acw(body) is None

    def test_arg1_non_hex_returns_none(self):
        body = "<html><script>var arg1='not_hex_at_all'</script></html>"
        assert solve_acw(body) is None

    def test_empty_body_returns_none(self):
        assert solve_acw("") is None

    def test_different_arg1_produces_different_result(self):
        arg1_a = "0123456789abcdef0123456789abcdef01234567"
        arg1_b = "fedcba9876543210fedcba9876543210fedcba98"
        result_a = solve_acw(f"<script>var arg1='{arg1_a}'</script>")
        result_b = solve_acw(f"<script>var arg1='{arg1_b}'</script>")
        assert result_a is not None
        assert result_b is not None
        assert result_a != result_b


# ---------------------------------------------------------------------------
# Amazon Captcha Parser
# ---------------------------------------------------------------------------


class TestParseAmazonCaptcha:
    def test_continue_shopping_link(self):
        html = """
        <html><body>
        <a href="https://www.amazon.com/ref=cs_503_link">Continue shopping</a>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is not None
        assert result["method"] == "GET"
        assert result["url"] == "https://www.amazon.com/ref=cs_503_link"
        assert result["params"] == {}

    def test_continue_shopping_relative_link(self):
        html = """
        <html><body>
        <a href="/ref=cs_503">Continue Shopping</a>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.ca/dp/B0D1XD1ZV3")
        assert result is not None
        assert result["method"] == "GET"
        assert result["url"] == "https://www.amazon.ca/ref=cs_503"

    def test_form_with_hidden_fields(self):
        html = """
        <html><body>
        <form method="POST" action="https://www.amazon.com/errors/validateCaptcha">
            <input type="hidden" name="amzn" value="abc123">
            <input type="hidden" name="amzn-r" value="/dp/B0D1XD1ZV3">
            <input type="submit" value="Submit">
        </form>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is not None
        assert result["method"] == "POST"
        assert result["url"] == "https://www.amazon.com/errors/validateCaptcha"
        assert result["params"]["amzn"] == "abc123"
        assert result["params"]["amzn-r"] == "/dp/B0D1XD1ZV3"

    def test_form_get_method(self):
        html = """
        <html><body>
        <form method="GET" action="https://www.amazon.de/ref=cs">
            <input type="hidden" name="token" value="xyz">
        </form>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.de/dp/B0D1XD1ZV3")
        assert result is not None
        assert result["method"] == "GET"
        assert result["params"]["token"] == "xyz"

    def test_form_default_method_is_get(self):
        html = """
        <html><body>
        <form action="https://www.amazon.com/ref=cs">
            <input type="hidden" name="k" value="v">
        </form>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is not None
        assert result["method"] == "GET"

    def test_link_preferred_over_form(self):
        """Continue shopping link takes priority over form."""
        html = """
        <html><body>
        <a href="https://www.amazon.com/ref=cs">Continue shopping</a>
        <form action="https://www.amazon.com/errors/validate">
            <input type="hidden" name="k" value="v">
        </form>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is not None
        assert result["method"] == "GET"
        assert "/ref=cs" in result["url"]

    def test_non_amazon_link_rejected(self):
        html = """
        <html><body>
        <a href="https://evil.com/steal">Continue shopping</a>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is None

    def test_non_amazon_form_rejected(self):
        html = """
        <html><body>
        <form action="https://evil.com/steal">
            <input type="hidden" name="k" value="v">
        </form>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is None

    def test_no_link_no_form_returns_none(self):
        html = "<html><body><p>Something went wrong</p></body></html>"
        result = parse_amazon_captcha(html, "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is None

    def test_empty_body_returns_none(self):
        result = parse_amazon_captcha("", "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is None

    def test_link_without_continue_shopping_ignored(self):
        html = """
        <html><body>
        <a href="https://www.amazon.com/help">Get help</a>
        </body></html>
        """
        result = parse_amazon_captcha(html, "https://www.amazon.com/dp/B0D1XD1ZV3")
        assert result is None


class TestIsAmazonDomain:
    def test_amazon_com(self):
        assert _is_amazon_domain("https://www.amazon.com/dp/B0D1XD1ZV3")

    def test_amazon_ca(self):
        assert _is_amazon_domain("https://www.amazon.ca/dp/B0D1XD1ZV3")

    def test_amazon_co_uk(self):
        assert _is_amazon_domain("https://www.amazon.co.uk/dp/B0D1XD1ZV3")

    def test_amazon_de(self):
        assert _is_amazon_domain("https://www.amazon.de/dp/B0D1XD1ZV3")

    def test_amazon_ie(self):
        # Opened 2025; a live read on 2026-12-10 got Amazon's homepage behind
        # AWS WAF.
        assert _is_amazon_domain("https://www.amazon.ie/dp/B0D1XD1ZV3")

    def test_amzn_domain(self):
        assert _is_amazon_domain("https://amzn.com/ref=abc")

    def test_non_amazon_rejected(self):
        assert not _is_amazon_domain("https://evil.com/amazon")

    def test_amazon_substring_rejected(self):
        assert not _is_amazon_domain("https://notamazon.com/foo")

    def test_private_host_rejected(self):
        assert not _is_amazon_domain("http://localhost/amazon")

    def test_empty_url(self):
        assert not _is_amazon_domain("")


# ---------------------------------------------------------------------------
# TMD Homepage URL
# ---------------------------------------------------------------------------


class TestTMDHomepageUrl:
    def test_extracts_homepage(self):
        assert tmd_homepage_url(
            "https://example.com/some/deep/page?q=1"
        ) == "https://example.com/"

    def test_preserves_scheme(self):
        assert tmd_homepage_url(
            "http://example.com/page"
        ) == "http://example.com/"

    def test_preserves_port(self):
        assert tmd_homepage_url(
            "https://example.com:8443/page"
        ) == "https://example.com:8443/"

    def test_preserves_alibaba_api_origin(self):
        assert tmd_homepage_url(
            "https://acs.aliexpress.com/h5/mtop.api/1.0/?data=x"
        ) == "https://acs.aliexpress.com/"

# ---------------------------------------------------------------------------
# Proof-of-work gate solver
# ---------------------------------------------------------------------------

_POW_URL = "https://forums.redflagdeals.com/viewtopic.php?t=2789391"
# Measured live on 2026-09-07. The page's own script lands on counter 90 for
# this nonce/issued_at pair, and the replay with this cookie returned the
# thread (HTTP 200, 180 KB).
_POW_NONCE = "e68a8b5e136aad05bdb6de05fbe2db98"
_POW_HMAC = "ba7e6328f78b8507c9141730"
_POW_ISSUED = "1788821011"
_POW_DIGEST = "bbbc373e028d50315d43d9de8513cd696a51707e48ad37e0f2cd2915194e99e3"


def _pow_body(**overrides):
    fields = {
        "challenge_nonce": _POW_NONCE,
        "challenge_hmac": _POW_HMAC,
        "difficulty": "2",
        "difficulty_char": "b",
        "issued_at": _POW_ISSUED,
        "cookie_duration": "3600",
        "cookie_domain": ".redflagdeals.com",
        "referrer": "(null)",
        "headless_check": "1",
    }
    for k, v in overrides.items():
        if v is None:
            fields.pop(k, None)
        else:
            fields[k] = v
    inner = ",\n".join(f"    {k}:'{v}'" for k, v in fields.items())
    return (
        "<!DOCTYPE html><html><head><script>\n"
        "window.POW_CHALLENGE_DATA={\n" + inner + "\n};\n"
        "let _isMobile=()=>false;\n"
        "(async(d=window.POW_CHALLENGE_DATA)=>{let i=0;while(i++<1e7){"
        "let u=i.toString(),c=await f(d.challenge_nonce+d.issued_at+u);"
        "if(c.startsWith(d.difficulty_char.repeat(d.difficulty))){"
        "document.cookie='pow_bypass='+d.challenge_nonce+'|'+d.issued_at+'|'+u"
        "+'|'+c+'|'+d.challenge_hmac+'; domain='+d.cookie_domain"
        "+'; path=/; max-age='+d.cookie_duration+'; SameSite=Lax; Secure';"
        "location.reload();break}}})()\n"
        "</script></head><body><noscript><h1>JavaScript Required</h1>"
        "</noscript></body></html>"
    )


_POW_BODY = _pow_body()


class TestSolvePow:
    def test_known_vector_matches_the_page_script(self):
        sol = solve_pow(_POW_BODY, _POW_URL)
        assert sol is not None
        assert sol.iterations == 90
        assert sol.name == "pow_bypass"
        assert sol.max_age == 3600
        assert sol.cookie == (
            f"pow_bypass={_POW_NONCE}|{_POW_ISSUED}|90|{_POW_DIGEST}|{_POW_HMAC}; "
            "Domain=redflagdeals.com; Path=/; Max-Age=3600; SameSite=Lax; Secure"
        )

    def test_five_fields_no_trailing_signals(self):
        """A clean browser sends exactly five fields; a sixth is never produced."""
        sol = solve_pow(_POW_BODY, _POW_URL)
        value = sol.cookie.split(";")[0].split("=", 1)[1]
        assert value.count("|") == 4
        assert not value.endswith("|")

    def test_digest_actually_satisfies_prefix(self):
        import hashlib

        sol = solve_pow(_pow_body(difficulty="3", difficulty_char="0"), _POW_URL)
        assert sol is not None
        value = sol.cookie.split(";")[0].split("=", 1)[1]
        nonce, issued, counter, digest, hmac = value.split("|")
        assert digest.startswith("000")
        assert (
            hashlib.sha256((nonce + issued + counter).encode()).hexdigest()
            == digest
        )
        assert int(counter) == sol.iterations >= 1

    def test_domain_cookie_covers_sibling_host(self):
        sol = solve_pow(_POW_BODY, "https://www.redflagdeals.com/")
        assert "Domain=redflagdeals.com" in sol.cookie

    def test_foreign_cookie_domain_falls_back_to_host_only(self):
        """A page cannot plant a cookie for a domain the request host is not under."""
        sol = solve_pow(_pow_body(cookie_domain=".example.com"), _POW_URL)
        assert sol is not None
        assert "Domain=" not in sol.cookie

    def test_missing_cookie_domain_is_host_only(self):
        sol = solve_pow(_pow_body(cookie_domain=None), _POW_URL)
        assert sol is not None
        assert "Domain=" not in sol.cookie

    def test_missing_cookie_duration_defaults_to_an_hour(self):
        sol = solve_pow(_pow_body(cookie_duration=None), _POW_URL)
        assert sol.max_age == 3600
        assert "Max-Age=3600" in sol.cookie

    def test_zero_cookie_duration_defaults_to_an_hour(self):
        """Max-Age=0 would delete the cookie before the replay that needs it."""
        sol = solve_pow(_pow_body(cookie_duration="0"), _POW_URL)
        assert sol.max_age == 3600

    def test_huge_cookie_duration_is_clamped(self):
        """A page cannot pin a cookie in the cache for years or overflow time()."""
        sol = solve_pow(_pow_body(cookie_duration="9999999999"), _POW_URL)
        assert sol.max_age == 86_400
        assert "Max-Age=86400" in sol.cookie
        assert parse_pow_challenge(_pow_body(cookie_duration="9" * 11)) is None

    def test_subdomain_cookie_domain_is_honoured(self):
        sol = solve_pow(
            _pow_body(cookie_domain=".forums.redflagdeals.com"), _POW_URL
        )
        assert "Domain=forums.redflagdeals.com" in sol.cookie

    @pytest.mark.parametrize(
        "cookie_domain,url",
        [
            (".co.uk", "https://evil.co.uk/x"),
            ("co.uk", "https://www.evil.co.uk/x"),
            (".github.io", "https://attacker.github.io/x"),
            (".com.au", "https://shop.example.com.au/"),
        ],
    )
    def test_public_suffix_cookie_domain_refused(self, cookie_domain, url):
        """wreq's jar accepts Domain=co.uk; wafer must not hand it one."""
        sol = solve_pow(_pow_body(cookie_domain=cookie_domain), url)
        assert sol is not None
        assert "Domain=" not in sol.cookie

    def test_nonce_and_hmac_length_bounded(self):
        assert parse_pow_challenge(_pow_body(challenge_nonce="a" * 15)) is None
        assert parse_pow_challenge(_pow_body(challenge_nonce="a" * 129)) is None
        assert parse_pow_challenge(_pow_body(challenge_hmac="a" * 129)) is None
        assert parse_pow_challenge(_pow_body(challenge_nonce="a" * 16)) is not None
        assert parse_pow_challenge(_pow_body(challenge_nonce="a" * 128)) is not None

    def test_hostile_unclosed_objects_parse_in_linear_time(self):
        hostile = "POW_CHALLENGE_DATA={" * 2_400  # ~48 KB, never closed
        start = time.perf_counter()
        assert parse_pow_challenge(hostile) is None
        assert solve_pow(hostile, _POW_URL, deadline=time.monotonic() - 1) is None
        assert time.perf_counter() - start < 0.5

    def test_oversized_body_is_not_scanned_past_the_cap(self):
        """The object sits past 50 KB: detection and parsing both ignore it."""
        body = "x" * 60_000 + _POW_BODY
        assert not is_pow_challenge(body)
        assert parse_pow_challenge(body) is None

    def test_plain_http_omits_secure(self):
        sol = solve_pow(_POW_BODY, "http://forums.redflagdeals.com/")
        assert "Secure" not in sol.cookie

    def test_no_marker_returns_none(self):
        assert solve_pow("<html>real content</html>", _POW_URL) is None

    @pytest.mark.parametrize(
        "overrides",
        [
            {"challenge_nonce": None},
            {"challenge_nonce": "not hex!"},
            {"challenge_hmac": None},
            {"challenge_hmac": "ZZ"},
            {"issued_at": "17888e"},
            {"difficulty": "0"},
            {"difficulty": "6"},
            {"difficulty": "9"},
            {"difficulty": "two"},
            {"difficulty_char": "z"},
            {"difficulty_char": "bb"},
            {"difficulty_char": ""},
            {"cookie_duration": "1h"},
            {"cookie_domain": "not a domain"},
        ],
    )
    def test_malformed_fields_refused(self, overrides):
        body = _pow_body(**overrides)
        assert parse_pow_challenge(body) is None
        assert solve_pow(body, _POW_URL) is None

    def test_expired_deadline_returns_none(self):
        assert solve_pow(_POW_BODY, _POW_URL, deadline=time.monotonic() - 1) is None

    def test_deadline_aborts_a_long_solve(self):
        """This nonce has no 5-nibble solution in its first 300,000 counters
        (checked offline), so a 20 ms budget must run out mid-loop."""
        body = _pow_body(
            challenge_nonce="00000000000000000000000000000003",
            difficulty="5",
            difficulty_char="b",
        )
        start = time.perf_counter()
        assert solve_pow(body, _POW_URL, deadline=time.monotonic() + 0.02) is None
        assert time.perf_counter() - start < 1.0

    def test_no_deadline_solves(self):
        assert solve_pow(_POW_BODY, _POW_URL) is not None

    def test_parse_returns_fields(self):
        fields = parse_pow_challenge(_POW_BODY)
        assert fields["challenge_nonce"] == _POW_NONCE
        assert fields["difficulty_char"] == "b"
        assert fields["headless_check"] == "1"


# ---------------------------------------------------------------------------
# Retry Loop Integration (Sync)
# ---------------------------------------------------------------------------

# ACW body for challenge response
_ACW_BODY = (
    "<html><script>"
    "var arg1='0123456789abcdef0123456789abcdef01234567'"
    "</script>acw_sc__v2</html>"
)

# Amazon captcha body
_AMAZON_BODY = """
<html><body>
<p>Sorry, we just need to make sure you're not a robot.</p>
<a href="https://www.amazon.com/ref=cs_503_link">Continue shopping</a>
<p>amazon.com</p>
</body></html>
"""

# TMD body: the punish redirect as a document issues it. Bare text naming the
# path is a page quoting it, which detection leaves alone (wafer/_tmd.py).
_TMD_BODY = (
    '<html><meta http-equiv="refresh" content="0;url=/_____tmd_____/punish">'
    "</html>"
)

class TestACWSolverIntegration:
    @patch("wafer._sync.time.sleep")
    def test_acw_solved_inline_then_success(self, mock_sleep):
        responses = [
            MockResponse(200, {}, _ACW_BODY),
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_sync_session(
            responses, use_cookie_jar=True,
        )
        resp = session.request("GET", "https://example.com/page")
        assert resp.text == "<html>real content</html>"
        assert mock.request_count == 2
        # ACW cookie added to jar
        assert len(mock.cookie_jar.added) == 1
        assert "acw_sc__v2=" in mock.cookie_jar.added[0][0]

    @patch("wafer._sync.time.sleep")
    def test_acw_bad_arg1_falls_through_to_rotation(self, mock_sleep):
        """If ACW arg1 regex doesn't match, fall through to rotation."""
        # Body has both markers so detect_challenge returns ACW,
        # but arg1 is not in var arg1='...' format so solver returns None
        bad_acw_body = (
            "<html><script>var arg1=bogus;</script>acw_sc__v2 malformed</html>"
        )
        responses = [
            MockResponse(200, {}, bad_acw_body),
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_sync_session(responses)
        resp = session.request("GET", "https://example.com/page")
        # Solver failed → rotation → second request succeeds
        assert resp.text == "<html>real content</html>"
        assert mock.request_count == 2


class TestPowSolverIntegration:
    @patch("wafer._sync.time.sleep")
    def test_pow_solved_inline_then_success(self, mock_sleep):
        """The measured exchange: 202 gate, solve, replay on the same jar, 200."""
        responses = [
            MockResponse(
                202,
                {
                    "server": "Varnish",
                    "set-cookie": (
                        f"pow_trace={_POW_NONCE}|{_POW_ISSUED}; "
                        "domain=.redflagdeals.com; path=/; max-age=86400"
                    ),
                },
                _POW_BODY,
            ),
            MockResponse(200, {}, "<html><title>thread</title></html>"),
        ]
        session, mock = make_sync_session(responses, use_cookie_jar=True)
        resp = session.request("GET", _POW_URL)
        assert resp.status_code == 200
        assert resp.text == "<html><title>thread</title></html>"
        assert resp.inline_solves == 1
        assert mock.request_count == 2
        # The jar holds both the gate's own pow_trace (banked from the 202's
        # Set-Cookie, so the replay carries it) and the solved pow_bypass.
        names = [c.split("=", 1)[0] for c, _ in mock.cookie_jar.added]
        assert names == ["pow_trace", "pow_bypass"]
        cookie_str, cookie_url = mock.cookie_jar.added[1]
        assert cookie_str.startswith(
            f"pow_bypass={_POW_NONCE}|{_POW_ISSUED}|90|{_POW_DIGEST}|{_POW_HMAC};"
        )
        assert "Domain=redflagdeals.com" in cookie_str
        assert cookie_url == _POW_URL

    @patch("wafer._sync.time.sleep")
    def test_pow_cookie_persisted_with_page_expiry(self, mock_sleep, tmp_path):
        """A real CookieCache: the solve survives a restart until cookie_duration."""
        cache = CookieCache(cache_dir=str(tmp_path))
        responses = [
            MockResponse(202, {"server": "Varnish"}, _POW_BODY),
            MockResponse(200, {}, "<html>thread</html>"),
        ]
        session, _ = make_sync_session(
            responses, use_cookie_jar=True, cookie_cache=cache
        )
        before = time.time()
        session.request("GET", _POW_URL)
        entries = cache.load("forums.redflagdeals.com")
        assert [e["name"] for e in entries] == ["pow_bypass"]
        assert entries[0]["raw"].startswith(f"pow_bypass={_POW_NONCE}|")
        assert entries[0]["url"] == _POW_URL.partition("?")[0]
        assert before + 3500 < entries[0]["expires"] < before + 3700

    @patch("wafer._sync.time.sleep")
    def test_pow_malformed_falls_through(self, mock_sleep):
        """Detected but unsolvable: no cookie is written and the loop moves on."""
        responses = [
            MockResponse(202, {}, _pow_body(difficulty_char="z")),
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_sync_session(responses, use_cookie_jar=True)
        resp = session.request("GET", _POW_URL)
        assert resp.text == "<html>real content</html>"
        assert resp.inline_solves == 0
        assert mock.cookie_jar.added == []


_GATE_URL = "https://fccid.io/2AC7Z-ESPWROOM32"
_GATE_BODY = (
    Path(__file__).parent / "fixtures" / "fccid_continue_gate.html"
).read_text()
_GATE_COOKIE = "fcc_continue=1; Path=/; Max-Age=1800; SameSite=Lax; Secure"


def _gate(cookie):
    return f'<html><script>document.cookie="{cookie}";location.reload()</script></html>'


class TestSolveCookieGate:
    def test_measured_page(self):
        (cookie,) = solve_cookie_gate(_GATE_BODY, _GATE_URL)
        assert cookie.cookie == _GATE_COOKIE
        assert cookie.name == "fcc_continue"
        assert cookie.max_age == 1800

    def test_max_age_is_capped_at_a_day(self):
        (cookie,) = solve_cookie_gate(_gate("a=1; Max-Age=99999999"), _GATE_URL)
        assert cookie.max_age == 86_400

    def test_no_max_age_is_a_session_cookie(self):
        body = _gate("a=1; Expires=Fri, 01 Jan 2100 00:00:00 GMT")
        (cookie,) = solve_cookie_gate(body, _GATE_URL)
        assert cookie.max_age is None
        assert "Expires" not in cookie.cookie

    def test_zero_max_age_is_refused(self):
        assert solve_cookie_gate(_gate("a=1; Max-Age=0"), _GATE_URL) is None

    def test_domain_on_a_public_suffix_is_dropped(self):
        (cookie,) = solve_cookie_gate(_gate("a=1; Domain=co.uk"), "https://evil.co.uk/")
        assert "Domain" not in cookie.cookie

    def test_parent_domain_is_kept(self):
        (cookie,) = solve_cookie_gate(_gate("a=1; Domain=.fccid.io"), "https://www.fccid.io/")
        assert "Domain=fccid.io" in cookie.cookie

    def test_plain_http_has_no_secure(self):
        (cookie,) = solve_cookie_gate(_gate("a=1; Secure"), "http://fccid.io/")
        assert "Secure" not in cookie.cookie

    def test_invalid_name_or_value_refused(self):
        assert solve_cookie_gate(_gate("a b=1"), _GATE_URL) is None
        assert solve_cookie_gate(_gate("a=1,2"), _GATE_URL) is None

    def test_multiple_literal_writes(self):
        body = (
            '<html><script>document.cookie="a=1; Path=/";'
            'document.cookie="b=2; Path=/";location.reload()</script></html>'
        )
        assert [c.name for c in solve_cookie_gate(body, _GATE_URL)] == ["a", "b"]


class TestCookieGateSolverIntegration:
    @patch("wafer._sync.time.sleep")
    def test_gate_solved_inline_then_filing(self, mock_sleep):
        responses = [
            MockResponse(200, {"server": "cloudflare"}, _GATE_BODY),
            MockResponse(200, {}, "<html><title>FCC ID 2AC7Z</title></html>"),
        ]
        session, mock = make_sync_session(responses, use_cookie_jar=True)
        resp = session.request("GET", _GATE_URL)
        assert resp.text == "<html><title>FCC ID 2AC7Z</title></html>"
        assert resp.inline_solves == 1
        assert mock.request_count == 2
        assert mock.cookie_jar.added == [(_GATE_COOKIE, _GATE_URL)]

    @patch("wafer._sync.time.sleep")
    def test_cookie_persisted_for_its_max_age(self, mock_sleep, tmp_path):
        cache = CookieCache(cache_dir=str(tmp_path))
        responses = [
            MockResponse(200, {}, _GATE_BODY),
            MockResponse(200, {}, "<html>filing</html>"),
        ]
        session, _ = make_sync_session(
            responses, use_cookie_jar=True, cookie_cache=cache
        )
        before = time.time()
        session.request("GET", _GATE_URL)
        (entry,) = cache.load("fccid.io")
        assert entry["raw"] == _GATE_COOKIE
        assert before + 1790 < entry["expires"] < before + 1810

    @patch("wafer._sync.time.sleep")
    def test_gate_that_never_clears_raises(self, mock_sleep):
        session, _ = make_sync_session(
            [MockResponse(200, {}, _GATE_BODY)], use_cookie_jar=True
        )
        with pytest.raises(ChallengeDetected) as excinfo:
            session.request("GET", _GATE_URL)
        assert excinfo.value.challenge_type == "cookie_gate"


class TestCookieGateSolverIntegrationAsync:
    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_gate_solved_inline_then_filing(self, mock_sleep):
        responses = [
            MockResponse(200, {}, _GATE_BODY),
            MockResponse(200, {}, "<html>filing</html>"),
        ]
        session, mock = make_async_session(responses, use_cookie_jar=True)
        resp = await session.request("GET", _GATE_URL)
        assert resp.text == "<html>filing</html>"
        assert resp.inline_solves == 1
        assert mock.cookie_jar.added == [(_GATE_COOKIE, _GATE_URL)]

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_cookie_persisted_for_its_max_age(self, mock_sleep, tmp_path):
        cache = CookieCache(cache_dir=str(tmp_path))
        responses = [
            MockResponse(200, {}, _GATE_BODY),
            MockResponse(200, {}, "<html>filing</html>"),
        ]
        session, _ = make_async_session(
            responses, use_cookie_jar=True, cookie_cache=cache
        )
        await session.request("GET", _GATE_URL)
        (entry,) = cache.load("fccid.io")
        assert entry["raw"] == _GATE_COOKIE


class TestInlineSolveBudget:
    """Inline solves should not consume rotation budget."""

    @patch("wafer._sync.time.sleep")
    def test_inline_solve_does_not_consume_rotation(self, mock_sleep):
        """ACW inline solve should leave rotation budget intact."""
        responses = [
            MockResponse(200, {}, _ACW_BODY),
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_sync_session(
            responses, use_cookie_jar=True, max_rotations=2,
        )
        resp = session.request("GET", "https://example.com/page")
        assert resp.text == "<html>real content</html>"
        # Only 2 requests: ACW challenge + success after inline solve
        assert mock.request_count == 2

    @patch("wafer._sync.time.sleep")
    def test_inline_solve_cap_falls_through_to_rotation(self, mock_sleep):
        """After 3 inline solves, fall through to fingerprint rotation."""
        responses = [
            # 3x ACW challenges that solver "solves" but server keeps
            # re-challenging (e.g. cookie immediately expires)
            MockResponse(200, {}, _ACW_BODY),
            MockResponse(200, {}, _ACW_BODY),
            MockResponse(200, {}, _ACW_BODY),
            # 4th ACW: inline cap (3) exhausted → falls through to
            # rotation path (challenge detected, rotation used)
            MockResponse(200, {}, _ACW_BODY),
            # After rotation, success
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_sync_session(
            responses, use_cookie_jar=True, max_rotations=10,
        )
        resp = session.request("GET", "https://example.com/page")
        assert resp.text == "<html>real content</html>"
        assert mock.request_count == 5

    @patch("wafer._sync.time.sleep")
    def test_inline_solve_cap_with_low_rotations(self, mock_sleep):
        """Inline solves preserve rotation budget for real rotations."""
        from wafer._errors import ChallengeDetected

        responses = [
            # 3x inline solves (don't consume rotation budget)
            MockResponse(200, {}, _ACW_BODY),
            MockResponse(200, {}, _ACW_BODY),
            MockResponse(200, {}, _ACW_BODY),
            # Inline cap hit → falls to rotation (uses 1 rotation)
            MockResponse(200, {}, _ACW_BODY),
            # Still ACW → uses 2nd rotation
            MockResponse(200, {}, _ACW_BODY),
        ] * 5  # plenty of responses
        session, mock = make_sync_session(
            responses, use_cookie_jar=True, max_rotations=2,
        )
        with pytest.raises(ChallengeDetected):
            session.request("GET", "https://example.com/page")
        # Should have used: 3 inline + 2 rotations + 1 final attempt
        # = 6 total requests before exhaustion
        assert mock.request_count == 6


class TestAmazonSolverIntegration:
    @patch("wafer._sync.time.sleep")
    def test_amazon_captcha_solved_inline(self, mock_sleep):
        responses = [
            # First response: Amazon captcha page
            MockResponse(200, {}, _AMAZON_BODY),
            # Second: solver follows "continue shopping" link
            MockResponse(200, {}, ""),
            # Third: retry of original URL succeeds
            MockResponse(200, {}, "<html>product page</html>"),
        ]
        session, mock = make_sync_session(
            responses, use_cookie_jar=True,
        )
        resp = session.request(
            "GET", "https://www.amazon.com/dp/B0D1XD1ZV3"
        )
        assert resp.text == "<html>product page</html>"
        assert mock.request_count == 3
        # Second request was the solver following the continue shopping link
        assert "ref=cs_503_link" in mock.request_log[1][1]

    @patch("wafer._sync.time.sleep")
    def test_amazon_get_form_fields_are_encoded_in_url(self, mock_sleep):
        body = """
        <html><body>
        <p>Amazon verification</p>
        <form method="GET" action="https://www.amazon.com/ref=cs">
          <input type="hidden" name="token" value="xyz">
          <button>Continue shopping</button>
        </form>
        </body></html>
        """
        responses = [
            MockResponse(200, {}, body),
            MockResponse(200, {}, ""),
            MockResponse(200, {}, "<html>product page</html>"),
        ]
        session, mock = make_sync_session(responses)

        resp = session.get(
            "https://www.amazon.com/dp/B0D1XD1ZV3"
        )

        assert resp.status_code == 200
        assert mock.request_log[1][1] == (
            "https://www.amazon.com/ref=cs?token=xyz"
        )
        assert "params" not in mock.request_log[1][2]

    @patch("wafer._sync.time.sleep")
    def test_amazon_non_amazon_domain_not_solved(self, mock_sleep):
        """Amazon captcha with non-Amazon URL should not be solved inline."""
        # Body looks like Amazon but URL is not Amazon
        non_amazon_body = """
        <html><body>
        <a href="https://evil.com/steal">Continue shopping</a>
        <p>amazon amzn</p>
        </body></html>
        """
        responses = [
            MockResponse(200, {}, non_amazon_body),
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_sync_session(responses)
        # This body triggers Amazon detection (has "continue shopping" +
        # amazon markers + small body), but the link points to evil.com
        # so parse_amazon_captcha returns None. Since detect_challenge
        # returned AMAZON, solver fails, falls through to rotation.
        # After rotation, next request succeeds.
        resp = session.request(
            "GET", "https://www.amazon.com/dp/B0D1XD1ZV3"
        )
        assert resp.text == "<html>real content</html>"


class TestTMDSolverIntegration:
    @patch("wafer._sync.time.sleep")
    def test_tmd_session_warming(self, mock_sleep):
        responses = [
            # First: TMD challenge page
            MockResponse(200, {}, _TMD_BODY),
            # Second: solver fetches homepage (sets cookies)
            MockResponse(
                200,
                {"set-cookie": "session=abc123; Path=/"},
                "<html>homepage</html>",
            ),
            # Third: retry of original URL succeeds
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_sync_session(
            responses, use_cookie_jar=True,
        )
        resp = session.request(
            "GET", "https://example.com/deep/page"
        )
        assert resp.text == "<html>real content</html>"
        assert mock.request_count == 3
        # Second request was the homepage fetch
        assert mock.request_log[1][1] == "https://example.com/"


class TestACWSolverIntegrationAsync:
    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_acw_solved_inline_then_success(self, mock_sleep):
        responses = [
            MockResponse(200, {}, _ACW_BODY),
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_async_session(
            responses, use_cookie_jar=True,
        )
        resp = await session.request("GET", "https://example.com/page")
        body = resp.text
        assert body == "<html>real content</html>"
        assert mock.request_count == 2
        assert len(mock.cookie_jar.added) == 1
        assert "acw_sc__v2=" in mock.cookie_jar.added[0][0]


class TestPowSolverIntegrationAsync:
    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_pow_solved_inline_then_success(self, mock_sleep):
        responses = [
            MockResponse(202, {"server": "Varnish"}, _POW_BODY),
            MockResponse(200, {}, "<html><title>thread</title></html>"),
        ]
        session, mock = make_async_session(responses, use_cookie_jar=True)
        resp = await session.request("GET", _POW_URL)
        assert resp.status_code == 200
        assert resp.text == "<html><title>thread</title></html>"
        assert resp.inline_solves == 1
        assert mock.request_count == 2
        assert len(mock.cookie_jar.added) == 1
        cookie_str, _ = mock.cookie_jar.added[0]
        assert cookie_str.startswith(
            f"pow_bypass={_POW_NONCE}|{_POW_ISSUED}|90|{_POW_DIGEST}|{_POW_HMAC};"
        )
        assert "Max-Age=3600" in cookie_str

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_pow_cookie_persisted_with_page_expiry(self, mock_sleep, tmp_path):
        cache = CookieCache(cache_dir=str(tmp_path))
        responses = [
            MockResponse(202, {"server": "Varnish"}, _POW_BODY),
            MockResponse(200, {}, "<html>thread</html>"),
        ]
        session, _ = make_async_session(
            responses, use_cookie_jar=True, cookie_cache=cache
        )
        before = time.time()
        await session.request("GET", _POW_URL)
        entries = cache.load("forums.redflagdeals.com")
        assert [e["name"] for e in entries] == ["pow_bypass"]
        assert before + 3500 < entries[0]["expires"] < before + 3700


class TestTMDSolverIntegrationAsync:
    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_tmd_session_warming(self, mock_sleep):
        responses = [
            MockResponse(200, {}, _TMD_BODY),
            MockResponse(
                200,
                {"set-cookie": "session=abc123; Path=/"},
                "<html>homepage</html>",
            ),
            MockResponse(200, {}, "<html>real content</html>"),
        ]
        session, mock = make_async_session(
            responses, use_cookie_jar=True,
        )
        resp = await session.request(
            "GET", "https://example.com/deep/page"
        )
        body = resp.text
        assert body == "<html>real content</html>"
        assert mock.request_count == 3
        assert mock.request_log[1][1] == "https://example.com/"


# ---------------------------------------------------------------------------
# End-to-end tests with real HTTP servers (no mocks)
# ---------------------------------------------------------------------------
def _start_server(handler_class):
    """Start an HTTP server on a random port, return (server, port)."""
    server = HTTPServer(("127.0.0.1", 0), handler_class)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port


class _ACWHandler(BaseHTTPRequestHandler):
    """Serve ACW challenge if no acw_sc__v2 cookie, else real content."""

    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        if "acw_sc__v2=" in cookie:
            self._respond(200, "<html>Real ACW content</html>")
        else:
            body = (
                "<html><script>"
                "var arg1='0123456789abcdef"
                "0123456789abcdef01234567';"
                "</script>acw_sc__v2</html>"
            )
            self._respond(200, body)

    def _respond(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


class _AmazonHandler(BaseHTTPRequestHandler):
    """Serve captcha on first hit, then real content after solve."""

    _served_captcha = False

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/ref=cs_503_link":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header(
                "Set-Cookie", "session-id=abc; Path=/"
            )
            self.end_headers()
            self.wfile.write(b"ok")
        elif not _AmazonHandler._served_captcha:
            _AmazonHandler._served_captcha = True
            body = (
                '<html><body>'
                '<a href="/ref=cs_503_link">'
                'Continue shopping</a>'
                '<p>amazon.com</p>'
                '</body></html>'
            )
            self._respond(200, body)
        else:
            self._respond(
                200, "<html>Real Amazon product</html>"
            )

    def _respond(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


class _TMDHandler(BaseHTTPRequestHandler):
    """Serve TMD challenge unless session cookie is present."""

    def do_GET(self):
        path = urlparse(self.path).path
        cookie = self.headers.get("Cookie", "")
        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header(
                "Set-Cookie", "tmd_sess=yes; Path=/"
            )
            self.end_headers()
            self.wfile.write(b"<html>homepage</html>")
        elif "tmd_sess=" in cookie:
            self._respond(200, "<html>Real TMD content</html>")
        else:
            body = (
                '<html><meta http-equiv="refresh"'
                ' content="0;url=/_____tmd_____/punish"></html>'
            )
            self._respond(200, body)

    def _respond(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


class TestACWE2E:
    def test_acw_solver_real_http(self):
        """ACW solver against a real HTTP server (no mocks)."""
        from wafer._sync import SyncSession

        server, port = _start_server(_ACWHandler)
        try:
            session = SyncSession(
                max_rotations=5, cache_dir=None
            )
            url = f"http://127.0.0.1:{port}/page"
            resp = session.request("GET", url)
            assert resp.status_code == 200
            assert "Real ACW content" in resp.text
        finally:
            server.shutdown()


class TestAmazonE2E:
    def test_amazon_solver_real_http(self):
        """Amazon captcha solver against a real HTTP server."""
        from wafer._sync import SyncSession

        _AmazonHandler._served_captcha = False
        server, port = _start_server(_AmazonHandler)
        try:
            with patch(
                "wafer._solvers._is_amazon_domain",
                return_value=True,
            ):
                session = SyncSession(
                    max_rotations=5, cache_dir=None
                )
                url = f"http://127.0.0.1:{port}/dp/B0D1XD1ZV3"
                resp = session.request("GET", url)
                assert resp.status_code == 200
                assert "Real Amazon product" in resp.text
        finally:
            server.shutdown()


class TestTMDE2E:
    def test_tmd_solver_real_http(self):
        """TMD session warming against a real HTTP server."""
        from wafer._sync import SyncSession

        server, port = _start_server(_TMDHandler)
        try:
            session = SyncSession(
                max_rotations=5, cache_dir=None
            )
            url = f"http://127.0.0.1:{port}/products/widget"
            resp = session.request("GET", url)
            assert resp.status_code == 200
            assert "Real TMD content" in resp.text
        finally:
            server.shutdown()


# ---------------------------------------------------------------------------
# Radware Bot Manager — clearance replay
# ---------------------------------------------------------------------------

# The captcha interstitial: sensor bootstrap plus the captcha template.
_RADWARE_BLOCK_BODY = (
    "<html><head><title>Radware Captcha Page</title>"
    '<link rel="stylesheet" href="https://captcha.perfdrive.com/'
    'captcha-public/css/shieldsquare_styles.min.css">'
    '<script>window.SSJSInternal = 1; var __uzdbm_1 = "x";'
    'w["SSJSConnectorObj"] = {};</script></head><body></body></html>'
)
# Real content still ships the sensor - that is exactly why detection cannot
# key on it.
_RADWARE_REAL_BODY = (
    '<html><head><script>var __uzdbm_1 = "x";'
    'w["SSJSConnectorObj"] = {};</script></head>'
    "<body>Ontario Public Service Careers</body></html>"
)
# The interstitial hands the clearance over on the origin host.
_RADWARE_CLEARANCE = {
    "set-cookie": [
        "__uzma=abc; Path=/",
        "__uzmb=123; Path=/",
        "__uzmc=456; Path=/",
    ]
}
_RADWARE_URL = "https://www.gojobs.gov.on.ca/Preview.aspx"


class TestRadwareClearanceReplay:
    @patch("wafer._sync.time.sleep")
    def test_block_then_replay_returns_real_content(self, mock_sleep):
        """The block clears on a same-jar replay - no browser, no rotation."""
        session, mock = make_sync_session(
            [
                MockResponse(200, _RADWARE_CLEARANCE, _RADWARE_BLOCK_BODY),
                MockResponse(200, {}, _RADWARE_REAL_BODY),
            ],
            use_cookie_jar=True,
        )
        resp = session.request("GET", _RADWARE_URL)
        assert "Ontario Public Service Careers" in resp.text
        assert mock.request_count == 2

    @pytest.mark.parametrize(
        "hops, sent",
        [
            # An order taken (303), and its receipt refused in place or by a
            # redirect to Radware: the receipt is asked for again, not the order.
            ([(303, "/receipt")], ["POST", "GET", "GET"]),
            (
                [(303, "/receipt"), (302, "https://validate.perfdrive.com/a")],
                ["POST", "GET", "GET", "GET"],
            ),
            # Radware in front of the order, or of where the site sent it on
            # to: it was never taken.
            ([(302, "https://validate.perfdrive.com/a")], ["POST", "GET", "POST"]),
            (
                [(307, "/checkout"), (302, "https://validate.perfdrive.com/a")],
                ["POST", "POST", "GET", "POST"],
            ),
        ],
        ids=[
            "receipt-refused", "receipt-redirected", "order-redirected",
            "checkout-redirected",
        ],
    )
    @pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
    async def test_a_request_the_site_took_is_not_sent_twice(
        self, make_session, hops, sent, monkeypatch
    ):
        monkeypatch.setattr("wafer._retry.calculate_backoff", lambda *a, **k: 0.0)
        session, mock = make_session(
            [
                *(
                    MockResponse(s, {"location": to, **_RADWARE_CLEARANCE})
                    for s, to in hops
                ),
                MockResponse(503, _RADWARE_CLEARANCE, _RADWARE_BLOCK_BODY),
                MockResponse(200, {}, _RADWARE_REAL_BODY),
            ],
            use_cookie_jar=True,
            max_retries=0,
            max_rotations=0,
        )
        upload = object()
        order = "https://www.gojobs.gov.on.ca/order"
        resp = session.request("POST", order, multipart=upload)
        resp = await resp if make_session is make_async_session else resp
        assert "Ontario Public Service Careers" in resp.text
        methods = [str(call[0]).rpartition(".")[2] for call in mock.request_log]
        assert methods == sent
        if sent[-1] == "POST":
            assert mock.last_kwargs["multipart"] is upload

    @pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
    async def test_the_replay_is_the_request_that_met_it(
        self, make_session, monkeypatch
    ):
        # Another origin's page: its request had the caller's Referer cut to
        # the origin and no credentials, and so has the one after the captcha.
        monkeypatch.setattr("wafer._retry.calculate_backoff", lambda *a, **k: 0.0)
        session, mock = make_session(
            [
                MockResponse(303, {"location": "https://www.gojobs.gov.on.ca/done"}),
                MockResponse(
                    302,
                    {"location": "https://validate.perfdrive.com/a"}
                    | _RADWARE_CLEARANCE,
                ),
                MockResponse(503, {}, _RADWARE_BLOCK_BODY),
                MockResponse(200, {}, _RADWARE_REAL_BODY),
            ],
            use_cookie_jar=True,
            max_retries=0,
            max_rotations=0,
        )
        resp = session.request(
            "POST",
            "https://shop.example.com/order",
            body="x",
            headers={
                "Referer": "https://shop.example.com/cart?token=secret",
                "Authorization": "Bearer caller",
            },
        )
        resp = await resp if make_session is make_async_session else resp
        assert "Ontario Public Service Careers" in resp.text
        met, replay = mock.request_log[1], mock.request_log[3]
        assert replay[1] == met[1] == "https://www.gojobs.gov.on.ca/done"
        assert "secret" not in str(replay) and "Bearer" not in str(replay)
        assert replay[2]["headers"] == met[2]["headers"]

    @patch("wafer._sync.time.sleep")
    def test_replay_keeps_the_identity_that_earned_the_cookies(self, mock_sleep):
        """The inline path must not rotate - rotation discards the clearance."""
        session, _ = make_sync_session(
            [
                MockResponse(200, _RADWARE_CLEARANCE, _RADWARE_BLOCK_BODY),
                MockResponse(200, {}, _RADWARE_REAL_BODY),
            ],
            use_cookie_jar=True,
        )
        before = session._fingerprint.current
        session.request("GET", _RADWARE_URL)
        assert session._fingerprint.current == before

    @patch("wafer._sync.time.sleep")
    def test_solved_page_does_not_re_detect(self, mock_sleep):
        """The replay's body carries the sensor and must read as success."""
        session, mock = make_sync_session(
            [
                MockResponse(200, _RADWARE_CLEARANCE, _RADWARE_BLOCK_BODY),
                MockResponse(
                    200,
                    {"set-cookie": "__uzmc=999; Path=/"},
                    _RADWARE_REAL_BODY,
                ),
            ],
            use_cookie_jar=True,
        )
        resp = session.request("GET", _RADWARE_URL)
        assert resp.challenge_type is None
        assert mock.request_count == 2

    @patch("wafer._sync.time.sleep")
    def test_no_clearance_cookies_is_not_claimed_as_solved(self, mock_sleep):
        """An interstitial that hands over nothing must not burn replays.

        With no __uzm* banked there is nothing for a replay to ride on, so the
        request falls through to rotation instead of repeating an identical
        request until the inline budget is gone.
        """
        session, mock = make_sync_session(
            [MockResponse(200, {}, _RADWARE_BLOCK_BODY)],
            use_cookie_jar=True,
            max_rotations=1,
        )
        with pytest.raises(ChallengeDetected) as excinfo:
            session.request("GET", _RADWARE_URL)
        assert excinfo.value.challenge_type == "radware"
        # One block + one rotation attempt: no inline replays in between.
        assert mock.request_count == 2

    @patch("wafer._sync.time.sleep")
    def test_persistent_block_raises_challenge_detected(self, mock_sleep):
        """A site that never clears is an honest error, not a silent 200."""
        session, _ = make_sync_session(
            [MockResponse(200, _RADWARE_CLEARANCE, _RADWARE_BLOCK_BODY)],
            use_cookie_jar=True,
            max_rotations=1,
        )
        with pytest.raises(ChallengeDetected) as excinfo:
            session.request("GET", _RADWARE_URL)
        assert excinfo.value.challenge_type == "radware"

    def test_clearance_is_scoped_to_the_request_host(self):
        """A sibling host's __uzma must never be credited to this one."""
        session, _ = make_sync_session([], use_cookie_jar=True)
        session._client.cookie_jar.add("__uzma=abc; Path=/", "https://other.example/")
        assert session._radware_clearance_cookies(_RADWARE_URL) == []

    def test_clearance_ignores_unrelated_cookies(self):
        session, _ = make_sync_session([], use_cookie_jar=True)
        jar = session._client.cookie_jar
        jar.add("PHPSESSID=abc; Path=/", _RADWARE_URL)
        jar.add("__uzma=xyz; Path=/", _RADWARE_URL)
        found = session._radware_clearance_cookies(_RADWARE_URL)
        assert [entry["name"] for entry in found] == ["__uzma"]


class TestRadwareClearanceReplayAsync:
    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_block_then_replay_returns_real_content(self, mock_sleep):
        session, mock = make_async_session(
            [
                MockResponse(200, _RADWARE_CLEARANCE, _RADWARE_BLOCK_BODY),
                MockResponse(200, {}, _RADWARE_REAL_BODY),
            ],
            use_cookie_jar=True,
        )
        resp = await session.request("GET", _RADWARE_URL)
        assert "Ontario Public Service Careers" in resp.text
        assert mock.request_count == 2


class TestRadwareRedirectRewind:
    """The interstitial lives on Radware's host, not the origin's.

    wafer follows the 302 before it ever sees the captcha, so by detection time
    the retry loop is parked on validate.perfdrive.com. Replaying THAT just
    re-serves the captcha - a silent block until the inline budget runs out.
    """

    _INTERSTITIAL = "https://validate.perfdrive.com/?ssa=abc&ssc=encoded"

    def _responses(self):
        return [
            # The origin's 302 is what issues the clearance.
            MockResponse(302, {**_RADWARE_CLEARANCE,
                               "location": self._INTERSTITIAL}, ""),
            # Radware's host serves the captcha, and sets a __uzm* of its own.
            MockResponse(200, {"set-cookie": "__uzma=perfdrive; Path=/"},
                         _RADWARE_BLOCK_BODY),
            MockResponse(200, {}, _RADWARE_REAL_BODY),
        ]

    @patch("wafer._sync.time.sleep")
    def test_replay_targets_the_original_url(self, mock_sleep):
        session, mock = make_sync_session(self._responses(), use_cookie_jar=True)
        resp = session.request("GET", _RADWARE_URL)
        assert "Ontario Public Service Careers" in resp.text
        assert mock.request_count == 3
        requested = [entry[1] for entry in mock.request_log]
        assert requested[1] == self._INTERSTITIAL
        # The replay must rewind to the caller's URL, not repeat the captcha.
        assert requested[2] == _RADWARE_URL

    @patch("wafer._sync.time.sleep")
    def test_a_rewound_post_names_its_page_again(self, mock_sleep):
        # The replay is a new navigation from the form's page, not a hop of
        # the chain that went through Radware's host: its Origin is the
        # page's, not the "null" Chrome sends once a 307 hop changes origin.
        responses = self._responses()
        responses[0] = MockResponse(
            307, {**_RADWARE_CLEARANCE, "location": self._INTERSTITIAL}, ""
        )
        session, mock = make_sync_session(responses, use_cookie_jar=True)
        session.request(
            "POST",
            _RADWARE_URL,
            form={"q": "1"},
            headers={"Referer": "https://www.gojobs.gov.on.ca/Search.aspx"},
        )
        origins = [kw["headers"].get("Origin") for _, _, kw in mock.request_log]
        assert origins == ["https://www.gojobs.gov.on.ca", "null",
                           "https://www.gojobs.gov.on.ca"]

    @patch("wafer._sync.time.sleep")
    def test_history_is_rewound_for_the_replay(self, mock_sleep):
        """The successful attempt made no hops, so it reports none."""
        session, _ = make_sync_session(self._responses(), use_cookie_jar=True)
        resp = session.request("GET", _RADWARE_URL)
        assert resp.history == []

    @patch("wafer._sync.time.sleep")
    def test_perfdrive_cookies_do_not_count_as_origin_clearance(self, mock_sleep):
        """Only the origin's __uzm* clears the origin.

        Radware's own host sets the same cookie family. If the solve credited
        those, it would claim a clearance the origin never issued.
        """
        session, mock = make_sync_session(
            [
                MockResponse(302, {"location": self._INTERSTITIAL}, ""),
                MockResponse(200, {"set-cookie": "__uzma=perfdrive; Path=/"},
                             _RADWARE_BLOCK_BODY),
            ],
            use_cookie_jar=True,
            max_rotations=1,
        )
        with pytest.raises(ChallengeDetected) as excinfo:
            session.request("GET", _RADWARE_URL)
        assert excinfo.value.challenge_type == "radware"
        # The captcha host's own __uzm* must not be read as the origin's, so
        # the solve declines and the next request is a rotation back to the
        # origin - not another inline replay of the captcha page.
        assert [entry[1] for entry in mock.request_log][:3] == [
            _RADWARE_URL,
            self._INTERSTITIAL,
            _RADWARE_URL,
        ]


class TestRadwareNoRedirectFollowing:
    """A ``follow_redirects=False`` caller never reaches the captcha page.

    It sees only the origin's 302 - which is where the clearance is issued, so
    the replay works from there and Radware's host is never contacted.
    """

    _INTERSTITIAL = "https://validate.perfdrive.com/?ssa=abc&ssc=encoded"

    @patch("wafer._sync.time.sleep")
    def test_302_is_cleared_without_fetching_the_captcha(self, mock_sleep):
        session, mock = make_sync_session(
            [
                MockResponse(302, {**_RADWARE_CLEARANCE,
                                   "location": self._INTERSTITIAL},
                             '<html><title>302 Found</title></html>'),
                MockResponse(200, {}, _RADWARE_REAL_BODY),
            ],
            use_cookie_jar=True,
            follow_redirects=False,
        )
        resp = session.request("GET", _RADWARE_URL)
        assert resp.status_code == 200
        assert "Ontario Public Service Careers" in resp.text
        requested = [entry[1] for entry in mock.request_log]
        # Radware's host is never contacted.
        assert requested == [_RADWARE_URL, _RADWARE_URL]

    @patch("wafer._sync.time.sleep")
    def test_ordinary_redirect_is_returned_untouched(self, mock_sleep):
        """Disabling redirects still means redirects come back as redirects."""
        session, mock = make_sync_session(
            [MockResponse(302, {"location": "https://example.com/new"}, "")],
            use_cookie_jar=True,
            follow_redirects=False,
        )
        resp = session.request("GET", "https://example.com/old")
        assert resp.status_code == 302
        assert resp.challenge_type is None
        assert mock.request_count == 1


class TestRadwareClearancePersistence:
    """A clearance written to cache_dir has to be readable back.

    CookieCache.load() discards entries whose ``expires`` is 0, treating them
    as session cookies. Recording the durable __uzm* family without its real
    lifetime would write files that could never be used.
    """

    _DURABLE = "__uzma=abc; Path=/; Max-Age=15724800"

    def test_durable_cookie_round_trips_through_the_cache(self, tmp_path):
        from wafer._cookies import CookieCache

        session, _ = make_sync_session([], use_cookie_jar=True)
        session._client.cookie_jar.add(self._DURABLE, _RADWARE_URL)
        entries = session._radware_clearance_cookies(_RADWARE_URL)
        assert [e["name"] for e in entries] == ["__uzma"]
        assert entries[0]["expires"] > time.time()

        cache = CookieCache(cache_dir=str(tmp_path))
        cache.save("gojobs.gov.on.ca", entries)
        reloaded = cache.load("gojobs.gov.on.ca")
        assert [e["name"] for e in reloaded] == ["__uzma"]
        assert "__uzma=abc" in reloaded[0]["raw"]

    def test_session_cookie_is_not_given_a_fake_lifetime(self):
        """No Max-Age/Expires means expires stays 0 and the cache skips it."""
        session, _ = make_sync_session([], use_cookie_jar=True)
        session._client.cookie_jar.add("__uzmc=xyz; Path=/", _RADWARE_URL)
        entries = session._radware_clearance_cookies(_RADWARE_URL)
        assert [e["name"] for e in entries] == ["__uzmc"]
        assert entries[0]["expires"] == 0

    def test_secure_flag_is_preserved(self):
        """A Secure clearance must not be resurrected for plain http."""
        session, _ = make_sync_session([], use_cookie_jar=True)
        session._client.cookie_jar.add(
            "__uzma=abc; Path=/; Secure; Max-Age=600", _RADWARE_URL
        )
        raw = session._radware_clearance_cookies(_RADWARE_URL)[0]["raw"]
        assert "Secure" in raw


class TestRadwareRedirectRewindAsync:
    """Async mirror of the rewind: the replay must leave Radware's host."""

    _INTERSTITIAL = "https://validate.perfdrive.com/?ssa=abc&ssc=encoded"

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_replay_targets_the_original_url(self, mock_sleep):
        session, mock = make_async_session(
            [
                MockResponse(302, {**_RADWARE_CLEARANCE,
                                   "location": self._INTERSTITIAL}, ""),
                MockResponse(200, {"set-cookie": "__uzma=perfdrive; Path=/"},
                             _RADWARE_BLOCK_BODY),
                MockResponse(200, {}, _RADWARE_REAL_BODY),
            ],
            use_cookie_jar=True,
        )
        resp = await session.request("GET", _RADWARE_URL)
        assert "Ontario Public Service Careers" in resp.text
        requested = [entry[1] for entry in mock.request_log]
        assert requested[1] == self._INTERSTITIAL
        assert requested[2] == _RADWARE_URL
        assert resp.history == []


class TestRadwareClearanceIsNotReplayedTwice:
    """Existing cookies are not proof of a fresh solve.

    A deployment whose clearance does not work re-serves the block with the
    same __uzm* values. Replaying those cannot produce a different answer, so
    the inline budget must not be spent rediscovering that.
    """

    def _block(self, cookie):
        return MockResponse(200, {"set-cookie": [cookie]}, _RADWARE_BLOCK_BODY)

    @patch("wafer._sync.time.sleep")
    def test_identical_reissue_stops_after_one_replay(self, mock_sleep):
        session, mock = make_sync_session(
            [self._block("__uzma=same; Path=/")],
            use_cookie_jar=True,
            max_rotations=1,
        )
        with pytest.raises(ChallengeDetected) as excinfo:
            session.request("GET", _RADWARE_URL)
        assert excinfo.value.challenge_type == "radware"
        # block + one replay + one rotation attempt. Without the fingerprint
        # check this spends the full inline budget instead (5 requests).
        assert mock.request_count == 3

    @patch("wafer._sync.time.sleep")
    def test_a_rotated_clearance_still_earns_another_replay(self, mock_sleep):
        """gojobs needed two rounds live, each with fresh cookies.

        The guard must reject only an UNCHANGED clearance, never a new one.
        """
        session, mock = make_sync_session(
            [
                self._block("__uzma=v1; Path=/"),
                self._block("__uzma=v2; Path=/"),
                MockResponse(200, {}, _RADWARE_REAL_BODY),
            ],
            use_cookie_jar=True,
            max_rotations=1,
        )
        resp = session.request("GET", _RADWARE_URL)
        assert "Ontario Public Service Careers" in resp.text
        assert mock.request_count == 3

    def test_fingerprint_tracks_values_not_just_names(self):
        session, _ = make_sync_session([], use_cookie_jar=True)
        jar = session._client.cookie_jar
        jar.add("__uzma=v1; Path=/", _RADWARE_URL)
        first = session._radware_clearance_fingerprint(_RADWARE_URL)
        jar.add("__uzma=v2; Path=/", _RADWARE_URL)
        assert session._radware_clearance_fingerprint(_RADWARE_URL) != first

    def test_fingerprint_is_order_independent(self):
        """Jar order is not guaranteed; the fingerprint must not depend on it."""
        session, _ = make_sync_session([], use_cookie_jar=True)
        jar = session._client.cookie_jar
        jar.add("__uzmb=2; Path=/", _RADWARE_URL)
        jar.add("__uzma=1; Path=/", _RADWARE_URL)
        first = session._radware_clearance_fingerprint(_RADWARE_URL)

        other, _ = make_sync_session([], use_cookie_jar=True)
        other._client.cookie_jar.add("__uzma=1; Path=/", _RADWARE_URL)
        other._client.cookie_jar.add("__uzmb=2; Path=/", _RADWARE_URL)
        assert other._radware_clearance_fingerprint(_RADWARE_URL) == first


class TestRadwareRewindRestoresTheRequest:
    """The interstitial's 3xx rewrites the request; the replay must not inherit it.

    A 301/302/303 downgrades POST to GET, drops the body, and strips sensitive
    headers. That is right for a real redirect, but the Radware hop is not one -
    replaying the rewritten form would silently turn a caller's POST into a
    bodyless GET and still return 200, which reads as success.
    """

    _INTERSTITIAL = "https://validate.perfdrive.com/?ssa=abc"

    def _responses(self):
        return [
            MockResponse(302, {**_RADWARE_CLEARANCE,
                               "location": self._INTERSTITIAL}, ""),
            MockResponse(200, {"set-cookie": "__uzma=perfdrive; Path=/"},
                         _RADWARE_BLOCK_BODY),
            MockResponse(200, {}, _RADWARE_REAL_BODY),
        ]

    @patch("wafer._sync.time.sleep")
    def test_post_body_and_method_survive_the_replay(self, mock_sleep):
        session, mock = make_sync_session(self._responses(), use_cookie_jar=True)
        session.request("POST", _RADWARE_URL, json={"q": "engineer"})
        methods = [str(entry[0]) for entry in mock.request_log]
        assert methods[0] == "Method.POST"
        assert methods[1] == "Method.GET"      # the hop, per RFC
        assert methods[2] == "Method.POST"     # the replay, as the caller sent it
        assert mock.request_log[2][2].get("json") == {"q": "engineer"}

    @patch("wafer._sync.time.sleep")
    def test_sensitive_headers_return_for_the_replay_only(self, mock_sleep):
        """Credentials must come back for the origin, never go to the WAF."""
        session, mock = make_sync_session(self._responses(), use_cookie_jar=True)
        session.request(
            "POST", _RADWARE_URL, json={"q": "x"},
            headers={"Authorization": "Bearer token"},
        )
        sent = [(entry[2].get("headers") or {}) for entry in mock.request_log]
        assert sent[0].get("Authorization") == "Bearer token"
        assert sent[1].get("Authorization") is None   # perfdrive never sees it
        assert sent[2].get("Authorization") == "Bearer token"

    @patch("wafer._async.asyncio.sleep")
    @pytest.mark.asyncio
    async def test_async_post_survives_the_replay(self, mock_sleep):
        session, mock = make_async_session(self._responses(), use_cookie_jar=True)
        await session.request("POST", _RADWARE_URL, json={"q": "engineer"})
        methods = [str(entry[0]) for entry in mock.request_log]
        assert methods == ["Method.POST", "Method.GET", "Method.POST"]
        assert mock.request_log[2][2].get("json") == {"q": "engineer"}


class TestRadwareFailurePathReturnsToOrigin:
    """A declined solve must not leave the loop parked on the WAF's host.

    Rotation, session-health accounting and the raised error all have to name
    the caller's request - retrying validate.perfdrive.com only re-serves the
    captcha, and an error naming it is misleading.
    """

    _INTERSTITIAL = "https://validate.perfdrive.com/?ssa=abc"

    @patch("wafer._sync.time.sleep")
    def test_rotation_retries_the_origin_not_the_captcha_host(self, mock_sleep):
        session, mock = make_sync_session(
            [
                # No clearance issued, so the solve declines.
                MockResponse(302, {"location": self._INTERSTITIAL}, ""),
                MockResponse(200, {}, _RADWARE_BLOCK_BODY),
            ],
            use_cookie_jar=True,
            max_rotations=1,
        )
        with pytest.raises(ChallengeDetected) as excinfo:
            session.request("GET", _RADWARE_URL)
        assert excinfo.value.url == _RADWARE_URL
        assert [entry[1] for entry in mock.request_log] == [
            _RADWARE_URL,
            self._INTERSTITIAL,
            _RADWARE_URL,
        ]


class TestRadwareClearanceScoping:
    """Only cookies the replay would actually send count as clearance."""

    def test_other_path_is_not_credited(self):
        session, _ = make_sync_session([], use_cookie_jar=True)
        session._client.cookie_jar.add(
            "__uzma=abc; Path=/other", "https://www.gojobs.gov.on.ca/other"
        )
        assert session._radware_clearance_cookies(_RADWARE_URL) == []

    def test_matching_path_is_credited(self):
        session, _ = make_sync_session([], use_cookie_jar=True)
        session._client.cookie_jar.add("__uzma=abc; Path=/", _RADWARE_URL)
        found = session._radware_clearance_cookies(_RADWARE_URL)
        assert [e["name"] for e in found] == ["__uzma"]

    def test_secure_cookie_is_not_credited_on_plain_http(self):
        session, _ = make_sync_session([], use_cookie_jar=True)
        session._client.cookie_jar.add(
            "__uzma=abc; Path=/; Secure", "https://www.gojobs.gov.on.ca/x"
        )
        assert session._radware_clearance_cookies(
            "http://www.gojobs.gov.on.ca/x"
        ) == []


# ---------------------------------------------------------------------------
# Akamai bm-verify interstitial (www.amazon.co.uk, 2026-11-03)
# ---------------------------------------------------------------------------

_AKAMAI_FIXTURE = (
    Path(__file__).parent / "fixtures" / "amazon_akamai_interstitial_2026-11-03.html"
)
_AKAMAI_URL = "https://www.amazon.co.uk/s?k=usb+c+cable"
_AKAMAI_HEADERS = {
    "server": "AkamaiGHost",
    "content-type": "text/html",
    "set-cookie": "ak_bmsc=abc; Domain=.amazon.co.uk; Path=/; Max-Age=7200; HttpOnly",
}


class TestAkamaiInterstitial:
    def _body(self):
        return _AKAMAI_FIXTURE.read_text()

    def test_detected_as_akamai(self):
        # It is a 200 and was returned as the search page.
        from wafer._challenge import ChallengeType, detect_challenge

        assert detect_challenge(
            200, _AKAMAI_HEADERS, self._body(), url=_AKAMAI_URL
        ) == ChallengeType.AKAMAI
        assert is_akamai_interstitial(self._body())

    def test_a_page_quoting_it_is_not_one(self):
        # A large page that merely mentions the endpoint (docs, a forum post).
        quoted = "<html>" + "x" * 30_000 + self._body() + "</html>"
        assert not is_akamai_interstitial(quoted)
        assert not is_akamai_interstitial(
            "<p>POST /_sec/verify?provider=interstitial with bm-verify</p>"
        )

    def test_the_post_is_the_scripts(self):
        body = self._body()
        target = parse_akamai_interstitial(body, _AKAMAI_URL)
        assert target["url"] == (
            "https://www.amazon.co.uk/_sec/verify?provider=interstitial"
        )
        # var j = i + Number("1251" + "02029"): the digit strings concatenate.
        assert target["json"]["pow"] == 1793762341 + 125102029
        assert target["json"]["bm-verify"].startswith("AAQAAAAO")

    def test_where_the_page_goes_next(self):
        url = "https://www.amazon.co.uk/s?k=x&bm-verify=AAQ"
        assert akamai_interstitial_next('{"reload": true}', url) == (
            "https://www.amazon.co.uk/s?k=x"
        )
        assert akamai_interstitial_next(
            '{"location": "/s?k=y"}', url
        ) == "https://www.amazon.co.uk/s?k=y"
        # Never off the page's origin.
        assert akamai_interstitial_next(
            '{"location": "https://evil.example/"}', url
        ) == "https://www.amazon.co.uk/s?k=x"
        assert akamai_interstitial_next("not json", url) == (
            "https://www.amazon.co.uk/s?k=x"
        )
        # The same origin however it is spelled.
        assert akamai_interstitial_next(
            '{"location": "https://WWW.amazon.co.uk:443/s?k=y"}', url
        ) == "https://WWW.amazon.co.uk:443/s?k=y"
        # First in the query, with more after it: the rest stays the query.
        assert akamai_interstitial_next(
            '{"reload": true}', "https://www.amazon.co.uk/s?bm-verify=AAQ&k=usb+c"
        ) == "https://www.amazon.co.uk/s?k=usb+c"
        assert akamai_interstitial_next(
            '{"reload": true}', "https://www.amazon.co.uk/s?bm-verify=AAQ"
        ) == "https://www.amazon.co.uk/s"

    @patch("wafer._sync.time.sleep")
    def test_a_pinned_session_answers_on_its_pin(self, mock_sleep):
        # wreq matches resolve= pins against the host verbatim: the answer
        # to a page asked for as WWW.Amazon.co.uk must name the pinned host.
        responses = [
            MockResponse(200, dict(_AKAMAI_HEADERS), self._body()),
            MockResponse(200, {"content-type": "application/json"}, '{"reload": true}'),
            MockResponse(200, {"content-type": "text/html"}, "<html>results</html>"),
        ]
        session, mock = make_sync_session(
            responses, use_cookie_jar=True,
            resolve={"www.amazon.co.uk": ["127.0.0.1"]},
        )
        session.request("GET", "https://WWW.Amazon.co.uk/s?k=usb+c+cable")
        assert [urlsplit(url).netloc for _, url, _ in mock.request_log] == [
            "www.amazon.co.uk"
        ] * 3

    @patch("wafer._sync.time.sleep")
    def test_answered_inline_then_the_page(self, mock_sleep):
        responses = [
            MockResponse(200, dict(_AKAMAI_HEADERS), self._body()),
            MockResponse(200, {"content-type": "application/json"}, '{"reload": true}'),
            MockResponse(200, {"content-type": "text/html"}, "<html>results</html>"),
        ]
        session, mock = make_sync_session(responses, use_cookie_jar=True)
        resp = session.request("GET", _AKAMAI_URL)
        assert resp.text == "<html>results</html>"
        method, url, kwargs = mock.request_log[1]
        assert (method, url) == (
            "POST", "https://www.amazon.co.uk/_sec/verify?provider=interstitial"
        )
        # The body JSON.stringify writes: no spaces.
        assert kwargs["body"].startswith('{"bm-verify":"AAQAAAAO')
        assert json.loads(kwargs["body"])["pow"] == 1793762341 + 125102029
        headers = kwargs["headers"]
        assert headers["Sec-Fetch-Mode"] == "cors"
        assert headers["Sec-Fetch-Dest"] == "empty"
        assert headers["Sec-Fetch-Site"] == "same-origin"
        assert headers["Origin"] == "https://www.amazon.co.uk"
        assert headers["Content-Type"] == "application/json"
        assert headers["Accept"] == "*/*"
        # The page's XHR carries no navigation-only headers, and those ride a
        # navigation client unless its defaults are off.
        lower = {k.lower() for k in headers}
        assert "upgrade-insecure-requests" not in lower
        assert "sec-fetch-user" not in lower
        assert kwargs["default_headers"] is False
        # Chrome's captured fetch()/XHR order, not the navigation one (after
        # Host and Connection, which only HTTP/1.1 carries).
        assert [n.lower() for n in kwargs["orig_headers"]][:6] == [
            "host", "connection",
            "content-length", "sec-ch-ua-platform", "user-agent", "sec-ch-ua",
        ]
        assert "image/jxl" not in headers["Accept"]
        assert mock.request_log[2][1] == _AKAMAI_URL

    @patch("wafer._sync.time.sleep")
    def test_a_firefox_session_answers_with_firefoxs_xhr(self, mock_sleep):
        # Firefox 157 running the interstitial's own synchronous XHR, measured
        # 2026-12-10 (HTTP/2): this order, Accept */*, no Priority, TE. wafer
        # sent a navigation (Upgrade-Insecure-Requests, Priority: u=0, i) with
        # Referer, Origin and Content-Type after TE.
        from wreq import Emulation

        from tests.conftest import MockClient, MockJar
        from wafer import SyncSession

        session = SyncSession(emulation=Emulation.Firefox152, max_retries=0)
        mock = MockClient(
            [
                MockResponse(200, dict(_AKAMAI_HEADERS), self._body()),
                MockResponse(
                    200, {"content-type": "application/json"}, '{"reload": true}'
                ),
                MockResponse(
                    200, {"content-type": "text/html"}, "<html>results</html>"
                ),
            ],
            cookie_jar=MockJar(),
        )
        session._client = mock
        session._rebuild_client = lambda **_: None
        assert session.request("GET", _AKAMAI_URL).text == "<html>results</html>"
        method, url, kwargs = mock.request_log[1]
        assert method == "POST" and "/_sec/verify" in url
        headers = {k.lower(): v for k, v in kwargs["headers"].items()}
        assert kwargs["default_headers"] is False
        assert headers["accept"] == "*/*"
        assert headers["origin"] == "https://www.amazon.co.uk"
        assert headers["te"] == "trailers"
        assert "priority" not in headers
        assert "upgrade-insecure-requests" not in headers
        sent = [n.lower() for n in kwargs["orig_headers"] if n.lower() in headers]
        # Connection, which only HTTP/1.1 carries, in Firefox's slot.
        assert headers["connection"] == "keep-alive"
        assert sent == [
            "user-agent", "accept", "accept-language", "accept-encoding",
            "content-type", "origin", "connection", "referer", "sec-fetch-dest",
            "sec-fetch-mode", "sec-fetch-site", "te",
        ]

    @patch("wafer._sync.time.sleep")
    def test_a_safari_session_answers_with_webkits_synchronous_xhr(self, mock_sleep):
        # WebKit 26.6.2 (macOS 26.6.2, in a WKWebView) running a synchronous
        # XHR POST, 2026-12-11, over HTTP/2 and HTTP/1.1, https and plain
        # http: no Fetch Metadata even in a secure context, "Priority: u=5, i",
        # this order. wafer sent the navigation's "Priority: u=0, i" with
        # Sec-Fetch-Dest/Site/Mode.
        from tests.conftest import MockClient, MockJar
        from wafer import Profile, SyncSession

        session = SyncSession(profile=Profile.SAFARI, max_retries=0)
        mock = MockClient(
            [
                MockResponse(200, dict(_AKAMAI_HEADERS), self._body()),
                MockResponse(
                    200, {"content-type": "application/json"}, '{"reload": true}'
                ),
                MockResponse(
                    200, {"content-type": "text/html"}, "<html>results</html>"
                ),
            ],
            cookie_jar=MockJar(),
        )
        session._client = mock
        session._rebuild_client = lambda **_: None
        assert session.request("GET", _AKAMAI_URL).text == "<html>results</html>"
        method, url, kwargs = mock.request_log[1]
        assert method == "POST" and "/_sec/verify" in url
        headers = {k.lower(): v for k, v in kwargs["headers"].items()}
        assert kwargs["default_headers"] is False
        assert headers["accept"] == "*/*"
        assert headers["priority"] == "u=5, i"
        assert headers["origin"] == "https://www.amazon.co.uk"
        assert headers["accept-encoding"] == "gzip, deflate, br, zstd"
        assert not [name for name in headers if name.startswith("sec-fetch-")]
        assert "upgrade-insecure-requests" not in headers
        # HTTP/1.1 carries Connection last, after Cookie; HTTP/2 drops it.
        assert headers["connection"] == "keep-alive"
        assert [n.lower() for n in kwargs["orig_headers"]] == [
            "host", "user-agent", "content-type", "referer", "origin",
            "content-length", "accept", "accept-language", "priority",
            "accept-encoding", "cookie", "connection",
        ]

    @pytest.mark.parametrize("emulation", [None, "Firefox152"])
    @patch("wafer._sync.time.sleep")
    def test_the_xhr_names_its_page_as_a_browser_writes_it(
        self, mock_sleep, emulation
    ):
        # Origin and Referer were the caller's URL as given: its credentials,
        # host case, default port and fragment, which no browser sends.
        from wreq import Emulation

        from tests.conftest import MockClient, MockJar
        from wafer import SyncSession

        kwargs = {"emulation": getattr(Emulation, emulation)} if emulation else {}
        session = SyncSession(max_retries=0, **kwargs)
        mock = MockClient(
            [
                MockResponse(200, dict(_AKAMAI_HEADERS), self._body()),
                MockResponse(
                    200, {"content-type": "application/json"}, '{"reload": true}'
                ),
                MockResponse(
                    200, {"content-type": "text/html"}, "<html>results</html>"
                ),
            ],
            cookie_jar=MockJar(),
        )
        session._client = mock
        session._rebuild_client = lambda **_: None
        session.request("GET", "https://user:pw@WWW.Amazon.co.uk:443/s?k=usb#top")
        method, url, kwargs = mock.request_log[1]
        assert method == "POST" and "/_sec/verify" in url
        headers = {k.lower(): v for k, v in kwargs["headers"].items()}
        assert headers["origin"] == "https://www.amazon.co.uk"
        assert headers["referer"] == "https://www.amazon.co.uk/s?k=usb"

    @patch("wafer._sync.time.sleep")
    def test_a_session_with_its_own_headers_still_sends_a_whole_set(
        self, mock_sleep
    ):
        # headers= replaces wafer's envelope and wreq's own set supplies the
        # rest, but the verify XHR goes with that set off: it went without
        # Accept-Language and with wreq's bare "zstd,gzip,deflate,br".
        responses = [
            MockResponse(200, dict(_AKAMAI_HEADERS), self._body()),
            MockResponse(200, {"content-type": "application/json"}, '{"reload": true}'),
            MockResponse(200, {"content-type": "text/html"}, "<html>results</html>"),
        ]
        session, mock = make_sync_session(responses, use_cookie_jar=True)
        session.headers = {"X-Trace": "1"}
        session._user_headers = True
        session._client_headers = session._compute_client_headers()
        session.request("GET", _AKAMAI_URL)
        headers = mock.request_log[1][2]["headers"]
        assert headers["X-Trace"] == "1"
        assert headers["Accept-Language"] == "en-US,en;q=0.9"
        assert headers["Accept-Encoding"] == "gzip, deflate, br, zstd"

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_answered_inline_async(self, mock_sleep):
        responses = [
            MockResponse(200, dict(_AKAMAI_HEADERS), self._body()),
            MockResponse(200, {"content-type": "application/json"}, '{"reload": true}'),
            MockResponse(200, {"content-type": "text/html"}, "<html>results</html>"),
        ]
        session, mock = make_async_session(responses, use_cookie_jar=True)
        resp = await session.request("GET", _AKAMAI_URL)
        assert resp.text == "<html>results</html>"
        assert mock.request_log[1][0] == "POST"

    def test_an_iframe_embed_session_still_sends_the_xhr_shape(self):
        # Its client headers are an iframe navigation's (Upgrade-Insecure-
        # Requests, iframe order); the page's XHR carries neither.
        session, _ = make_sync_session(
            [], embed="iframe", embed_origin="https://www.example.com"
        )
        headers, kw = session._page_xhr_headers(
            "https://www.amazon.co.uk/_sec/verify?provider=interstitial",
            _AKAMAI_URL,
            {"Content-Type": "application/json"},
        )
        lower = {k.lower(): v for k, v in headers.items()}
        assert "upgrade-insecure-requests" not in lower
        assert lower["sec-fetch-mode"] == "cors"
        assert lower["sec-fetch-dest"] == "empty"
        assert kw["default_headers"] is False
        assert [n.lower() for n in kw["orig_headers"]][:4] == [
            "host", "connection", "content-length", "sec-ch-ua-platform",
        ]
