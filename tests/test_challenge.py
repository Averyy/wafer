"""Tests for challenge detection."""

import html
import json
import pathlib
import time

import pytest

from tests.conftest import hard_bound
from wafer._challenge import (
    INLINE_CHALLENGES,
    JS_ONLY_CHALLENGES,
    TERMINAL_CHALLENGES,
    ChallengeType,
    detect_challenge,
    loads_cf_challenge_platform,
)
from wafer._solvers import is_reddit_verification

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _h(**kw) -> dict[str, str]:
    """Build a headers dict with lowercase keys."""
    return {k.lower().replace("_", "-"): v for k, v in kw.items()}


_ROOT = pathlib.Path(__file__).parent.parent


def _wafer_docs() -> list[pathlib.Path]:
    """wafer's own documents: every one quotes some vendor's markers."""
    docs = [_ROOT / "README.md", _ROOT / "CHANGELOG.md", _ROOT / "llms.txt"]
    return docs + sorted((_ROOT / "docs").glob("*.md"))


def _doc_as_served(doc: pathlib.Path) -> dict[str, str]:
    """*doc* as sites serve a document: a code host's page, a Next.js page and
    a client-rendered shell."""
    text = doc.read_text()
    escaped = json.dumps(text).replace("<", "\\u003c")
    data = json.dumps({"rawLines": text.splitlines()}).replace("<", "\\u003c")
    return {
        # A code host: escaped text and a JSON data block.
        "code host": (
            f"<!DOCTYPE html><html><head><title>{doc.name}</title></head>"
            f"<body><article><pre>{html.escape(text)}</pre></article>"
            '<script type="application/json" '
            f'data-target="react-app.embeddedData">{data}</script></body></html>'
        ),
        # A Next.js App Router page: the text rides in a running script.
        "hydration": (
            f"<html><body><article><p>{html.escape(text[:2000])}</p></article>"
            f"<script>self.__next_f.push([1,{escaped}])</script></body></html>"
        ),
        # A client-rendered shell: nothing visible, the text in state.
        "app state": (
            '<html><body><div id="app"></div><script>'
            f"window.__INITIAL_STATE__ = {{\"doc\": {escaped}}};"
            "</script></body></html>"
        ),
    }


# ---------------------------------------------------------------------------
# Cloudflare
# ---------------------------------------------------------------------------


class TestCloudflare:
    def test_cf_mitigated_header(self):
        headers = _h(cf_mitigated="challenge")
        assert detect_challenge(403, headers, "") == ChallengeType.CLOUDFLARE

    def test_cf_mitigated_header_any_status(self):
        headers = _h(cf_mitigated="challenge")
        assert detect_challenge(200, headers, "") == ChallengeType.CLOUDFLARE

    def test_cf_chl_opt_body_marker(self):
        body = '<html><script>window._cf_chl_opt={}</script></html>'
        assert detect_challenge(403, {}, body) == ChallengeType.CLOUDFLARE

    def test_cf_chl_ctx_body_marker(self):
        body = '<html><script>var _cf_chl_ctx = {}</script></html>'
        assert detect_challenge(403, {}, body) == ChallengeType.CLOUDFLARE

    @pytest.mark.parametrize(
        "form",
        [
            '<form id="challenge-form" action="/cdn-cgi/challenge-platform">',
            "<form action='/?__cf_chl_f_tk=x' method=POST id='challenge-form'>",
            "<form action=/cdn-cgi/l/chk_jschl id=challenge-form>",
            '<form/id="challenge-form">',
            '<FORM ID="CHALLENGE-FORM">',
            # A quoted value holds ">" without ending its tag.
            '<form action="/x?a>b" id="challenge-form">',
            # A bogus comment ends at its first ">", an <iframe>'s text at its
            # end tag.
            '<!x><form id="challenge-form">',
            '<iframe src="/x"></iframe><form id="challenge-form">',
        ],
    )
    def test_challenge_form_body_marker(self, form):
        body = f"<html>{form}</form></html>"
        assert detect_challenge(403, {}, body) == ChallengeType.CLOUDFLARE

    @pytest.mark.parametrize(
        "markup",
        [
            "<p>The page sets <code>window._cf_chl_opt</code> first.</p>",
            '<a href="/docs#_cf_chl_ctx">the context object</a>',
            '<!-- <form id="challenge-form" action="/cdn-cgi/l/chk_jschl"> -->',
            '<form class="challenge-form" action="/answer">',
            '<div data-id="challenge-form"></div>',
            '<div id="challenge-form-wrapper"></div>',
            """<div title='its id="challenge-form" form'></div>""",
            # A tag quoted inside another's value, "<" and all, is that value,
            # also after spaces around "=" or a malformed attribute.
            '<meta name="description" content="Fix <form id=challenge-form> loops">',
            """<div title = 'see <form id="challenge-form"> here'></div>""",
            """<img ="x" alt="y""z" title='<form id=challenge-form>'>""",
            # A value whose closing quote never comes runs to the end.
            '<div title="see <form id=challenge-form> here',
            # An element's id is its first, a valueless one included.
            '<div id id="challenge-form"></div>',
            # An end tag's attributes belong to no element, and a "<" not
            # followed by a letter is text.
            '<div></div id="challenge-form">',
            '<p>1 < 2 id="challenge-form"</p>',
            # Text to the browser: raw-text elements, everything after
            # <plaintext>, and bogus comments ("<!", "<?" or "</" not followed
            # by a letter, to the next ">"). A CDATA section is read as one;
            # in SVG it runs to "]]>", the same here as no ">" comes first.
            '<noembed><form id="challenge-form"></noembed>',
            '<noframes><form id="challenge-form"></noframes>',
            '<iframe><form id="challenge-form"></iframe>',
            '<plaintext></plaintext><form id="challenge-form">',
            '<!x <form id="challenge-form"> >',
            '<?x <form id="challenge-form"> ?>',
            '</ <form id="challenge-form"> >',
            # An end tag is a tag, read to its real end.
            """</p title='a>b <form id="challenge-form">'>""",
            '<svg><![CDATA[<form id="challenge-form">]]></svg>',
        ],
    )
    def test_markers_count_only_as_the_page_own(self, markup):
        # Any occurrence counted, so with 5xx bodies classified a 503 error
        # page quoting the challenge would go to the browser, not be retried.
        body = f"<html><body><h1>Back soon</h1>{markup}</body></html>"
        assert detect_challenge(503, {}, body) is None

    def test_a_tag_of_slashes_and_attributes_is_read_in_one_pass(self):
        # An unquoted value holding "/" could end at any "/", leaving the rest
        # as attributes of their own: each such attribute doubled the time a
        # tag with no id took (26 of them, 17 s). 5,000 are read at once; the
        # bound only turns a regression into a failure instead of a hang.
        tag = "<a" + " x=/a/b/c/d/e/f/g/h" * 5_000 + ">"
        with hard_bound(30.0):
            assert detect_challenge(503, {}, f"<html>{tag}</html>") is None

    def test_cf_body_markers_on_503(self):
        """CF body markers should also trigger on 503."""
        body = '<html><script>window._cf_chl_opt={}</script></html>'
        assert detect_challenge(503, {}, body) == ChallengeType.CLOUDFLARE

    def test_cf_body_markers_only_on_403_503(self):
        """CF body markers should not trigger on 200."""
        body = '<html><script>window._cf_chl_opt={}</script></html>'
        assert detect_challenge(200, {}, body) is None

    def test_cf_mitigated_not_challenge(self):
        """cf-mitigated with value other than 'challenge' should not match."""
        headers = _h(cf_mitigated="captcha")
        assert detect_challenge(403, headers, "") != ChallengeType.CLOUDFLARE


# ---------------------------------------------------------------------------
# Cloudflare WAF block (Error 1020) — terminal, not a challenge
# ---------------------------------------------------------------------------


_CF_BLOCK_FIXTURE = (
    pathlib.Path(__file__).parent / "fixtures" / "cloudflare_waf_block_1020.html"
)
_CF_JSD_BLOCK_FIXTURE = (
    pathlib.Path(__file__).parent
    / "fixtures"
    / "cloudflare_waf_block_jsd_2026-11-24.html"
)


class TestCloudflareBlock:
    def test_real_1020_block_page(self):
        """The live airmatrix.ca block page, captured verbatim."""
        body = _CF_BLOCK_FIXTURE.read_text()
        headers = _h(server="cloudflare")
        assert detect_challenge(403, headers, body) == ChallengeType.CLOUDFLARE_BLOCK

    def test_error_stylesheet_without_challenge_script(self):
        body = (
            '<html><head><link rel="stylesheet"'
            ' href="/cdn-cgi/styles/cf.errors.css" /></head>'
            "<body><h1>Sorry, you have been blocked</h1>"
            "<script>console.log(1)</script></body></html>"
        )
        assert detect_challenge(403, {}, body) == ChallengeType.CLOUDFLARE_BLOCK

    def test_challenge_script_is_never_terminal(self):
        """A page that loads the challenge platform still has something to run."""
        body = (
            '<html><head><link href="/cdn-cgi/styles/cf.errors.css" /></head>'
            '<body><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/'
            'chl_page/v1"></script></body></html>'
        )
        assert detect_challenge(403, {}, body) != ChallengeType.CLOUDFLARE_BLOCK

    def test_cf_chl_marker_wins_over_error_stylesheet(self):
        body = (
            '<html><head><link href="/cdn-cgi/styles/cf.errors.css" /></head>'
            "<body><script>window._cf_chl_opt={}</script></body></html>"
        )
        assert detect_challenge(403, {}, body) == ChallengeType.CLOUDFLARE

    def test_429_error_page_is_not_a_terminal_block(self):
        """CF 1015 is rate limiting: retryable on a clock, so not terminal."""
        body = (
            '<html><head><link href="/cdn-cgi/styles/cf.errors.css" /></head>'
            "<body><h1>You are being rate limited</h1>"
            "<script>x</script></body></html>"
        )
        assert detect_challenge(429, {}, body) != ChallengeType.CLOUDFLARE_BLOCK

    def test_block_not_reported_as_generic_js(self):
        """The defect this classification exists to fix."""
        body = _CF_BLOCK_FIXTURE.read_text()
        assert detect_challenge(403, {}, body) != ChallengeType.GENERIC_JS

    def test_block_page_with_js_detections_beacon(self):
        """A zone's /api block (2026-11-24): Cloudflare injects its
        JS-detections beacon into the block page, which read as generic_js."""
        body = _CF_JSD_BLOCK_FIXTURE.read_text()
        assert "/cdn-cgi/challenge-platform/scripts/jsd/main.js" in body
        headers = _h(server="cloudflare", content_type="text/html; charset=UTF-8")
        assert detect_challenge(403, headers, body) is ChallengeType.CLOUDFLARE_BLOCK

    def test_beacon_does_not_hide_a_challenge_script(self):
        """A page that also loads the challenge proper is still solvable."""
        body = _CF_JSD_BLOCK_FIXTURE.read_text().replace(
            "</body>",
            '<script src="/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/'
            'v1?ray=1"></script></body>',
        )
        assert detect_challenge(403, {}, body) is not ChallengeType.CLOUDFLARE_BLOCK

    @pytest.mark.parametrize(
        "text,loads",
        [
            ("/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=a5f8", False),
            ("/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1", True),
            ("/cdn-cgi/challenge-platform/h/g/scripts/jsd/x/main.js", True),
            ("challenge-platform", True),
            ("/cdn-cgi/challenge-platform/scripts/jsd/main.js "
             "/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2", True),
            ("<html>no cloudflare here</html>", False),
        ],
    )
    def test_loads_cf_challenge_platform(self, text, loads):
        assert loads_cf_challenge_platform(text) is loads

    def test_short_page_with_beacon_is_not_a_browser_challenge(self):
        """The beacon closes every HTML page on a JS-detections zone; a real
        page under the 10 KB scan window was rejected as a challenge."""
        from wafer.browser._cloudflare import _page_is_challenge
        from wafer.browser._solver import _is_passthrough_challenge_html

        beacon = (
            "<script>var u='/cdn-cgi/challenge-platform/scripts/jsd/main.js"
            "?ray=a5f8e4701f5ef57f';</script>"
        )
        page = f"<html><title>Example page</title><body>data{beacon}</body></html>"
        assert not _is_passthrough_challenge_html(page)
        interstitial = (
            "<html><title>Just a moment...</title><body>"
            '<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/'
            'v1"></script></body></html>'
        )
        assert _is_passthrough_challenge_html(interstitial)

        class _Page:
            def __init__(self, title, html):
                self._title, self._html = title, html

            def title(self):
                return self._title

            def content(self):
                return self._html

        beacon_only = f"<html><body>{beacon}</body></html>"
        assert not _page_is_challenge(_Page("Just a moment...", beacon_only))
        assert _page_is_challenge(_Page("Just a moment...", interstitial))

    def test_block_is_terminal_and_not_js_solvable(self):
        assert ChallengeType.CLOUDFLARE_BLOCK in TERMINAL_CHALLENGES
        assert ChallengeType.CLOUDFLARE_BLOCK not in JS_ONLY_CHALLENGES

    def test_solvable_cloudflare_is_not_terminal(self):
        assert ChallengeType.CLOUDFLARE not in TERMINAL_CHALLENGES


# ---------------------------------------------------------------------------
# Akamai
# ---------------------------------------------------------------------------


class TestAkamai:
    def test_mouser_access_denial(self):
        body = (
            pathlib.Path(__file__).parent / "fixtures"
            / "mouser_akamai_denial_2026-11-20.html"
        ).read_text()
        headers = _h(server="AkamaiGHost", x_reference_error="redacted")
        assert detect_challenge(403, headers, body) is ChallengeType.AKAMAI_DENIED
        assert ChallengeType.AKAMAI_DENIED in JS_ONLY_CHALLENGES
        assert ChallengeType.AKAMAI_DENIED not in TERMINAL_CHALLENGES
        assert detect_challenge(200, headers, body) is None
        assert detect_challenge(403, {}, body) is ChallengeType.GENERIC_JS
        assert detect_challenge(403, headers, "") is None
        edge_only = _h(server="AkamaiGHost")
        assert detect_challenge(403, edge_only, body) is ChallengeType.GENERIC_JS

    def test_mouser_denial_wins_over_its_own_edge_cookies(self):
        # The denial sets ordinary Akamai cookies (bm_s); one with _abck or
        # a DataDome cookie must not turn it into a solvable challenge.
        body = (
            pathlib.Path(__file__).parent / "fixtures"
            / "mouser_akamai_denial_2026-11-20.html"
        ).read_text()
        for cookie in ("_abck=abc; Path=/", "bm_s=abc; Path=/", "datadome=abc; Path=/"):
            headers = _h(
                server="AkamaiGHost", x_reference_error="ref", set_cookie=cookie
            )
            assert detect_challenge(403, headers, body) is ChallengeType.AKAMAI_DENIED

    def test_mouser_denial_needs_the_akamai_edge(self):
        body = (
            pathlib.Path(__file__).parent / "fixtures"
            / "mouser_akamai_denial_2026-11-20.html"
        ).read_text()
        assert detect_challenge(403, _h(x_reference_error="ref"), body) is not (
            ChallengeType.AKAMAI_DENIED
        )
        blank = _h(server="AkamaiGHost", x_reference_error="  ")
        assert detect_challenge(403, blank, body) is not ChallengeType.AKAMAI_DENIED
        # Case of the title and of the server value does not matter.
        upper = body.replace(
            "Access to this page has been denied.",
            "ACCESS TO THIS PAGE HAS BEEN DENIED.",
        )
        edge = _h(server="akamaighost", x_reference_error="ref")
        assert detect_challenge(403, edge, upper) is ChallengeType.AKAMAI_DENIED

    def test_perimeterx_page_through_akamai_is_not_a_denial(self):
        # PerimeterX's block page has the same title; through Akamai's edge
        # it can carry the same headers. Its cookies or markup keep it PX,
        # which wafer can solve.
        title = "<title>Access to this page has been denied.</title>"
        edge = {"server": "AkamaiGHost", "x-reference-error": "ref"}
        by_cookie = {**edge, "set-cookie": "_px3=abc; Path=/"}
        assert detect_challenge(403, by_cookie, title) is ChallengeType.PERIMETERX
        markup = title + '<div id="px-captcha"></div>'
        assert detect_challenge(403, _h(**{
            "server": "AkamaiGHost", "x_reference_error": "ref",
        }), markup) is ChallengeType.PERIMETERX
        # PerimeterX named only in the denial's text is no PerimeterX page.
        named = title + "<p>Not a PerimeterX Press &amp; Hold check.</p>"
        assert detect_challenge(403, edge, named) is ChallengeType.AKAMAI_DENIED

    def test_abck_cookie_403(self):
        headers = _h(set_cookie="_abck=abc123; Path=/")
        assert detect_challenge(403, headers, "") == ChallengeType.AKAMAI

    def test_ak_bmsc_cookie_403(self):
        headers = _h(set_cookie="ak_bmsc=abc123; Path=/")
        assert detect_challenge(403, headers, "") == ChallengeType.AKAMAI

    def test_abck_cookie_non_403_with_body_markers(self):
        headers = _h(set_cookie="_abck=abc123; Path=/")
        body = '<script>var bmSz = "abc";</script>'
        assert detect_challenge(429, headers, body) == ChallengeType.AKAMAI

    @pytest.mark.parametrize(
        "markup",
        [
            "<pre>POST /akam/13/pixel sensor_data=2;0;bmSz</pre>",
            '<form><input type="hidden" name="sensor_data"></form>',
        ],
    )
    def test_sensor_names_count_only_in_running_code(self, markup):
        # Any occurrence counted, so with 5xx bodies classified a 503 error
        # page logging a sensor POST would go to the browser, not be retried.
        headers = _h(set_cookie="_abck=abc123; Path=/")
        body = f"<html><body><h1>Something went wrong</h1>{markup}</body></html>"
        assert detect_challenge(503, headers, body) is None

    def test_abck_cookie_200_small_behavioral(self):
        headers = _h(set_cookie="_abck=abc123; Path=/")
        body = '<div class="sec-if-cpt">Please verify</div>'
        assert detect_challenge(200, headers, body) == ChallengeType.AKAMAI

    def test_behavioral_page_without_akamai_cookies(self):
        # chewy.com, 2026-10-06: the behavioral interstitial as a 2.4KB 200
        # that sets only device-id. It was returned as the product page.
        headers = _h(set_cookie="device-id=3a77; Path=/")
        body = (
            '<div id="sec-if-cpt-container"><div class="behavioral-content">'
            '<div class="behavioral-button progress-btn-disabled"></div>'
            "</div></div>"
        )
        assert detect_challenge(200, headers, body) == ChallengeType.AKAMAI

    def test_one_behavioral_marker_without_cookies_is_not_enough(self):
        body = '<div class="behavioral-content">Our behavioral research</div>'
        assert detect_challenge(200, {}, body) is None

    @pytest.mark.parametrize("status", [403, 429])
    def test_behavioral_page_on_block_status_without_cookies(self, status):
        # Under a block status the generic-JS fallback took it, and render()
        # then ran the generic wait instead of Akamai's.
        body = (
            '<!DOCTYPE html><html><body><script src="/838iat0j8/x?v=1&t=2">'
            '</script><div id="sec-if-cpt-container" role="main" '
            'style="display: none"><div class="behavioral-content">'
            '<div class="behavioral-button progress-btn-disabled"></div>'
            "</div></div><script>location.reload(true);</script></body></html>"
        )
        assert detect_challenge(status, {}, body) == ChallengeType.AKAMAI

    def test_abck_cookie_429_small_behavioral(self):
        headers = _h(set_cookie="_abck=abc123; Path=/")
        body = '<div class="sec-if-cpt">Please verify</div><script></script>'
        assert detect_challenge(429, headers, body) == ChallengeType.AKAMAI

    def test_one_behavioral_marker_on_403_without_cookies_is_not_akamai(self):
        body = (
            '<div class="behavioral-content">Our behavioral research</div>'
            "<script></script>"
        )
        assert detect_challenge(403, {}, body) == ChallengeType.GENERIC_JS

    def test_abck_cookie_200_large_body_not_challenge(self):
        """Large 200 response with _abck is normal content, not a challenge."""
        headers = _h(set_cookie="_abck=abc123; Path=/")
        body = "x" * 50_000
        assert detect_challenge(200, headers, body) is None

    def test_akamai_branded_403_not_challenge(self):
        """403 page mentioning 'Akamai' by name is not a solvable challenge."""
        body = '<html><body>Akamai Bot Manager</body></html>'
        assert detect_challenge(403, {}, body) is None

    def test_akam_reference_403_not_challenge(self):
        """403 page with 'akam' reference ID is not a solvable challenge."""
        body = '<html><body>Reference: akam-12345</body></html>'
        assert detect_challenge(403, {}, body) is None

    def test_bazadebezolkohpepadr_is_akamai_not_shape(self):
        """bazadebezolkohpepadr is Akamai Bot Manager, not F5 Shape."""
        body = '<script>bazadebezolkohpepadr="1070367992"</script>'
        assert detect_challenge(403, {}, body) == ChallengeType.AKAMAI


# ---------------------------------------------------------------------------
# F5 Shape
# ---------------------------------------------------------------------------


class TestShape:
    def test_istlwashere_body_200(self):
        """Shape interstitial: 200 + istlWasHere as its script's first statement."""
        body = (
            "<html><head><title></title></head><body>"
            "<script>window['istlWasHere'] = true;</script></body></html>"
        )
        assert detect_challenge(200, {}, body) == ChallengeType.SHAPE

    def test_istlwashere_case_insensitive(self):
        """istlWasHere detection is case-insensitive."""
        body = "<html><body><script>window['IstlWasHere']=true;</script></body></html>"
        assert detect_challenge(200, {}, body) == ChallengeType.SHAPE

    def test_imp_apg_r_body(self):
        """_imp_apg_r_ resource path in body."""
        body = '<script src="/_imp_apg_r_/js/loader.js"></script>'
        assert detect_challenge(200, {}, body) == ChallengeType.SHAPE

    def test_interstitial_as_served(self):
        """nordstrom.com, 2026-12-01: an empty title and one 255 KB script, no text."""
        code = (
            "window['istlWasHere'] = true; (function W(w,G,q,n){"
            + "var RA={},RU={};" * 15_000
            + "})();"
        )
        body = (
            "<!doctype html>\n<html>\n<head>\n  <title></title>\n  <style>\n"
            "    html, body { margin: 0; padding: 0; background-color: white; }\n"
            "  </style>\n</head>\n<body>\n"
            f"    <script>{code}</script>\n</body>\n</html>"
        )
        assert len(body) > 240_000
        assert detect_challenge(200, {}, body) == ChallengeType.SHAPE

    def test_page_quoting_marker_is_content(self):
        """A document naming the markers (wafer's README on PyPI, issue #4)."""
        prose = "<p>" + "What the interstitial checks and how to tell. " * 40 + "</p>"
        body = (
            f"<html><body>{prose}<pre><code>window['istlWasHere'] = true;"
            "</code></pre><p>or a <code>/_imp_apg_r_/</code> path</p></body></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_wafer_docs_as_a_code_host_renders_them_are_content(self):
        """Issue #4: wafer's PyPI and GitHub pages were taken for challenges.

        GitHub shows a document as escaped text and also embeds its raw text
        in a ``<script type="application/json">`` data block, with "<" as
        \\u003c (docs/site-list.md and docs/ref-radware.md, 2026-12-09). Every
        document here quotes some vendor's markers; none is a challenge.
        """
        verdicts = {}
        for doc in _wafer_docs():
            for shape, page in _doc_as_served(doc).items():
                verdict = detect_challenge(
                    200,
                    {"content-type": "text/html"},
                    page,
                    url=f"https://docs.example/{doc.name}",
                )
                if verdict is not None:
                    verdicts[(doc.name, shape)] = verdict
        assert verdicts == {}

    @pytest.mark.parametrize(
        "page",
        [
            # A social post's app shell: the text only in meta and noscript.
            '<html><head><meta property="og:description" content="returns SHAPE'
            ' for any body containing istlWasHere"></head><body><div id="app">'
            "<noscript>Enable JavaScript</noscript></div></body></html>",
            "<html><body><p>Shape marks its page with istlWasHere.</p></body></html>",
            # A write-up whose code sample sits in a data block.
            "<html><body><article><p>acw_sc__v2 is computed from arg1</p></article>"
            '<script type="application/json">{"rawLines":["var arg1='
            "'3F7E4A1B0123456789abcdef0123456789abcdef';\"]}</script></body></html>",
            # A blog post quoting Akamai's interstitial, quotes unescaped.
            '<html><body><pre><code>var i = 1793762341; var j = i + Number("1251"'
            ' + "02029");\nxhr.open("POST", "/_sec/verify?provider=interstitial",'
            ' false);\n{"bm-verify": "AAQAAAAOAAAA"}</code></pre></body></html>',
            "<html><body><p>The page has a sec-if-cpt container and a "
            "behavioral-content div.</p></body></html>",
            "<html><body><p>splashui loads https://ir.ebaystatic.com/rs/c/"
            "challenge-abc.js</p></body></html>",
            # A splashui page that runs its logger but only links and quotes
            # eBay's captcha bundle: the bundle half of the check decides.
            '<html><head><script data-inlinepayload=\'{"loggerProps":{"serviceName"'
            ':"splashui"}}\'>void 0</script></head><body><pre><code>&lt;script src='
            '"https://ir.ebaystatic.com/rs/c/captcha-6EPhH5JK.js"&gt;</code></pre>'
            '<a href="https://ir.ebaystatic.com/rs/c/captcha-hcWdEsBF.css">'
            "captcha.css</a></body></html>",
            # And the reverse: a page loading that bundle for a widget of its
            # own, naming splashui only in its text.
            '<html><head><link rel="stylesheet" href="https://ir.ebaystatic.com/'
            'rs/c/captcha-hcWdEsBF.css"></head><body><p>The check is served by '
            "splashui.</p></body></html>",
            "<html><body><p>The loader is /_Incapsula_Resource?SWJIYLWA=1</p>"
            "</body></html>",
            # A Radware-protected page whose cookie table names the vendor.
            '<html><head><script>var __uzdbm_1="x"; w["SSJSConnectorObj"]={};'
            "</script></head><body><table><tr><td>ShieldSquare (Radware Bot "
            "Manager)</td></tr></table></body></html>",
            # Vendor includes that never run: commented out, or in a template.
            '<html><body><!-- <script src="https://static.geetest.com/v4/gt4.js">'
            "</script> --><p>hi</p></body></html>",
            '<html><body><template><script src="https://client-api.arkoselabs.com/'
            'v2/KEY/api.js"></script></template></body></html>',
            # A custom element is not <style>, so the article stays visible.
            "<html><body><style-provider><article><p>"
            + "Shape's interstitial explained. " * 60
            + "</p><code>istlWasHere</code></article></style-provider></body></html>",
        ],
    )
    def test_a_page_quoting_markers_is_content(self, page):
        assert detect_challenge(200, {"content-type": "text/html"}, page) is None

    def test_a_cart_page_with_amazon_pay_is_not_amazons_captcha(self):
        page = (
            '<html><head><script src="https://static-na.payments-amazon.com/'
            'checkout.js"></script></head><body><a href="/collections/all">'
            "Continue shopping</a></body></html>"
        )
        verdict = detect_challenge(200, {}, page, url="https://shop.example/cart")
        assert verdict is None

    @pytest.mark.parametrize(
        ("page", "expected"),
        [
            # Cloudflare Rocket Loader renames scripts and runs them itself.
            (
                "<html><body><button>Continue</button><script type="
                '"4a0f6c1d5d3e0b2c1b8a9f7e-text/javascript">document.cookie='
                '"fcc_continue=1; Path=/";location.reload();</script>'
                '<script src="/cdn-cgi/scripts/7d0fa10a/cloudflare-static/'
                'rocket-loader.min.js" defer></script></body></html>',
                ChallengeType.COOKIE_GATE,
            ),
            # Imperva's interstitial with only its progress element as a hook.
            (
                '<html><head><script src="/_Incapsula_Resource?SWJIYLWA=719d34d3">'
                '</script></head><body><div id="interstitial-inprogress" '
                'style="display: none"></div><!-- ' + "x" * 6000 + " --></body></html>",
                ChallengeType.IMPERVA,
            ),
            (
                '<html><body><form method="get" action="/errors/validateCaptcha">'
                "<button>Continue shopping</button></form></body></html>",
                ChallengeType.AMAZON,
            ),
        ],
    )
    def test_real_pages_in_other_shapes_still_detect(self, page, expected):
        verdict = detect_challenge(200, {}, page, url="https://www.example.com/x")
        assert verdict == expected

    def test_200_without_shape_markers_not_challenge(self):
        """Normal 200 page is not Shape."""
        body = "<html><body>Welcome to our store</body></html>"
        assert detect_challenge(200, {}, body) is None

    def test_shape_sensor_header_403(self):
        """Shape sensor response header on 403 (nordstrom-style token).

        Pins the tightened heuristic: a realistic digit-leading sensor
        token (>= 8 token chars) on a short x-<prefix>-a header. The
        live nordstrom path is the body marker; this header path is the
        fallback for a bare 403 with no body.
        """
        headers = {"x-nordstrom-a": "31415926535"}
        assert detect_challenge(403, headers, "") == ChallengeType.SHAPE

    def test_shape_sensor_header_encoded_token_403(self):
        """Encoded (base64url-ish) sensor blob on 403."""
        headers = {"x-nordstrom-a": "AbC-123_xZ9.qQ=="}
        assert detect_challenge(403, headers, "") == ChallengeType.SHAPE

    def test_shape_sensor_header_429(self):
        """Long encoded Shape sensor response header on 429."""
        headers = {"x-site-a": "98765432109876543210987654321098765678901"}
        assert detect_challenge(429, headers, "") == ChallengeType.SHAPE

    def test_shape_sensor_header_200_not_detected(self):
        """Shape header heuristic must NOT fire on 200 (too broad)."""
        headers = {"x-data-a": "1234567890"}
        assert detect_challenge(200, headers, "") is None

    def test_shape_header_long_key_not_detected(self):
        """Headers longer than 20 chars don't match Shape heuristic."""
        headers = {"x-very-long-header-name-a": "1234567890"}
        assert detect_challenge(403, headers, "") is None

    def test_shape_header_non_numeric_short_value_not_detected(self):
        """Shape header with non-numeric short value doesn't match."""
        headers = {"x-test-a": "hello"}
        assert detect_challenge(403, headers, "") is None

    def test_shape_header_short_numeric_echo_not_detected(self):
        """Tightened: a short digit value (CDN status/timing echo) is NOT Shape.

        ``x-cache-a: 1`` / ``x-served-a: 200`` are common CDN/cache hints on
        403s; the old heuristic false-positived on any digit-leading value.
        """
        assert detect_challenge(403, {"x-cache-a": "1"}, "") is None
        assert detect_challenge(403, {"x-served-a": "200"}, "") is None
        assert detect_challenge(403, {"x-rt-a": "1234567"}, "") is None  # 7 < 8

    def test_shape_header_value_with_spaces_not_detected(self):
        """Tightened: a free-text value (has a space) is NOT a sensor token."""
        headers = {"x-msg-a": "12 requests blocked by policy at this edge node"}
        assert detect_challenge(403, headers, "") is None

    def test_shape_header_plain_word_not_detected(self):
        """Tightened: a plain word (no digit-lead, no separator) is NOT Shape.

        ``redirected`` is >= 8 chars and all token-chars, but has no
        encoding shape, so it must not match.
        """
        assert detect_challenge(403, {"x-status-a": "redirected"}, "") is None


# ---------------------------------------------------------------------------
# Radware Bot Manager (formerly ShieldSquare)
# ---------------------------------------------------------------------------


_RADWARE_CAPTCHA_FIXTURE = (
    pathlib.Path(__file__).parent / "fixtures" / "radware_gojobs_captcha.html"
)
# The SAME site's real job page, captured on the request right after the block
# cleared. It carries Radware's sensor and the __uzdbm_* globals, which is
# precisely why it is here: it is the false-positive the cheap detections
# would have produced.
_RADWARE_REAL_PAGE_FIXTURE = (
    pathlib.Path(__file__).parent / "fixtures" / "radware_gojobs_real_page.html"
)


class TestRadware:
    def test_real_captcha_page(self):
        """The live gojobs.gov.on.ca interstitial, captured verbatim."""
        body = _RADWARE_CAPTCHA_FIXTURE.read_text()
        assert detect_challenge(200, {}, body) == ChallengeType.RADWARE

    def test_real_page_is_not_a_challenge(self):
        """A real Radware-protected page must never re-detect.

        This is the regression that matters: the page ships the sensor and the
        __uzm* cookies, so any detection keyed on those would re-flag every
        page the site serves and spin the retry loop forever.
        """
        body = _RADWARE_REAL_PAGE_FIXTURE.read_text()
        assert detect_challenge(200, {}, body) is None

    def test_sensor_without_template_is_not_a_challenge(self):
        body = (
            '<html><head><script>var __uzdbm_1 = "x";'
            'w["SSJSConnectorObj"] = {};</script></head>'
            "<body>Real content</body></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_template_marker_without_sensor_is_not_a_challenge(self):
        """A page merely writing about the vendor is not a block."""
        body = (
            "<html><body><h1>How we bypassed ShieldSquare</h1>"
            "<p>Radware Captcha Page internals explained.</p></body></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_uzm_cookies_alone_are_not_a_challenge(self):
        """The cookie family is set on successful responses too."""
        headers = _h(set_cookie="__uzmc=123; __uzmd=456; __uzmf=789; Path=/")
        assert detect_challenge(200, headers, "<html>Real content</html>") is None

    def test_captcha_host_marker(self):
        body = (
            '<html><head><link rel="stylesheet" href='
            '"https://captcha.perfdrive.com/captcha-public/css/x.css">'
            '<script>w["SSJSConnectorObj"] = {};</script></head></html>'
        )
        assert detect_challenge(200, {}, body) == ChallengeType.RADWARE

    def test_detected_on_403_not_swallowed_by_generic_js(self):
        """Deployments that serve the block as 403 must still classify."""
        body = _RADWARE_CAPTCHA_FIXTURE.read_text()
        assert detect_challenge(403, {}, body) == ChallengeType.RADWARE

    def test_not_js_only(self):
        """Radware clears on a same-jar replay, so it must not be JS-only.

        Listing it would make a browser-less session raise ChallengeDetected
        before the free replay ever ran.
        """
        assert ChallengeType.RADWARE not in JS_ONLY_CHALLENGES

    def test_not_terminal(self):
        assert ChallengeType.RADWARE not in TERMINAL_CHALLENGES


class TestRadwareChallengeRedirect:
    """The 3xx a ``follow_redirects=False`` caller sees instead of the captcha.

    That hop is where the __uzm* clearance is issued, so classifying it lets
    such a caller replay without ever fetching the captcha page.
    """

    _LOC = (
        "https://validate.perfdrive.com/?ssa=1537b852-92b4-419a-837a-762c2daf8157"
        "&ssc=https%3A%2F%2Fwww.gojobs.gov.on.ca%2FPreview.aspx"
    )

    def test_origin_302_into_the_vendor_host(self):
        headers = _h(location=self._LOC, server="rdwr")
        body = '<html><head><title>302 Found</title></head></html>'
        assert detect_challenge(302, headers, body) == ChallengeType.RADWARE

    def test_ordinary_redirect_is_not_a_challenge(self):
        headers = _h(location="https://example.com/new")
        assert detect_challenge(302, headers, "") is None

    def test_same_site_redirect_from_the_radware_edge(self):
        """Captured live from sedarplus.ca, a different Radware tenant.

        The edge serves ordinary redirects too, stamped with its own
        ``server: rdwr``. Only the Location host separates those from a
        challenge, which is why the server header is not part of the signal.
        """
        headers = _h(location="https://www.sedarplus.ca", server="rdwr")
        body = "<html><head><title>301 Moved Permanently</title></head></html>"
        assert detect_challenge(301, headers, body) is None

    def test_same_site_redirect_is_not_a_challenge(self):
        headers = _h(location="https://www.gojobs.gov.on.ca/Search.aspx")
        assert detect_challenge(302, headers, "") is None

    def test_lookalike_domain_is_not_matched(self):
        """Boundary-aware: only perfdrive.com and its subdomains."""
        for host in ("https://evil-perfdrive.com/", "https://perfdrive.com.evil.test/"):
            assert detect_challenge(302, _h(location=host), "") is None

    def test_bare_domain_and_subdomains_match(self):
        for host in ("https://perfdrive.com/", "https://cdn.perfdrive.com/x"):
            assert detect_challenge(302, _h(location=host), "") == ChallengeType.RADWARE

    def test_malformed_location_is_ignored(self):
        assert detect_challenge(302, _h(location="not a url"), "") is None
        assert detect_challenge(302, _h(location=""), "") is None

    def test_only_on_redirect_status(self):
        """A 200 that merely mentions the host is not this signal."""
        assert detect_challenge(200, _h(location=self._LOC), "") is None


# ---------------------------------------------------------------------------
# DataDome
# ---------------------------------------------------------------------------


class TestDataDome:
    def test_datadome_cookie_403(self):
        headers = _h(set_cookie="datadome=abc123; Path=/")
        assert detect_challenge(403, headers, "") == ChallengeType.DATADOME

    def test_datadome_cookie_200_not_challenge(self):
        """datadome cookie on 200 is normal tracking, not a challenge."""
        headers = _h(set_cookie="datadome=abc123; Path=/")
        assert detect_challenge(200, headers, "") is None

    def test_datadome_body_marker_403(self):
        body = '<script src="https://js.datadome.co/tags.js"></script>'
        assert detect_challenge(403, {}, body) == ChallengeType.DATADOME

    def test_dd_js_body_marker_403(self):
        body = '<script src="/dd.js"></script>'
        assert detect_challenge(403, {}, body) == ChallengeType.DATADOME

    def test_datadome_cookie_429(self):
        """datadome cookie + 429 should be detected as DataDome."""
        headers = _h(set_cookie="datadome=abc123; Path=/")
        assert detect_challenge(429, headers, "") == ChallengeType.DATADOME

    def test_datadome_body_marker_429(self):
        """DataDome body markers on 429 should be detected."""
        body = '<script src="https://js.datadome.co/tags.js"></script>'
        assert detect_challenge(429, {}, body) == ChallengeType.DATADOME

    def test_plain_429_without_datadome_not_detected(self):
        """Plain 429 without datadome markers is not DataDome."""
        assert detect_challenge(429, {}, "") is None


# ---------------------------------------------------------------------------
# PerimeterX / HUMAN
# ---------------------------------------------------------------------------


class TestPerimeterX:
    def test_px3_cookie_403(self):
        headers = _h(set_cookie="_px3=abc; Path=/")
        assert detect_challenge(403, headers, "") == ChallengeType.PERIMETERX

    def test_pxhd_cookie_429(self):
        headers = _h(set_cookie="_pxhd=abc; Path=/")
        assert detect_challenge(429, headers, "") == ChallengeType.PERIMETERX

    def test_px_body_marker_403(self):
        body = '<div id="px-captcha">Press and hold</div>'
        assert detect_challenge(403, {}, body) == ChallengeType.PERIMETERX

    def test_human_security_body_marker(self):
        body = '<script src="https://client.human.security/px.js"></script>'
        assert detect_challenge(403, {}, body) == ChallengeType.PERIMETERX

    def test_px_cookie_200_not_challenge(self):
        """PX cookie on 200 is normal, not a challenge."""
        headers = _h(set_cookie="_px3=abc; Path=/")
        assert detect_challenge(200, headers, "") is None


# ---------------------------------------------------------------------------
# Imperva / Incapsula
# ---------------------------------------------------------------------------


class TestImperva:
    def test_reese84_cookie_403(self):
        headers = _h(set_cookie="reese84=abc; Path=/")
        assert detect_challenge(403, headers, "") == ChallengeType.IMPERVA

    def test_utmvc_cookie_403(self):
        headers = _h(set_cookie="___utmvc=abc; Path=/")
        assert detect_challenge(403, headers, "") == ChallengeType.IMPERVA

    def test_reese84_cookie_200_not_challenge(self):
        """reese84 on 200 is normal, not a challenge."""
        headers = _h(set_cookie="reese84=abc; Path=/")
        assert detect_challenge(200, headers, "") is None

    def test_x_cdn_incapsula_403(self):
        """x-cdn: Incapsula header on 403 identifies Imperva."""
        headers = {"x-cdn": "Incapsula"}
        assert detect_challenge(403, headers, "") == ChallengeType.IMPERVA

    def test_x_cdn_imperva_403(self):
        """x-cdn: Imperva header on 403 identifies Imperva."""
        headers = {"x-cdn": "Imperva"}
        assert detect_challenge(403, headers, "") == ChallengeType.IMPERVA

    def test_incapsula_resource_interstitial(self):
        """Imperva interstitial with _Incapsula_Resource on 200."""
        body = (
            '<html><head>'
            '<meta name="robots" content="noindex, nofollow"></head>'
            '<body><script src="/_Incapsula_Resource?SWJIYLWA=..."></script>'
            '</body></html>'
        )
        assert detect_challenge(200, {}, body) == ChallengeType.IMPERVA

    def test_incapsula_resource_loaded_by_an_iframe(self):
        """An <iframe>'s content is text to a browser, but its own tag loads."""
        body = (
            '<html><body><iframe src="/_Incapsula_Resource?SWJIYLWA=...">'
            "Request unsuccessful.</iframe></body></html>"
        )
        assert detect_challenge(200, {}, body) == ChallengeType.IMPERVA

    def test_reese84_cookie_429(self):
        """reese84 cookie on 429 identifies Imperva."""
        headers = _h(set_cookie="reese84=abc; Path=/")
        assert detect_challenge(429, headers, "") == ChallengeType.IMPERVA

    def test_utmvc_cookie_429(self):
        """___utmvc cookie on 429 identifies Imperva."""
        headers = _h(set_cookie="___utmvc=abc; Path=/")
        assert detect_challenge(429, headers, "") == ChallengeType.IMPERVA

    def test_x_cdn_incapsula_429(self):
        """x-cdn: Incapsula header on 429 identifies Imperva."""
        headers = {"x-cdn": "Incapsula"}
        assert detect_challenge(429, headers, "") == ChallengeType.IMPERVA

    def test_incapsula_resource_tiny_interstitial(self):
        """Tiny 200 page with _Incapsula_Resource is Imperva interstitial."""
        body = (
            '<html><head><script type="text/javascript"'
            ' src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3">'
            '</script></head><body></body></html>'
        )
        assert detect_challenge(200, {}, body) == ChallengeType.IMPERVA

    def test_x_cdn_imperva_200_tiny_script_no_incapsula(self):
        """x-cdn: Imperva + tiny 200 WITHOUT _Incapsula_Resource is NOT
        detected — real Imperva-CDN pages have x-cdn too."""
        headers = {"x-cdn": "Imperva"}
        body = '<html><head><script src="/some-js"></script></head></html>'
        assert detect_challenge(200, headers, body) is None

    def test_incapsula_resource_large_body_not_challenge(self):
        """Large page mentioning _Incapsula_Resource is not a challenge."""
        body = (
            '<html><body>Article about _Incapsula_Resource...'
            + 'x' * 10_000
            + '</body></html>'
        )
        assert detect_challenge(200, {}, body) is None

    def test_x_cdn_imperva_200_large_body_not_challenge(self):
        """x-cdn: Imperva on large 200 page is real content."""
        headers = {"x-cdn": "Imperva"}
        body = '<html><head><script src="/app.js"></script></head>' + 'x' * 10_000
        assert detect_challenge(200, headers, body) is None

    def test_reese_interstitial_naming_the_resource_only_in_css(self):
        """support.lutron.com, 2026-12-09: the hooks run in inline scripts and
        _Incapsula_Resource appears only in a CSS background url."""
        body = (
            pathlib.Path(__file__).parent
            / "fixtures"
            / "lutron_imperva_interstitial_2026-12-09.html"
        ).read_text()
        assert detect_challenge(200, {"content-type": "text/html"}, body) == (
            ChallengeType.IMPERVA
        )

    def test_pardon_our_interruption_reese_interstitial(self):
        """Modern Imperva 'Pardon Our Interruption' reese interstitial:
        200, body >5KB (so the classic tiny-body check misses it),
        distinguished by interstitial-only JS hooks. Regression for
        realtor.ca, which returned this block page as successful HTML."""
        body = (
            '<!DOCTYPE html><html><head>'
            '<noscript><title>Pardon Our Interruption</title></noscript>'
            '<script>window.reeseSkipExpirationCheck = true;</script>'
            '<script>scriptElement.src ='
            ' "/_Incapsula_Resource?NWFURVBO=images/error_pages/bg.png";'
            '</script></head><body>'
            '<div id="interstitial-inprogress"></div>'
            # Pad well past the 5KB classic-interstitial size cap.
            + '<!-- ' + 'x' * 6000 + ' -->'
            + '</body></html>'
        )
        assert len(body) > 5_000
        assert detect_challenge(200, {}, body) == ChallengeType.IMPERVA

    def test_imperva_sensor_on_real_page_not_challenge(self):
        """A real protected page embeds the _Incapsula_Resource reese84
        sensor via the same path the interstitial uses, but has none of
        the interstitial-only JS hooks. It must NOT be re-detected as a
        challenge — otherwise a browser solve would loop forever, since
        the solved page still carries the sensor script."""
        body = (
            '<!DOCTYPE html><html><head>'
            '<script type="text/javascript"'
            ' src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e">'
            '</script></head><body>Real listing content'
            + 'x' * 6000
            + '</body></html>'
        )
        assert len(body) > 5_000
        assert detect_challenge(200, {}, body) is None


# ---------------------------------------------------------------------------
# Kasada
# ---------------------------------------------------------------------------


class TestKasada:
    def test_kpsdk_header_429(self):
        headers = {"x-kpsdk-ct": "some-value"}
        assert detect_challenge(429, headers, "") == ChallengeType.KASADA

    def test_kpsdk_cd_header_429(self):
        headers = {"x-kpsdk-cd": "some-value"}
        assert detect_challenge(429, headers, "") == ChallengeType.KASADA

    def test_kpsdk_header_403(self):
        """Kasada header detection on 403."""
        headers = {"x-kpsdk-ct": "some-value"}
        assert detect_challenge(403, headers, "") == ChallengeType.KASADA

    def test_kpsdk_header_200_not_kasada(self):
        """Kasada header detection only on 403/429, not 200."""
        headers = {"x-kpsdk-ct": "some-value"}
        assert detect_challenge(200, headers, "") is None

    def test_kasada_body_ips_js(self):
        """Body with ips.js on 429 detects Kasada."""
        body = '<script src="/ips.js"></script>'
        assert detect_challenge(429, {}, body) == ChallengeType.KASADA

    def test_kasada_body_ips_js_403(self):
        """Body with ips.js on 403 detects Kasada."""
        body = '<script src="/ips.js"></script>'
        assert detect_challenge(403, {}, body) == ChallengeType.KASADA

    def test_kasada_body_kpsdk(self):
        """Body with kpsdk marker on 429 detects Kasada."""
        body = '<html><script>KPSDK.configure({});</script></html>'
        assert detect_challenge(429, {}, body) == ChallengeType.KASADA

    def test_kasada_body_pjs(self):
        """Body with /p.js on 429 detects Kasada."""
        body = '<script src="/a1b2c3d4/e5f6g7h8/p.js"></script>'
        assert detect_challenge(429, {}, body) == ChallengeType.KASADA

    def test_kasada_in_js_only_challenges(self):
        """KASADA should be in JS_ONLY_CHALLENGES frozenset."""
        from wafer._challenge import JS_ONLY_CHALLENGES
        assert ChallengeType.KASADA in JS_ONLY_CHALLENGES


# ---------------------------------------------------------------------------
# AWS WAF
# ---------------------------------------------------------------------------


class TestAWSWAF:
    def test_amzn_waf_action_captcha_header(self):
        headers = {"x-amzn-waf-action": "captcha"}
        assert (
            detect_challenge(405, headers, "")
            == ChallengeType.AWSWAF
        )

    def test_amzn_waf_action_challenge_header(self):
        headers = {"x-amzn-waf-action": "challenge"}
        assert (
            detect_challenge(403, headers, "")
            == ChallengeType.AWSWAF
        )

    def test_aws_waf_token_cookie_403(self):
        headers = _h(
            set_cookie="aws-waf-token=abc123; Path=/"
        )
        assert (
            detect_challenge(403, headers, "")
            == ChallengeType.AWSWAF
        )

    def test_aws_waf_token_cookie_405(self):
        headers = _h(
            set_cookie="aws-waf-token=abc123; Path=/"
        )
        assert (
            detect_challenge(405, headers, "")
            == ChallengeType.AWSWAF
        )

    def test_aws_waf_token_cookie_202(self):
        """AWS WAF JS challenge returns 202."""
        headers = _h(
            set_cookie="aws-waf-token=abc123; Path=/"
        )
        assert (
            detect_challenge(202, headers, "")
            == ChallengeType.AWSWAF
        )

    def test_aws_waf_202_gokuprops_body(self):
        """AWS WAF 202 with gokuProps JS challenge SDK."""
        body = (
            '<script>window.gokuProps = {'
            '"key":"AQIDAHj..."}</script>'
        )
        assert (
            detect_challenge(202, {}, body)
            == ChallengeType.AWSWAF
        )

    def test_aws_waf_202_cookie_domain_list(self):
        """AWS WAF 202 with awsWafCookieDomainList."""
        body = (
            "<script>window.awsWafCookieDomainList"
            " = ['example.com'];</script>"
        )
        assert (
            detect_challenge(202, {}, body)
            == ChallengeType.AWSWAF
        )

    def test_aws_waf_body_marker_403(self):
        body = '<script src="awsWafJsChallenge.js"></script>'
        assert (
            detect_challenge(403, {}, body)
            == ChallengeType.AWSWAF
        )

    def test_aws_waf_token_cookie_200_not_challenge(self):
        """aws-waf-token on 200 is normal, not a challenge."""
        headers = _h(
            set_cookie="aws-waf-token=abc123; Path=/"
        )
        assert detect_challenge(200, headers, "") is None

    def test_amzn_waf_action_none_not_challenge(self):
        """x-amzn-waf-action with value 'allow' is not a challenge."""
        headers = {"x-amzn-waf-action": "allow"}
        assert detect_challenge(200, headers, "") is None


# ---------------------------------------------------------------------------
# Vercel
# ---------------------------------------------------------------------------


class TestVercel:
    def test_vercel_mitigated_challenge_header(self):
        headers = {"x-vercel-mitigated": "challenge"}
        assert (
            detect_challenge(429, headers, "")
            == ChallengeType.VERCEL
        )

    def test_vercel_mitigated_any_status(self):
        """Vercel header should trigger on any status."""
        headers = {"x-vercel-mitigated": "challenge"}
        assert (
            detect_challenge(200, headers, "")
            == ChallengeType.VERCEL
        )

    def test_vercel_mitigated_not_challenge(self):
        """x-vercel-mitigated with other values is not a challenge."""
        headers = {"x-vercel-mitigated": "blocked"}
        assert (
            detect_challenge(429, headers, "")
            != ChallengeType.VERCEL
        )


# ---------------------------------------------------------------------------
# ACW (Alibaba Cloud WAF)
# ---------------------------------------------------------------------------


class TestACW:
    def test_acw_challenge(self):
        body = "<script>var arg1='abcdef1234'; acw_sc__v2('test');</script>"
        assert detect_challenge(200, {}, body) == ChallengeType.ACW

    def test_acw_requires_both_markers(self):
        """Must have both acw_sc__v2 AND arg1."""
        body = "<script>acw_sc__v2('test');</script>"
        assert detect_challenge(200, {}, body) is None

    def test_acw_arg1_only(self):
        body = "<script>var arg1='abcdef1234';</script>"
        assert detect_challenge(200, {}, body) is None


# ---------------------------------------------------------------------------
# Proof-of-work gate (redflagdeals.com)
# ---------------------------------------------------------------------------

# The page as served on 2026-09-07: 202, one inline script, nothing else.
_POW_GATE_BODY = """<!DOCTYPE html><html><head><script>
window.POW_CHALLENGE_DATA={
    challenge_nonce:'e68a8b5e136aad05bdb6de05fbe2db98',
    challenge_hmac:'ba7e6328f78b8507c9141730',
    difficulty:'2',
    difficulty_char:'b',
    issued_at:'1788821011',
    cookie_duration:'3600',
    cookie_domain:'.redflagdeals.com',
    referrer:'(null)',
    headless_check:'1'
};
(async(d=window.POW_CHALLENGE_DATA)=>{let i=0;while(i++<1e7){
let u=i.toString(),c=await f(d.challenge_nonce+d.issued_at+u);
if(c.startsWith(d.difficulty_char.repeat(d.difficulty))){
document.cookie='pow_bypass='+d.challenge_nonce+'|'+d.issued_at+'|'+u
+'|'+c+'|'+d.challenge_hmac+'; domain='+d.cookie_domain
+'; path=/; max-age='+d.cookie_duration+'; SameSite=Lax; Secure';
location.reload();break}}})()
</script></head><body><noscript><h1>JavaScript Required</h1></noscript></body></html>"""

_POW_GATE_HEADERS = {
    "server": "Varnish",
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store, private",
    "set-cookie": (
        "pow_trace=e68a8b5e136aad05bdb6de05fbe2db98|1788821011; "
        "domain=.redflagdeals.com; path=/; max-age=86400; SameSite=Lax; Secure"
    ),
}


_COOKIE_GATE_BODY = (
    pathlib.Path(__file__).parent / "fixtures" / "fccid_continue_gate.html"
).read_text()


class TestCookieGate:
    """fccid.io's Continue page, captured 2026-09-26 behind Cloudflare."""

    def test_measured_gate_page(self):
        assert detect_challenge(200, {"server": "cloudflare"}, _COOKIE_GATE_BODY) == (
            ChallengeType.COOKIE_GATE
        )

    def test_status_agnostic(self):
        for status in (200, 202, 403, 503):
            assert (
                detect_challenge(status, {}, _COOKIE_GATE_BODY)
                == ChallengeType.COOKIE_GATE
            )

    def test_auto_reload_without_button(self):
        body = (
            '<html><script>document.cookie="js=1; Path=/";location.reload()'
            "</script></html>"
        )
        assert detect_challenge(200, {}, body) == ChallengeType.COOKIE_GATE

    def test_reference_doc_is_not_the_gate(self):
        doc = (
            pathlib.Path(__file__).parent.parent / "docs" / "ref-cookie-gate.md"
        ).read_text()
        assert detect_challenge(200, {}, doc) is None

    def test_escaped_script_tag_not_detected(self):
        body = _COOKIE_GATE_BODY.replace("<script>", "&lt;script&gt;")
        assert detect_challenge(200, {}, body) is None

    def test_large_page_with_the_same_script_is_content(self):
        """A consent banner on a real page sets a cookie and reloads too."""
        body = _COOKIE_GATE_BODY.replace(
            "</main>", "<p>filing text</p>" * 2_000 + "</main>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_computed_cookie_not_detected(self):
        body = (
            '<html><script>var t=Date.now();document.cookie="gate=" + t;'
            "location.reload();</script></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_one_computed_write_disqualifies_the_script(self):
        body = (
            '<html><script>document.cookie="a=1";document.cookie=token;'
            "location.reload();</script></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_cookie_without_reload_not_detected(self):
        body = '<html><script>document.cookie="seen=1; Path=/";</script></html>'
        assert detect_challenge(200, {}, body) is None

    def test_reload_before_the_write_not_detected(self):
        body = (
            '<html><script>location.reload();document.cookie="a=1";'
            "</script></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_external_script_ignored(self):
        body = (
            '<html><script src="/g.js">document.cookie="a=1";location.reload()'
            "</script></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_unclosed_script_tags_are_bounded(self):
        hostile = "document.cookie " + "<script" * 2_500
        assert len(hostile) < 20_000
        start = time.perf_counter()
        assert detect_challenge(200, {}, hostile) is None
        assert time.perf_counter() - start < 0.5


class TestPow:
    def test_202_gate_page(self):
        """The measured shape: a clean 202 that every status check reads as success."""
        assert (
            detect_challenge(202, _POW_GATE_HEADERS, _POW_GATE_BODY)
            == ChallengeType.POW
        )

    def test_status_agnostic(self):
        for status in (200, 202, 403, 429, 503):
            assert detect_challenge(status, {}, _POW_GATE_BODY) == ChallengeType.POW

    def test_headers_alone_do_not_detect(self):
        """pow_trace is only a trace cookie; without the script there is no puzzle."""
        assert detect_challenge(202, _POW_GATE_HEADERS, "<html></html>") is None

    def test_marker_requires_nonce_field(self):
        body = "<script>if (window.POW_CHALLENGE_DATA) {}</script>"
        assert detect_challenge(200, {}, body) is None

    def test_real_page_after_solve_not_redetected(self):
        """A thread that discusses the gate quotes its markers but is not it."""
        body = (
            "<html><head><title>RFD now has a POW_CHALLENGE_DATA gate?"
            " - RedFlagDeals.com Forum</title></head><body>"
            "<p>The script reads challenge_nonce and writes pow_bypass with"
            " document.cookie, then reloads.</p>"
            + "<p>post</p>" * 500
            + "</body></html>"
        )
        assert detect_challenge(200, {"server": "Varnish"}, body) is None

    def test_page_quoting_the_object_not_detected(self):
        """Prose that pastes the data object (a bug report) is not the gate."""
        body = (
            "<html><body><pre>window.POW_CHALLENGE_DATA={challenge_nonce:'ab',"
            "issued_at:'1'};</pre><p>and then it sets pow_bypass via"
            " document.cookie</p></body></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_obfuscated_cookie_write_still_detected(self):
        """Detection must not hinge on how the script reaches document.cookie."""
        body = _POW_GATE_BODY.replace("document.cookie", 'document["coo"+"kie"]')
        assert detect_challenge(202, {}, body) == ChallengeType.POW

    def test_unclosed_script_tags_are_bounded(self):
        hostile = "pow_bypass POW_CHALLENGE_DATA " + "<script" * 6_000
        assert len(hostile) < 50_000
        start = time.perf_counter()
        assert detect_challenge(202, {}, hostile) is None
        assert time.perf_counter() - start < 0.5

    def test_escaped_script_tag_not_detected(self):
        """An HTML-rendered doc escapes the tag, so the object is not in a script."""
        body = _POW_GATE_BODY.replace("<script>", "&lt;script&gt;")
        assert detect_challenge(202, {}, body) is None

    def test_own_reference_doc_not_detected(self):
        """docs/ref-pow.md quotes the object and the cookie name verbatim."""
        doc = (pathlib.Path(__file__).parent.parent / "docs" / "ref-pow.md").read_text()
        assert "POW_CHALLENGE_DATA" in doc and "pow_bypass" in doc
        assert detect_challenge(200, {"content-type": "text/html"}, doc) is None

    def test_large_document_embedding_the_script_not_detected(self):
        body = _POW_GATE_BODY.replace(
            "</body>", "<div>" + "x" * 60_000 + "</div></body>"
        )
        assert detect_challenge(202, {}, body) is None

    def test_hostile_body_is_linear(self):
        """Unclosed data objects must not make detection quadratic."""
        hostile = "pow_bypass document.cookie " + (
            "<script>POW_CHALLENGE_DATA={" * 1_500
        )
        assert len(hostile) < 50_000
        start = time.perf_counter()
        assert detect_challenge(202, {}, hostile) is None
        assert time.perf_counter() - start < 0.5

    def test_not_in_js_only_set(self):
        """Pure computation: never routed to the browser or raised as JS-only."""
        assert ChallengeType.POW not in JS_ONLY_CHALLENGES


# ---------------------------------------------------------------------------
# TMD (Alibaba)
# ---------------------------------------------------------------------------


class TestTMD:
    def test_tmd_punish_page(self):
        body = (
            '<html><meta http-equiv="refresh"'
            ' content="0;url=/_____tmd_____/punish?x=1">'
            "</html>"
        )
        assert detect_challenge(200, {}, body) == ChallengeType.TMD

    def test_tmd_only_on_200(self):
        """TMD detection only applies to status 200."""
        body = '<html>/_____tmd_____/punish</html>'
        assert detect_challenge(403, {}, body) is None


# ---------------------------------------------------------------------------
# Reddit cold-session JSON gate
# ---------------------------------------------------------------------------


class TestReddit:
    _BODY = (
        "<body class=theme-beta><div><style>:root{--rem360:22.5rem}</style>"
        "You've been blocked by network security.</div></body>"
    )

    def test_reddit_json_gate(self):
        assert (
            detect_challenge(403, {}, self._BODY)
            == ChallengeType.REDDIT
        )

    def test_reddit_gate_requires_403(self):
        assert detect_challenge(200, {}, self._BODY) is None

    def test_reddit_gate_requires_structural_marker(self):
        body = "<body>You've been blocked by network security.</body>"
        assert detect_challenge(403, {}, body) is None

    def test_reddit_gate_requires_block_copy(self):
        body = "<body class=theme-beta><main>Normal page</main></body>"
        assert detect_challenge(403, {}, body) is None

    def test_reddit_200_verification_document(self):
        body = """
        <html>
          <head><title>Reddit - Please wait for verification</title></head>
          <body>
            <form action="/r/homelab/" method="GET">
              <input type="hidden" name="solution" value="">
              <input type="hidden" name="js_challenge" value="1">
              <input type="hidden" name="token"
                     value="abcdefghijklmnopqrstuvwxyz012345">
              <input type="hidden" name="jsc_orig_r" value="">
            </form>
            <script>
              document.addEventListener("DOMContentLoaded", async () => {
                var e = document.forms[0],
                  n = await(async e=>e+e)('AbC123xYz987LmNo');
                e.elements.namedItem("solution").value = n;
                e.requestSubmit();
              });
            </script>
          </body>
        </html>
        """

        assert detect_challenge(200, {}, body) == ChallengeType.REDDIT

    _LIVE = (
        pathlib.Path(__file__).parent
        / "fixtures"
        / "reddit_verification_2026-09-27.html"
    ).read_text()

    def test_live_verification_on_a_reddit_url(self):
        """Captured 2026-09-27: title "Reddit", token field jsc_token."""
        assert (
            detect_challenge(200, {}, self._LIVE, url="https://www.reddit.com/r/x/")
            == ChallengeType.REDDIT
        )

    def test_live_verification_without_a_url_uses_the_title_allowlist(self):
        assert detect_challenge(200, {}, self._LIVE) == ChallengeType.REDDIT
        renamed = self._LIVE.replace("<title>Reddit</title>", "<title>Hi</title>")
        assert detect_challenge(200, {}, renamed) is None
        # With a Reddit URL the wording does not matter.
        assert (
            detect_challenge(200, {}, renamed, url="https://www.reddit.com/")
            == ChallengeType.REDDIT
        )

    def test_look_alike_on_another_host_is_not_reddit(self):
        assert detect_challenge(200, {}, self._LIVE, url="https://example.com/") is None
        assert detect_challenge(403, {}, self._BODY, url="https://example.com/") is None

    def test_json_gate_markers_are_tolerant(self):
        prefixed = "<!doctype html>" + " " * 400 + self._BODY
        curly = self._BODY.replace("You've been", "You\u2019ve been")
        for body in (prefixed, curly):
            assert (
                detect_challenge(403, {}, body, url="https://www.reddit.com/r/x.json")
                == ChallengeType.REDDIT
            )

    def test_private_subreddit_403_is_not_the_gate_even_on_reddit(self):
        body = "<body class=theme-beta><main>This community is private</main>"
        url = "https://www.reddit.com/r/x/"
        assert detect_challenge(403, {}, body, url=url) is None

    _CAPTCHA_GATE = (
        pathlib.Path(__file__).parent
        / "fixtures"
        / "reddit_captcha_gate_2026-09-27.html"
    ).read_text()

    def test_captcha_gate_on_a_reddit_url_is_recaptcha(self):
        """Reddit's "Prove your humanity" 200 is never returned as content."""
        url = "https://www.reddit.com/r/Python/"
        assert (
            detect_challenge(200, {}, self._CAPTCHA_GATE, url=url)
            == ChallengeType.RECAPTCHA
        )

    def test_captcha_gate_is_structural_not_worded(self):
        reworded = (
            self._CAPTCHA_GATE.replace("Prove your humanity", "One more step")
            .replace("/r/Python/?captcha=1", "/?foo=1&captcha=1")
        )
        url = "https://www.reddit.com/"
        assert detect_challenge(200, {}, reworded, url=url) == ChallengeType.RECAPTCHA

    @pytest.mark.parametrize(
        "body",
        [
            # Reddit's login page loads reCAPTCHA but never posts to ?captcha=1.
            '<script src="https://www.google.com/recaptcha/api.js"></script>'
            '<form method="POST" action="/login">'
            '<div class="g-recaptcha"></div></form>',
            # A form posting to ?captcha=1 with no widget.
            '<form method="POST" action="/?captcha=1"></form>',
            '<form action="/?captcha=10"><div class="g-recaptcha"></div></form>',
        ],
    )
    def test_other_reddit_pages_are_not_the_captcha_gate(self, body):
        url = "https://www.reddit.com/login/"
        assert detect_challenge(200, {}, body, url=url) is None

    def test_captcha_gate_needs_a_reddit_url(self):
        assert detect_challenge(200, {}, self._CAPTCHA_GATE) is None
        url = "https://example.com/"
        assert detect_challenge(200, {}, self._CAPTCHA_GATE, url=url) is None

    def test_browser_never_passes_the_captcha_gate_through(self):
        from wafer.browser._solver import _is_passthrough_challenge_html

        assert _is_passthrough_challenge_html(self._CAPTCHA_GATE)

    def test_reddit_200_title_without_valid_form_is_not_a_gate(self):
        body = (
            "<html><title>Reddit - Please wait for verification</title>"
            "<body>ordinary content</body></html>"
        )

        assert detect_challenge(200, {}, body) is None

    @pytest.mark.parametrize(
        "pad,detected",
        [
            (0, True),
            (3_000, True),
            (4_200, False),
        ],
    )
    def test_reddit_200_title_is_matched_on_a_bounded_prefix(self, pad, detected):
        """The title probe reads a 4KB prefix, not the whole body.

        This branch runs on every successful 200 that reaches it, so
        lowercasing a multi-megabyte page to find a <title> would be pure
        waste. The bound is safe with a wide margin: on a real captured
        Reddit verification page (8,424 bytes) the title sits at offset
        **291**. A title pushed past the window is deliberately not detected
        -- if Reddit ever restructures that far, raise the bound here.
        """
        form = (
            '<form action="/r/homelab/" method="GET">'
            '<input type="hidden" name="solution" value="">'
            '<input type="hidden" name="js_challenge" value="1">'
            '<input type="hidden" name="token" '
            'value="abcdefghijklmnopqrstuvwxyz012345">'
            '<input type="hidden" name="jsc_orig_r" value="">'
            "</form>"
            "<script>document.addEventListener('DOMContentLoaded', async () => {"
            "var e = document.forms[0],"
            "n = await(async e=>e+e)('AbC123xYz987LmNo');"
            'e.elements.namedItem("solution").value = n;'
            "e.requestSubmit();});</script>"
        )
        body = (
            "<html><!--" + ("x" * pad) + "-->"
            "<head><title>Reddit - Please wait for verification</title></head>"
            "<body>" + form + "</body></html>"
        )
        # The form itself stays parseable either way; only the prefix probe moves.
        assert is_reddit_verification(body) is True

        expected = ChallengeType.REDDIT if detected else None
        assert detect_challenge(200, {}, body) is expected

# ---------------------------------------------------------------------------
# Amazon
# ---------------------------------------------------------------------------


class TestAmazon:
    def test_amazon_captcha_small_body(self):
        body = (
            '<html><body><a href="/ref=cs_503_link">'
            "Continue shopping</a> on Amazon.com"
            "</body></html>"
        )
        assert detect_challenge(200, {}, body) == ChallengeType.AMAZON

    def test_amazon_amzn_marker(self):
        body = '<html><body>Continue Shopping on amzn.com store</body></html>'
        assert detect_challenge(200, {}, body) == ChallengeType.AMAZON

    def test_amazon_validate_captcha(self):
        body = (
            '<html><form action="/errors/validateCaptcha">'
            "Continue shopping</form></html>"
        )
        assert detect_challenge(200, {}, body) == ChallengeType.AMAZON

    def test_amazon_large_body_not_challenge(self):
        """Real Amazon product pages are huge, not challenges."""
        body = "Continue shopping on Amazon.com " + "x" * 60_000
        assert detect_challenge(200, {}, body) is None

    def test_amazon_no_continue_shopping(self):
        """Small Amazon-like page without 'continue shopping' is not a challenge."""
        body = '<html><body>Amazon.com product page</body></html>'
        assert detect_challenge(200, {}, body) is None

    def test_amazon_continue_shopping_non_amazon(self):
        """'Continue shopping' on non-Amazon page is not an Amazon challenge."""
        body = '<html><body>Continue shopping at MyStore</body></html>'
        assert detect_challenge(200, {}, body) is None


# ---------------------------------------------------------------------------
# Arkose Labs (FunCaptcha)
# ---------------------------------------------------------------------------


class TestArkose:
    def test_arkoselabs_script_403(self):
        """Arkose SDK script on 403 block page."""
        body = '<script src="//client-api.arkoselabs.com/v2/AAAA-BBBB/api.js"></script>'
        assert detect_challenge(403, {}, body) == ChallengeType.ARKOSE

    def test_funcaptcha_body_marker_403(self):
        """Legacy FunCaptcha mount on 403 (its embed's own id)."""
        body = '<div id="funcaptcha" data-pkey="k">Verify you are human</div>'
        assert detect_challenge(403, {}, body) == ChallengeType.ARKOSE

    def test_arkoselabs_on_200_login_page(self):
        """Arkose enforcement widget embedded in a normal 200 login page."""
        body = (
            '<html><head><script src="//company-api.arkoselabs.com/v2/'
            '9F35E182-C93C-EBCC-A31D-CF8ED317B996/api.js"'
            ' data-callback="setupEnforcement"></script></head>'
            '<body><form>Login</form></body></html>'
        )
        assert detect_challenge(200, {}, body) == ChallengeType.ARKOSE

    def test_funcaptcha_on_200(self):
        """FunCaptcha's legacy embed on a 200 page (the script loads it)."""
        body = (
            '<div id="FunCaptcha">Solve the puzzle</div>'
            '<script src="https://funcaptcha.com/fc/api/?onload=loadFunCaptcha"'
            " async defer></script>"
        )
        assert detect_challenge(200, {}, body) == ChallengeType.ARKOSE

    def test_arkoselabs_large_page_not_detected(self):
        """Large 200 page with arkoselabs is real content, not a challenge."""
        body = 'arkoselabs.com mentioned in article ' + 'x' * 120_000
        assert detect_challenge(200, {}, body) is None

    def test_arkoselabs_on_429(self):
        """Arkose on 429 rate limit."""
        body = '<script src="//client-api.arkoselabs.com/v2/KEY/api.js"></script>'
        assert detect_challenge(429, {}, body) == ChallengeType.ARKOSE


# ---------------------------------------------------------------------------
# hCaptcha
# ---------------------------------------------------------------------------


class TestHCaptcha:
    def test_hcaptcha_403_detected(self):
        """403 + hcaptcha.com body → HCAPTCHA."""
        body = '<script src="https://hcaptcha.com/1/api.js"></script>'
        assert detect_challenge(403, {}, body) == ChallengeType.HCAPTCHA

    def test_hcaptcha_429_h_captcha(self):
        """429 + h-captcha class → HCAPTCHA."""
        body = '<div class="h-captcha" data-sitekey="abc"></div>'
        assert detect_challenge(429, {}, body) == ChallengeType.HCAPTCHA

    def test_hcaptcha_200_not_detected(self):
        """200 + hcaptcha markers → None (not a gate, could be a form)."""
        body = (
            '<html><head><script src="https://hcaptcha.com/1/api.js">'
            '</script></head><body>Verify</body></html>'
        )
        assert detect_challenge(200, {}, body) is None

    def test_hcaptcha_200_widget_id_not_detected(self):
        """200 + data-hcaptcha-widget-id → None (embedded form)."""
        body = '<div data-hcaptcha-widget-id="abc">Verify</div>'
        assert detect_challenge(200, {}, body) is None

    def test_hcaptcha_in_js_only_challenges(self):
        from wafer._challenge import JS_ONLY_CHALLENGES
        assert ChallengeType.HCAPTCHA in JS_ONLY_CHALLENGES


# ---------------------------------------------------------------------------
# reCAPTCHA
# ---------------------------------------------------------------------------


class TestReCaptcha:
    def test_recaptcha_403_detected(self):
        """403 + g-recaptcha body → RECAPTCHA."""
        body = '<div class="g-recaptcha" data-sitekey="abc"></div>'
        assert detect_challenge(403, {}, body) == ChallengeType.RECAPTCHA

    def test_recaptcha_403_google_url(self):
        """403 + google.com/recaptcha script → RECAPTCHA."""
        body = '<script src="https://www.google.com/recaptcha/api.js"></script>'
        assert detect_challenge(403, {}, body) == ChallengeType.RECAPTCHA

    def test_recaptcha_200_not_detected(self):
        """200 + recaptcha markers → None (not a gate, could be a form)."""
        body = (
            '<html><head><script src="https://www.google.com/recaptcha/'
            'api.js"></script></head><body>Verify</body></html>'
        )
        assert detect_challenge(200, {}, body) is None

    def test_recaptcha_200_g_recaptcha_div_not_detected(self):
        """200 + g-recaptcha div → None (embedded form)."""
        body = '<div class="g-recaptcha" data-sitekey="abc">Solve</div>'
        assert detect_challenge(200, {}, body) is None

    def test_recaptcha_in_js_only_challenges(self):
        from wafer._challenge import JS_ONLY_CHALLENGES
        assert ChallengeType.RECAPTCHA in JS_ONLY_CHALLENGES


# ---------------------------------------------------------------------------
# Vendor markers at a block status (issue #4's class)
# ---------------------------------------------------------------------------

# The types the 403/429 body arms name. A page quoting their markers is none
# of them; the generic-JS fallback (a small page with a script of its own)
# applies to it as to any other page.
_BODY_MARKER_TYPES = frozenset({
    ChallengeType.AKAMAI,
    ChallengeType.ARKOSE,
    ChallengeType.AWSWAF,
    ChallengeType.CLOUDFLARE_BLOCK,
    ChallengeType.DATADOME,
    ChallengeType.HCAPTCHA,
    ChallengeType.IMPERVA,
    ChallengeType.KASADA,
    ChallengeType.PERIMETERX,
    ChallengeType.RECAPTCHA,
})

# What a forum post about each vendor quotes: its markers in the text, the
# vendor's markup as a code sample, and a link.
_VENDOR_QUOTES = {
    "datadome": (
        "DataDome answers with its datadome cookie and loads dd.js",
        '<script src="https://js.datadome.co/tags.js"></script>'
        '<script src="/dd.js"></script>',
        "https://js.datadome.co/tags.js",
    ),
    "perimeterx": (
        "PerimeterX (HUMAN, human.security) shows a Press & Hold button",
        '<div id="px-captcha"></div>'
        '<script src="//client.perimeterx.net/PXabc/main.min.js"></script>',
        "https://www.perimeterx.com/whywasiblocked",
    ),
    "imperva": (
        "Request unsuccessful. Incapsula incident ID: 1-2. Powered by Imperva",
        '<iframe id="main-iframe" src="/_Incapsula_Resource?CWUDNSAI=9"></iframe>',
        "https://www.imperva.com/",
    ),
    "kasada": (
        "Kasada's KPSDK loads ips.js, newer sites /p.js",
        "<script>KPSDK.configure([])</script>"
        '<script src="/149e9513-01fa/2d206a39-8ed7/ips.js"></script>',
        "https://cdn.example/149e9513-01fa/2d206a39-8ed7/p.js",
    ),
    "awswaf": (
        "AWS WAF sets aws-waf-token once awsWafJsChallenge has run",
        '<script>window.gokuProps = {"key": "AQID"};'
        "window.awsWafCookieDomainList = [];</script>"
        '<script src="/awsWafJsChallenge.js"></script>',
        "https://docs.example/waf/aws-waf-token.html",
    ),
    "arkose": (
        "Arkose Labs (FunCaptcha) loads from arkoselabs.com",
        '<div id="funcaptcha-container"></div>'
        '<script src="https://client-api.arkoselabs.com/v2/KEY/api.js"></script>',
        "https://client-api.arkoselabs.com/v2/KEY/api.js",
    ),
    "hcaptcha": (
        "Add a div with class h-captcha and load hcaptcha.com/1/api.js",
        '<div class="h-captcha" data-sitekey="k"></div>'
        '<script src="https://js.hcaptcha.com/1/api.js"></script>',
        "https://www.hcaptcha.com/",
    ),
    "recaptcha": (
        "Add a g-recaptcha div and load google.com/recaptcha/api.js",
        '<div class="g-recaptcha" data-sitekey="k"></div>'
        '<script src="https://www.google.com/recaptcha/api.js"></script>',
        "https://www.google.com/recaptcha/admin",
    ),
    "akamai": (
        "Akamai's pixel sets bazadebezolkohpepadr",
        '<script>var bazadebezolkohpepadr="1052098316"</script>',
        "https://docs.example/akam/bazadebezolkohpepadr",
    ),
    "cloudflare block": (
        "The block page loads /cdn-cgi/styles/cf.errors.css",
        '<link rel="stylesheet" id="cf_styles-css"'
        ' href="/cdn-cgi/styles/cf.errors.css">',
        "https://docs.example/cdn-cgi/styles/cf.errors.css",
    ),
}


def _forum_thread(text: str, markup: str, link: str) -> str:
    """A forum thread asking about a vendor, as the forum serves it: its own
    stylesheet and scripts, the post's text, its code sample escaped, a link,
    the post's raw text in a data block, and replies (over 50 KB, past the
    generic-JS fallback)."""
    post = (
        f"<p>{html.escape(text)}.</p><pre><code>{html.escape(markup)}</code></pre>"
        f'<p>See <a href="{html.escape(link)}">{html.escape(link)}</a>.</p>'
    )
    raw = json.dumps({"raw": f"{text}\n\n```\n{markup}\n```\n{link}"})
    reply = '<article class="reply"><p>' + "Same here since last week. " * 40
    return (
        "<!DOCTYPE html><html><head><title>Blocked after a few requests</title>"
        f'<meta name="description" content="{html.escape(text)}">'
        '<link rel="stylesheet" href="/assets/forum-7c1e.css">'
        '<script src="/assets/forum-7c1e.js" defer></script>'
        '<script>window.Forum = {"topicId": 4123, "title": "Blocked after a'
        ' few requests"};</script></head><body>'
        f'<article class="post">{post}</article>'
        + (reply + "</p></article>") * 50
        + '<script type="application/json" id="post-raw">'
        + raw.replace("<", "\\u003c")
        + "</script></body></html>"
    )


class TestVendorMarkersAtABlockStatus:
    """The 403/429 body arms count a vendor's markers only where the page acts
    on them: in a script it runs, a URL its tags load, or its own element's
    id or class. A page writing about the vendor has them in its text, code
    samples, links and data blocks."""

    @pytest.mark.parametrize(
        ("vendor", "status"),
        # Each at the statuses its arm reads: Akamai's sensor global and
        # Cloudflare's block only at 403, AWS WAF's challenge also at 202.
        [("akamai", 403), ("cloudflare block", 403), ("awswaf", 202)]
        + [
            (vendor, status)
            for vendor in sorted(_VENDOR_QUOTES)
            if vendor not in ("akamai", "cloudflare block")
            for status in (403, 429)
        ],
    )
    def test_a_forum_thread_quoting_a_vendor_is_content(self, vendor, status):
        page = _forum_thread(*_VENDOR_QUOTES[vendor])
        assert len(page) > 50_000
        verdict = detect_challenge(status, {"content-type": "text/html"}, page)
        assert verdict is None

    @pytest.mark.parametrize(
        ("status", "cookie"), [(403, None), (429, None), (429, "_abck=x; Path=/")]
    )
    def test_wafer_docs_at_a_block_status_are_no_vendor_challenge(
        self, status, cookie
    ):
        """README.md served at 403 or 429 read as DataDome, and so did
        docs/ref-akamai.md at 429 with an _abck cookie. Those two also as
        they are: a document whose code samples hold vendor markup unescaped
        (ref-perimeterx.md's px-captcha mount) is that markup to a browser."""
        headers = {"content-type": "text/html"}
        if cookie is not None:
            headers["set-cookie"] = cookie
        verdicts = {}
        for doc in _wafer_docs():
            pages = _doc_as_served(doc)
            if doc.name in ("README.md", "ref-akamai.md"):
                pages["as is"] = doc.read_text()
            for shape, page in pages.items():
                verdict = detect_challenge(status, dict(headers), page)
                if verdict in _BODY_MARKER_TYPES:
                    verdicts[(doc.name, shape)] = verdict
        assert verdicts == {}

    @pytest.mark.parametrize(
        "script",
        [
            '<script src="/static/add.js"></script>',
            '<script src="/js/tips.js"></script>',
            '<script>fetch("/api/p.json")</script>',
        ],
    )
    def test_a_longer_file_name_is_not_the_vendor_file(self, script):
        """dd.js is DataDome's, ips.js and p.js Kasada's: add.js, tips.js
        and p.json are not."""
        body = f"<html><head>{script}</head><body>Forbidden</body></html>"
        assert detect_challenge(403, {}, body) is ChallengeType.GENERIC_JS

    @pytest.mark.parametrize(
        ("page", "expected"),
        [
            # Imperva's block: the loader in an iframe, the text its content.
            (
                '<html style="height:100%"><head><META NAME="ROBOTS" CONTENT='
                '"NOINDEX, NOFOLLOW"></head><body style="margin:0px;height:100%">'
                '<iframe id="main-iframe" src="/_Incapsula_Resource?CWUDNSAI=24&'
                'xinfo=1&incident_id=2&edet=15&cinfo=3&rpinfo=0&mth=GET" '
                'frameborder=0 width="100%" height="100%">Request unsuccessful. '
                "Incapsula incident ID: 2</iframe></body></html>",
                ChallengeType.IMPERVA,
            ),
            # Imperva's reese interstitial, reduced: the hooks run, the loader
            # is named only in a CSS url (support.lutron.com, 2026-12-09).
            (
                "<html><head><script>window.reeseSkipExpirationCheck = true;"
                '</script></head><body><div id="interstitial-inprogress"><style>'
                '#interstitial-inprogress { background: url("/_Incapsula_Resource'
                '?NWFURVBO=images/error_pages/bg.png"); }</style></div></body></html>',
                ChallengeType.IMPERVA,
            ),
            # DataDome's tag, loaded by its inline snippet.
            (
                "<html><head><script>!function(a,b,c,d,e,f){a.ddjskey=e;"
                "a.ddoptions=f||null;var m=b.createElement(c),n=b.getElementsBy"
                "TagName(c)[0];m.async=1,m.src=d,n.parentNode.insertBefore(m,n)}"
                '(window,document,"script","https://js.datadome.co/tags.js",'
                '"KEY",{ajaxListenerPath:true});</script></head><body></body></html>',
                ChallengeType.DATADOME,
            ),
            # DataDome's tag as a first-party file the page preloads.
            (
                '<html><head><link rel="preload" href="/assets/dd.js" as="script">'
                "</head><body></body></html>",
                ChallengeType.DATADOME,
            ),
            # Kasada's 429: the SDK global, then ips.js with its query.
            (
                "<!DOCTYPE html><html><head><script>window.KPSDK={};KPSDK.now="
                "typeof performance!=='undefined'&&performance.now?performance.now"
                ".bind(performance):Date.now.bind(Date);KPSDK.start=KPSDK.now();"
                '</script><script src="/149e9513-01fa-4fb0/2d206a39-8ed7/ips.js?'
                'tkrm_alpekz_s1.3=0Ab"></script></head><body></body></html>',
                ChallengeType.KASADA,
            ),
            # A rendered widget: hCaptcha's frame, reCAPTCHA's response field.
            (
                '<html><body><div><iframe src="https://newassets.hcaptcha.com/'
                'captcha/v1/abc/static/hcaptcha.html#frame=checkbox"></iframe>'
                "</div></body></html>",
                ChallengeType.HCAPTCHA,
            ),
            (
                '<html><body><div id="widget"><textarea id="g-recaptcha-response" '
                'name="g-recaptcha-response"></textarea></div><script src="https://'
                'www.recaptcha.net/recaptcha/api.js?render=explicit"></script>'
                "</body></html>",
                ChallengeType.RECAPTCHA,
            ),
        ],
    )
    def test_real_pages_still_detect(self, page, expected):
        for status in (403, 429):
            assert detect_challenge(status, {}, page) == expected

    @pytest.mark.parametrize(
        ("element", "expected"),
        [
            # A name merely holding a vendor's mount name is the page's own.
            ('<div class="no-h-captcha">', None),
            ('<div id="hide-px-captcha">', None),
            # The mount among the element's other class names still is one.
            (
                '<div class="form-row h-captcha" data-sitekey="k">',
                ChallengeType.HCAPTCHA,
            ),
        ],
    )
    def test_a_mount_is_a_whole_id_or_class_name(self, element, expected):
        body = f"<html><body>{element}Forbidden</div></body></html>"
        assert detect_challenge(403, {"content-type": "text/html"}, body) is expected


_GOOGLE_SORRY = (
    "<html><head><title>https://www.google.com/search?q=x&amp;sei=abc</title>"
    "</head><body><form id=\"captcha-form\" action=\"index\" method=\"post\">"
    "<script src=\"https://www.google.com/recaptcha/enterprise.js\"></script>"
    "<div id=\"recaptcha\" class=\"g-recaptcha\" data-sitekey=\"k\"></div>"
    "<input type=\"hidden\" name=\"q\" value=\"EgR\">"
    "<input type=\"hidden\" name=\"continue\" "
    "value=\"https://www.google.com/search?q=x&amp;sei=abc\"></form></body></html>"
)


class TestGoogleSorryPage:
    """Google's "unusual traffic" reCAPTCHA page is a challenge at any status.

    It is served as 429 after a redirect, but a render captured it under a
    200 document after a solve and returned it as the search results.
    """

    @pytest.mark.parametrize("status", [200, 429])
    def test_detected_at_any_status(self, status):
        assert detect_challenge(status, {}, _GOOGLE_SORRY) == ChallengeType.RECAPTCHA

    def test_single_quoted_attributes(self):
        body = _GOOGLE_SORRY.replace('"', "'")
        assert detect_challenge(200, {}, body) == ChallengeType.RECAPTCHA

    def test_a_page_with_a_recaptcha_form_is_not_the_sorry_page(self):
        # A contact form with a widget and a redirect field, but not Google's
        # captcha form, stays content at 200.
        body = (
            '<form id="contact"><div class="g-recaptcha" data-sitekey="k">'
            '</div><input type="hidden" name="continue" value="/thanks"></form>'
        )
        assert detect_challenge(200, {}, body) is None

    @pytest.mark.parametrize(
        "form, field",
        [
            (
                '<form id="captcha-form" action="index" method="post">',
                '<!-- <input type="hidden" name="continue" value="/search"> -->',
            ),
            (
                '<!-- <form id="captcha-form" action="index"> --><form id="c">',
                '<input type="hidden" name="continue" value="/thanks">',
            ),
        ],
    )
    def test_the_form_and_its_field_must_be_the_page_own(self, form, field):
        # Either half quoted in a comment made the page the sorry page; with
        # 5xx bodies classified a 503 error page would go to the browser.
        body = (
            f'<html><body><h1>Bad Gateway</h1>{form}<div class="g-recaptcha"'
            f' data-sitekey="k"></div>{field}</form></body></html>'
        )
        assert detect_challenge(503, {}, body) is None

    def test_a_large_page_quoting_the_markup_is_not_the_sorry_page(self):
        body = "<html><body>" + "result " * 10_000 + _GOOGLE_SORRY + "</body></html>"
        assert detect_challenge(200, {}, body) is None


class TestGoogleSearchGuard:
    _SHELL = (
        '<noscript><meta content="0;url=/httpservice/retry/enablejs"></noscript>'
        '<script>var g="knitsail";</script>'
        '<script>var challenge_version=1;document.cookie="SG_SS=";</script>'
    )

    def test_detected_only_on_google_search(self):
        assert detect_challenge(
            200, {}, self._SHELL, url="https://www.google.com/search?q=x"
        ) == ChallengeType.SEARCHGUARD

    def test_not_detected_on_other_hosts_or_paths(self):
        assert detect_challenge(
            200, {}, self._SHELL, url="https://example.com/search?q=x"
        ) is None
        assert detect_challenge(
            200, {}, self._SHELL, url="https://www.google.com/"
        ) is None

    def test_inline_and_browser_fallback_classifications(self):
        assert ChallengeType.SEARCHGUARD in INLINE_CHALLENGES
        assert ChallengeType.SEARCHGUARD in JS_ONLY_CHALLENGES


# ---------------------------------------------------------------------------
# Generic JS Challenge
# ---------------------------------------------------------------------------


class TestGenericJS:
    def test_403_with_script_small_body(self):
        body = '<html><head><script>document.cookie="test=1";</script></head></html>'
        assert detect_challenge(403, {}, body) == ChallengeType.GENERIC_JS

    def test_429_with_script_small_body(self):
        body = '<html><head><script src="/challenge.js"></script></head></html>'
        assert detect_challenge(429, {}, body) == ChallengeType.GENERIC_JS

    def test_403_large_body_not_generic(self):
        """Large 403 pages are real error pages, not JS challenges."""
        body = (
            "<html><head><script>analytics();</script></head>"
            + "x" * 60_000
            + "</html>"
        )
        assert detect_challenge(403, {}, body) is None

    def test_403_no_script_not_generic(self):
        """403 without script tag is a normal error page."""
        body = '<html><body>Access Denied</body></html>'
        assert detect_challenge(403, {}, body) is None


# ---------------------------------------------------------------------------
# Negative cases: normal responses not misclassified
# ---------------------------------------------------------------------------


class TestNegativeCases:
    def test_200_empty_body(self):
        assert detect_challenge(200, {}, "") is None

    def test_200_normal_html(self):
        body = (
            "<html><head><title>My Page</title></head>"
            "<body>Hello world</body></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_200_with_script_not_challenge(self):
        """Normal 200 page with scripts is not a challenge."""
        body = (
            '<html><head><script src="/app.js"></script>'
            "</head><body>Real content</body></html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_404_not_challenge(self):
        body = '<html><body>Page not found</body></html>'
        assert detect_challenge(404, {}, body) is None

    def test_500_not_challenge(self):
        body = '<html><body>Internal server error</body></html>'
        assert detect_challenge(500, {}, body) is None

    def test_403_plain_text_access_denied(self):
        """Plain 'access denied' without WAF markers is not classified."""
        body = '<html><body><h1>403 Forbidden</h1><p>Access denied.</p></body></html>'
        assert detect_challenge(403, {}, body) is None

    def test_301_redirect_not_challenge(self):
        headers = {"location": "https://example.com/new"}
        assert detect_challenge(301, headers, "") is None

    def test_200_large_page_with_amazon_text(self):
        """Large page should not be detected as challenge."""
        body = (
            "<html><body>Amazon.com: Great Product"
            " - Continue shopping for more</body>"
            + "x" * 100_000
            + "</html>"
        )
        assert detect_challenge(200, {}, body) is None

    def test_200_with_cf_ray_header_no_challenge(self):
        """cf-ray header alone (without cf-mitigated) is not a challenge."""
        headers = {"cf-ray": "abc123"}
        assert detect_challenge(200, headers, "Normal content") is None

    def test_cookie_name_substring_not_false_positive(self):
        """Cookie names that contain WAF names as substrings should not match."""
        # 'my_abck_token' contains '_abck' but is not an Akamai cookie
        headers = _h(set_cookie="my_abck_token=abc; Path=/")
        assert detect_challenge(403, headers, "") is None

    def test_px_cookie_value_not_false_positive(self):
        """WAF name in cookie value (not name) should not match."""
        headers = _h(set_cookie="session=contains_px3_data; Path=/")
        assert detect_challenge(403, headers, "") is None


# ---------------------------------------------------------------------------
# Priority / ordering tests
# ---------------------------------------------------------------------------


class TestDetectionPriority:
    def test_cf_mitigated_takes_priority_over_body(self):
        """Header-based CF detection should fire before any body checks."""
        headers = {"cf-mitigated": "challenge", "set-cookie": "datadome=x; Path=/"}
        body = '<script>datadome</script>'
        assert detect_challenge(403, headers, body) == ChallengeType.CLOUDFLARE

    def test_acw_before_generic_js(self):
        """ACW detection should fire before generic JS fallback."""
        body = "<script>var arg1='abc'; acw_sc__v2('test');</script>"
        assert detect_challenge(403, {}, body) == ChallengeType.ACW

    def test_pow_before_generic_js(self):
        """A PoW gate on 403 is the puzzle, not an unclassified JS page."""
        assert detect_challenge(403, {}, _POW_GATE_BODY) == ChallengeType.POW

    def test_specific_waf_before_generic(self):
        """Specific WAF detection should fire before generic JS."""
        headers = _h(set_cookie="datadome=abc; Path=/")
        body = '<script>datadome challenge</script>'
        assert detect_challenge(403, headers, body) == ChallengeType.DATADOME


class TestRadwareRedirectScheme:
    """Only a web redirect can be a Radware challenge hop."""

    def test_non_web_scheme_is_ignored(self):
        for loc in ("ftp://perfdrive.com/", "javascript:alert(1)//perfdrive.com"):
            assert detect_challenge(302, _h(location=loc), "") is None

    def test_http_and_https_both_match(self):
        for loc in ("https://validate.perfdrive.com/x",
                    "http://validate.perfdrive.com/x"):
            assert detect_challenge(302, _h(location=loc), "") == ChallengeType.RADWARE

    def test_userinfo_cannot_spoof_the_host(self):
        """The real host wins: userinfo before '@' is not the destination."""
        spoof = "https://validate.perfdrive.com@evil.example/"
        assert detect_challenge(302, _h(location=spoof), "") is None
        # ...and the converse is a genuine Radware host, so it does match.
        real = "https://evil.example@validate.perfdrive.com/"
        assert detect_challenge(302, _h(location=real), "") == ChallengeType.RADWARE


# ---------------------------------------------------------------------------
# eBay (www.ebay.ca, 2026-11-03)
# ---------------------------------------------------------------------------

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_EBAY_SPLASH = (_FIXTURES / "ebay_splash_challenge_2026-11-03.html").read_text()
_EBAY_REFUSAL = (_FIXTURES / "ebay_akamai_refusal_2026-11-03.html").read_text()
# /splashui/captcha, reached from a cold sign-in redirect (www.ebay.com,
# 2026-12-11); per-session tokens replaced.
_EBAY_CAPTCHA = (_FIXTURES / "ebay_splash_captcha_2026-12-11.html").read_text()


class TestEbay:
    def test_splash_challenge_served_as_200(self):
        # Reached through a 307 to /splashui/challenge; it read as content.
        from wafer._challenge import is_ebay_splash_challenge

        assert is_ebay_splash_challenge(_EBAY_SPLASH)
        assert (
            detect_challenge(200, {"content-type": "text/html"}, _EBAY_SPLASH)
            == ChallengeType.GENERIC_JS
        )

    def test_splash_survives_dom_serialization(self):
        # A browser's DOM escapes the logger payload's quotes.
        from wafer._challenge import is_ebay_splash_challenge

        serialized = _EBAY_SPLASH.replace('"', "&quot;")
        assert is_ebay_splash_challenge(serialized)

    @pytest.mark.parametrize(
        "page, expected",
        [
            # Its bundle loaded by its own script instead of a tag: still the
            # splash.
            (
                _EBAY_SPLASH.replace(
                    '<link rel="stylesheet" href="https://ir.ebaystatic.com/rs/c/'
                    'challenge-Gu9EeBcN.css">',
                    "",
                )
                .replace(
                    '<script src="https://ir.ebaystatic.com/rs/c/challenge-'
                    'Nx2aWCID.js"></script>',
                    "",
                )
                .replace(
                    '<script src="https://ir.ebaystatic.com/rs/c/challenge-'
                    '3Oav2Vzb.js"></script>',
                    "<script>var s=document.createElement('script');s.src="
                    "'https://ir.ebaystatic.com/rs/c/challenge-3Oav2Vzb.js';"
                    "document.body.appendChild(s)</script>",
                ),
                True,
            ),
            # Only its first 60 KB are read (the page is 13 KB).
            ("<!--" + "x" * 60_000 + "-->" + _EBAY_SPLASH, False),
        ],
        ids=["bundle-from-a-script", "markers-past-the-read"],
    )
    def test_splash_is_read_as_before(self, page, expected):
        from wafer._challenge import is_ebay_splash_challenge

        assert "/rs/c/challenge-" in page
        assert is_ebay_splash_challenge(page) is expected

    def test_splash_markers_absent_from_a_results_page(self):
        from wafer._challenge import is_ebay_splash_challenge

        page = (
            "<html><head><title>USB C Cable for sale | eBay</title></head>"
            "<body>" + "<li class=s-item>cable</li>" * 500 + "</body></html>"
        )
        assert not is_ebay_splash_challenge(page)
        assert detect_challenge(200, {"content-type": "text/html"}, page) is None

    def test_akamai_refusal_names_akamai_by_its_cookies(self):
        headers = {
            "content-type": "text/html",
            "server": "AkamaiGHost",
            "set-cookie": "bm_s=YAAQ; bm_so=AE89~YAAQ",
        }
        assert detect_challenge(403, headers, _EBAY_REFUSAL) == ChallengeType.AKAMAI

    def test_a_captcha_page_served_as_text_is_content(self):
        # render() reads a text resource's own bytes, a saved page among them.
        headers = {"content-type": "text/plain"}
        assert detect_challenge(200, headers, _EBAY_CAPTCHA) is None

    def test_akamai_refusal_of_a_session_that_has_its_cookies(self):
        # The edge then sets bm_s alone (www.ebay.com, 2026-12-12). It read as
        # generic_js, whose wait never reloads the page.
        headers = {
            "content-type": "text/html",
            "server": "AkamaiGHost",
            "set-cookie": "bm_s=YAAQ",
        }
        assert detect_challenge(403, headers, _EBAY_REFUSAL) == ChallengeType.AKAMAI
        # A site's own 403 through the same edge, which refreshes bm_s too.
        own = "<html><title>Forbidden</title><script src='/app.js?v=3'></script></html>"
        assert detect_challenge(403, headers, own) != ChallengeType.AKAMAI
        # Akamai's address in another attribute, and another cookie's name.
        uuid = "0b6d1c5e-3c1f-4a57-9b7e-2f1d0c9a8e11"
        elsewhere = ('data-src="{}"', ':src="{}"', """data-config="a src='{}'\"""")
        for place in elsewhere:
            attribute = place.format(f"/a/b?v={uuid}")
            page = f'<script {attribute} src="/app.js"></script>'
            assert detect_challenge(403, headers, page) != ChallengeType.AKAMAI
        other = {**headers, "set-cookie": "shop_bm_s=1; Path=/"}
        assert detect_challenge(403, other, _EBAY_REFUSAL) != ChallengeType.AKAMAI

    def test_refusal_without_its_cookies_stays_generic(self):
        assert (
            detect_challenge(403, {"content-type": "text/html"}, _EBAY_REFUSAL)
            == ChallengeType.GENERIC_JS
        )

    def test_splash_is_never_a_browser_passthrough(self):
        from wafer.browser._solver import _is_passthrough_challenge_html

        assert _is_passthrough_challenge_html(_EBAY_SPLASH)

    def test_captcha_served_as_200_is_ebay_captcha(self):
        # Reached through a 307 to /splashui/captcha; it read as content
        # (fetchaller, 2026-12-10).
        verdict = detect_challenge(
            200,
            {"content-type": "text/html; charset=utf-8"},
            _EBAY_CAPTCHA,
            url="https://www.ebay.com/splashui/captcha?ap=1&appName=orch",
        )
        assert verdict == ChallengeType.EBAY_CAPTCHA

    def test_captcha_is_never_a_browser_passthrough(self):
        from wafer.browser._solver import _is_passthrough_challenge_html

        assert _is_passthrough_challenge_html(_EBAY_CAPTCHA)


class TestOddMarkup:
    def test_an_endless_number_in_an_attribute_is_read_as_a_browser_does(self):
        # Python reads no number past 4300 digits, and raised out of get().
        page = f'<script type="&#{"9" * 5000};">datadome</script>'
        headers = {"content-type": "text/html"}
        assert detect_challenge(403, headers, page) is None

    def test_a_long_run_of_spaces_in_a_link_is_read_once(self):
        # Read two ways at once, these took minutes.
        page = f"<p>datadome</p><link rel={' ' * 100_000}icon href=/favicon.ico>"
        assert detect_challenge(403, {"content-type": "text/html"}, page) is None

    def test_an_encoded_space_separates_class_names(self):
        page = "<html><body><div class='g-recaptcha&#32;widget'></div></body></html>"
        found = detect_challenge(403, {"content-type": "text/html"}, page)
        assert found == ChallengeType.RECAPTCHA
