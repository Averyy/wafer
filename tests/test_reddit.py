"""New Reddit anonymous-session bootstrap tests."""

import asyncio
import logging
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest

from tests.conftest import (
    AsyncMockClient,
    AsyncMockResponse,
    MockJar,
    MockResponse,
    make_async_session,
    make_sync_session,
)
from wafer._cookies import CookieCache
from wafer._errors import RequestBlocked, ResponseTooLarge, WaferTimeout
from wafer._solvers import (
    REDDIT_CACHE_DOMAIN,
    REDDIT_SOLVE_ORIGIN,
    REDDIT_VERIFICATION_MAX_BYTES,
    is_reddit_captcha_gate,
    is_reddit_verification,
    parse_reddit_verification,
    reddit_cookie_names,
    reddit_has_cookie_evidence,
    reddit_solve_origin,
)
from wafer._urls import url_for_log

_JSON_URL = "https://api.reddit.com/r/homelab/hot"
_OLD_JSON_URL = "https://old.reddit.com/r/homelab/hot.json?limit=1"
_HTML_URL = "https://www.reddit.com/r/homelab/"
_TOKEN = "t" * 64
_FIXTURES = Path(__file__).parent / "fixtures"
_SEED = "AbC123xYz987LmNo"

_REDDIT_GATE_BODY = (
    "<body class=theme-beta><style>:root{--rem360:22.5rem}</style>"
    "You've been blocked by network security.</body>"
)
_GATE_HEADERS = {
    "content-type": "text/html",
    "set-cookie": [
        "csv=2; Max-Age=63072000; Domain=.reddit.com; Path=/",
        "edgebucket=edge; Max-Age=63072000; "
        "Domain=.reddit.com; Path=/",
    ],
}
_SOLVED_HEADERS = {
    "set-cookie": [
        "loid=anon; Max-Age=63072000; Domain=.reddit.com; Path=/",
        "token_v2=token; Max-Age=63072000; "
        "Domain=.reddit.com; Path=/",
        "session_tracker=session; Domain=.reddit.com; Path=/",
        "csrf_token=csrf; Domain=.reddit.com; Path=/",
    ],
}


def _verification_html(
    *,
    action="/",
    method="GET",
    token=_TOKEN,
    seed=_SEED,
):
    return f"""
    <!doctype html>
    <html>
      <head><title>Reddit - Please wait for verification</title></head>
      <body>
        <form action="{action}" method="{method}">
          <input type="hidden" name="solution" value="">
          <input type="hidden" name="js_challenge" value="1">
          <input type="hidden" name="token" value="{token}">
          <input type="hidden" name="jsc_orig_r" value="">
        </form>
        <script>
          document.addEventListener("DOMContentLoaded", async () => {{
            var e = document.forms[0],
              n = await(async e=>e+e)('{seed}');
            e.elements.namedItem("solution").value = n;
            e.requestSubmit();
          }});
        </script>
      </body>
    </html>
    """


class _UnreadableResponse(MockResponse):
    def text(self):
        raise AssertionError("solver response body must not be read")

    def bytes(self):
        raise AssertionError("solver response body must not be read")

    def stream(self):
        raise AssertionError("solver response body must not be read")


class _AsyncUnreadableResponse(AsyncMockResponse):
    async def text(self):
        raise AssertionError("solver response body must not be read")

    async def bytes(self):
        raise AssertionError("solver response body must not be read")

    def stream(self):
        raise AssertionError("solver response body must not be read")


def _gate_response(body=_REDDIT_GATE_BODY):
    return MockResponse(403, _GATE_HEADERS, body)


def _solved_response():
    return _UnreadableResponse(200, _SOLVED_HEADERS)


def _async_gate_response():
    return AsyncMockResponse(403, _GATE_HEADERS, _REDDIT_GATE_BODY)


def _async_solved_response():
    return _AsyncUnreadableResponse(200, _SOLVED_HEADERS)


def _oversize_home_page():
    return "<html><title>Reddit</title>" + "x" * REDDIT_VERIFICATION_MAX_BYTES


def _add_anonymous_cookies(jar):
    for name in ("loid", "token_v2"):
        jar.add(f"{name}=v; Domain=reddit.com; Path=/", REDDIT_SOLVE_ORIGIN)


class _RecordingBrowserSolver:
    proxy_server = None
    browser_identity = None

    def __init__(self, result=None):
        self.calls = []
        self.result = result

    def solve(self, url, challenge_type=None, **kwargs):
        self.calls.append((url, challenge_type, kwargs))
        return self.result

    async def asolve(self, url, challenge_type=None, **kwargs):
        self.calls.append((url, challenge_type, kwargs))
        return self.result

    def close(self):
        pass


def _browser_result(*names, response=None):
    return SimpleNamespace(
        cookies=[
            {
                "name": name,
                "value": f"{name}-value",
                "domain": ".reddit.com",
                "path": "/",
                "expires": time.time() + 3600,
            }
            for name in names
        ],
        user_agent="Chrome/149.0.0.0",
        browser_version="149.0.7827.201",
        extras=None,
        response=response,
    )


def _assert_reddit_browser_call(solver):
    assert len(solver.calls) == 1
    url, challenge_type, kwargs = solver.calls[0]
    assert url == _JSON_URL
    assert challenge_type == "reddit"
    assert kwargs["embedder"] == REDDIT_SOLVE_ORIGIN
    assert kwargs["replay"] is None
    # The root HTML is internal solve overhead, never the returned body.
    assert "max_size" not in kwargs


def _assert_submission_url(url):
    parsed = urlparse(url)
    assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == (
        REDDIT_SOLVE_ORIGIN
    )
    assert parse_qs(parsed.query, keep_blank_values=True) == {
        "solution": [_SEED + _SEED],
        "js_challenge": ["1"],
        "token": [_TOKEN],
        "jsc_orig_r": [""],
    }


class TestRedditVerificationParser:
    @pytest.mark.parametrize(
        "url",
        [
            "https://reddit.com/r/python.json",
            "https://www.reddit.com/r/python/hot.json",
            "https://old.reddit.com/r/python/hot.json",
            "https://api.reddit.com/r/python/hot",
            "https://API.Reddit.COM./r/python/hot",
        ],
    )
    def test_all_reddit_hosts_solve_only_on_new_reddit(self, url):
        assert reddit_solve_origin(url) == REDDIT_SOLVE_ORIGIN

    @pytest.mark.parametrize(
        "url",
        [
            "https://reddit.com.evil.test/r/python.json",
            "https://notreddit.com/r/python.json",
            "https://example.com/?next=reddit.com",
            "not-a-url",
        ],
    )
    def test_non_reddit_hosts_rejected(self, url):
        assert reddit_solve_origin(url) is None

    def test_valid_document_derives_solution_without_javascript(self):
        result = parse_reddit_verification(_verification_html())
        assert result is not None
        assert result.action_url == REDDIT_SOLVE_ORIGIN
        assert dict(result.fields) == {
            "solution": _SEED + _SEED,
            "js_challenge": "1",
            "token": _TOKEN,
            "jsc_orig_r": "",
        }

    def test_direct_same_origin_path_is_detection_only(self):
        html = _verification_html(action="/r/homelab/")

        assert is_reddit_verification(html)
        assert parse_reddit_verification(html) is None

    def test_cross_origin_action_is_never_a_verification(self):
        html = _verification_html(action="https://evil.test/")

        assert not is_reddit_verification(html)

    def test_safe_field_order_and_escaped_root_action_are_accepted(self):
        html = _verification_html(action="&#47;")
        first = '<input type="hidden" name="solution" value="">'
        last = '<input type="hidden" name="jsc_orig_r" value="">'
        html = html.replace(first, "__FIRST__").replace(
            last, first
        ).replace("__FIRST__", last)

        result = parse_reddit_verification(html)

        assert result is not None
        assert dict(result.fields)["solution"] == _SEED + _SEED

    @pytest.mark.parametrize(
        "html",
        [
            _verification_html(action="https://evil.test/"),
            _verification_html(action="https://old.reddit.com/"),
            _verification_html(action="/other"),
            _verification_html(action="/?next=evil"),
            _verification_html(method="POST"),
            _verification_html(seed="not-valid!"),
            _verification_html(seed="a" * 129),
            "<html><title>Reddit</title><body>normal homepage</body></html>",
            _verification_html().replace("<form", "<section").replace(
                "</form>", "</section>"
            ),
            _verification_html().replace(
                "await(async e=>e+e)", "await(async e=>e)"
            ),
            # Any other computation is never guessed at.
            _verification_html().replace("e=>e+e", "e=>e+e+e"),
            _verification_html().replace("e=>e+e", 'e=>e+"x"'),
            _verification_html().replace(
                "e=>e+e", 'e=>e.split("").reverse().join("")'
            ),
            # The filled field must be one of the form's empty fields.
            _verification_html().replace(
                'namedItem("solution")', 'namedItem("js_challenge")'
            ),
            _verification_html().replace(
                'namedItem("solution")', 'namedItem("missing")'
            ),
            _verification_html().replace(
                "e.requestSubmit();",
                'e.elements.namedItem("token").value = n; e.requestSubmit();',
            ),
            _verification_html().replace("e.requestSubmit();", ""),
            # Every submitted field hidden, with plain names and values, 2-8.
            _verification_html().replace(
                'type="hidden" name="js_challenge"', 'type="text" name="js_challenge"'
            ),
            _verification_html().replace('name="jsc_orig_r"', 'name="bad name"'),
            _verification_html(token="t" * 300),
            _verification_html().replace(
                '<input type="hidden" name="js_challenge" value="1">', ""
            ).replace('<input type="hidden" name="token" value="' + _TOKEN + '">', "")
            .replace('<input type="hidden" name="jsc_orig_r" value="">', ""),
            _verification_html().replace(
                "</form>",
                "".join(
                    f'<input type="hidden" name="x{i}" value="1">' for i in range(6)
                )
                + "</form>",
            ),
            _verification_html().replace(
                "n = await(async e=>e+e)('"
                + _SEED
                + "');",
                "n = await(async e=>e+e)('"
                + _SEED
                + "') + await(async x=>x+x)('OtherSeed');",
            ),
            # Form data the browser would build differently from the parse.
            _verification_html().replace(
                "</form>", '<select name="s"><option value="1"></select></form>'
            ),
            _verification_html().replace(
                "</form>", '<textarea name="t"></textarea></form>'
            ),
            _verification_html().replace(
                'name="js_challenge" value="1"',
                'name="js_challenge" value="1" disabled',
            ),
            _verification_html().replace(
                "</body>", '<input type="hidden" form="f" name="x" value="1"></body>'
            ),
        ],
    )
    def test_unrecognized_or_unsafe_document_is_rejected(self, html):
        assert parse_reddit_verification(html) is None

    def test_live_capture_2026_09_27(self):
        """Reddit's current page: title "Reddit" and a jsc_token field."""
        page = (_FIXTURES / "reddit_verification_2026-09-27.html").read_text()
        verification = parse_reddit_verification(page)
        assert verification is not None
        assert list(verification.fields) == [
            ("solution", "e4c625ca8ffc7858" * 2),
            ("js_challenge", "1"),
            ("jsc_token", "0123456789abcdef" * 4),
            ("jsc_orig_r", ""),
        ]

    @pytest.mark.parametrize(
        "html",
        [
            # Wording and naming Reddit may change without changing the challenge.
            _verification_html().replace(
                "Reddit - Please wait for verification", "Reddit"
            ),
            _verification_html().replace("<title>", "<title>Something else "),
            _verification_html().replace('name="token"', 'name="jsc_token"'),
            _verification_html(token="short"),
            _verification_html().replace(
                '<input type="hidden" name="jsc_orig_r" value="">', ""
            ),
            _verification_html().replace(
                '<input type="hidden" name="jsc_orig_r" value="">',
                '<input type="hidden" name="jsc_orig_r" value="">'
                '<input type="hidden" name="extra" value="/r/python%2F">',
            ),
            _verification_html().replace("e.requestSubmit();", "e.submit();"),
            # Syntax a rewrite or minifier produces for the same doubling.
            _verification_html().replace("async e=>e+e", "async (e)=>e+e"),
            _verification_html().replace("async e=>e+e", "(e)=>{return e+e}"),
            _verification_html().replace(
                "async e=>e+e", "async function(e){return e+e;}"
            ),
            _verification_html().replace(f"('{_SEED}')", f"(`{_SEED}`)"),
            _verification_html().replace(
                'e.elements.namedItem("solution")', 'e.elements["solution"]'
            ),
            _verification_html().replace(
                'e.elements.namedItem("solution")', "e.elements.solution"
            ),
            _verification_html().replace(
                'e.elements.namedItem("solution")',
                "e.querySelector('[name=solution]')",
            ),
            # Controls a submitter-less requestSubmit() leaves out, and a
            # <noscript> fallback form, do not count.
            _verification_html().replace(
                "</form>", '<input type="submit" value="Continue"></form>'
            ),
            _verification_html().replace(
                "<body>", "<body><noscript><form action=/x></form></noscript>"
            ),
        ],
    )
    def test_cosmetic_changes_still_parse(self, html):
        verification = parse_reddit_verification(html)
        assert verification is not None
        fields = dict(verification.fields)
        assert fields["solution"] == _SEED + _SEED

    def test_oversized_document_is_not_parsed(self):
        assert parse_reddit_verification(_oversize_verification_html()) is None

    @pytest.mark.parametrize(
        "script",
        [
            "(e=>" + " " * 60_000,
            "(function(e){return " + " " * 60_000,
            "((e)=>{return " + " " * 60_000,
            "(e=>e+e" + " " * 60_000,
            "(async" + " " * 60_000,
            "(" + "a" * 60_000,
            "(e=> e + e " * 5_000,
            ".elements" + " " * 60_000,
            "querySelector('[name=" + " " * 60_000,
        ],
    )
    def test_hostile_script_parses_in_linear_time(self, script):
        """Whitespace runs must not make the calculation regex backtrack."""
        page = (
            '<form action="/" method="GET">'
            '<input type="hidden" name="solution" value="">'
            '<input type="hidden" name="x" value="1"></form>'
            f"<script>{script}</script>"
        )
        start = time.perf_counter()
        assert parse_reddit_verification(page) is None
        assert time.perf_counter() - start < 0.5

    def test_duplicate_field_is_rejected(self):
        duplicate = _verification_html().replace(
            '<input type="hidden" name="jsc_orig_r" value="">',
            '<input type="hidden" name="token" value="'
            + _TOKEN
            + '">',
        )
        assert parse_reddit_verification(duplicate) is None

    def test_cookie_evidence_is_response_scoped_and_name_only(self):
        names = reddit_cookie_names(
            [b"loid=secret; Path=/", "token_v2=secret; Path=/"]
        )
        assert names == {"loid", "token_v2"}
        assert reddit_has_cookie_evidence(names)
        assert not reddit_has_cookie_evidence({"loid"})
        assert not reddit_has_cookie_evidence({"csv", "edgebucket"})


class TestRedditBootstrapSync:
    @patch("wafer._sync.time.sleep")
    def test_cold_html_verification_bootstraps_then_replays_original(
        self, mock_sleep
    ):
        real_html = "<html><title>homelab</title><main>real</main></html>"
        responses = [
            MockResponse(
                200,
                {"content-type": "text/html"},
                _verification_html(),
            ),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            MockResponse(
                200,
                {"content-type": "text/html"},
                real_html,
            ),
        ]
        session, mock = make_sync_session(
            responses,
            max_rotations=0,
        )

        resp = session.get(_HTML_URL)

        assert resp.status_code == 200
        assert resp.text == real_html
        assert resp.inline_solves == 1
        assert resp.rotations == 0
        assert [entry[1] for entry in mock.request_log[:2]] == [
            _HTML_URL,
            REDDIT_SOLVE_ORIGIN,
        ]
        _assert_submission_url(mock.request_log[2][1])
        assert mock.request_log[3][1] == _HTML_URL

    @patch("wafer._sync.time.sleep")
    def test_cold_html_gate_can_exceed_final_response_cap(
        self, mock_sleep
    ):
        real_html = "<html>ok</html>"
        responses = [
            MockResponse(
                200,
                {"content-type": "text/html"},
                _verification_html(),
                content_length=len(_verification_html()),
            ),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            MockResponse(
                200,
                {"content-type": "text/html"},
                real_html,
            ),
        ]
        session, _ = make_sync_session(
            responses,
            max_response_size=len(real_html),
            max_rotations=0,
        )

        resp = session.get(_HTML_URL)

        assert resp.text == real_html
        assert len(resp.content) <= len(real_html)

    @patch("wafer._sync.time.sleep")
    def test_cold_old_json_uses_new_reddit_then_replays_original(
        self, mock_sleep
    ):
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            MockResponse(
                200,
                {"content-type": "application/json"},
                '{"kind":"Listing"}',
            ),
        ]
        session, mock = make_sync_session(
            responses, max_rotations=0
        )

        resp = session.get(_OLD_JSON_URL)

        assert resp.json()["kind"] == "Listing"
        assert resp.inline_solves == 1
        assert resp.rotations == 0
        assert [entry[1] for entry in mock.request_log[:2]] == [
            _OLD_JSON_URL,
            REDDIT_SOLVE_ORIGIN,
        ]
        _assert_submission_url(mock.request_log[2][1])
        assert mock.request_log[3][1] == _OLD_JSON_URL
        assert all(
            url == _OLD_JSON_URL or "old.reddit.com" not in url
            for _, url, _ in mock.request_log
        )

    @patch("wafer._sync.time.sleep")
    def test_origin_cookie_fast_path_does_not_read_or_submit(
        self, mock_sleep
    ):
        responses = [
            _gate_response(),
            _UnreadableResponse(200, _SOLVED_HEADERS),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, mock = make_sync_session(responses)

        resp = session.get(_JSON_URL)

        assert resp.status_code == 200
        assert mock.request_count == 3
        assert mock.request_log[1][1] == REDDIT_SOLVE_ORIGIN
        assert mock.request_log[2][1] == _JSON_URL

    @patch("wafer._sync.time.sleep")
    def test_malformed_verification_is_not_submitted_or_repeated(
        self, mock_sleep
    ):
        malformed = _verification_html().replace("e=>e+e", "e=>e+e+e")
        responses = [
            _gate_response(),
            MockResponse(200, {}, malformed),
            _gate_response(),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, mock = make_sync_session(responses, max_rotations=2)

        resp = session.get(_JSON_URL)

        assert resp.status_code == 200
        assert resp.inline_solves == 0
        assert resp.rotations == 2
        assert sum(
            url == REDDIT_SOLVE_ORIGIN
            for _, url, _ in mock.request_log
        ) == 1

    @patch("wafer._sync.time.sleep")
    def test_failed_exact_bootstrap_falls_back_to_browser_origin(
        self,
        mock_sleep,
    ):
        solver = _RecordingBrowserSolver(
            _browser_result("loid", "token_v2")
        )
        session, mock = make_sync_session(
            [
                _gate_response(),
                MockResponse(
                    200,
                    {"content-type": "text/html"},
                    "<html>not a valid verification</html>",
                ),
                MockResponse(
                    200,
                    {"content-type": "application/json"},
                    "{}",
                ),
            ],
            max_rotations=0,
            browser_solver=solver,
            solve_origin="https://wrong.example/",
        )

        resp = session.get(_JSON_URL)

        assert resp.status_code == 200
        assert resp.json() == {}
        assert resp.rotations == 0
        assert mock.request_count == 3
        assert session._fingerprint.pinned is False
        _assert_reddit_browser_call(solver)

    @patch("wafer._sync.time.sleep")
    def test_failed_exact_bootstrap_preserves_transport_rotation(
        self,
        mock_sleep,
    ):
        solver = _RecordingBrowserSolver()
        session, _ = make_sync_session(
            [
                _gate_response(),
                MockResponse(
                    200,
                    {"content-type": "text/html"},
                    "<html>not a valid verification</html>",
                ),
                MockResponse(
                    200,
                    {"content-type": "application/json"},
                    "{}",
                ),
            ],
            max_rotations=1,
            browser_solver=solver,
        )

        resp = session.get(_JSON_URL)

        assert resp.status_code == 200
        assert resp.json() == {}
        assert resp.rotations == 1
        _assert_reddit_browser_call(solver)

    @patch("wafer._sync.time.sleep")
    def test_browser_fallback_requires_authoritative_cookie_evidence(
        self,
        mock_sleep,
    ):
        solver = _RecordingBrowserSolver(
            _browser_result("csv", "edgebucket")
        )
        session, mock = make_sync_session(
            [
                _gate_response(),
                MockResponse(200, {}, "<html>unknown verification</html>"),
            ],
            max_rotations=0,
            browser_solver=solver,
        )

        resp = session.get(_JSON_URL)

        assert resp.status_code == 403
        assert resp.challenge_type == "reddit"
        assert mock.request_count == 2
        assert mock.cookie_jar.added == [
            (bytes(raw).decode("utf-8"), _JSON_URL)
            for raw in _gate_response().headers.get_all("set-cookie")
        ]
        _assert_reddit_browser_call(solver)

    @patch("wafer._sync.time.sleep")
    def test_browser_fallback_replays_original_method_and_body(
        self,
        mock_sleep,
    ):
        solver = _RecordingBrowserSolver(
            _browser_result("loid", "csv")
        )
        session, mock = make_sync_session(
            [
                _gate_response(),
                MockResponse(200, {}, "<html>unknown verification</html>"),
                MockResponse(200, {"content-type": "application/json"}, "{}"),
            ],
            max_rotations=0,
            browser_solver=solver,
        )

        resp = session.post(_JSON_URL, json={"limit": 1})

        assert resp.status_code == 200
        assert mock.request_log[0][0] == mock.request_log[-1][0]
        assert mock.request_log[0][2]["json"] == {"limit": 1}
        assert mock.request_log[-1][2]["json"] == {"limit": 1}
        _assert_reddit_browser_call(solver)

    @patch("wafer._sync.time.sleep")
    def test_browser_fallback_never_returns_html_for_json_request(
        self,
        mock_sleep,
    ):
        captured_html = SimpleNamespace(
            url=REDDIT_SOLVE_ORIGIN,
            status=200,
            headers={"content-type": "text/html"},
            body=b"<html>browser homepage</html>",
            set_cookie=[],
        )
        solver = _RecordingBrowserSolver(
            _browser_result(
                "loid",
                "token_v2",
                response=captured_html,
            )
        )
        session, mock = make_sync_session(
            [
                _gate_response(),
                MockResponse(200, {}, "<html>unknown verification</html>"),
                MockResponse(
                    200,
                    {"content-type": "application/json"},
                    '{"source":"wreq"}',
                ),
            ],
            max_rotations=0,
            browser_solver=solver,
        )

        resp = session.get(_JSON_URL)

        assert resp.json() == {"source": "wreq"}
        assert resp.url == _JSON_URL
        assert mock.request_log[-1][1] == _JSON_URL

    @patch("wafer._sync.time.sleep")
    def test_browser_fallback_uses_canonical_cookie_cache(
        self,
        mock_sleep,
        tmp_path,
    ):
        cache = CookieCache(str(tmp_path))
        solver = _RecordingBrowserSolver(
            _browser_result("loid", "token_v2")
        )
        session, _ = make_sync_session(
            [
                _gate_response(),
                MockResponse(200, {}, "<html>unknown verification</html>"),
                MockResponse(200, {"content-type": "application/json"}, "{}"),
            ],
            max_rotations=0,
            browser_solver=solver,
            cookie_cache=cache,
        )

        assert session.get(_JSON_URL).status_code == 200

        assert {
            cookie["name"]
            for cookie in cache.load(REDDIT_CACHE_DOMAIN)
        } == {"csv", "edgebucket", "loid", "token_v2"}
        assert cache.load("api.reddit.com") == []

    @patch("wafer._sync.time.sleep")
    def test_submission_requires_response_cookie_evidence(
        self, mock_sleep
    ):
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _UnreadableResponse(
                200,
                {"set-cookie": "session_tracker=x; Path=/"},
            ),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, mock = make_sync_session(responses, max_rotations=1)

        resp = session.get(_JSON_URL)

        assert resp.status_code == 200
        assert resp.inline_solves == 0
        assert resp.rotations == 1
        assert mock.request_count == 4

    @patch("wafer._sync.time.sleep")
    def test_verification_over_internal_cap_fails_closed(
        self, mock_sleep
    ):
        oversized = _verification_html() + "x" * (REDDIT_VERIFICATION_MAX_BYTES + 1024)
        responses = [
            _gate_response(),
            MockResponse(200, {}, oversized),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, mock = make_sync_session(responses, max_rotations=1)

        resp = session.get(_JSON_URL)

        assert resp.status_code == 200
        assert resp.inline_solves == 0
        assert mock.request_count == 3

    def test_deadline_is_recomputed_before_submission(self):
        class SlowVerificationClient:
            cookie_jar = MockJar()

            def __init__(self):
                self.urls = []

            def get(self, url, **kwargs):
                self.urls.append(url)
                time.sleep(0.02)
                return MockResponse(200, {}, _verification_html())

        session, _ = make_sync_session([_gate_response()])
        client = SlowVerificationClient()
        session._client = client

        with pytest.raises(WaferTimeout):
            session._try_reddit_bootstrap(
                _JSON_URL,
                time.monotonic() + 0.01,
                0.01,
            )

        assert client.urls == [REDDIT_SOLVE_ORIGIN]

    def test_expired_deadline_prevents_first_verification_leg(self):
        session, mock = make_sync_session([_gate_response()])

        with pytest.raises(WaferTimeout):
            session._try_reddit_bootstrap(
                _JSON_URL,
                time.monotonic() - 1,
                0.01,
            )

        assert mock.request_count == 0

    @patch("wafer._sync.time.sleep")
    def test_transport_logs_do_not_expose_solved_values(
        self, mock_sleep, caplog
    ):
        caplog.set_level(logging.DEBUG, logger="wafer")
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            RuntimeError("submission transport failed"),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        resp = session.get(_JSON_URL)

        assert resp.status_code == 200
        assert _TOKEN not in caplog.text
        assert _SEED not in caplog.text
        assert _SEED + _SEED not in caplog.text
        assert resp.history == []

    @patch("wafer._sync.time.sleep")
    def test_internal_gate_cap_does_not_change_final_response_cap(
        self, mock_sleep
    ):
        large_gate = (
            "<body class=theme-beta>"
            + "x" * (190 * 1024)
            + "You've been blocked by network security.</body>"
        )
        responses = [
            MockResponse(
                403,
                _GATE_HEADERS,
                large_gate,
                content_length=len(large_gate),
            ),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(
            responses,
            max_response_size=1024,
        )

        resp = session.get(_JSON_URL)

        assert resp.status_code == 200
        assert len(resp.content) <= 1024

    @patch("wafer._sync.time.sleep")
    def test_durable_cookies_share_canonical_namespace(
        self, mock_sleep, tmp_path
    ):
        cache = CookieCache(str(tmp_path))
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, cookie_cache=cache)

        session.get(_OLD_JSON_URL)

        names = {
            cookie["name"]
            for cookie in cache.load(REDDIT_CACHE_DOMAIN)
        }
        assert names == {"csv", "edgebucket", "loid", "token_v2"}
        assert cache.load("old.reddit.com") == []

        hydrated, hydrated_mock = make_sync_session(
            [MockResponse(200, {}, "{}")],
            cookie_cache=cache,
        )
        hydrated._hydrate_jar_from_cache()
        hydrated_names = {
            cookie.name for cookie in hydrated_mock.cookie_jar.get_all()
        }
        assert hydrated_names == names

    def test_rotation_clears_all_reddit_namespaces(self, tmp_path):
        cache = CookieCache(str(tmp_path))
        durable = [
            "cookie=value; Max-Age=3600; Domain=.reddit.com; Path=/"
        ]
        for domain in (
            REDDIT_CACHE_DOMAIN,
            "old.reddit.com",
            "api.reddit.com",
        ):
            cache.save_from_headers(
                domain, durable, f"https://{domain}/"
            )
        cache.save_from_headers(
            "example.com",
            ["keep=value; Max-Age=3600; Path=/"],
            "https://example.com/",
        )
        session, _ = make_sync_session(
            [MockResponse(200, {}, "{}")],
            cookie_cache=cache,
        )

        session._clear_cached_cookies("old.reddit.com")

        assert set(cache.list_domains()) == {"example.com"}

    def test_explicit_old_reddit_login_wall_is_returned_unchanged(self):
        body = "<html><title>Log in</title>Log in to continue</html>"
        session, mock = make_sync_session(
            [MockResponse(200, {"content-type": "text/html"}, body)]
        )

        resp = session.get("https://old.reddit.com/")

        assert resp.status_code == 200
        assert resp.text == body
        assert mock.request_count == 1
        assert mock.request_log[0][1] == "https://old.reddit.com/"


class TestRedditRefusedJson:
    """Reddit refuses anonymous JSON to logged-out web sessions even after the
    bootstrap establishes the anonymous cookie set (measured 2026-10-31; a
    fresh real Chrome gets the same 403). A gate that survives a solved
    bootstrap, or one on a read refused to every logged-out client, is a
    block: no rotation or browser can change it."""

    _THREAD = "https://www.reddit.com/comments/abc123.json?limit=3"
    _GQL = "https://gql-fed.reddit.com/"

    @patch("wafer._sync.time.sleep")
    def test_gate_after_a_solved_bootstrap_is_a_block(self, mock_sleep):
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            _gate_response(),
        ]
        session, mock = make_sync_session(responses, max_rotations=2)

        with pytest.raises(RequestBlocked) as exc:
            session.get(_OLD_JSON_URL)

        assert exc.value.challenge_type == "reddit"
        assert exc.value.status_code == 403
        assert exc.value.response.rotations == 0
        assert mock.request_count == 4
        assert session.reddit_bootstrap_state()["successes"] == 1

    @patch("wafer._sync.time.sleep")
    def test_gate_after_a_solved_bootstrap_is_returned_without_rotations(
        self, mock_sleep
    ):
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            _gate_response(),
        ]
        session, mock = make_sync_session(responses, max_rotations=0)
        resp = session.get(_OLD_JSON_URL)
        assert resp.status_code == 403
        assert resp.challenge_type == "reddit"
        assert mock.request_count == 4

    @pytest.mark.parametrize(
        ("method", "url", "kwargs"),
        [
            ("GET", _THREAD, {}),
            ("GET", "https://www.reddit.com/user/spez/about.json", {}),
            ("POST", _GQL, {"json": {"operationName": "PostComments"}}),
        ],
    )
    def test_final_gate_skips_the_bootstrap(self, method, url, kwargs):
        session, mock = make_sync_session([_gate_response()], max_rotations=2)
        with pytest.raises(RequestBlocked):
            session.request(method, url, **kwargs)
        assert mock.request_count == 1
        assert session.reddit_bootstrap_state()["attempts"] == 0

    def test_blocked_gate_still_fits_the_response_cap(self):
        session, _ = make_sync_session([_gate_response()], max_rotations=0)
        with pytest.raises(ResponseTooLarge):
            session.get(self._THREAD, max_response_size=16)

    def test_html_thread_still_bootstraps(self):
        """A 403 on a thread page (not a JSON read) is still a challenge."""
        html_thread = "https://www.reddit.com/r/Python/comments/abc123/a_post/"
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            MockResponse(200, {"content-type": "text/html"}, "<html>post</html>"),
        ]
        session, mock = make_sync_session(responses, max_rotations=0)
        with patch("wafer._sync.time.sleep"):
            resp = session.get(html_thread)
        assert resp.status_code == 200
        assert session.reddit_bootstrap_state()["successes"] == 1

    @patch("wafer._sync.time.sleep")
    def test_later_json_reads_do_not_bootstrap_again(self, mock_sleep):
        """One solved bootstrap whose replay was refused is enough: later
        anonymous JSON reads end at their gate, with no bootstrap and no
        browser, so a held route never becomes a bootstrap per read."""
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            _gate_response(),
            _gate_response(),
            _gate_response(),
        ]
        session, mock = make_sync_session(responses, max_rotations=2)
        with pytest.raises(RequestBlocked):
            session.get(_OLD_JSON_URL)
        assert mock.request_count == 4
        for other in (_JSON_URL, "https://www.reddit.com/r/homelab/new.json"):
            with pytest.raises(RequestBlocked):
                session.get(other)
        assert mock.request_count == 6
        assert session.reddit_bootstrap_state()["attempts"] == 1

    @patch("wafer._sync.time.sleep")
    def test_home_page_for_a_set_up_session_ends_the_read(self, mock_sleep):
        """With the anonymous cookies in place Reddit serves its whole home
        page (646 KB, 2026-12-24) where a cold session gets the verification."""
        solver = _RecordingBrowserSolver()
        session, mock = make_sync_session(
            [
                _gate_response(),
                MockResponse(200, {}, _oversize_home_page()),
                _gate_response(),
            ],
            max_rotations=2,
            browser_solver=solver,
            use_cookie_jar=True,
        )
        _add_anonymous_cookies(mock.cookie_jar)

        with pytest.raises(RequestBlocked):
            session.get(_OLD_JSON_URL)

        assert mock.request_count == 3
        assert solver.calls == []
        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "established"

    @patch("wafer._async.asyncio.sleep")
    async def test_async_home_page_for_a_set_up_session_ends_the_read(
        self, mock_sleep
    ):
        solver = _RecordingBrowserSolver()
        session, mock = make_async_session(
            [
                _async_gate_response(),
                AsyncMockResponse(200, {}, _oversize_home_page()),
                _async_gate_response(),
            ],
            max_rotations=2,
            browser_solver=solver,
            use_cookie_jar=True,
        )
        _add_anonymous_cookies(mock.cookie_jar)

        with pytest.raises(RequestBlocked):
            await session.get(_OLD_JSON_URL)

        assert mock.request_count == 3
        assert solver.calls == []

    @patch("wafer._async.asyncio.sleep")
    async def test_home_page_read_across_a_rotation_starts_no_browser(
        self, mock_sleep
    ):
        solver = _RecordingBrowserSolver()
        replacement = AsyncMockClient(
            [_async_solved_response(), _async_gate_response()]
        )

        class _RotatedMidBody(AsyncMockResponse):
            def stream(self):
                session._client = replacement
                session._client_generation += 1
                return super().stream()

        session, mock = make_async_session(
            [
                _async_gate_response(),
                _RotatedMidBody(200, {}, _oversize_home_page()),
            ],
            max_rotations=0,
            browser_solver=solver,
            use_cookie_jar=True,
        )
        _add_anonymous_cookies(mock.cookie_jar)

        await session.get(_OLD_JSON_URL)

        assert solver.calls == []
        assert replacement.request_count == 2

    @pytest.mark.parametrize("signed_in", ["header", "cookie"])
    @patch("wafer._sync.time.sleep")
    def test_a_signed_in_json_read_keeps_the_browser(self, mock_sleep, signed_in):
        solver = _RecordingBrowserSolver()
        session, mock = make_sync_session(
            [
                _gate_response(),
                MockResponse(200, {}, _oversize_home_page()),
                _gate_response(),
            ],
            max_rotations=0,
            browser_solver=solver,
            use_cookie_jar=True,
        )
        _add_anonymous_cookies(mock.cookie_jar)
        headers = {}
        if signed_in == "header":
            headers["Authorization"] = "Bearer t"
        else:
            mock.cookie_jar.add(
                "reddit_session=v; Domain=reddit.com; Path=/", REDDIT_SOLVE_ORIGIN
            )

        session.get(_OLD_JSON_URL, headers=headers)

        assert len(solver.calls) == 1

    @patch("wafer._sync.time.sleep")
    def test_html_still_bootstraps_after_a_refused_json_read(self, mock_sleep):
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            _gate_response(),
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            MockResponse(200, {"content-type": "text/html"}, "<html>page</html>"),
        ]
        session, mock = make_sync_session(responses, max_rotations=0)
        session.get(_OLD_JSON_URL)
        resp = session.get(_HTML_URL)
        assert resp.status_code == 200
        assert session.reddit_bootstrap_state()["attempts"] == 2

    @patch("wafer._sync.time.sleep")
    def test_account_reads_are_not_held_by_an_anonymous_refusal(self, mock_sleep):
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            _gate_response(),
            MockResponse(200, {"content-type": "application/json"}, '{"kind":"t2"}'),
        ]
        session, mock = make_sync_session(responses, max_rotations=0)
        session.get(_OLD_JSON_URL)
        resp = session.get(_JSON_URL, headers={"Authorization": "Bearer user"})
        assert resp.status_code == 200

    async def test_async_later_json_reads_do_not_bootstrap_again(self):
        responses = [
            _async_gate_response(),
            AsyncMockResponse(200, {}, _verification_html()),
            _async_solved_response(),
            _async_gate_response(),
            _async_gate_response(),
        ]
        session, mock = make_async_session(responses, max_rotations=2)
        with patch("wafer._async.asyncio.sleep"):
            with pytest.raises(RequestBlocked):
                await session.get(_OLD_JSON_URL)
            with pytest.raises(RequestBlocked):
                await session.get(_JSON_URL)
        assert mock.request_count == 5

    @patch("wafer._async.asyncio.sleep")
    async def test_async_gate_after_a_solved_bootstrap_is_a_block(self, mock_sleep):
        responses = [
            _async_gate_response(),
            AsyncMockResponse(200, {}, _verification_html()),
            _async_solved_response(),
            _async_gate_response(),
        ]
        session, mock = make_async_session(responses, max_rotations=2)
        with pytest.raises(RequestBlocked):
            await session.get(_OLD_JSON_URL)
        assert mock.request_count == 4

    async def test_async_final_gate_skips_the_bootstrap(self):
        session, mock = make_async_session(
            [_async_gate_response()], max_rotations=2
        )
        with pytest.raises(RequestBlocked):
            await session.get(self._THREAD)
        assert mock.request_count == 1


class TestRedditLiveShape:
    """The page Reddit serves since 2026-09-27 (title "Reddit", jsc_token),
    solved inline without a browser."""

    _PAGE = (_FIXTURES / "reddit_verification_2026-09-27.html").read_text()

    def _assert_submitted(self, url):
        parsed = urlparse(url)
        assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == REDDIT_SOLVE_ORIGIN
        assert parse_qs(parsed.query, keep_blank_values=True) == {
            "solution": ["e4c625ca8ffc7858" * 2],
            "js_challenge": ["1"],
            "jsc_token": ["0123456789abcdef" * 4],
            "jsc_orig_r": [""],
        }

    @staticmethod
    def _assert_leg_shapes(log):
        """Captured from Chrome 153: the page is fetched like a typed URL, and
        its script's requestSubmit() is a same-origin navigation from the page
        with no user activation (so no Sec-Fetch-User)."""
        page_kw, submit_kw = log[1][2], log[2][2]
        page_headers = {k.lower(): v for k, v in page_kw["headers"].items()}
        assert "referer" not in page_headers
        assert "default_headers" not in page_kw
        submit = {k.lower(): v for k, v in submit_kw["headers"].items()}
        assert submit_kw["default_headers"] is False
        assert submit["referer"] == REDDIT_SOLVE_ORIGIN
        assert submit["sec-fetch-site"] == "same-origin"
        assert submit["sec-fetch-mode"] == "navigate"
        assert submit["sec-fetch-dest"] == "document"
        assert "sec-fetch-user" not in submit
        assert "cache-control" not in submit
        for name in ("user-agent", "accept", "sec-ch-ua", "accept-language"):
            assert name in submit

    @patch("wafer._sync.time.sleep")
    def test_sync_bootstrap(self, mock_sleep, caplog):
        caplog.set_level(logging.DEBUG, logger="wafer")
        responses = [
            _gate_response(),
            MockResponse(200, {}, self._PAGE),
            _solved_response(),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, mock = make_sync_session(responses, max_rotations=0)
        resp = session.get(_JSON_URL)
        assert resp.status_code == 200
        assert resp.inline_solves == 1
        self._assert_submitted(mock.request_log[2][1])
        self._assert_leg_shapes(mock.request_log)
        assert "0123456789abcdef" not in caplog.text
        assert "e4c625ca8ffc7858" not in caplog.text

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_async_bootstrap(self, mock_sleep, caplog):
        caplog.set_level(logging.DEBUG, logger="wafer")
        responses = [
            _async_gate_response(),
            AsyncMockResponse(200, {}, self._PAGE),
            _async_solved_response(),
            AsyncMockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, mock = make_async_session(responses, max_rotations=0)
        resp = await session.get(_JSON_URL)
        assert resp.status_code == 200
        assert resp.inline_solves == 1
        self._assert_submitted(mock.request_log[2][1])
        self._assert_leg_shapes(mock.request_log)
        assert "0123456789abcdef" not in caplog.text

    def test_browser_never_passes_the_page_through(self):
        from wafer.browser._solver import _is_passthrough_challenge_html

        assert _is_passthrough_challenge_html(self._PAGE)


class TestRedditCaptchaGate:
    """A cold Reddit page can get the reCAPTCHA gate, while the root still
    serves the JS verification: the bootstrap's cookies clear the page, and
    only a captcha that survives it is reported, never returned as content."""

    _GATE = (_FIXTURES / "reddit_captcha_gate_2026-09-27.html").read_text()
    _PAGE = (_FIXTURES / "reddit_verification_2026-09-27.html").read_text()
    _REAL = "<html><title>r/homelab</title><main>real content</main></html>"

    def _gate(self, cls=MockResponse):
        return cls(200, {"content-type": "text/html"}, self._GATE)

    _PARTIAL_GATE = (
        _FIXTURES / "reddit_captcha_gate_partial_2026-10-31.html"
    ).read_text()
    _PARTIAL = (
        "https://www.reddit.com/svc/shreddit/pdp-right-rail/related/worldnews/"
        "t3_1xjs1vh?render-mode=partial"
    )

    @pytest.mark.parametrize(
        "action",
        [
            "/r/Python/?captcha=1",
            "/svc/x?render-mode=partial&amp;captcha=1",
            "/svc/x?render-mode=partial&#38;captcha=1",
            "/svc/x?render-mode=partial&#x26;captcha=1",
            "/svc/x?render-mode=partial&captcha=1",
        ],
    )
    def test_gate_form_is_recognized_with_or_without_a_query(self, action):
        page = self._GATE.replace('action="/r/Python/?captcha=1"', f'action="{action}"')
        assert is_reddit_captcha_gate(page)

    @pytest.mark.parametrize(
        "action",
        ["/r/Python/?notcaptcha=1", "/svc/x?render-mode=partial&amp;xcaptcha=1"],
    )
    def test_other_forms_are_not_the_gate(self, action):
        page = self._GATE.replace('action="/r/Python/?captcha=1"', f'action="{action}"')
        assert not is_reddit_captcha_gate(page)

    @patch("wafer._sync.time.sleep")
    def test_bootstrap_clears_a_cold_partial_captcha(self, mock_sleep):
        """A cold session's first read of a /svc/shreddit/ partial gets the
        gate (its form action keeps the partial's query, so "&" arrives as
        "&amp;"): the bootstrap runs and the partial is replayed."""
        partial = "<faceplate-tracker>46 related posts</faceplate-tracker>"
        session, mock = make_sync_session(
            [
                MockResponse(200, {"content-type": "text/html"}, self._PARTIAL_GATE),
                MockResponse(200, {}, self._PAGE),
                _solved_response(),
                MockResponse(200, {"content-type": "text/html"}, partial),
            ],
            max_rotations=0,
        )
        resp = session.get(self._PARTIAL)
        assert resp.text == partial
        assert resp.challenge_type is None
        state = session.reddit_bootstrap_state()
        assert state["attempts"] == 1 and state["successes"] == 1
        assert state["browser_attempts"] == 0
        assert mock.request_log[-1][1] == self._PARTIAL

    @patch("wafer._sync.time.sleep")
    def test_bootstrap_clears_a_cold_captcha(self, mock_sleep):
        session, mock = make_sync_session(
            [
                self._gate(),
                MockResponse(200, {"content-type": "text/html"}, self._PAGE),
                _solved_response(),
                MockResponse(200, {"content-type": "text/html"}, self._REAL),
            ],
            max_rotations=0,
        )
        resp = session.get(_HTML_URL)
        assert resp.status_code == 200
        assert resp.challenge_type is None
        assert "real content" in resp.text
        assert resp.inline_solves == 1
        urls = [entry[1] for entry in mock.request_log]
        assert urls[0] == _HTML_URL and urls[-1] == _HTML_URL
        assert urls[1] == REDDIT_SOLVE_ORIGIN
        assert session.reddit_bootstrap_state()["last_outcome"] == "established"

    @patch("wafer._sync.time.sleep")
    def test_captcha_that_survives_the_bootstrap_is_reported(self, mock_sleep):
        session, mock = make_sync_session(
            [
                self._gate(),
                MockResponse(200, {"content-type": "text/html"}, self._PAGE),
                _solved_response(),
                self._gate(),
            ],
            max_rotations=0,
        )
        resp = session.get(_HTML_URL)
        assert resp.challenge_type == "recaptcha"
        assert mock.request_count == 4  # one bootstrap, one replay, no loop

    @patch("wafer._sync.time.sleep")
    def test_failed_bootstrap_reports_recaptcha(self, mock_sleep):
        session, mock = make_sync_session(
            [self._gate(), self._gate()], max_rotations=0
        )
        resp = session.get(_HTML_URL)
        assert resp.challenge_type == "recaptcha"
        assert mock.request_count == 2
        assert (
            session.reddit_bootstrap_state()["last_outcome"]
            == "verification_structure"
        )

    @patch("wafer._sync.time.sleep")
    def test_raised_without_rotating_when_rotation_is_allowed(self, mock_sleep):
        from wafer._errors import ChallengeDetected

        session, mock = make_sync_session([self._gate(), self._gate()])
        with pytest.raises(ChallengeDetected) as info:
            session.get(_HTML_URL)
        assert info.value.challenge_type == "recaptcha"
        assert mock.request_count == 2

    def test_small_response_cap_still_reaches_the_bootstrap(self):
        session, mock = make_sync_session(
            [
                MockResponse(
                    200,
                    {"content-type": "text/html"},
                    self._GATE + "<!--" + "x" * 150_000 + "-->",
                ),
                self._gate(),
            ],
            max_rotations=0,
        )
        with pytest.raises(ResponseTooLarge):
            session.get(_HTML_URL, max_response_size=10_000)
        # The oversize gate was still read as overhead and the bootstrap ran;
        # only handing it back to the caller is refused.
        assert mock.request_count == 2
        assert session.reddit_bootstrap_state()["attempts"] == 1

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_async_bootstrap_clears_a_cold_captcha(self, mock_sleep):
        session, mock = make_async_session(
            [
                self._gate(AsyncMockResponse),
                AsyncMockResponse(200, {"content-type": "text/html"}, self._PAGE),
                _async_solved_response(),
                AsyncMockResponse(200, {"content-type": "text/html"}, self._REAL),
            ],
            max_rotations=0,
        )
        resp = await session.get(_HTML_URL)
        assert resp.challenge_type is None
        assert "real content" in resp.text
        assert resp.inline_solves == 1


class TestRedditBootstrapAsync:
    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_cold_html_verification_bootstraps_then_replays_original(
        self, mock_sleep
    ):
        real_html = "<html><title>homelab</title><main>real</main></html>"
        responses = [
            MockResponse(
                200,
                {"content-type": "text/html"},
                _verification_html(),
            ),
            MockResponse(200, {}, _verification_html()),
            _async_solved_response(),
            MockResponse(
                200,
                {"content-type": "text/html"},
                real_html,
            ),
        ]
        session, mock = make_async_session(
            responses,
            max_rotations=0,
        )

        resp = await session.get(_HTML_URL)

        assert resp.status_code == 200
        assert resp.text == real_html
        assert resp.inline_solves == 1
        assert resp.rotations == 0
        assert [entry[1] for entry in mock.request_log[:2]] == [
            _HTML_URL,
            REDDIT_SOLVE_ORIGIN,
        ]
        _assert_submission_url(mock.request_log[2][1])
        assert mock.request_log[3][1] == _HTML_URL

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_cold_html_gate_can_exceed_final_response_cap(
        self, mock_sleep
    ):
        real_html = "<html>ok</html>"
        responses = [
            MockResponse(
                200,
                {"content-type": "text/html"},
                _verification_html(),
                content_length=len(_verification_html()),
            ),
            MockResponse(200, {}, _verification_html()),
            _async_solved_response(),
            MockResponse(
                200,
                {"content-type": "text/html"},
                real_html,
            ),
        ]
        session, _ = make_async_session(
            responses,
            max_response_size=len(real_html),
            max_rotations=0,
        )

        resp = await session.get(_HTML_URL)

        assert resp.text == real_html
        assert len(resp.content) <= len(real_html)

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_cold_json_uses_new_reddit_and_does_not_read_submit_body(
        self, mock_sleep
    ):
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _async_solved_response(),
            MockResponse(
                200,
                {"content-type": "application/json"},
                '{"kind":"Listing"}',
            ),
        ]
        session, mock = make_async_session(
            responses, max_rotations=0
        )

        resp = await session.get(_JSON_URL)

        assert resp.json()["kind"] == "Listing"
        assert resp.inline_solves == 1
        assert resp.rotations == 0
        assert mock.request_log[1][1] == REDDIT_SOLVE_ORIGIN
        _assert_submission_url(mock.request_log[2][1])
        assert mock.request_log[3][1] == _JSON_URL

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_failed_exact_bootstrap_falls_back_to_browser_origin(
        self,
        mock_sleep,
    ):
        solver = _RecordingBrowserSolver(
            _browser_result("loid", "token_v2")
        )
        session, mock = make_async_session(
            [
                _async_gate_response(),
                AsyncMockResponse(
                    200,
                    {"content-type": "text/html"},
                    "<html>not a valid verification</html>",
                ),
                AsyncMockResponse(
                    200,
                    {"content-type": "application/json"},
                    "{}",
                ),
            ],
            max_rotations=0,
            browser_solver=solver,
            solve_origin="https://wrong.example/",
        )

        resp = await session.get(_JSON_URL)

        assert resp.status_code == 200
        assert resp.json() == {}
        assert resp.rotations == 0
        assert mock.request_count == 3
        assert session._fingerprint.pinned is False
        _assert_reddit_browser_call(solver)

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_failed_exact_bootstrap_preserves_transport_rotation(
        self,
        mock_sleep,
    ):
        solver = _RecordingBrowserSolver()
        session, _ = make_async_session(
            [
                _async_gate_response(),
                AsyncMockResponse(
                    200,
                    {"content-type": "text/html"},
                    "<html>not a valid verification</html>",
                ),
                AsyncMockResponse(
                    200,
                    {"content-type": "application/json"},
                    "{}",
                ),
            ],
            max_rotations=1,
            browser_solver=solver,
        )

        resp = await session.get(_JSON_URL)

        assert resp.status_code == 200
        assert resp.json() == {}
        assert resp.rotations == 1
        _assert_reddit_browser_call(solver)

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_browser_fallback_requires_authoritative_cookie_evidence(
        self,
        mock_sleep,
    ):
        solver = _RecordingBrowserSolver(
            _browser_result("csv", "edgebucket")
        )
        session, mock = make_async_session(
            [
                _async_gate_response(),
                AsyncMockResponse(
                    200,
                    {},
                    "<html>unknown verification</html>",
                ),
            ],
            max_rotations=0,
            browser_solver=solver,
        )

        resp = await session.get(_JSON_URL)

        assert resp.status_code == 403
        assert resp.challenge_type == "reddit"
        assert mock.request_count == 2
        _assert_reddit_browser_call(solver)

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_browser_fallback_replays_original_method_and_body(
        self,
        mock_sleep,
    ):
        solver = _RecordingBrowserSolver(
            _browser_result("loid", "csv")
        )
        session, mock = make_async_session(
            [
                _async_gate_response(),
                AsyncMockResponse(
                    200,
                    {},
                    "<html>unknown verification</html>",
                ),
                AsyncMockResponse(
                    200,
                    {"content-type": "application/json"},
                    "{}",
                ),
            ],
            max_rotations=0,
            browser_solver=solver,
        )

        resp = await session.post(_JSON_URL, json={"limit": 1})

        assert resp.status_code == 200
        assert mock.request_log[0][0] == mock.request_log[-1][0]
        assert mock.request_log[0][2]["json"] == {"limit": 1}
        assert mock.request_log[-1][2]["json"] == {"limit": 1}
        _assert_reddit_browser_call(solver)

    @pytest.mark.asyncio
    async def test_lock_wait_uses_request_deadline(self):
        session, _ = make_async_session([_gate_response()])
        held = await session._reddit_bootstrap_lock.acquire()
        try:
            with pytest.raises(WaferTimeout):
                await session.get(_JSON_URL, timeout=0.01)
        finally:
            session._reddit_bootstrap_lock.release(held)

    @pytest.mark.asyncio
    async def test_deadline_is_recomputed_before_async_submission(self):
        class SlowVerificationClient:
            cookie_jar = MockJar()

            def __init__(self):
                self.urls = []

            async def get(self, url, **kwargs):
                self.urls.append(url)
                await asyncio.sleep(0.02)
                return AsyncMockResponse(
                    200, {}, _verification_html()
                )

        session, _ = make_async_session([_gate_response()])
        client = SlowVerificationClient()
        session._client = client

        with pytest.raises(WaferTimeout):
            await session._try_reddit_bootstrap(
                _JSON_URL,
                time.monotonic() + 0.01,
                0.01,
                0,
            )

        assert client.urls == [REDDIT_SOLVE_ORIGIN]
        assert not session._reddit_bootstrap_lock.locked()

    @pytest.mark.asyncio
    async def test_cancellation_releases_bootstrap_lock(self):
        started = asyncio.Event()

        class HangingClient:
            cookie_jar = MockJar()

            async def get(self, url, **kwargs):
                started.set()
                await asyncio.Event().wait()

        session, _ = make_async_session([_gate_response()])
        session._client = HangingClient()
        task = asyncio.create_task(
            session._try_reddit_bootstrap(
                _JSON_URL, None, 30.0, 0
            )
        )
        await started.wait()

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert not session._reddit_bootstrap_lock.locked()

    @pytest.mark.asyncio
    async def test_client_replacement_restarts_on_exact_new_client(self):
        old_started = asyncio.Event()
        release_old = asyncio.Event()

        class OldClient:
            cookie_jar = MockJar()

            def __init__(self):
                self.urls = []

            async def get(self, url, **kwargs):
                self.urls.append(url)
                old_started.set()
                await release_old.wait()
                return AsyncMockResponse(
                    200, {}, _verification_html()
                )

        class NewClient:
            cookie_jar = MockJar()

            def __init__(self):
                self.urls = []

            async def get(self, url, **kwargs):
                self.urls.append(url)
                if url == REDDIT_SOLVE_ORIGIN:
                    return AsyncMockResponse(
                        200, {}, _verification_html()
                    )
                return _async_solved_response()

        old = OldClient()
        new = NewClient()
        session, _ = make_async_session([_gate_response()])
        session._client = old
        task = asyncio.create_task(
            session._try_reddit_bootstrap(
                _JSON_URL, None, 30.0, 0
            )
        )
        await old_started.wait()
        session._client = new
        session._client_generation += 1
        release_old.set()

        solved_generation = await task

        assert solved_generation == session._client_generation
        assert old.urls == [REDDIT_SOLVE_ORIGIN]
        assert new.urls[0] == REDDIT_SOLVE_ORIGIN
        _assert_submission_url(new.urls[1])

    @pytest.mark.asyncio
    async def test_browser_fallback_records_rebuilt_client_generation(self):
        class NewClient:
            cookie_jar = MockJar()

        solver = _RecordingBrowserSolver(
            _browser_result("loid", "token_v2")
        )
        session, _ = make_async_session(
            [
                AsyncMockResponse(
                    200,
                    {},
                    "<html>unknown verification</html>",
                )
            ],
            browser_solver=solver,
        )
        new_client = NewClient()

        def rebuild(**_):
            session._client = new_client
            session._client_generation += 1

        session._rebuild_client = rebuild

        solved_generation = await session._try_reddit_bootstrap(
            _JSON_URL,
            None,
            30.0,
            0,
        )

        assert solved_generation == 1
        assert session._reddit_bootstrap_client_generation == 1
        assert new_client.cookie_jar.get("loid", _JSON_URL) is not None
        assert new_client.cookie_jar.get("token_v2", _JSON_URL) is not None

    @pytest.mark.asyncio
    async def test_cancellation_during_browser_fallback_releases_lock(self):
        started = asyncio.Event()

        class HangingBrowserSolver:
            proxy_server = None
            browser_identity = None

            def solve(self, url, challenge_type=None, **kwargs):
                raise AssertionError("async solver should use asolve")

            async def asolve(self, url, challenge_type=None, **kwargs):
                started.set()
                await asyncio.Event().wait()

        session, _ = make_async_session(
            [
                AsyncMockResponse(
                    200,
                    {},
                    "<html>unknown verification</html>",
                )
            ],
            browser_solver=HangingBrowserSolver(),
        )
        task = asyncio.create_task(
            session._try_reddit_bootstrap(
                _JSON_URL,
                None,
                30.0,
                0,
            )
        )
        await started.wait()

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert not session._reddit_bootstrap_lock.locked()

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_concurrent_cold_requests_share_one_bootstrap(
        self, mock_sleep
    ):
        both_gated = asyncio.Event()

        class ConcurrentClient:
            cookie_jar = MockJar()

            def __init__(self):
                self.urls = []
                self.json_gate_count = 0
                self.origin_count = 0
                self.submit_count = 0
                self.solved = False

            def _remember(self, response, url):
                for raw in response.headers.get_all("set-cookie"):
                    self.cookie_jar.add(bytes(raw).decode(), url)
                return response

            async def request(self, method, url, **kwargs):
                self.urls.append(url)
                if url == _JSON_URL:
                    if self.solved:
                        return AsyncMockResponse(
                            200,
                            {"content-type": "application/json"},
                            "{}",
                        )
                    self.json_gate_count += 1
                    if self.json_gate_count == 2:
                        both_gated.set()
                    else:
                        await both_gated.wait()
                    return self._remember(
                        _async_gate_response(), url
                    )
                raise AssertionError(f"unexpected request: {url}")

            async def get(self, url, **kwargs):
                self.urls.append(url)
                if url == REDDIT_SOLVE_ORIGIN:
                    self.origin_count += 1
                    return AsyncMockResponse(
                        200, {}, _verification_html()
                    )
                self.submit_count += 1
                self.solved = True
                return self._remember(_async_solved_response(), url)

        client = ConcurrentClient()
        session, _ = make_async_session([_gate_response()])
        session._client = client

        first, second = await asyncio.gather(
            session.get(_JSON_URL),
            session.get(_JSON_URL),
        )

        assert first.status_code == second.status_code == 200
        assert client.json_gate_count == 2
        assert client.origin_count == 1
        assert client.submit_count == 1
        assert session._reddit_bootstrap_generation == 1

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_concurrent_inline_failures_share_one_browser_fallback(
        self,
        mock_sleep,
    ):
        both_gated = asyncio.Event()

        class ConcurrentClient:
            cookie_jar = MockJar()

            def __init__(self):
                self.json_gate_count = 0
                self.origin_count = 0

            async def request(self, method, url, **kwargs):
                if url != _JSON_URL:
                    raise AssertionError(f"unexpected request: {url}")
                if (
                    self.cookie_jar.get("loid", url)
                    and self.cookie_jar.get("token_v2", url)
                ):
                    return AsyncMockResponse(
                        200,
                        {"content-type": "application/json"},
                        "{}",
                    )
                self.json_gate_count += 1
                if self.json_gate_count == 2:
                    both_gated.set()
                else:
                    await both_gated.wait()
                return _async_gate_response()

            async def get(self, url, **kwargs):
                assert url == REDDIT_SOLVE_ORIGIN
                self.origin_count += 1
                return AsyncMockResponse(
                    200,
                    {},
                    "<html>unknown verification</html>",
                )

        client = ConcurrentClient()
        solver = _RecordingBrowserSolver(
            _browser_result("loid", "token_v2")
        )
        session, _ = make_async_session(
            [_gate_response()],
            browser_solver=solver,
        )
        session._client = client

        first, second = await asyncio.gather(
            session.get(_JSON_URL),
            session.get(_JSON_URL),
        )

        assert first.status_code == second.status_code == 200
        assert client.json_gate_count == 2
        assert client.origin_count == 1
        assert len(solver.calls) == 1
        assert session._reddit_bootstrap_generation == 1
        assert session._reddit_bootstrap_client_generation == (
            session._client_generation
        )


class _NonUtf8Response(MockResponse):
    """Verification leg whose body is not decodable as UTF-8."""

    def stream(self):
        from tests.conftest import _MockStreamer

        return _MockStreamer(b"\xff\xfe<html>not utf-8</html>")


class _AsyncNonUtf8Response(AsyncMockResponse):
    def stream(self):
        from tests.conftest import _MockStreamer

        return _MockStreamer(b"\xff\xfe<html>not utf-8</html>")


def _oversize_verification_html():
    # Past REDDIT_VERIFICATION_MAX_BYTES so the capped read aborts.
    padding = "x" * (REDDIT_VERIFICATION_MAX_BYTES + 1024)
    return _verification_html() + "<!--" + padding + "-->"


def _assert_value_free(state, caplog):
    """No cookie value, token, or solved solution may be exposed."""
    rendered = repr(state) + caplog.text
    assert _TOKEN not in rendered
    assert _SEED not in rendered
    assert _SEED + _SEED not in rendered
    for value in ("loid-value", "token_v2-value", "token", "csrf"):
        assert f"{value}=" not in rendered.replace("token_v2=", "")


class TestRedditBootstrapDiagnostics:
    """reddit_bootstrap_state() and the named bootstrap failure branches."""

    def test_cold_state_is_empty(self):
        session, _ = make_sync_session([], use_cookie_jar=True)

        assert session.reddit_bootstrap_state() == {
            "attempts": 0,
            "successes": 0,
            "last_outcome": None,
            "last_status": None,
            "last_cookie_names": [],
            "browser_attempts": 0,
            "last_browser_outcome": None,
            "last_browser_budget": None,
            "cookie_names": [],
            "has_cookie_evidence": False,
            "app_reads": 0,
            "app_token_mints": 0,
            "app_fallbacks": 0,
            "app_last_outcome": None,
            "app_last_status": None,
        }

    @patch("wafer._sync.time.sleep")
    def test_success_records_established_with_observed_names(
        self, mock_sleep, caplog
    ):
        caplog.set_level(logging.DEBUG, logger="wafer")
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _solved_response(),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, use_cookie_jar=True)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["attempts"] == 1
        assert state["successes"] == 1
        assert state["last_outcome"] == "established"
        assert state["last_status"] == 200
        assert state["last_cookie_names"] == [
            "csrf_token",
            "loid",
            "session_tracker",
            "token_v2",
        ]
        assert state["has_cookie_evidence"] is True
        _assert_value_free(state, caplog)

    @patch("wafer._sync.time.sleep")
    def test_verification_status_branch(self, mock_sleep, caplog):
        caplog.set_level(logging.WARNING, logger="wafer")
        responses = [
            _gate_response(),
            MockResponse(503, {}, "upstream unavailable"),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "verification_status"
        assert state["last_status"] == 503
        assert state["last_cookie_names"] == []
        assert state["successes"] == 0
        assert (
            f"GET {REDDIT_SOLVE_ORIGIN} answered HTTP 503" in caplog.text
        )
        assert "cookies=none" in caplog.text
        assert caplog.records[0].levelno == logging.WARNING

    @patch("wafer._sync.time.sleep")
    def test_oversize_verification_branch_is_distinct(
        self, mock_sleep, caplog
    ):
        caplog.set_level(logging.WARNING, logger="wafer")
        responses = [
            _gate_response(),
            MockResponse(200, {}, _oversize_verification_html()),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "verification_too_large"
        assert state["last_status"] == 200
        assert (
            f"passed the {REDDIT_VERIFICATION_MAX_BYTES}-byte verification cap"
            in caplog.text
        )
        assert f"bytes={REDDIT_VERIFICATION_MAX_BYTES + 16}" in caplog.text
        _assert_value_free(state, caplog)

    @patch("wafer._sync.time.sleep")
    def test_non_utf8_verification_branch_is_distinct(
        self, mock_sleep, caplog
    ):
        caplog.set_level(logging.WARNING, logger="wafer")
        responses = [
            _gate_response(),
            _NonUtf8Response(200, {}, ""),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "verification_encoding"
        assert "was not UTF-8" in caplog.text
        assert "bytes=24" in caplog.text

    @patch("wafer._sync.time.sleep")
    def test_structure_branch_reports_body_length(self, mock_sleep, caplog):
        caplog.set_level(logging.WARNING, logger="wafer")
        unknown = "<html>unknown verification</html>"
        responses = [
            _gate_response(),
            MockResponse(200, {}, unknown),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "verification_structure"
        assert "no recognizable verification form" in caplog.text
        assert f"bytes={len(unknown)}" in caplog.text

    @patch("wafer._sync.time.sleep")
    def test_submission_status_branch(self, mock_sleep, caplog):
        caplog.set_level(logging.WARNING, logger="wafer")
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _UnreadableResponse(429, {}, ""),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "submission_status"
        assert state["last_status"] == 429
        # The form's action URL as wafer logs a URL a site chose (host and
        # path; only the names of its query's parameters).
        assert (
            f"verification submitted to {url_for_log(REDDIT_SOLVE_ORIGIN)} "
            "answered HTTP 429" in caplog.text
        )
        # The solved query must never reach a log line.
        _assert_value_free(state, caplog)

    @patch("wafer._sync.time.sleep")
    def test_cookie_evidence_branch_reports_observed_names(
        self, mock_sleep, caplog
    ):
        caplog.set_level(logging.WARNING, logger="wafer")
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            _UnreadableResponse(
                200,
                {
                    "set-cookie": [
                        "csv=2; Domain=.reddit.com; Path=/",
                        "edgebucket=edge; Domain=.reddit.com; Path=/",
                    ]
                },
            ),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "cookie_evidence"
        assert state["last_status"] == 200
        assert state["last_cookie_names"] == ["csv", "edgebucket"]
        assert "cookies=csv,edgebucket" in caplog.text
        assert "expected loid plus token_v2 or csv" in caplog.text
        _assert_value_free(state, caplog)

    @patch("wafer._sync.time.sleep")
    def test_transport_branch_names_the_exception_type(
        self, mock_sleep, caplog
    ):
        caplog.set_level(logging.WARNING, logger="wafer")
        responses = [
            _gate_response(),
            MockResponse(200, {}, _verification_html()),
            RuntimeError("submission transport failed"),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "transport"
        assert state["last_status"] is None
        assert (
            "Reddit bootstrap failed during transport (RuntimeError)"
            in caplog.text
        )
        # The exception message itself stays out of the log.
        assert "submission transport failed" not in caplog.text
        _assert_value_free(state, caplog)

    @patch("wafer._sync.time.sleep")
    def test_browser_fallback_outcomes_are_tracked_separately(
        self, mock_sleep
    ):
        solver = _RecordingBrowserSolver(
            _browser_result("loid", "token_v2")
        )
        responses = [
            _gate_response(),
            MockResponse(200, {}, "<html>unknown verification</html>"),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(
            responses,
            max_rotations=0,
            browser_solver=solver,
        )

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        # The inline branch that failed is still readable after the browser
        # recovered the session.
        assert state["last_outcome"] == "verification_structure"
        assert state["last_browser_outcome"] == "established"
        assert state["browser_attempts"] == 1
        assert state["successes"] == 1

    @patch("wafer._sync.time.sleep")
    def test_failed_browser_fallback_is_reported(self, mock_sleep, caplog):
        caplog.set_level(logging.WARNING, logger="wafer")
        solver = _RecordingBrowserSolver(None)
        responses = [
            _gate_response(),
            MockResponse(200, {}, "<html>unknown verification</html>"),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(
            responses,
            max_rotations=0,
            browser_solver=solver,
        )

        session.get(_JSON_URL)

        state = session.reddit_bootstrap_state()
        assert state["last_browser_outcome"] == "failed"
        assert state["browser_attempts"] == 1
        assert state["successes"] == 0
        # The session's default timeout bounds the fallback, so the budget
        # it actually got is reported alongside the failure.
        assert state["last_browser_budget"] > 0
        assert "reason=solve_failed, budget=" in caplog.text

    @patch("wafer._sync.time.sleep")
    def test_missing_browser_solver_is_reported_as_unavailable(
        self, mock_sleep
    ):
        responses = [
            _gate_response(),
            MockResponse(200, {}, "<html>unknown verification</html>"),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200

        state = session.reddit_bootstrap_state()
        assert state["last_browser_outcome"] == "unavailable"
        assert state["browser_attempts"] == 0

    def test_exhausted_budget_is_not_reported_as_a_browser_failure(
        self, caplog
    ):
        caplog.set_level(logging.WARNING, logger="wafer")
        solver = _RecordingBrowserSolver(None)
        session, _ = make_sync_session([], browser_solver=solver)

        assert (
            session._try_reddit_browser_bootstrap(
                _JSON_URL,
                time.monotonic() - 1,
            )
            is False
        )

        state = session.reddit_bootstrap_state()
        assert state["last_browser_outcome"] == "no_time_budget"
        assert state["browser_attempts"] == 0
        assert state["last_browser_budget"] == 0.0
        assert solver.calls == []
        assert "reason=no_time_budget, budget=0.0s" in caplog.text

    def test_state_is_hydration_aware_before_any_request(self, tmp_path):
        cache = CookieCache(str(tmp_path))
        cache.save_from_headers(
            REDDIT_CACHE_DOMAIN,
            [
                "loid=anon; Max-Age=63072000; Domain=.reddit.com; Path=/",
                "token_v2=token; Max-Age=63072000; Domain=.reddit.com; Path=/",
            ],
            REDDIT_SOLVE_ORIGIN,
        )
        session, _ = make_sync_session(
            [],
            cookie_cache=cache,
            use_cookie_jar=True,
        )
        session._hydrate_jar_from_cache()

        state = session.reddit_bootstrap_state()
        assert state["attempts"] == 0
        assert state["cookie_names"] == ["loid", "token_v2"]
        assert state["has_cookie_evidence"] is True

    def test_state_ignores_cookies_outside_the_reddit_namespace(self):
        session, mock = make_sync_session([], use_cookie_jar=True)
        mock.cookie_jar.add(
            "loid=anon; Domain=.example.com; Path=/",
            "https://www.example.com/",
        )
        mock.cookie_jar.add(
            "token_v2=token; Domain=.notreddit.com; Path=/",
            "https://www.notreddit.com/",
        )

        state = session.reddit_bootstrap_state()
        assert state["cookie_names"] == []
        assert state["has_cookie_evidence"] is False

    def test_state_counts_host_only_reddit_cookies(self):
        # wreq's jar reports a host-only cookie with no domain; the evidence
        # check must still see one set by www.reddit.com, and still ignore one
        # set by another host.
        session, mock = make_sync_session([], use_cookie_jar=True)
        mock.cookie_jar.add("loid=anon; Path=/", REDDIT_SOLVE_ORIGIN)
        mock.cookie_jar.add("csv=2; Path=/", REDDIT_SOLVE_ORIGIN)
        mock.cookie_jar.add("token_v2=t; Path=/", "https://www.example.com/")

        state = session.reddit_bootstrap_state()
        assert state["cookie_names"] == ["csv", "loid"]
        assert state["has_cookie_evidence"] is True

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_async_records_the_same_branch_labels(
        self, mock_sleep, caplog
    ):
        caplog.set_level(logging.WARNING, logger="wafer")
        responses = [
            _async_gate_response(),
            AsyncMockResponse(200, {}, "<html>unknown verification</html>"),
            AsyncMockResponse(
                200, {"content-type": "application/json"}, "{}"
            ),
        ]
        session, _ = make_async_session(responses, max_rotations=1)

        resp = await session.get(_JSON_URL)

        assert resp.status_code == 200
        state = session.reddit_bootstrap_state()
        assert state["attempts"] == 1
        assert state["last_outcome"] == "verification_structure"
        assert state["last_status"] == 200
        assert state["last_browser_outcome"] == "unavailable"
        assert "no recognizable verification form" in caplog.text

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_async_records_established_and_browser_recovery(
        self, mock_sleep
    ):
        solver = _RecordingBrowserSolver(
            _browser_result("loid", "token_v2")
        )
        responses = [
            _async_gate_response(),
            AsyncMockResponse(200, {}, "<html>unknown verification</html>"),
            AsyncMockResponse(
                200, {"content-type": "application/json"}, "{}"
            ),
        ]
        session, _ = make_async_session(
            responses,
            max_rotations=0,
            browser_solver=solver,
        )

        resp = await session.get(_JSON_URL)

        assert resp.status_code == 200
        state = session.reddit_bootstrap_state()
        assert state["last_outcome"] == "verification_structure"
        assert state["last_browser_outcome"] == "established"
        assert state["browser_attempts"] == 1
        assert state["successes"] == 1

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_async_non_utf8_branch(self, mock_sleep, caplog):
        caplog.set_level(logging.WARNING, logger="wafer")
        responses = [
            _async_gate_response(),
            _AsyncNonUtf8Response(200, {}, ""),
            AsyncMockResponse(
                200, {"content-type": "application/json"}, "{}"
            ),
        ]
        session, _ = make_async_session(responses, max_rotations=1)

        resp = await session.get(_JSON_URL)

        assert resp.status_code == 200
        assert session.reddit_bootstrap_state()["last_outcome"] == (
            "verification_encoding"
        )
        assert "was not UTF-8" in caplog.text

    @pytest.mark.asyncio
    async def test_client_rotation_mid_leg_is_labeled_not_counted_as_failure(
        self,
    ):
        old_started = asyncio.Event()
        release_old = asyncio.Event()

        class OldClient:
            cookie_jar = MockJar()

            async def get(self, url, **kwargs):
                old_started.set()
                await release_old.wait()
                return AsyncMockResponse(200, {}, _verification_html())

        class NewClient:
            cookie_jar = MockJar()

            async def get(self, url, **kwargs):
                if url == REDDIT_SOLVE_ORIGIN:
                    return AsyncMockResponse(200, {}, _verification_html())
                return _async_solved_response()

        session, _ = make_async_session([_gate_response()])
        session._client = OldClient()
        task = asyncio.create_task(
            session._try_reddit_bootstrap(_JSON_URL, None, 30.0, 0)
        )
        await old_started.wait()
        session._client = NewClient()
        session._client_generation += 1
        release_old.set()

        assert await task == session._client_generation

        state = session.reddit_bootstrap_state()
        # Both legs counted; the abandoned one is labeled, and the retry on the
        # replacement client is what the final outcome reflects.
        assert state["attempts"] == 2
        assert state["successes"] == 1
        assert state["last_outcome"] == "established"


class TestRedditBootstrapAccounting:
    """Counters stay truthful on the paths that leave the happy path early."""

    @patch("wafer._sync.time.sleep")
    def test_exhausted_budget_does_not_count_an_inline_attempt(
        self, mock_sleep
    ):
        responses = [
            _gate_response(),
            MockResponse(200, {}, "<html>unknown verification</html>"),
            MockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
        session, _ = make_sync_session(responses, max_rotations=1)

        assert session.get(_JSON_URL).status_code == 200
        before = session.reddit_bootstrap_state()
        assert before["attempts"] == 1
        assert before["last_outcome"] == "verification_structure"

        with pytest.raises(WaferTimeout):
            session._try_reddit_bootstrap(_JSON_URL, time.monotonic() - 1, 30.0)

        after = session.reddit_bootstrap_state()
        # The spent-budget attempt never reached the network, so it is neither
        # counted nor allowed to leave the previous outcome beside a bumped
        # count.
        assert after["attempts"] == before["attempts"]
        assert after["last_outcome"] == before["last_outcome"]

    @pytest.mark.asyncio
    async def test_async_exhausted_budget_does_not_count_an_inline_attempt(
        self,
    ):
        session, _ = make_async_session([])

        with pytest.raises(WaferTimeout):
            await session._reddit_bootstrap_on_client(
                session._client,
                session._client_generation,
                _JSON_URL,
                time.monotonic() - 1,
                30.0,
            )

        assert session.reddit_bootstrap_state()["attempts"] == 0

    @pytest.mark.asyncio
    async def test_exception_under_rotation_is_not_a_transport_failure(self):
        old_started = asyncio.Event()
        release_old = asyncio.Event()

        class OldClient:
            cookie_jar = MockJar()

            async def get(self, url, **kwargs):
                old_started.set()
                await release_old.wait()
                # The rotation retired this client out from under the leg.
                raise RuntimeError("connection reset")

        class NewClient:
            cookie_jar = MockJar()

            async def get(self, url, **kwargs):
                if url == REDDIT_SOLVE_ORIGIN:
                    return AsyncMockResponse(200, {}, _verification_html())
                return _async_solved_response()

        session, _ = make_async_session([_gate_response()])
        session._client = OldClient()
        task = asyncio.create_task(
            session._try_reddit_bootstrap(_JSON_URL, None, 30.0, 0)
        )
        await old_started.wait()
        session._client = NewClient()
        session._client_generation += 1
        release_old.set()

        assert await task == session._client_generation

        state = session.reddit_bootstrap_state()
        # The exception said nothing about Reddit -- it came from the retired
        # client -- so it is labeled as the rotation it was and retried on the
        # replacement instead of being charged to transport.
        assert state["last_outcome"] == "established"
        assert state["successes"] == 1

    def test_solver_exception_leaves_the_browser_attempt_recorded(self):
        class _RaisingSolver(_RecordingBrowserSolver):
            def solve(self, url, challenge_type=None, **kwargs):
                self.calls.append((url, challenge_type, kwargs))
                raise RuntimeError("browser crashed")

        solver = _RaisingSolver()
        session, _ = make_sync_session([], browser_solver=solver)

        with pytest.raises(RuntimeError):
            session._try_reddit_browser_bootstrap(_JSON_URL, None)

        state = session.reddit_bootstrap_state()
        # Counted before the solver ran, so a raise cannot leave the count and
        # the outcome describing some earlier recovery.
        assert solver.calls != []
        assert state["browser_attempts"] == 1
        assert state["last_browser_outcome"] == "interrupted"
        assert state["successes"] == 0

    @pytest.mark.asyncio
    async def test_async_solver_exception_leaves_the_attempt_recorded(self):
        class _RaisingSolver(_RecordingBrowserSolver):
            async def asolve(self, url, challenge_type=None, **kwargs):
                self.calls.append((url, challenge_type, kwargs))
                raise RuntimeError("browser crashed")

        solver = _RaisingSolver()
        session, _ = make_async_session([], browser_solver=solver)

        with pytest.raises(RuntimeError):
            await session._try_reddit_browser_bootstrap(_JSON_URL, None)

        state = session.reddit_bootstrap_state()
        assert state["browser_attempts"] == 1
        assert state["last_browser_outcome"] == "interrupted"
        assert state["successes"] == 0

    def test_a_completed_recovery_overwrites_the_provisional_outcome(self):
        solver = _RecordingBrowserSolver(_browser_result("loid", "token_v2"))
        session, _ = make_sync_session([], browser_solver=solver)

        assert session._try_reddit_browser_bootstrap(_JSON_URL, None) is True

        state = session.reddit_bootstrap_state()
        assert state["browser_attempts"] == 1
        assert state["last_browser_outcome"] == "established"
        assert state["successes"] == 1
