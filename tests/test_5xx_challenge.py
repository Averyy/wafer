"""A challenge served at 5xx is handled as one; a real 5xx is not.

The request loop retried a 5xx and returned it before detection ran, so a 503
challenge reached the caller as content with ``challenge_type`` None. The page
here is Cloudflare's, which ``detect_challenge`` reads from its body at 503 and
from ``cf-mitigated`` at any status; which of its other rules apply at 5xx is
listed in docs/ref-passthrough.md ("A 5xx that is a challenge"). No 5xx
challenge has been recorded; the page is built from ``detect_challenge``'s own
cases. Which pages are a challenge is ``tests/test_challenge.py``'s concern,
and a real 5xx being retried is ``tests/test_retry.py``'s.
"""

from unittest.mock import patch

import pytest

from tests.conftest import MockResponse, make_async_session, make_sync_session
from tests.test_browser_outcome import PAGE_HTML, URL, ReportingSolver, _cleared
from wafer import ChallengeDetected
from wafer._cookies import CookieCache

CHALLENGE_HTML = (
    "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>"
    "<script>window._cf_chl_opt={cType:'non-interactive'};</script>"
    "</body></html>"
)
_HTML = {"content-type": "text/html; charset=UTF-8"}


def _challenge():
    return MockResponse(503, {**_HTML, "server": "cloudflare"}, CHALLENGE_HTML)


def _page():
    return MockResponse(200, {"content-type": "text/html"}, PAGE_HTML)


class TestSync:
    @patch("time.sleep")
    def test_the_browser_solves_it(self, _sleep):
        solver = ReportingSolver([(_cleared(), {})])
        session, client = make_sync_session(
            [_challenge(), _page()], browser_solver=solver, use_cookie_jar=True
        )
        resp = session.get(URL)
        assert resp.status_code == 200
        assert resp.challenge_type is None
        assert len(solver.solve_kwargs) == 1
        assert client.request_count == 2

    @patch("time.sleep")
    def test_without_a_browser_it_raises(self, _sleep):
        session, client = make_sync_session([_challenge()] * 4)
        with pytest.raises(ChallengeDetected) as info:
            session.get(URL)
        assert info.value.challenge_type == "cloudflare"
        assert info.value.status_code == 503
        assert client.request_count == 1

    @patch("time.sleep")
    def test_a_clearance_answered_by_a_503_challenge_is_not_cached(
        self, _sleep, tmp_path
    ):
        # The 503 went back as a server error, and the clearance the retry
        # disproved was written to cache_dir for every session sharing it.
        cache = CookieCache(cache_dir=str(tmp_path))
        solver = ReportingSolver([(_cleared(), {})], renders=[None])
        first = MockResponse(
            403,
            {"content-type": "text/html", "cf-mitigated": "challenge"},
            CHALLENGE_HTML,
        )
        session, _ = make_sync_session(
            [first] + [_challenge()] * 4,
            browser_solver=solver,
            max_rotations=0,
            max_retries=0,
            use_cookie_jar=True,
            cookie_cache=cache,
        )
        resp = session.get(URL)
        assert len(solver.solve_kwargs) == 1
        assert not cache.load("example.com")
        assert resp.challenge_type == "cloudflare"

    def test_a_head_is_not_the_next_referer(self):
        session, client = make_sync_session(
            [
                MockResponse(200, _HTML, "<html>a</html>"),
                MockResponse(200, _HTML, ""),
                MockResponse(200, _HTML, "<html>next</html>"),
            ]
        )
        session.get("https://example.com/a")
        session.head("https://example.com/file?token=1")
        session.get("https://example.com/next")
        assert client.last_kwargs["headers"]["Referer"] == "https://example.com/a"

    @patch("time.sleep")
    def test_a_returned_challenge_is_not_the_next_referer(self, _sleep):
        # Returned as a server error, the 503 challenge became the Referer of
        # the next request, as an error page does; a challenge returned at 403
        # never did.
        session, client = make_sync_session(
            [
                MockResponse(200, _HTML, "<html>a</html>"),
                _challenge(),
                MockResponse(200, _HTML, "<html>next</html>"),
            ],
            max_retries=0,
            max_rotations=0,
        )
        session.get("https://example.com/a")
        returned = session.get("https://example.com/err")
        session.get("https://example.com/next")
        assert client.last_kwargs["headers"]["Referer"] == "https://example.com/a"
        assert returned.challenge_type == "cloudflare"


class TestAsync:
    async def test_the_browser_solves_it(self):
        solver = ReportingSolver([(_cleared(), {})])
        session, client = make_async_session(
            [_challenge(), _page()], browser_solver=solver, use_cookie_jar=True
        )
        with patch("wafer._async.asyncio.sleep", return_value=None):
            resp = await session.get(URL)
        assert resp.status_code == 200
        assert len(solver.solve_kwargs) == 1
        assert client.request_count == 2
