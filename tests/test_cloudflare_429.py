"""A Cloudflare challenge served as 429 is not rotated against.

www.metro.ca limits by request count and answers over the limit with 429 +
``cf-mitigated: challenge``. The browser solve gets its one attempt; after it,
two rotated retries a second apart only added to the count, moved the session
to another browser family and dropped its cookies.
"""

from unittest.mock import patch

import pytest

from tests.conftest import MockResponse, make_async_session, make_sync_session
from tests.test_browser_outcome import (
    PAGE_HTML,
    URL,
    ReportingSolver,
    _cf,
    _cleared,
    _rendered,
)
from wafer import ChallengeDetected

_FAILED = (None, {"navigated": True, "outcome": "failed"})


def _cf429():
    return MockResponse(
        429,
        {"cf-mitigated": "challenge", "content-type": "text/html"},
        "<html>Just a moment...</html>",
    )


def _kasada429():
    return MockResponse(
        429,
        {"x-kpsdk-ct": "token", "content-type": "text/html"},
        "<html></html>",
    )


class TestSync:
    @patch("time.sleep")
    def test_a_failed_solve_is_the_last_word(self, sleep):
        solver = ReportingSolver([_FAILED])
        session, client = make_sync_session(
            [_cf429()] * 3, browser_solver=solver, max_rotations=2,
            use_cookie_jar=True,
        )
        identity = session._fingerprint.current
        with pytest.raises(ChallengeDetected) as info:
            session.get(URL)
        assert info.value.status_code == 429
        assert info.value.challenge_type == "cloudflare"
        assert info.value.browser_outcome == "failed"
        assert info.value.response.status_code == 429
        assert client.request_count == 1
        assert len(solver.solve_kwargs) == 1
        assert session._fingerprint.current == identity
        sleep.assert_not_called()

    @patch("time.sleep")
    def test_max_rotations_zero_returns_the_429(self, _sleep):
        solver = ReportingSolver([_FAILED])
        session, client = make_sync_session(
            [_cf429()] * 2, browser_solver=solver, max_rotations=0,
            use_cookie_jar=True,
        )
        resp = session.get(URL)
        assert resp.status_code == 429
        assert resp.challenge_type == "cloudflare"
        assert client.request_count == 1

    @patch("time.sleep")
    def test_a_solve_that_clears_is_retried(self, _sleep):
        solver = ReportingSolver([(_cleared(), {})])
        session, client = make_sync_session(
            [_cf429(), MockResponse(200, {"content-type": "text/html"}, PAGE_HTML)],
            browser_solver=solver, max_rotations=2, use_cookie_jar=True,
        )
        resp = session.get(URL)
        assert resp.status_code == 200
        assert client.request_count == 2

    @patch("time.sleep")
    def test_a_refused_retry_goes_to_the_render_not_to_rotation(self, _sleep):
        solver = ReportingSolver([(_cleared(), {})], renders=[_rendered()])
        session, client = make_sync_session(
            [_cf429()] * 4, browser_solver=solver, max_rotations=2,
            use_cookie_jar=True,
        )
        resp = session.get(URL)
        assert resp.status_code == 200
        assert "The page the browser reached." in resp.text
        assert client.request_count == 2
        assert solver.render_calls == [URL]

    @patch("time.sleep")
    def test_a_403_challenge_still_rotates(self, _sleep):
        solver = ReportingSolver([_FAILED])
        session, client = make_sync_session(
            [_cf()] * 3, browser_solver=solver, max_rotations=2,
            use_cookie_jar=True,
        )
        with pytest.raises(ChallengeDetected):
            session.get(URL)
        assert client.request_count == 3

    @patch("time.sleep")
    def test_another_vendors_429_still_rotates(self, _sleep):
        solver = ReportingSolver([_FAILED])
        session, client = make_sync_session(
            [_kasada429()] * 3, browser_solver=solver, max_rotations=2,
            use_cookie_jar=True,
        )
        with pytest.raises(ChallengeDetected) as info:
            session.get(URL)
        assert info.value.challenge_type == "kasada"
        assert client.request_count == 3


class TestAsync:
    async def test_a_failed_solve_is_the_last_word(self):
        solver = ReportingSolver([_FAILED])
        session, client = make_async_session(
            [_cf429()] * 3, browser_solver=solver, max_rotations=2,
            use_cookie_jar=True,
        )
        identity = session._fingerprint.current
        with pytest.raises(ChallengeDetected) as info:
            await session.get(URL)
        assert info.value.status_code == 429
        assert info.value.browser_outcome == "failed"
        assert client.request_count == 1
        assert session._fingerprint.current == identity

    async def test_a_refused_retry_goes_to_the_render_not_to_rotation(self):
        solver = ReportingSolver([(_cleared(), {})], renders=[_rendered()])
        session, client = make_async_session(
            [_cf429()] * 4, browser_solver=solver, max_rotations=2,
            use_cookie_jar=True,
        )
        with patch("asyncio.sleep"):
            resp = await session.get(URL)
        assert resp.status_code == 200
        assert client.request_count == 2
        assert solver.render_calls == [URL]
