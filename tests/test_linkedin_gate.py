"""LinkedIn's guest 429, answered without a browser (docs/ref-linkedin.md)."""

import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.conftest import (
    AsyncMockResponse,
    MockResponse,
    make_async_session,
    make_sync_session,
)
from wafer._errors import ChallengeDetected

_PAGE = (
    Path(__file__).parent / "fixtures" / "linkedin_guest_429_2026-12-24.html"
).read_text()
_URL = "https://www.linkedin.com/jobs-guest/jobs/api/jobPosting/1"
_GIVEN = "0001" + "AbCd%" * 36
_ANSWERED = f"{_GIVEN}|FgDrE9Nc2Xge6LqgVUQWtVs0n4C3ucfyIojzbu7ZvI0="


def _gate(cls=MockResponse, cookie=_GIVEN):
    headers = {"content-type": "text/html"}
    if cookie:
        headers["set-cookie"] = f"ccookie={cookie}; Max-Age=5; Path=/"
    return cls(429, headers, _PAGE)


def _posting(cls=MockResponse):
    return cls(200, {"content-type": "text/html"}, "<p>posting</p>")


def _sent_ccookie(mock):
    cookie = mock.cookie_jar.get("ccookie", _URL)
    return cookie and cookie.value


class _NoBrowser:
    proxy_server = None
    browser_identity = None

    def solve(self, *args, **kwargs):
        raise AssertionError("the browser was asked")


@patch("wafer._sync.time.sleep")
def test_the_page_scripts_answer_is_sent_and_the_read_replayed(mock_sleep):
    session, mock = make_sync_session(
        [_gate(), _posting()],
        max_rotations=0,
        max_retries=0,
        use_cookie_jar=True,
        browser_solver=_NoBrowser(),
    )
    resp = session.get(_URL)
    assert resp.status_code == 200
    assert resp.inline_solves == 1
    assert _sent_ccookie(mock) == _ANSWERED


@patch("wafer._async.asyncio.sleep")
async def test_async_answer_is_sent_and_the_read_replayed(mock_sleep):
    session, mock = make_async_session(
        [_gate(AsyncMockResponse), _posting(AsyncMockResponse)],
        max_rotations=0,
        max_retries=0,
        use_cookie_jar=True,
    )
    resp = await session.get(_URL)
    assert resp.status_code == 200
    assert _sent_ccookie(mock) == _ANSWERED


async def test_overlapping_reads_share_the_first_answer():
    session, mock = make_async_session(
        [_gate(AsyncMockResponse)] * 4 + [_posting(AsyncMockResponse)],
        max_rotations=0,
        max_retries=0,
        use_cookie_jar=True,
    )
    answer = mock.request
    all_sent = asyncio.Event()

    async def request(*args, **kwargs):
        resp = await answer(*args, **kwargs)
        if mock.request_count >= 4:
            all_sent.set()
        await all_sent.wait()
        return resp

    mock.request = request
    reads = await asyncio.gather(*(session.get(_URL) for _ in range(4)))
    assert [r.status_code for r in reads] == [200] * 4


@patch("wafer._sync.time.sleep")
def test_a_page_that_gives_no_cookie_is_replayed(mock_sleep):
    session, mock = make_sync_session(
        [_gate(cookie=None), _posting()], max_rotations=0, use_cookie_jar=True
    )
    assert session.get(_URL).status_code == 200
    assert mock.request_count == 2


@patch("wafer._sync.time.sleep")
def test_a_gate_that_never_opens_ends_as_a_challenge(mock_sleep):
    session, mock = make_sync_session([_gate()], max_retries=0, use_cookie_jar=True)
    with pytest.raises(ChallengeDetected) as exc:
        session.get(_URL)
    assert exc.value.challenge_type == "generic_js"
    assert mock.request_count == 4


@patch("wafer._sync.time.sleep")
def test_the_same_page_on_another_host_is_not_answered(mock_sleep):
    session, mock = make_sync_session([_gate()], max_retries=0, use_cookie_jar=True)
    with pytest.raises(ChallengeDetected):
        session.get("https://example.com/jobs")
    assert mock.request_count == 1
