"""A 429 asking for longer than the budget raises RateLimited at once.

wafer used to sleep out the whole timeout and raise WaferTimeout, which carries
no ``retry_after``.
"""

from unittest.mock import AsyncMock, patch

import pytest

from tests.conftest import MockResponse, make_async_session, make_sync_session
from wafer import RateLimited


def _limited(seconds):
    return MockResponse(429, {"retry-after": str(seconds)}, "slow down")


@patch("time.sleep")
def test_sync_raises_without_waiting(sleep):
    session, client = make_sync_session([_limited(120)] * 3)
    with pytest.raises(RateLimited) as info:
        session.get("https://example.com/", timeout=30)
    assert info.value.retry_after == 120
    assert info.value.response.status_code == 429
    assert client.request_count == 1
    sleep.assert_not_called()


@patch("time.sleep")
def test_a_wait_that_fits_is_still_taken(sleep):
    session, client = make_sync_session(
        [_limited(2), MockResponse(200, {}, "ok")]
    )
    assert session.get("https://example.com/", timeout=30).status_code == 200
    assert client.request_count == 2
    assert sleep.call_args_list[0].args[0] >= 2


@patch("time.sleep")
def test_without_rotation_the_response_comes_back(sleep):
    session, _ = make_sync_session([_limited(120)], max_rotations=0)
    assert session.get("https://example.com/", timeout=30).status_code == 429
    sleep.assert_not_called()


async def test_async_raises_without_waiting():
    session, client = make_async_session([_limited(120)] * 3)
    with patch("asyncio.sleep", new_callable=AsyncMock) as sleep:
        with pytest.raises(RateLimited) as info:
            await session.get("https://example.com/", timeout=30)
    assert info.value.retry_after == 120
    assert client.request_count == 1
    sleep.assert_not_called()
