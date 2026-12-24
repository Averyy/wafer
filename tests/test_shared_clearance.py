"""Requests challenged at once share one browser solve.

Four concurrent reads of a Cloudflare site ran four solves one after another,
each inside its own request timeout, so the last in line was cut off mid-solve
("Browser solve timed out ... worker_continues=True", then TargetClosedError)
although the first solve had already earned a clearance for all of them
(www.digikey.com, reproduced 2026-12-07).
"""

import asyncio
import time

import pytest

from tests.conftest import MockResponse, make_async_session
from wafer import ChallengeDetected
from wafer._async import _LoopLock
from wafer.browser import CapturedResponse, SolveResult

URL = "https://www.example.com/item"


def _challenge():
    return MockResponse(
        403,
        {"cf-mitigated": "challenge", "content-type": "text/html"},
        "<html>Just a moment...</html>",
    )


def _page():
    return MockResponse(200, {"content-type": "text/html"}, "<html>item</html>")


def _cleared():
    return SolveResult(
        cookies=[
            {
                "name": "cf_clearance",
                "value": "earned",
                "domain": ".example.com",
                "path": "/",
                "expires": -1,
            }
        ],
        user_agent="Chrome/158",
    )


class Solver:
    def __init__(self, results, takes=0.02):
        self.results = list(results)
        self.takes = takes
        self.calls = 0

    async def asolve(self, url, challenge_type=None, timeout=None, **kwargs):
        self.calls += 1
        await asyncio.sleep(self.takes)
        return self.results.pop(0)

    def solve(self, *args, **kwargs):
        raise AssertionError("the async path uses asolve")

    def close(self):
        pass


async def _four(responses, solver):
    session, client = make_async_session(
        responses, browser_solver=solver, max_rotations=0, use_cookie_jar=True
    )
    results = await asyncio.gather(*(session.get(URL) for _ in range(4)))
    return [r.status_code for r in results], client.request_count


async def test_one_solve_serves_every_request_that_was_waiting():
    solver = Solver([_cleared()] * 4)
    responses = [_challenge() for _ in range(4)] + [_page() for _ in range(4)]
    statuses, requests = await _four(responses, solver)
    assert statuses == [200] * 4
    assert solver.calls == 1
    assert requests == 8


async def test_a_request_still_challenged_gets_its_own_solve():
    solver = Solver([_cleared()] * 4)
    responses = (
        [_challenge() for _ in range(4)]
        + [_page(), _challenge(), _page(), _page()]
        + [_page() for _ in range(3)]
    )
    statuses, _ = await _four(responses, solver)
    assert statuses == [200] * 4
    assert solver.calls == 2


async def test_a_failed_solve_is_not_shared():
    solver = Solver([None] * 4)
    statuses, _ = await _four([_challenge() for _ in range(12)], solver)
    assert statuses == [403] * 4
    assert solver.calls == 4


async def test_a_later_challenge_solves_again():
    solver = Solver([_cleared()] * 2)
    session, _ = make_async_session(
        [_challenge(), _page(), _challenge(), _page()],
        browser_solver=solver,
        max_rotations=0,
        use_cookie_jar=True,
    )
    assert (await session.get(URL)).status_code == 200
    assert (await session.get(URL)).status_code == 200
    assert solver.calls == 2




def _document(**kwargs):
    return SolveResult(
        cookies=_cleared().cookies,
        user_agent="Chrome/158",
        response=CapturedResponse(
            url=URL, status=200, headers={}, body=b"<html>item</html>"
        ),
        **kwargs,
    )


async def test_a_solve_that_hands_back_the_page_still_leaves_its_cookies():
    solver = Solver([_document()] * 4)
    responses = [_challenge() for _ in range(4)] + [_page() for _ in range(3)]
    statuses, requests = await _four(responses, solver)
    assert statuses == [200] * 4
    assert solver.calls == 1
    assert requests == 7


async def test_a_page_with_no_challenge_to_clear_is_not_shared():
    solver = Solver([_document(challenge_absent=True)] * 4)
    statuses, requests = await _four([_challenge() for _ in range(4)], solver)
    assert statuses == [200] * 4
    assert solver.calls == 4
    assert requests == 4


async def test_a_signed_kasada_call_is_not_shared():
    refusal = [
        MockResponse(429, {"x-kpsdk-ct": "t", "content-type": "text/plain"}, "")
        for _ in range(4)
    ]
    solver = Solver([_document()] * 4)
    session, client = make_async_session(
        refusal, browser_solver=solver, max_rotations=0, use_cookie_jar=True
    )
    await asyncio.gather(
        *(session.post(URL, headers={"Referer": URL}) for _ in range(4))
    )
    assert solver.calls == 4
    assert client.request_count == 4


async def test_the_solve_after_rotations_is_shared_too():
    def px():
        return MockResponse(403, {"set-cookie": "_pxhd=1"}, "<html>no</html>")

    solver = Solver([_cleared()] * 4)
    responses = [px() for _ in range(4)] + [_page() for _ in range(4)]
    statuses, requests = await _four(responses, solver)
    assert statuses == [200] * 4
    assert solver.calls == 1
    assert requests == 8


async def test_a_queued_kasada_call_with_a_few_seconds_left_is_still_tried():
    refusal = [
        MockResponse(429, {"x-kpsdk-ct": "t", "content-type": "text/plain"}, "")
        for _ in range(2)
    ]
    solver = Solver([_document()] * 2)
    session, _ = make_async_session(
        refusal, browser_solver=solver, max_rotations=0, use_cookie_jar=True
    )
    await asyncio.gather(
        session.post(URL, headers={"Referer": URL}, timeout=30),
        session.post(URL, headers={"Referer": URL}, timeout=7),
    )
    assert solver.calls == 2


async def _wait_out_a_solve(**session_kwargs):
    """A request with no time to outwait the solve running ahead of it."""
    solver = Solver([_cleared()], takes=0.5)
    session, client = make_async_session(
        [_challenge(), _challenge(), _page()],
        browser_solver=solver,
        use_cookie_jar=True,
        **session_kwargs,
    )
    holder = asyncio.create_task(session.get(URL, timeout=30))
    await asyncio.sleep(0.01)
    try:
        return await session.get(URL, timeout=0.2), solver
    finally:
        assert (await holder).status_code == 200
        assert client.request_count == 3  # the waiter was not sent again


async def test_a_wait_past_the_deadline_returns_the_challenge():
    response, solver = await _wait_out_a_solve(max_rotations=0)
    assert response.status_code == 403
    assert response.challenge_type == "cloudflare"
    assert solver.calls == 1


async def test_a_wait_past_the_deadline_raises_without_rotating():
    with pytest.raises(ChallengeDetected) as caught:
        await _wait_out_a_solve()
    assert caught.value.browser_outcome == "failed"
    assert caught.value.response.rotations == 0


async def test_no_short_solve_is_started_after_queueing():
    solver = Solver([None] * 2)
    session, _ = make_async_session(
        [_challenge()], browser_solver=solver, max_rotations=0, use_cookie_jar=True
    )
    results = await asyncio.gather(
        session.get(URL, timeout=30), session.get(URL, timeout=5)
    )
    assert [r.status_code for r in results] == [403, 403]
    assert solver.calls == 1


async def test_a_request_that_did_not_queue_solves_however_little_is_left():
    solver = Solver([_cleared()])
    session, _ = make_async_session(
        [_challenge(), _page()],
        browser_solver=solver,
        max_rotations=0,
        use_cookie_jar=True,
    )
    assert (await session.get(URL, timeout=1)).status_code == 200
    assert solver.calls == 1


async def test_one_retry_on_a_shared_clearance_then_its_own_solve():
    solver = Solver([_cleared()])
    session, client = make_async_session(
        [_challenge(), _challenge(), _page()],
        browser_solver=solver,
        max_rotations=0,
        use_cookie_jar=True,
    )
    send = client.request

    async def send_while_others_solve(method, url, **kwargs):
        await asyncio.sleep(0.001)
        session._solved_at[("cloudflare", "www.example.com")] = time.monotonic()
        return await send(method, url, **kwargs)

    client.request = send_while_others_solve
    assert (await session.get(URL)).status_code == 200
    assert solver.calls == 1
    assert client.request_count == 3


async def test_a_challenge_arriving_after_the_solve_still_reuses_it():
    solver = Solver([_cleared()] * 2)
    session, client = make_async_session(
        [_challenge(), _page(), _challenge(), _page()],
        browser_solver=solver,
        max_rotations=0,
        use_cookie_jar=True,
    )
    send = client.request
    first_done = asyncio.Event()
    sent = 0

    async def second_answer_is_slow(method, url, **kwargs):
        nonlocal sent
        sent += 1
        if sent == 2:
            # Sent before the solve, answered after its request has finished.
            await first_done.wait()
        return await send(method, url, **kwargs)

    client.request = second_answer_is_slow
    first = asyncio.create_task(session.get(URL))
    second = asyncio.create_task(session.get(URL))
    assert (await first).status_code == 200
    assert not session._solve_turns
    first_done.set()
    assert (await second).status_code == 200
    assert solver.calls == 1
    assert not session._solve_turns
    assert not session._solved_at


async def test_a_cancelled_solve_hands_the_turn_on():
    solver = Solver([_cleared()] * 2)
    session, _ = make_async_session(
        [_challenge(), _challenge(), _page()],
        browser_solver=solver,
        max_rotations=0,
        use_cookie_jar=True,
    )
    first = asyncio.create_task(session.get(URL))
    second = asyncio.create_task(session.get(URL))
    await asyncio.sleep(0.01)
    first.cancel()
    assert (await second).status_code == 200
    assert first.cancelled()
    assert solver.calls == 2


def test_a_session_reused_on_another_event_loop():
    solver = Solver([_cleared()] * 2)
    replies = [_challenge(), _challenge(), _page(), _page()]
    session, client = make_async_session(
        replies * 2, browser_solver=solver, max_rotations=0, use_cookie_jar=True
    )

    async def two():
        return await asyncio.gather(session.get(URL), session.get(URL))

    for _ in range(2):
        assert [r.status_code for r in asyncio.run(two())] == [200, 200]
    assert solver.calls == 2
    assert client.request_count == 8


@pytest.mark.parametrize("waiter", ["bootstrap", "mint"])
def test_a_reddit_lock_contended_on_one_event_loop_works_on_another(waiter):
    session, _ = make_async_session([])

    async def slow(*args, **kwargs):
        await asyncio.sleep(0.01)
        return True if waiter == "bootstrap" else ("token", 200, None)

    async def bootstrap():
        return await session._try_reddit_bootstrap(
            "https://www.reddit.com/r/x.json", time.monotonic() + 5, 5, 0
        )

    async def mint():
        return await session._reddit_app_mint(
            "reddit.com", time.monotonic() + 5, None, 5, URL
        )

    session._reddit_bootstrap_on_client = slow
    session._reddit_app_mint_once = slow
    call = bootstrap if waiter == "bootstrap" else mint

    async def two():
        await asyncio.gather(call(), call())

    for _ in range(2):
        session._reddit_bootstrap_generation = 0
        asyncio.run(two())


def test_a_request_dropped_with_its_loop_does_not_release_anothers_turn():
    turn = _LoopLock()
    dropped = asyncio.new_event_loop()
    its_turn = dropped.run_until_complete(turn.acquire())

    async def another():
        mine = await turn.acquire()
        turn.release(its_turn)
        assert turn.locked()
        turn.release(mine)
        assert not turn.locked()

    asyncio.run(another())
    dropped.close()
