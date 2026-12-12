"""Discourse hosting's client challenge: its interstitial and its refusal.

meta.discourse.org, 2026-12-11: a cold POST answered HTTP 403 ``text/plain``,
35 bytes, "Client challenge clearance required", with ``cache-control:
no-store`` and no other header of its own; wafer rotated twice into it and
returned a plain 403. A page load in the browser met the gate's interstitial
(403 ``text/html``), whose script earned ``__Host-cdck-clearance``; the same
POST over wreq with that cookie reached Discourse (its own 404 for a POST to
``/latest``). A cold wreq GET of the site's root got the interstitial too,
read as ``generic_js``; the fixture is that body, its token scrubbed (the
token carries the client's address, a time and a nonce).
"""

import html
import itertools
import json
import pathlib
import time
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import MockResponse, make_async_session, make_sync_session
from tests.test_browser import MockBrowserSolver
from wafer import ChallengeDetected
from wafer._challenge import ChallengeType, detect_challenge
from wafer.browser import SolveResult

URL = "https://meta.discourse.org/latest"
PAGE = "https://meta.discourse.org/"
# The refusal's headers as served, all of them.
REFUSAL_HEADERS = {
    "cache-control": "no-store",
    "content-length": "35",
    "content-type": "text/plain; charset=utf-8",
}
REFUSAL_BODY = "Client challenge clearance required"
CLEARANCE = "__Host-cdck-clearance"
_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
INTERSTITIAL = (_FIXTURES / "discourse_client_challenge_2026-12-11.html").read_text(
    encoding="utf-8"
)
# The interstitial's headers as served, but its content-length (the scrubbed
# token is shorter).
INTERSTITIAL_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "x-frame-options": "DENY",
    "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cdck-proxy-id": "app-balancer-tieinterceptor1b.sea3",
}
# The call its running script makes the verify URL with.
LOADER = 'verificationURL.searchParams.set("__cdck_challenge", "verify");'


def _refusal():
    return MockResponse(403, dict(REFUSAL_HEADERS), REFUSAL_BODY)


def _interstitial():
    return MockResponse(403, dict(INTERSTITIAL_HEADERS), INTERSTITIAL)


def _origin_answer():
    headers = {"server": "nginx", "content-type": "text/html; charset=utf-8"}
    return MockResponse(
        404, headers, "<html><title>Page Not Found - Discourse Meta</title></html>"
    )


def _cleared():
    return SolveResult(
        cookies=[
            {
                "name": CLEARANCE,
                "value": "earned",
                "domain": "meta.discourse.org",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "expires": time.time() + 3600,
            }
        ],
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
    )


def _methods(client):
    return [str(m).rsplit(".", 1)[-1] for m, _u, _k in client.request_log]


@pytest.mark.parametrize(
    "status, headers, body",
    [
        # The words in a page, in more words, or in an API's JSON error.
        (
            403,
            {"content-type": "text/html; charset=utf-8", "cache-control": "no-store"},
            f"<html><body><p>{REFUSAL_BODY}</p></body></html>",
        ),
        (403, dict(REFUSAL_HEADERS), f"{REFUSAL_BODY} for this API key"),
        (
            403,
            {"content-type": "application/json", "cache-control": "no-store"},
            f'{{"error":"{REFUSAL_BODY}"}}',
        ),
        # The exact words from a server that does not say no-store.
        (403, {"content-type": "text/plain; charset=utf-8"}, REFUSAL_BODY),
        # ... or as a page, not plain text.
        (
            403,
            {"content-type": "text/html; charset=utf-8", "cache-control": "no-store"},
            REFUSAL_BODY,
        ),
        # Not a refusal.
        (200, dict(REFUSAL_HEADERS), REFUSAL_BODY),
    ],
    ids=[
        "in-a-page", "more-words", "json-error", "no-no-store", "as-html", "status-200"
    ],
)
@patch("time.sleep")
def test_an_origins_own_answer_is_not_the_gate(_sleep, status, headers, body):
    session, client = make_sync_session(
        [MockResponse(status, headers, body)], max_rotations=0, max_retries=0
    )
    resp = session.post(URL, json={})
    assert resp.status_code == status
    assert resp.challenge_type is None


@pytest.mark.parametrize("max_rotations", [2, 0])
@patch("time.sleep")
def test_without_a_browser_it_is_reported_without_rotating(_sleep, max_rotations):
    # Rotating only asked again: a new identity has no clearance either.
    session, client = make_sync_session([_refusal()] * 4, max_rotations=max_rotations)
    if max_rotations:
        with pytest.raises(ChallengeDetected) as info:
            session.post(URL, json={})
        resp = info.value.response
        assert info.value.challenge_type == "discourse"
    else:
        resp = session.post(URL, json={})
    assert resp.status_code == 403
    assert resp.challenge_type == "discourse"
    assert len(client.request_log) == 1


@pytest.mark.parametrize(
    "caller_headers, solved_on",
    [
        ({"Referer": PAGE}, PAGE),
        # The clearance is a __Host- cookie: one earned on another host of the
        # site would not go with the request, so the browser loads its URL.
        ({"Referer": "https://www.discourse.org/"}, None),
        # A page on the URL's origin further down the list still counts.
        (
            {"Referer": "https://www.discourse.org/", "Origin": PAGE.rstrip("/")},
            PAGE,
        ),
        ({}, None),
    ],
    ids=["caller-page", "page-on-another-host", "a-later-page-on-the-host", "no-page"],
)
@patch("time.sleep")
def test_cleared_in_the_browser_then_resent_once(_sleep, caller_headers, solved_on):
    solver = MockBrowserSolver(result=_cleared())
    session, client = make_sync_session(
        [_refusal(), _origin_answer()], browser_solver=solver, use_cookie_jar=True
    )
    resp = session.post(URL, json={}, headers=caller_headers)
    assert resp.status_code == 404
    assert resp.challenge_type is None
    calls = [
        (c["url"], c["challenge_type"], c["embedder"]) for c in solver.solve_kwargs
    ]
    assert calls == [
        (URL, "discourse", solved_on)
    ]
    # Straight to the browser: no rotated request into the refusal.
    assert _methods(client) == ["POST", "POST"]
    assert session.get_cookie(CLEARANCE, URL) == "earned"


@pytest.mark.parametrize("cleared", [False, True])
@pytest.mark.parametrize(
    "method, answer", [("POST", _refusal), ("GET", _interstitial)]
)
@patch("time.sleep")
def test_a_failed_recovery_stops_without_rotation(_sleep, method, answer, cleared):
    # A rotation drops the clearance cookie and meets the gate again.
    solver = MockBrowserSolver(result=_cleared() if cleared else None)
    session, client = make_sync_session(
        [answer() for _ in range(8)], browser_solver=solver, use_cookie_jar=True
    )
    with pytest.raises(ChallengeDetected) as info:
        session.request(method, URL, headers={"Referer": PAGE})
    assert info.value.challenge_type == "discourse"
    assert info.value.status_code == 403
    assert len(solver.solve_kwargs) == 1
    assert len(client.request_log) == (2 if cleared else 1)


@pytest.mark.asyncio
@pytest.mark.parametrize("cleared", [False, True])
@pytest.mark.parametrize(
    "method, answer", [("POST", _refusal), ("GET", _interstitial)]
)
async def test_async_a_failed_recovery_stops_without_rotation(method, answer, cleared):
    solver = MockBrowserSolver(result=_cleared() if cleared else None)
    session, client = make_async_session(
        [answer() for _ in range(8)], browser_solver=solver, use_cookie_jar=True
    )
    with patch("asyncio.sleep"), pytest.raises(ChallengeDetected) as info:
        await session.request(method, URL, headers={"Referer": PAGE})
    assert info.value.challenge_type == "discourse"
    assert info.value.status_code == 403
    assert len(solver.solve_kwargs) == 1
    assert len(client.request_log) == (2 if cleared else 1)


@patch("time.sleep")
def test_a_page_load_meeting_the_interstitial_goes_to_its_handler(_sleep):
    # Read as generic_js, it got the generic wait instead.
    forum = MockResponse(
        200,
        {"server": "nginx", "content-type": "text/html; charset=utf-8"},
        "<html><body>" + "<p>A topic</p>" * 100 + "</body></html>",
    )
    solver = MockBrowserSolver(result=_cleared())
    session, client = make_sync_session(
        [_interstitial(), forum], browser_solver=solver, use_cookie_jar=True
    )
    resp = session.get(PAGE)
    assert resp.status_code == 200
    assert resp.challenge_type is None
    calls = [
        (c["url"], c["challenge_type"], c["embedder"]) for c in solver.solve_kwargs
    ]
    assert calls == [(PAGE, "discourse", None)]
    assert len(client.request_log) == 2


def _short_page(script: str) -> str:
    """A page with next to no text of its own, as the interstitial has."""
    return f"<html><body><h1>Checking</h1>{script}</body></html>"


@pytest.mark.parametrize(
    "page",
    [
        # A note quoting the interstitial's script, which carries the whole
        # interstitial in a data block.
        "<html><body><pre><code>"
        + html.escape(LOADER, quote=False)
        + '</code></pre><script type="application/json">'
        + json.dumps({"raw": INTERSTITIAL}).replace("<", "\\u003c")
        + "</script></body></html>",
        # The call as data, or commented out, in the page's own running code.
        _short_page(f"<script>window.__D={{\"c\":'{LOADER}'}}</script>"),
        _short_page(
            '<script>window.__CONFIG__={"param":"__cdck_challenge",'
            '"value":"verify"}</script>'
        ),
        _short_page(f"<script>// {LOADER}\nconsole.log(1);</script>"),
        _short_page(f"<script>/* {LOADER} */</script>"),
        # A document that runs it among its own text.
        "<html><body>"
        + "<p>A forum topic about the gate.</p>" * 60
        + f"<script>{LOADER}</script></body></html>",
    ],
    ids=[
        "quoted-and-data-block",
        "inside-a-string",
        "config-object",
        "line-comment",
        "block-comment",
        "long-document",
    ],
)
def test_a_page_naming_the_verify_call_is_content(page):
    assert detect_challenge(403, dict(INTERSTITIAL_HEADERS), page) is not (
        ChallengeType.DISCOURSE
    )


def test_the_interstitial_saved_as_a_resource_is_not_the_gate():
    # Only a body served as a page: render's check reads a JSON or text
    # resource's own bytes, where a saved interstitial is a string.
    headers = dict(INTERSTITIAL_HEADERS, **{"content-type": "application/json"})
    assert detect_challenge(403, headers, INTERSTITIAL) is not ChallengeType.DISCOURSE


def test_a_script_of_quoted_calls_is_read_once():
    # Each call found sent the script up to it through the tokenizer again:
    # 2,000 quoted calls in one script took 14 to 20 s, past timeout= and on
    # AsyncSession's event loop. Bounded by the code read, not the clock.
    from wafer import _challenge

    script = "".join(f"var s{i} = '{LOADER}';\n" for i in range(500))
    body = _short_page(f"<script>{script}</script>")
    read = []
    tokenize = _challenge.code_without_quoted_text

    def counting(code, *args, **kwargs):
        read.append(len(code))
        return tokenize(code, *args, **kwargs)

    with patch.object(_challenge, "code_without_quoted_text", counting):
        detected = detect_challenge(403, dict(INTERSTITIAL_HEADERS), body)
    assert detected is not ChallengeType.DISCOURSE
    assert sum(read) <= len(script)


@pytest.mark.asyncio
@pytest.mark.parametrize("cleared", [False, True])
async def test_async_session(cleared):
    solver = MockBrowserSolver(result=_cleared() if cleared else None)
    session, client = make_async_session(
        [_refusal(), _origin_answer()], browser_solver=solver, use_cookie_jar=True
    )
    with patch("asyncio.sleep"):
        if cleared:
            resp = await session.post(URL, json={}, headers={"Referer": PAGE})
            assert resp.status_code == 404
        else:
            with pytest.raises(ChallengeDetected) as info:
                await session.post(URL, json={}, headers={"Referer": PAGE})
            assert info.value.challenge_type == "discourse"
    assert solver.solve_kwargs[0]["challenge_type"] == "discourse"
    assert solver.solve_kwargs[0]["embedder"] == PAGE
    assert len(client.request_log) == (2 if cleared else 1)


_HELD = (CLEARANCE, "meta.discourse.org")


@pytest.mark.parametrize(
    "jars, statuses, cleared",
    [
        # The interstitial's script earns it while the handler watches.
        ([[], [], [_HELD]], [403], True),
        # It earned it before the handler's first look. The session never
        # seeds a caller's clearance, so one in the context is earned.
        ([[_HELD]], [403], True),
        # One for another host is not one this page's requests send.
        ([[(CLEARANCE, "www.discourse.org")]], [403], False),
        # Still on the interstitial.
        ([[]], [403], False),
        # The site answered the page (the gate was off, or let it through).
        ([[]], [200], True),
    ],
    ids=[
        "earned", "already-held", "other-host", "on-the-interstitial", "past-the-gate"
    ],
)
@patch("time.sleep")
@patch("time.monotonic")
def test_the_browser_clears_it_only_on_evidence(mono, _sleep, jars, statuses, cleared):
    from urllib.parse import urlsplit

    from wafer.browser import BrowserSolver

    solver = BrowserSolver()
    page = MagicMock()
    page.url = PAGE
    polls = iter(jars + [jars[-1]] * 200)

    def cookies(*urls):
        # As Playwright filters them: given a URL, only the cookies a request
        # to it would carry.
        jar = [
            {"name": name, "value": "c", "domain": domain, "path": "/"}
            for name, domain in next(polls)
        ]
        hosts = {urlsplit(url).hostname for url in urls}
        return [c for c in jar if not urls or c["domain"] in hosts]

    page.context.cookies.side_effect = cookies
    documents = [(PAGE, status, None) for status in statuses]
    # A clock that never runs out: time.monotonic is patched process-wide,
    # and a finite list raised StopIteration at any extra read.
    mono.side_effect = (i * 0.1 for i in itertools.count())
    try:
        assert (
            solver._dispatch_challenge(page, "discourse", 10_000, documents=documents)
            is cleared
        )
    finally:
        solver.close()


@patch("time.sleep")
@patch("time.monotonic")
def test_a_page_still_navigating_is_not_past_the_gate(mono, _sleep):
    # The latest document is a 2xx, but the page has asked for another one
    # the server has not answered yet: that answer can be the gate's
    # interstitial, so the 2xx says nothing until it comes.
    from wafer.browser import BrowserSolver
    from wafer.browser._solver import _MainNavigation

    solver = BrowserSolver()
    page = MagicMock()
    page.url = PAGE
    navigation = _MainNavigation(page)
    reload = MagicMock(resource_type="document", frame=page.main_frame)
    navigation._requested(reload)
    documents = [(PAGE, 200, None)]
    looks = itertools.count()

    def cookies(*urls):
        if next(looks) == 3:
            # The navigation is answered, by the interstitial.
            documents.append((PAGE, 403, None))
            navigation._ended(reload)
        return []

    page.context.cookies.side_effect = cookies
    mono.side_effect = (i * 0.1 for i in itertools.count())
    try:
        assert (
            solver._dispatch_challenge(page, "discourse", 10_000, documents=documents)
            is False
        )
    finally:
        solver.close()
    assert next(looks) > 4
