"""eBay's captcha page (``/splashui/captcha``), served as HTTP 200.

fetchaller, 2026-12-10: a logged-out sold-listings search answered 302 to
signin.ebay.com, which answered 307 to ``/splashui/captcha``, a 200 form whose
widget asks ``/captcha/init`` which captcha to show. It read as content.
"""

import pathlib
from types import SimpleNamespace
from typing import NamedTuple
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import MockResponse, make_async_session, make_sync_session
from tests.test_browser import MockBrowserSolver
from tests.test_browser_outcome import ReportingSolver
from wafer._errors import ChallengeDetected
from wafer.browser import BrowserSolver, SolveResult, _ebay, _hcaptcha

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_CAPTCHA = (_FIXTURES / "ebay_splash_captcha_2026-12-11.html").read_text()
_SPLASH = (_FIXTURES / "ebay_splash_challenge_2026-11-03.html").read_text()
_REFUSAL = (_FIXTURES / "ebay_akamai_refusal_2026-11-03.html").read_text()
# Akamai's bm-verify page, which clears itself (www.amazon.co.uk, 2026-11-03).
_INTERSTITIAL = (_FIXTURES / "amazon_akamai_interstitial_2026-11-03.html").read_text()
_SEARCH = (
    "https://www.ebay.com/sch/i.html?_nkw=raspberry+pi+5&LH_Sold=1&LH_Complete=1"
)
_SIGNIN = (
    "https://signin.ebay.com/ws/eBayISAPI.dll?SignIn&siteid=0&ru=https%3A%2F%2F"
    "www.ebay.com%2Fsch%2Fi.html%3F_nkw%3Draspberry%2Bpi%2B5&sgfl=srch"
)
_CAPTCHA_URL = (
    "https://www.ebay.com/splashui/captcha?ap=1&appName=orch&ru=https%3A%2F%2F"
    "signin.ebay.com%2Fws%2FeBayISAPI.dll&iid=00000000-0000-0000-0000-000000000000"
)


def _captcha_page():
    return MockResponse(200, {"content-type": "text/html; charset=utf-8"}, _CAPTCHA)


def _cleared():
    """A solve that got past the page and handed back only cookies."""
    return SolveResult(
        cookies=[
            {
                "name": "ebay",
                "value": "earned",
                "domain": ".ebay.com",
                "path": "/",
                "expires": -1,
            }
        ],
        user_agent="Chrome/158",
    )


async def _send(request, *args, **kwargs):
    with patch("time.sleep"):
        result = request(*args, **kwargs)
        if not hasattr(result, "status_code"):
            result = await result
    return result


async def _get(session, url):
    with pytest.raises(ChallengeDetected) as error:
        await _send(session.get, url)
    return error.value


@pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
async def test_a_failed_solve_ends_at_the_callers_url_without_rotating(make_session):
    # The browser gets the caller's URL and follows eBay's redirects itself,
    # and the request ends after its one attempt. Before, the page came back
    # as the content of the search.
    solver = MockBrowserSolver(results=[None])
    session, client = make_session(
        [
            MockResponse(302, {"location": _SIGNIN}, ""),
            MockResponse(307, {"location": _CAPTCHA_URL}, ""),
            _captcha_page(),
        ],
        browser_solver=solver,
        max_rotations=2,
        max_retries=0,
    )
    error = await _get(session, _SEARCH)
    assert error.challenge_type == "ebay_captcha"
    assert error.url == _SEARCH
    assert error.response.rotations == 0
    assert solver.solve_calls == [(_SEARCH, "ebay_captcha")]
    assert [url for _, url, *_ in client.request_log] == [
        _SEARCH,
        _SIGNIN,
        _CAPTCHA_URL,
    ]


@pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
async def test_a_solve_that_got_past_it_is_not_repeated(make_session):
    # fetchaller follows redirects itself, one session per hop, so wafer is
    # asked for the captcha URL. The browser got past the page, and the HTTP
    # retry met the form again. Reading the URL in the browser then would
    # have shown it the captcha and solved it a second time.
    solver = ReportingSolver([(_cleared(), {})], renders=[None])
    session, client = make_session(
        [_captcha_page(), _captcha_page(), _captcha_page()],
        browser_solver=solver,
        max_rotations=2,
        max_retries=0,
    )
    error = await _get(session, _CAPTCHA_URL)
    assert error.challenge_type == "ebay_captcha"
    assert error.url == _CAPTCHA_URL
    assert error.browser_outcome == "cleared"
    assert [kwargs["url"] for kwargs in solver.solve_kwargs] == [_CAPTCHA_URL]
    assert solver.render_calls == []
    assert [url for _, url, *_ in client.request_log] == [_CAPTCHA_URL] * 2


@pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
async def test_another_challenges_browser_read_does_not_follow_it(make_session):
    # The browser got past the captcha, the retry met Akamai's refusal, and
    # Akamai's own solve got past that too. Reading the URL in the browser for
    # Akamai would have shown the browser the captcha and solved it again.
    solver = ReportingSolver([(_cleared(), {}), (_cleared(), {})], renders=[None])
    refusal = MockResponse(
        403,
        {
            "content-type": "text/html",
            "server": "AkamaiGHost",
            "set-cookie": "bm_so=abc; Path=/",
        },
        _REFUSAL,
    )
    session, _ = make_session(
        [_captcha_page(), refusal, refusal],
        browser_solver=solver,
        max_rotations=0,
        max_retries=0,
    )
    response = await _send(session.get, _SEARCH)
    assert response.challenge_type == "akamai"
    assert response.browser_outcome == "cleared"
    assert len(solver.solve_kwargs) == 2
    assert solver.render_calls == []


@pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
async def test_a_post_redirected_to_it_is_not_sent_again(make_session):
    # Only a read goes back to the caller's URL: the server may have acted on
    # a POST it answered with a redirect.
    solver = ReportingSolver([(_cleared(), {})], renders=[None])
    session, client = make_session(
        [
            MockResponse(302, {"location": _SIGNIN}, ""),
            MockResponse(307, {"location": _CAPTCHA_URL}, ""),
            _captcha_page(),
            _captcha_page(),
        ],
        browser_solver=solver,
        max_rotations=2,
        max_retries=0,
    )
    with pytest.raises(ChallengeDetected) as error:
        await _send(session.post, _SEARCH, json={"q": 1})
    assert error.value.url == _CAPTCHA_URL
    assert [kwargs["url"] for kwargs in solver.solve_kwargs] == [_CAPTCHA_URL]
    assert [(str(method), url) for method, url, _ in client.request_log] == [
        ("Method.POST", _SEARCH),
        ("Method.GET", _SIGNIN),
        ("Method.GET", _CAPTCHA_URL),
        ("Method.GET", _CAPTCHA_URL),
    ]


@pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
async def test_the_retry_after_ebays_splash_asks_for_the_callers_url(make_session):
    # The splash is the page at its own URL, whoever asks: the retry of that
    # URL with the cookies the browser earned met it again and again, while
    # the browser had gone back to the search (www.ebay.com, 2026-12-11).
    search = "https://www.ebay.com/sch/i.html?_nkw=raspberry+pi+5"
    splash = (
        "https://www.ebay.com/splashui/challenge?ap=1&appName=orch&ru=https%3A%2F%2F"
        "www.ebay.com%2Fsch%2Fi.html%3F_nkw%3Draspberry%2Bpi%2B5"
        "&iid=00000000-0000-0000-0000-000000000000"
    )
    results = "<html><body>" + "Raspberry Pi 5 listing " * 200 + "</body></html>"
    solver = ReportingSolver([(_cleared(), {})], renders=[None])
    session, client = make_session(
        [
            MockResponse(307, {"location": splash}, ""),
            MockResponse(200, {"content-type": "text/html"}, _SPLASH),
            MockResponse(200, {"content-type": "text/html"}, results),
        ],
        browser_solver=solver,
        max_rotations=2,
        max_retries=0,
    )
    response = await _send(session.get, search)
    assert response.status_code == 200
    assert response.url == search
    assert [kwargs["url"] for kwargs in solver.solve_kwargs] == [search]
    assert [url for _, url, *_ in client.request_log] == [search, splash, search]


_PLAIN_SEARCH = "https://www.ebay.com/sch/i.html?_nkw=raspberry+pi+5"
_SPLASH_URL = (
    "https://www.ebay.com/splashui/challenge?ap=1&appName=orch&ru=https%3A%2F%2F"
    "www.ebay.com%2Fsch%2Fi.html%3F_nkw%3Draspberry%2Bpi%2B5"
    "&iid=00000000-0000-0000-0000-000000000000"
)


@pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
@pytest.mark.parametrize(
    "url, location, challenge_type",
    [
        (_PLAIN_SEARCH, _SPLASH_URL, "generic_js"),
        # signin.ebay.com sends its reader to www.ebay.com's captcha.
        (_SIGNIN, _CAPTCHA_URL, "ebay_captcha"),
    ],
    ids=["splash", "captcha"],
)
async def test_a_redirect_to_ebays_splashui_is_a_challenge_at_the_url_it_answered(
    make_session, url, location, challenge_type
):
    # fetchaller reads with follow_redirects=False and got the 307 back, so it
    # asked for the splash URL itself, whose retry met the page again
    # (www.ebay.com, 2026-12-11). As for Radware's hop, the URL that answered
    # is solved, retried and named.
    solver = ReportingSolver([(_cleared(), {})], renders=[None])
    redirect = MockResponse(307, {"location": location}, "")
    session, client = make_session(
        [redirect] * 3,
        browser_solver=solver,
        follow_redirects=False,
        max_rotations=1,
        max_retries=0,
    )
    error = await _get(session, url)
    assert error.challenge_type == challenge_type
    assert error.url == url
    assert error.browser_outcome == "cleared"
    assert [kwargs["url"] for kwargs in solver.solve_kwargs] == [url]
    requested = [sent for _, sent, *_ in client.request_log]
    assert requested.count(url) >= 2
    # The splash page is read for its puzzle (tests/test_ebay_splash.py); this
    # redirect's has none, so the browser is asked.
    assert set(requested) - {_SPLASH_URL} == {url}


@pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
async def test_a_redirect_to_another_sites_splashui_path_is_returned(make_session):
    # A follow_redirects=False caller vets each hop's host itself: a solve
    # would send the browser to that host first.
    location = (
        "https://splash.example/splashui/challenge?ap=1&ru=https%3A%2F%2F"
        "www.ebay.com%2F&iid=0"
    )
    solver = ReportingSolver([])
    session, _ = make_session(
        [MockResponse(307, {"location": location}, "")],
        browser_solver=solver,
        follow_redirects=False,
        max_retries=0,
    )
    response = await _send(session.get, _PLAIN_SEARCH)
    assert response.status_code == 307
    assert response.challenge_type is None
    assert solver.solve_kwargs == []


@pytest.mark.parametrize("make_session", [make_sync_session, make_async_session])
async def test_a_request_for_the_splash_url_goes_on_to_the_page_it_returns_to(
    make_session,
):
    # Asked for the splash URL itself (fetchaller, 2026-12-11): the browser went
    # on to the search its ru= names, and the retries of the splash URL met the
    # page three times.
    results = "<html><body>" + "Raspberry Pi 5 listing " * 200 + "</body></html>"
    solver = ReportingSolver([(_cleared(), {})], renders=[None])
    session, client = make_session(
        [
            MockResponse(200, {"content-type": "text/html"}, _SPLASH),
            MockResponse(200, {"content-type": "text/html"}, results),
        ],
        browser_solver=solver,
        follow_redirects=False,
        max_rotations=2,
        max_retries=0,
    )
    response = await _send(session.get, _SPLASH_URL)
    assert response.status_code == 200
    assert response.url == _PLAIN_SEARCH
    assert [kwargs["url"] for kwargs in solver.solve_kwargs] == [_PLAIN_SEARCH]
    assert [url for _, url, *_ in client.request_log] == [_SPLASH_URL, _PLAIN_SEARCH]


class _Clock:
    """Monotonic time that moves only when the code under test waits."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class _Doc(NamedTuple):
    """A main-frame document as Chrome holds it: its HTML (None when it is
    too large for the handler to read), how far the parser has got
    (``document.readyState``) and the page's address."""

    html: str | None
    state: str = "complete"
    url: str = _SEARCH


class _Page:
    """A page as the handler reads it: the widget frame it shows from
    *shows_at* on, and *timeline*, a list of ``(from, document)`` saying what
    it holds from each fake time on. A document is a ``_Doc``, its HTML
    alone (parsed in full, at the search URL), or an exception (unreadable).
    Each read of the document takes *read_takes* seconds.
    """

    def __init__(self, clock, timeline, frame_url=None, shows_at=0.0, read_takes=0):
        self._clock = clock
        self._timeline = timeline
        self._frame = SimpleNamespace(url=frame_url) if frame_url else None
        self._shows_at = shows_at
        self._read_takes = read_takes

    def _document(self):
        return [d for start, d in self._timeline if start <= self._clock.now][-1]

    @property
    def url(self):
        document = self._document()
        return document.url if isinstance(document, _Doc) else _SEARCH

    @property
    def frames(self):
        if self._frame is None or self._clock.now < self._shows_at:
            return []
        return [self._frame]

    def evaluate(self, expression):
        document = self._document()
        self._clock.advance(self._read_takes)
        if isinstance(document, Exception):
            raise document
        if not isinstance(document, _Doc):
            document = _Doc(document)
        return [document.state, document.html]


class _Served:
    """A main-frame document's response, as the browser reports its headers."""

    def __init__(self, headers, set_cookie=()):
        self._headers = headers
        self._set_cookie = list(set_cookie)

    def all_headers(self):
        return dict(self._headers)

    def headers_array(self):
        return [{"name": "set-cookie", "value": line} for line in self._set_cookie]


def _run_handler(page, clock, timeout_ms, documents=None, other=None):
    """The handler as solve() runs it; *documents* are the main-frame
    ``(url, status, response)`` it has seen. *other* stands in for the
    handler of any other challenge it hands the page to, and records the
    types it was given."""
    solver = BrowserSolver()
    handed = []
    dispatch = solver._dispatch_challenge

    def route(page, challenge_type, timeout_ms, **kwargs):
        if challenge_type == "ebay_captcha":
            return dispatch(page, challenge_type, timeout_ms, **kwargs)
        handed.append(challenge_type)
        return other(timeout_ms) if other is not None else False

    solver._dispatch_challenge = route
    try:
        with (
            patch.object(_ebay, "time", SimpleNamespace(monotonic=clock.monotonic)),
            patch.object(_ebay, "idle", clock.advance),
            patch(
                "wafer.browser._hcaptcha.wait_for_hcaptcha", return_value=True
            ) as hcaptcha,
            patch(
                "wafer.browser._recaptcha.wait_for_recaptcha", return_value=True
            ) as recaptcha,
        ):
            result = solver._dispatch_challenge(
                page, "ebay_captcha", timeout_ms, documents=documents
            )
    finally:
        solver.close()
    return SimpleNamespace(
        result=result, hcaptcha=hcaptcha, recaptcha=recaptcha, handed=handed
    )


_HCAPTCHA_CHECKBOX = (
    "https://newassets.hcaptcha.com/captcha/v1/abc/static/hcaptcha.html"
    "#frameid=0&id=0&sitekey=00000000-0000-0000-0000-000000000000&frame=checkbox"
)
_RECAPTCHA_ANCHOR = "https://www.google.com/recaptcha/api2/anchor?ar=1&k=site"
_ENTERPRISE_ANCHOR = "https://www.google.com/recaptcha/enterprise/anchor?ar=1&k=s"
_SIGN_IN_PAGE = (
    "<html><head><title>Sign in or Register | eBay</title><script>window.x=1"
    "</script></head><body>" + "<p>Sign in</p>" * 400 + "</body></html>"
)


@pytest.mark.parametrize(
    "frame_url, document, expected, solved_by",
    [
        (_HCAPTCHA_CHECKBOX, _CAPTCHA, True, "hcaptcha"),
        (_RECAPTCHA_ANCHOR, _CAPTCHA, True, "recaptcha"),
        (_ENTERPRISE_ANCHOR, _CAPTCHA, True, "recaptcha"),
        # No widget, and the page moved on: the browser was not shown the
        # captcha, and solve() judges the page it is on.
        (None, _SIGN_IN_PAGE, True, None),
        # A page too large to read is no interstitial: moved on.
        (None, _Doc(None), True, None),
        # The same at its own address, as the session judges a response: on
        # www.ebay.com, a small page reading "Continue shopping" and naming
        # Amazon is no Amazon captcha.
        (
            None,
            "<html><head><title>Gift cards | eBay</title></head><body><p>"
            "Amazon gift cards</p><a href=/>Continue shopping</a></body></html>",
            True,
            None,
        ),
        # No widget on the captcha page: nothing to click, nothing earned.
        (None, _CAPTCHA, False, None),
        # Still the captcha page after something was put at the top of its
        # <head>, which moves its stylesheet past the first 10 KB.
        (
            None,
            _CAPTCHA.replace("<head>", "<head><style>" + "x{}" * 1400 + "</style>"),
            False,
            None,
        ),
        # A document being replaced cannot be read: not taken as moved on.
        (None, RuntimeError("Execution context was destroyed"), False, None),
    ],
    ids=[
        "hcaptcha",
        "recaptcha",
        "recaptcha-enterprise",
        "moved-on",
        "too-large-to-read",
        "moved-on-judged-at-its-address",
        "no-widget",
        "no-widget-grown-head",
        "unreadable",
    ],
)
def test_the_handler_solves_the_widget_ebay_rendered(
    frame_url, document, expected, solved_by
):
    # /captcha/init picks the provider per request (hCaptcha, with reCAPTCHA v2
    # named as fallback, 2026-12-11), so the page alone does not say which.
    clock = _Clock()
    page = _Page(clock, [(0, document)], frame_url)
    run = _run_handler(page, clock, 500)
    assert run.result is expected
    assert run.hcaptcha.called is (solved_by == "hcaptcha")
    assert run.recaptcha.called is (solved_by == "recaptcha")
    # The wait for a widget (15 s) ends with the handler's budget.
    assert clock.now <= 0.5


_CAPTCHA_STYLESHEET_AT = _CAPTCHA.index(
    '<link rel="stylesheet" href="https://ir.ebaystatic'
)


@pytest.mark.parametrize(
    "first",
    [
        # eBay's splash, which clears itself and goes back to the URL
        # (2026-11-03).
        _SPLASH,
        # The captcha page still arriving, parsed up to just before its
        # stylesheet: nothing yet says it is the captcha. Read as a page past
        # the captcha, the solve ended with nothing attempted and was
        # reported cleared: on loopback, with the page sent in two parts
        # 0.5 or 1 s apart, 6 runs of 6 (2026-12-11).
        _Doc(
            _CAPTCHA[:_CAPTCHA_STYLESHEET_AT] + "</head><body></body></html>",
            "loading",
            _CAPTCHA_URL,
        ),
        # The empty page a tab holds before its navigation commits, read the
        # same way (Chrome's error page too: "cleared" on loopback).
        _Doc("<html><head></head><body></body></html>", url="about:blank"),
        # Another challenge served as a success, which posts and reloads
        # itself: Akamai's bm-verify page. The handler gave up on it at once
        # and the solve ended refused.
        _INTERSTITIAL,
        # With no document recorded, a page is judged as served (200):
        # Imperva's loader is one only then.
        '<html><head><script src="/_Incapsula_Resource?SWJIYLWA=00"></script>'
        "</head><body></body></html>",
    ],
    ids=[
        "splash",
        "captcha-still-loading",
        "before-the-navigation-commits",
        "a-challenge-that-moves-on-by-itself",
        "judged-as-served",
    ],
)
def test_the_handler_waits_for_the_page_to_settle(first):
    clock = _Clock()
    page = _Page(clock, [(0, first), (0.6, _CAPTCHA)], _HCAPTCHA_CHECKBOX, 0.9)
    run = _run_handler(page, clock, 5_000)
    assert run.result is True
    assert run.hcaptcha.called


def test_another_challenge_goes_to_its_own_handler():
    # Akamai's refusal of eBay's search (403, 2026-11-03) does not move by
    # itself; Akamai's handler retries the navigation once. Judged as the
    # session judges it, with its headers: the body alone reads as generic_js.
    # Its handler's verdict is the solve's.
    clock = _Clock()
    page = _Page(clock, [(0, _REFUSAL)])
    refusal = _Served({"content-type": "text/html"}, ["bm_so=abc; Path=/"])
    documents = [(_SEARCH, 403, refusal)]
    run = _run_handler(page, clock, 5_000, documents=documents)
    assert run.result is False
    assert run.handed == ["akamai"]
    assert not run.hcaptcha.called and not run.recaptcha.called
    assert clock.now == 0


@pytest.mark.parametrize(
    "body, served, read_takes",
    [
        # Refusals: nothing in the browser answers them. Akamai's denial went
        # to the generic wait, which reported success on the quiet page, and
        # the handler then waited 15 s for a widget.
        (
            (_FIXTURES / "mouser_akamai_denial_2026-11-20.html").read_text(),
            _Served({"server": "AkamaiGHost", "x-reference-error": "18.0"}),
            0,
        ),
        (
            (_FIXTURES / "cloudflare_waf_block_1020.html").read_text(),
            _Served({"content-type": "text/html"}),
            0,
        ),
        # Akamai's refusal, met with no budget left: its handler would get
        # a negative one.
        (_REFUSAL, _Served({"content-type": "text/html"}, ["bm_so=abc"]), 1.0),
    ],
    ids=["akamai-denied", "cloudflare-block", "no-budget-left"],
)
def test_pages_not_handed_off(body, served, read_takes):
    clock = _Clock()
    page = _Page(clock, [(0, body)], read_takes=read_takes)
    run = _run_handler(page, clock, 500, documents=[(_SEARCH, 403, served)])
    assert run.result is False
    assert run.handed == []
    assert clock.now <= 1.0


def test_the_captcha_page_is_never_handed_off():
    # The handler's own page, whatever status came with it (an error status
    # was never seen on eBay): handed to the captcha's handler, the handler
    # would start over on it, and again.
    clock = _Clock()
    page = _Page(clock, [(0, _CAPTCHA)], _HCAPTCHA_CHECKBOX, 0.6)
    run = _run_handler(page, clock, 5_000, documents=[(_CAPTCHA_URL, 403, None)])
    assert run.result is True
    assert run.hcaptcha.called
    assert run.handed == []


@pytest.mark.parametrize(
    "verdict",
    # None is Cloudflare's "no challenge here": no failure either.
    [True, None],
)
def test_after_its_handler_the_widget_is_waited_for_afresh(verdict):
    # Akamai's handler returned after 16 s, past the 15 s wait for a widget,
    # with the browser still on the refusal for 2 s more; then the captcha
    # showed its widget.
    clock = _Clock()
    page = _Page(clock, [(0, _REFUSAL), (18, _CAPTCHA)], _HCAPTCHA_CHECKBOX, 19)
    refusal = _Served({"content-type": "text/html"}, ["bm_so=abc; Path=/"])

    def akamai(timeout_ms):
        clock.advance(16)
        return verdict

    run = _run_handler(
        page, clock, 30_000, documents=[(_SEARCH, 403, refusal)], other=akamai
    )
    assert run.result is True
    assert run.hcaptcha.called
    # Once, as the session gives it one solve: the refusal it left in place
    # is waited on.
    assert run.handed == ["akamai"]


@pytest.mark.parametrize("navigates, expected", [(True, True), (False, False)])
def test_a_click_that_takes_ebays_page_on_is_the_pass(navigates, expected):
    # eBay's page submits its form from the widget's callback as soon as the
    # captcha passes, so the page navigates, possibly between two polls of
    # the token. Polling on for a token in a page that is gone spent the
    # whole budget and reported a failure.
    clock = _Clock()
    documents = [(_CAPTCHA_URL, 200, None)]
    checkbox = MagicMock()
    checkbox.url = _HCAPTCHA_CHECKBOX
    checkbox.locator.return_value.bounding_box.return_value = {
        "x": 10.0,
        "y": 10.0,
        "width": 24.0,
        "height": 24.0,
    }
    page = MagicMock()
    page.frames = [checkbox]
    page.eval_on_selector.side_effect = RuntimeError("Execution context was destroyed")
    if navigates:
        page.mouse.click.side_effect = lambda x, y: documents.append(
            (_CAPTCHA_URL.replace("captcha?", "captcha_submit?"), 302, None)
        )
    solver = MagicMock()
    solver._replay_browse_chunk.side_effect = (
        lambda page, state, seconds: clock.advance(seconds)
    )
    fake_time = SimpleNamespace(monotonic=clock.monotonic)
    with (
        patch.object(_ebay, "time", fake_time),
        patch.object(_ebay, "idle", clock.advance),
        patch.object(_hcaptcha, "time", fake_time),
        patch.object(_hcaptcha, "idle", clock.advance),
    ):
        result = _ebay.wait_for_ebay_captcha(solver, page, 30_000, documents)
    assert result is expected


def test_a_checkbox_shown_as_the_time_runs_out_is_not_clicked():
    # Reading the page takes 2 to 4 s before the click: with less than that
    # left the solve went on past its deadline.
    clock = _Clock()
    checkbox = MagicMock(url=_HCAPTCHA_CHECKBOX)
    checkbox.locator.return_value.bounding_box.return_value = {
        "x": 10.0, "y": 10.0, "width": 24.0, "height": 24.0
    }
    page = MagicMock(frames=[checkbox])
    solver = MagicMock()
    solver._replay_browse_chunk.side_effect = (
        lambda page, state, seconds: clock.advance(seconds)
    )
    with (
        patch.object(_hcaptcha, "time", SimpleNamespace(monotonic=clock.monotonic)),
        patch.object(_hcaptcha, "idle", clock.advance),
    ):
        assert _hcaptcha.wait_for_hcaptcha(solver, page, 1_500) is False
    page.mouse.click.assert_not_called()
    assert clock.now <= 1.5


def test_a_widget_shown_as_the_budget_runs_out_is_not_started():
    # The provider's handler would browse and click after the budget.
    clock = _Clock()
    page = _Page(clock, [(0, _CAPTCHA)], _HCAPTCHA_CHECKBOX, shows_at=0.45)
    run = _run_handler(page, clock, 500)
    assert run.result is False
    assert not run.hcaptcha.called


@pytest.mark.parametrize(
    "leaves_at, returns_at",
    [(1.5, 1.5), (None, _ebay._SUBMIT_GRACE_SECONDS)],
    ids=["page-leaves", "page-stays"],
)
def test_after_the_pass_the_handler_waits_for_ebays_submit(leaves_at, returns_at):
    # The widget's token can come before the page submits its form, whose
    # answer sets the site's cookies. Returned on the token, solve() read
    # the cookies at once, and the retry went out without the submit's (on
    # loopback, with the submit 1.5 s after the token, 2026-12-11).
    clock = _Clock()
    timeline = [(0, _CAPTCHA)]
    if leaves_at is not None:
        # The page it lands on, arriving in parts and then whole.
        timeline.append((leaves_at - 0.5, _Doc("<html>", "loading", _SIGNIN)))
        timeline.append((leaves_at, _Doc(_SIGN_IN_PAGE, url=_SIGNIN)))
    page = _Page(clock, timeline, _HCAPTCHA_CHECKBOX)
    run = _run_handler(page, clock, 30_000)
    assert run.result is True
    assert run.hcaptcha.called
    assert clock.now == pytest.approx(returns_at, abs=0.3)


def test_a_page_polled_unchanged_is_judged_once(caplog):
    # Detection logs what it finds: judged on every poll, eBay's splash
    # logged a line every 0.3 s.
    clock = _Clock()
    page = _Page(clock, [(0, _SPLASH), (3, _CAPTCHA)], _HCAPTCHA_CHECKBOX, 3)
    with caplog.at_level("INFO", logger="wafer"):
        run = _run_handler(page, clock, 5_000)
    assert run.hcaptcha.called
    detected = [r for r in caplog.records if "Challenge detected" in r.message]
    assert len(detected) == 1
