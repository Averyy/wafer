"""The Akamai browser handler's success conditions."""

import contextlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from wafer.browser import BrowserSolver, _akamai
from wafer.browser._akamai import _challenge_then_document, wait_for_akamai

_STUB = '<html><body><div id="sec-if-cpt"></div>behavioral-content</body></html>'
_REAL = "<html><body>" + "dog treats " * 2000 + "</body></html>"


def _page(documents_html, cookies=()):
    """A page whose document reads return *documents_html* in turn (last repeats)."""
    page = MagicMock()
    reads = list(documents_html)

    def evaluate(expression):
        html = reads.pop(0) if len(reads) > 1 else reads[0]
        return json.dumps([len(html), html[:10000]])

    page.evaluate.side_effect = evaluate
    page.context.cookies.return_value = list(cookies)
    return page


def _solver():
    solver = MagicMock()
    solver._start_browse.return_value = object()
    return solver


class TestChallengeThenDocument:
    def test_challenge_followed_by_a_2xx(self):
        assert _challenge_then_document(
            [("u", 429), ("u", 301), ("v", 301), ("w", 200)]
        )

    def test_no_challenge_document(self):
        assert not _challenge_then_document([("u", 200)])

    def test_still_on_the_challenge(self):
        assert not _challenge_then_document([("u", 200), ("u", 429)])

    def test_challenge_then_another_block(self):
        assert not _challenge_then_document([("u", 429), ("u", 403)])

    def test_nothing_recorded(self):
        assert not _challenge_then_document(None)
        assert not _challenge_then_document([])


class TestWaitForAkamai:
    def test_stub_gone_before_the_first_look_still_resolves(self):
        # chewy.com: the 429 behavioral page reloads and redirects to a 200
        # page before the handler looks, and no _abck is ever set. It waited
        # out its whole budget (2026-10-06).
        page = _page([_REAL])
        documents = [("p", 429), ("p", 301), ("q", 301), ("c", 200)]
        assert wait_for_akamai(_solver(), page, 5_000, documents=documents)

    def test_real_content_alone_is_not_taken_for_cleared(self):
        # A protected page loads the sensor and real content before _abck is
        # valid; with no challenge document seen, keep waiting for _abck.
        page = _page([_REAL])
        assert not wait_for_akamai(_solver(), page, 50, documents=[("p", 200)])

    def test_a_stub_that_grows_into_content(self):
        page = _page([_STUB, _STUB, _REAL])
        assert wait_for_akamai(_solver(), page, 5_000)

    def test_an_abck_change(self):
        page = _page([_REAL])
        page.context.cookies.side_effect = [
            [{"name": "_abck", "value": "old"}],
            [{"name": "_abck", "value": "new"}],
        ]
        assert wait_for_akamai(_solver(), page, 5_000)

    def test_behavioral_abck_change_without_navigation_is_not_solved(self):
        # The sensor always updates _abck, even when the server rejects
        # the fingerprint and never lets the browser through. A behavioral
        # challenge is only solved when the page navigates to real content.
        page = _page([_STUB])
        first = True

        def cookies():
            nonlocal first
            if first:
                first = False
                return [{"name": "_abck", "value": "old"}]
            return [{"name": "_abck", "value": "new"}]

        page.context.cookies.side_effect = cookies
        assert not wait_for_akamai(_solver(), page, 100)

    def test_behavioral_abck_change_with_navigation_is_solved(self):
        # The sensor updates _abck AND the page navigates to real content.
        page = _page([_STUB, _STUB, _REAL])
        first = True

        def cookies():
            nonlocal first
            if first:
                first = False
                return [{"name": "_abck", "value": "old"}]
            return [{"name": "_abck", "value": "new"}]

        page.context.cookies.side_effect = cookies
        assert wait_for_akamai(_solver(), page, 5_000)

    def test_reads_never_go_through_page_content(self):
        # page.content() is a Playwright evaluation sent as a user gesture,
        # which marks the page user-activated.
        page = _page([_REAL])
        wait_for_akamai(_solver(), page, 5_000, documents=[("p", 429), ("c", 200)])
        page.content.assert_not_called()


# Akamai's refusal document: www.ebay.ca's 403 "Error Page" to a cold Linux
# Chrome (stock Chrome for Testing included), loading Akamai's script at
# /<random path>?v=<uuid> (2026-11-03). After the script posted, one reload
# went through eBay's splash challenge to the results page.
_REFUSAL = (
    Path(__file__).parent / "fixtures" / "ebay_akamai_refusal_2026-11-03.html"
).read_text()
_SPLASH = (
    Path(__file__).parent / "fixtures" / "ebay_splash_challenge_2026-11-03.html"
).read_text()
_CAPTCHA = (
    Path(__file__).parent / "fixtures" / "ebay_splash_captcha_2026-12-11.html"
).read_text()


class _Clock:
    def __init__(self, step=0.25):
        self.now = 0.0
        self.step = step

    def monotonic(self):
        self.now += self.step
        return self.now


def _run_refusal(page, documents, timeout_ms=120_000):
    clock = _Clock()
    with patch.object(_akamai, "time", SimpleNamespace(monotonic=clock.monotonic)):
        return wait_for_akamai(_solver(), page, timeout_ms, documents=documents)


class TestRefusalDocument:
    def test_retried_once_then_lands_on_content(self):
        documents = [("u", 403)]
        page = _page([_REFUSAL])
        pages = {"html": _REFUSAL}
        page.evaluate.side_effect = lambda expression: json.dumps(
            [len(pages["html"]), pages["html"][:10000]]
        )

        def reload(**kwargs):
            documents.extend([("u", 307), ("s", 200)])
            pages["html"] = _SPLASH

            def land():
                documents.append(("u", 200))
                pages["html"] = _REAL

            page.reload.land = land

        page.reload.side_effect = reload
        calls = {"n": 0}

        def cookies():
            calls["n"] += 1
            if calls["n"] == 3 and hasattr(page.reload, "land"):
                page.reload.land()
            return []

        page.context.cookies.side_effect = cookies
        assert _run_refusal(page, documents) is True
        assert page.reload.call_count == 1

    def test_splash_is_not_taken_for_content(self):
        # eBay's splash challenge is 13KB with no sec-if-cpt marker.
        documents = [("u", 403)]
        page = _page([_REFUSAL])

        def reload(**kwargs):
            documents.extend([("u", 307), ("s", 200)])
            page.evaluate.side_effect = lambda expression: json.dumps(
                [len(_SPLASH), _SPLASH[:10000]]
            )

        page.reload.side_effect = reload
        assert _run_refusal(page, documents, timeout_ms=30_000) is False

    def test_ebays_captcha_page_ends_the_wait(self):
        # Akamai let the browser through, to eBay's captcha page, which does
        # not move by itself: polled as a challenge of Akamai's, it would run
        # out the budget and end the solve refused. The session's retry meets
        # the captcha and gives it its own solve.
        documents = [("u", 403)]
        page = _page([_REFUSAL])

        def reload(**kwargs):
            documents.extend([("u", 307), ("c", 200)])
            page.evaluate.side_effect = lambda expression: json.dumps(
                [len(_CAPTCHA), _CAPTCHA[:10000]]
            )

        page.reload.side_effect = reload
        assert _run_refusal(page, documents, timeout_ms=30_000) is True

    def test_a_refusal_that_survives_the_retry_ends_quickly(self):
        # homedepot.com's refusal polled the whole 142s budget.
        documents = [("u", 403)]
        page = _page([_REFUSAL])
        page.reload.side_effect = lambda **kwargs: documents.append(("u", 403))
        clock = _Clock()
        with patch.object(
            _akamai, "time", SimpleNamespace(monotonic=clock.monotonic)
        ):
            assert not wait_for_akamai(
                _solver(), page, 142_000, documents=documents
            )
        assert page.reload.call_count == 1
        assert clock.now < (
            _akamai._DENY_SENSOR_WAIT + _akamai._DENY_RETRY_GRACE + 5
        )

    def test_the_reload_waits_for_the_scripts_last_post(self):
        # www.ebay.com, 2026-12-12: the script posts three times, and a reload
        # after the first is refused again.
        site = _PostingSite(passes_after=5842)
        assert site.solve() is True
        assert site.page.reload.call_count == 1

    def test_a_reload_that_fails_is_not_a_second_refusal(self):
        # The navigation errors (a timeout) and its page arrives later: the
        # first page's script having gone quiet says nothing about it.
        site = _PostingSite(passes_after=5842, reload_arrives_after=6.0)
        assert site.solve() is True
        assert site.page.reload.call_count == 1

    def test_an_abck_change_on_the_refusal_is_not_clearance(self):
        documents = [("u", 403)]
        page = _page([_REFUSAL])
        page.reload.side_effect = lambda **kwargs: documents.append(("u", 403))
        values = iter(["a", "b", "c", "d", "e", "f"] + ["g"] * 10_000)
        page.context.cookies.side_effect = lambda: [
            {"name": "_abck", "value": next(values)}
        ]
        assert not _run_refusal(page, documents)

    def test_the_behavioral_stub_is_not_a_refusal(self):
        site = _Site([(403, _STUB), (200, _REAL)])
        assert site.solve() is True
        site.page.reload.assert_not_called()


class _PostingSite:
    """www.ebay.com's refusal: each load of it posts (seconds after the load,
    body size) as measured, and the site lets a reload through once the script
    has sent *passes_after* bytes in one post."""

    POSTS = ((2.4, 263), (2.8, 4904), (4.1, 5842))

    def __init__(self, passes_after, reload_arrives_after=None):
        self.clock = _Clock()
        self.arrives_at = None
        self.passes_after = passes_after
        self.heard = False
        self.documents = []
        self.listeners = []
        self.page = MagicMock()
        self.page.on.side_effect = lambda event, call: self.listeners.append(call)
        self.page.evaluate.side_effect = lambda expression: json.dumps(
            [len(self.html), self.html[:10000]]
        )
        self.page.context.cookies.side_effect = lambda: []

        def reload(**kwargs):
            if reload_arrives_after is None:
                return self._load()
            self.arrives_at = self.clock.now + reload_arrives_after
            raise TimeoutError

        self.page.reload.side_effect = reload
        self._load()

    def _load(self):
        self.arrives_at = None
        passed = self.heard
        self.html = _REAL if passed else _REFUSAL
        self.documents.append(("u", 200 if passed else 403))
        self.loaded_at = self.clock.now
        self.due = [] if passed else list(self.POSTS)

    def monotonic(self):
        now = self.clock.monotonic()
        if self.arrives_at is not None and now >= self.arrives_at:
            self._load()
        while self.due and now >= self.loaded_at + self.due[0][0]:
            _, size = self.due.pop(0)
            self.heard = self.heard or size == self.passes_after
            post = SimpleNamespace(request=SimpleNamespace(method="POST"))
            for call in self.listeners:
                call(post)
        return now

    def solve(self, timeout_ms=50_000):
        with patch.object(_akamai, "time", SimpleNamespace(monotonic=self.monotonic)):
            return wait_for_akamai(
                _solver(), self.page, timeout_ms, documents=self.documents
            )


# What shoppersdrugmart.ca's behavioral page turned into once its sensor had run
# in a Linux container (2026-12-12), 1.4-1.7s after it loaded; references redacted.
_ACCESS_DENIED = (
    "<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n</HEAD><BODY>\n"
    "<H1>Access Denied</H1>\n \nYou don't have permission to access "
    "\"http&#58;&#47;&#47;www&#46;shoppersdrugmart&#46;ca&#47;\" on this server.<P>\n"
    "Reference&#32;&#35;18&#46;0&#46;0&#46;0\n"
    '<script type="text/javascript"  src="/GT7aI4lgi/lHOUMbflR6AQ?v=0" defer>'
    "</script></BODY>\n</HTML>\n"
)


class _Site:
    """A site answering the solve's navigations in turn, on a fake clock.

    *answers* are ``(status, html)``: the first is on screen, the second
    replaces it at 2s, and the reload gets the third. *later* is the same at
    a given time after the reload.
    """

    def __init__(self, answers, later=None, posts_after=None):
        self.clock = _Clock()
        self.documents = []
        self.answers = list(answers)
        self.later = later
        self.posts_after = posts_after
        self.reloaded_at = None
        self.refused_at = None
        self.listeners = []
        self.page = MagicMock()
        self.page.on.side_effect = lambda event, call: self.listeners.append(call)
        self.page.evaluate.side_effect = lambda expression: (
            "complete"
            if expression == "document.readyState"
            else json.dumps([len(self.html), self.html[:10000]])
        )
        self.page.context.cookies.side_effect = lambda: []
        self.page.reload.side_effect = self._reload
        self._show(self.answers.pop(0))

    def _show(self, answer):
        status, self.html = answer
        self.documents.append(("u", status))

    def _reload(self, **kwargs):
        self.reloaded_at = self.clock.now
        self._show(self.answers.pop(0))

    def monotonic(self):
        now = self.clock.monotonic()
        if self.refused_at is None and now >= 2.0:
            self.refused_at = now
            self._show(self.answers.pop(0))
            # The refusal's script posts before the handler next looks.
            if self.posts_after is not None:
                post = SimpleNamespace(request=SimpleNamespace(method="POST"))
                for call in self.listeners:
                    call(post)
        if self.later and self.reloaded_at is not None:
            after, answer = self.later
            if now >= self.reloaded_at + after:
                self.later = None
                self._show(answer)
        return now

    def solve(self, timeout_ms=90_000):
        with patch.object(_akamai, "time", SimpleNamespace(monotonic=self.monotonic)):
            return wait_for_akamai(
                _solver(), self.page, timeout_ms, documents=self.documents
            )


class TestBehavioralPageThenRefusal:
    """The sensor ran, and Akamai's next answer to the page was a 403."""

    def test_the_navigation_is_retried_once_and_can_go_through(self):
        site = _Site([(200, _STUB), (403, _ACCESS_DENIED), (200, _REAL)])
        assert site.solve() is True
        assert site.page.reload.call_count == 1

    def test_a_refusal_that_survives_the_retry_ends_quickly(self):
        # It polled the denial for the rest of an 81s budget.
        site = _Site([(200, _STUB), (403, _ACCESS_DENIED), (403, _ACCESS_DENIED)])
        assert site.solve() is False
        assert site.page.reload.call_count == 1
        assert site.clock.now < (
            _akamai._DENY_SENSOR_WAIT + _akamai._DENY_RETRY_GRACE + 10
        )

    def test_the_retry_follows_a_script_post_made_between_polls(self):
        # The POST was missed, so the retry waited out _DENY_SENSOR_WAIT: with
        # less budget than that left, it was never made.
        site = _Site(
            [(200, _STUB), (403, _ACCESS_DENIED), (200, _REAL)], posts_after=0
        )
        assert site.solve(timeout_ms=8_000) is True

    def test_a_denial_with_nothing_to_run_is_not_waited_on(self):
        # Another Akamai rule's denial can be the bare page: no script, so
        # nothing posts and nothing moves it.
        bare = _ACCESS_DENIED[: _ACCESS_DENIED.index("<script")] + "</BODY></HTML>"
        site = _Site([(200, _STUB), (403, bare), (403, bare)])
        assert site.solve() is False
        assert site.page.reload.call_count == 1
        assert site.clock.now < _akamai._DENY_SENSOR_WAIT

    @pytest.mark.parametrize("status", [200, 404])
    @pytest.mark.parametrize("before", [[(403, _ACCESS_DENIED)], []])
    def test_a_small_answer_is_clearance(self, before, status):
        # An API URL opened in the browser answers with its JSON, to the retry
        # or straight behind the behavioral page, where it was waited on to the
        # end and lost (loopback, 2026-12-25).
        answer = '<html><body><pre>{"price": 4.99}</pre></body></html>'
        site = _Site([(200, _STUB), *before, (status, answer)])
        assert site.solve() is True

    @pytest.mark.parametrize("stub", [429, 200])
    def test_a_small_answer_there_at_the_first_look_is_clearance(self, stub):
        # The behavioral page had reloaded itself by then, as chewy.com's does.
        site = _Site([(200, '<html><body><pre>{"price": 4.99}</pre></body></html>')])
        site.documents.insert(0, ("u", stub))
        site.refused_at = 0.0
        assert site.solve() is True

    def test_a_behavioral_page_drawn_by_the_retry_is_not_polled_forever(self):
        site = _Site([(200, _STUB), (403, _ACCESS_DENIED), (403, _STUB)])
        assert site.solve() is False
        assert site.clock.now < (
            _akamai._DENY_SENSOR_WAIT + 2 * _akamai._BEHAVIORAL_GRACE + 10
        )

    def test_an_unanswered_navigation_is_not_read(self):
        # The read waits for the navigation to commit, past the deadline.
        site = _Site([(200, _STUB), (403, _ACCESS_DENIED), (403, _ACCESS_DENIED)])
        with patch("wafer.browser._solver._navigation_pending", return_value=True):
            site.solve(timeout_ms=30_000)
        assert site.page.evaluate.call_count <= 1

    def test_a_behavioral_page_drawn_by_the_retry_gets_to_run(self):
        site = _Site(
            [(200, _STUB), (403, _ACCESS_DENIED), (403, _STUB)],
            later=(_akamai._DENY_RETRY_GRACE + 5, (200, _REAL)),
        )
        assert site.solve() is True
        assert site.page.reload.call_count == 1


class TestAVisitorThatCameBack:
    """Akamai asks it for its proof again: homedepot.com's and
    shoppersdrugmart.ca's 90 minutes old, which gave it in 1.3 s each
    (2026-12-25). Working longer than that takes a new visitor's time."""

    def _solve(self, site):
        site.page._wafer_comes_back = True
        clock = SimpleNamespace(monotonic=lambda: site.clock.now)
        with patch("wafer.browser._solver.time", clock):
            return site.solve(timeout_ms=30_000)

    def test_the_check_page_that_stays_leaves_time_for_a_new_one(self):
        check = (
            '<html><body><div id="sec-if-cpt-container"></div>'
            '<div class="behavioral-content"></div></body></html>'
        )
        site = _Site([(200, check), (200, check)])
        assert self._solve(site) is False
        assert site.clock.now < 30 - _akamai._FRESH_CONTEXT_SECONDS

    def test_a_refusal_behind_it_is_final(self):
        site = _Site([(200, _STUB), (403, _ACCESS_DENIED), (200, _REAL)])
        assert self._solve(site) is False
        assert site.page.reload.call_count == 0


_DENIAL = (
    Path(__file__).parent / "fixtures" / "mouser_akamai_denial_2026-11-20.html"
).read_text()


class TestKasadaBehindTheBehavioralPage:
    """www.chewy.com. In a native Linux container without a GPU, 2026-12-25,
    its Kasada kept a browser drawing WebGL with SwiftShader on this page,
    ordinary Chrome included, and loaded the site for one without WebGL."""

    _URL = "https://www.chewy.com/toy/dp/37466"
    _KASADA = (
        "<html><head></head><body><script>window.KPSDK={};</script>"
        "<script src='/149e/2d20/ips.js?KP_UIDz=redacted'></script></body></html>"
    )

    @pytest.mark.parametrize("swiftshader,timeout,starts_over", [
        (True, 30_000, True), (True, 9_000, False), (False, 30_000, False),
    ])
    def test_it_gets_a_browser_without_swiftshader(
        self, swiftshader, timeout, starts_over
    ):
        response = MagicMock()
        response.all_headers.return_value = {
            "content-type": "text/html", "x-kpsdk-ct": "redacted",
        }
        response.headers_array.return_value = []
        site = _Site(
            [(200, _STUB), (429, self._KASADA), (200, _REAL)], posts_after=0
        )
        site.page.url = self._URL

        def show(answer):
            status, site.html = answer
            site.documents.append((self._URL, status, response))

        site.documents.clear()
        site._show = show
        show((200, _STUB))
        solver = _solver()
        solver._on_swiftshader.return_value = swiftshader
        with patch.object(_akamai, "time", SimpleNamespace(monotonic=site.monotonic)):
            solved = wait_for_akamai(
                solver, site.page, timeout, documents=site.documents
            )
        assert solved is not starts_over
        assert (site.page._wafer_restart_without_webgl is True) is starts_over
        solver._note_no_swiftshader.assert_called_with(self._URL)


class TestMouserDenial:
    """Mouser's edge refused a browser that asked again before Akamai's sensor
    had reported mouse movement, and let the same browser through to DataDome's
    interstitial once it had (2026-12-24)."""

    _URL = "https://www.mouser.com/en/ProductDetail/595-LM358P"
    _DATADOME = (
        "<html><head><title>mouser.com</title></head><body>"
        "<script src='https://ct.captcha-delivery.com/i.js'></script></body></html>"
    )

    def _dispatch(
        self, *, clears=True, swiftshader=False, denied_after_datadome=0,
        silent=False, may_restart=False, challenge="akamai_denied",
        timeout=30_000, late=None,
    ):
        """Run the handler on a page whose sensor posts its opener on the first
        stretch of mouse movement and its report on the third, or nothing.
        *clears*: whether asking again gets past Akamai, or "product" when it
        gets straight to the page. The browser was sent on to mouser.ca.
        *late*: a clock to run on, the page coming only after the time asking
        again had."""
        solver = self.solver = BrowserSolver(solve_timeout=30)
        solver._linux_gpu = False if swiftshader else None
        documents, handlers = [], {}
        seen = {"moves": 0, "reported": False, "datadome": 0, "asked_reported": []}
        unanswered = []
        page = self.page = MagicMock(url=self._URL.replace(".com", ".ca") + "#specs")
        page._wafer_may_restart = may_restart
        page.on.side_effect = lambda event, handler: handlers.update({event: handler})

        def show(headers, html):
            response = MagicMock(status=403, url=self._URL)
            response.all_headers.return_value = headers
            response.headers_array.return_value = [
                {"name": name, "value": value} for name, value in headers.items()
            ]
            seen["html"] = html
            documents.append((self._URL, 403, response))

        def deny():
            seen.update(moves=0, reported=False)
            show({
                "content-type": "text/html", "server": "AkamaiGHost",
                "x-reference-error": "redacted",
            }, _DENIAL)

        def move(*_):
            if late:
                late[0] += 0.5
            if unanswered:
                unanswered.clear()
                product()
            seen["moves"] += 1
            size = {1: 383, 3: 5131}.get(seen["moves"])
            if size and not silent:
                seen["reported"] |= size > 1000
                post = MagicMock(url="https://www.mouser.ca/sensor")
                post.request.method = "POST"
                post.request.post_data_buffer = b"x" * size
                handlers["response"](post)

        def interstitial():
            show({
                "content-type": "text/html;charset=utf-8",
                "x-datadome": "protected",
                "set-cookie": "datadome=redacted; Path=/",
            }, self._DATADOME)

        def goto(url, timeout, **_):
            if "#" in url:
                return  # Chrome only scrolls: nothing is asked for.
            seen["asked_reported"].append(seen["reported"])
            if late:
                late[0] += timeout / 1000
                unanswered.append(url)
                raise TimeoutError
            if clears == "product" and seen["reported"]:
                product()
            elif clears and seen["reported"]:
                interstitial()
            else:
                deny()

        def product():
            seen["html"] = "<title>LM358P</title>"
            documents.append((self._URL, 200, None))

        def datadome(*_):
            seen["datadome"] += 1
            if seen["datadome"] <= denied_after_datadome:
                deny()
            else:
                product()
            return True

        page.goto.side_effect = goto
        page.evaluate.side_effect = lambda *_: json.dumps(
            [len(seen["html"]), seen["html"][:10000]]
        )
        interstitial() if challenge == "datadome" else deny()
        try:
            with (
                patch.object(
                    solver, "_start_browse",
                    return_value=SimpleNamespace(index=0, rows=[{}]),
                ),
                patch.object(solver, "_replay_browse_chunk", side_effect=move),
                # Out of time, or on a page that never goes quiet.
                patch.object(solver, "_wait_for_generic", return_value=False),
                patch(
                    "wafer.browser._solver._navigation_pending",
                    side_effect=lambda _page: bool(unanswered),
                ),
                patch("time.monotonic", side_effect=lambda: late[0])
                if late else contextlib.nullcontext(),
                patch.object(_akamai, "_DENIAL_MOUSE_SECONDS", 0.0),
                patch.object(_akamai, "_DENIAL_QUIET", 0.0),
                patch.object(_akamai, "_DENIAL_MOUSE_MAX", 0.05 if silent else 5.0),
                patch(
                    "wafer.browser._solver.sys.platform",
                    "linux" if swiftshader else "darwin",
                ),
                patch(
                    "wafer.browser._datadome.wait_for_datadome", side_effect=datadome
                ),
            ):
                result = solver._dispatch_challenge(
                    page, challenge, timeout, documents=documents
                )
        finally:
            solver.close()
        return result, seen

    @pytest.mark.parametrize("clears,datadomes", [(True, 1), ("product", 0)])
    def test_the_page_is_asked_for_again_once_the_sensor_has_reported(
        self, clears, datadomes
    ):
        result, seen = self._dispatch(clears=clears)
        assert seen["asked_reported"] == [True]
        assert seen["datadome"] == datadomes
        assert result is True
        # DataDome stands behind it, seen or not: no SwiftShader from now on.
        assert self.solver._refuses_swiftshader(self._URL)

    @pytest.mark.parametrize("closed,interrupted", [(True, False), (False, True)])
    def test_a_page_that_is_gone_ends_the_wait(self, closed, interrupted):
        # A cancelled call kept the solver's one worker on its dead page to
        # the end of the budget.
        solver = BrowserSolver(solve_timeout=30)
        solver._browser_interrupted = interrupted
        page = MagicMock(url=self._URL)
        page.is_closed.return_value = closed
        page.evaluate.side_effect = RuntimeError("Target closed")
        try:
            with (
                patch.object(solver, "_start_browse", return_value=None),
                patch.object(solver, "_replay_browse_chunk") as waited,
            ):
                assert not solver._dispatch_challenge(
                    page, "akamai_denied", 500,
                    documents=[(self._URL, 403, MagicMock())],
                )
        finally:
            solver.close()
        waited.assert_not_called()

    @pytest.mark.parametrize("challenge,asked", [
        ("akamai_denied", [True, True]), ("datadome", [True]),
    ])
    def test_a_denial_after_datadome_is_worked_on_too(self, challenge, asked):
        result, seen = self._dispatch(
            challenge=challenge, denied_after_datadome=1, may_restart=True
        )
        assert seen["asked_reported"] == asked
        assert result is True

    @pytest.mark.parametrize("timeout,starts_over", [(30_000, True), (9_000, False)])
    def test_datadome_behind_it_is_left_to_a_browser_without_swiftshader(
        self, timeout, starts_over
    ):
        result, seen = self._dispatch(swiftshader=True, timeout=timeout)
        assert result is False
        assert seen["datadome"] == 0
        assert (self.page._wafer_restart is True) is starts_over
        assert (self.page._wafer_restart_without_webgl is True) is starts_over
        # By the address asked for as well: the next solve only knows that one.
        assert self.solver._refuses_swiftshader(self._URL)

    @pytest.mark.parametrize("silent", [False, True])
    @pytest.mark.parametrize("may_restart", [False, True])
    def test_a_refused_session_is_not_asked_with_again(self, may_restart, silent):
        # On 2026-12-24 a session still denied after its sensor's report, or
        # whose sensor posted nothing, got no further in 12 more tries; fresh
        # ones did.
        result, seen = self._dispatch(
            clears=False, silent=silent, may_restart=may_restart
        )
        assert result is False
        assert seen["asked_reported"] == ([] if silent else [True])
        assert (self.page._wafer_restart is True) is may_restart

    @pytest.mark.parametrize("may_restart", [False, True])
    def test_a_second_request_left_unanswered_is_not_the_end(self, may_restart):
        # It had all the time that was left, which a fresh context needed, and
        # an answer after that was not looked at (loopback, 2026-12-25).
        result, seen = self._dispatch(may_restart=may_restart, late=[1000.0])
        assert seen["asked_reported"] == [True]
        assert (self.page._wafer_restart is True) is may_restart
        assert result is not may_restart

    def test_a_denial_behind_the_behavioral_page_is_final_for_the_session(self):
        # That page's one report was the session's: wait_for_akamai() polled
        # the denial for 63 s, and moving the mouse on it changed nothing.
        page = _page([_STUB, _DENIAL])
        page.url = self._URL
        page._wafer_may_restart = True
        response = MagicMock()
        response.all_headers.return_value = {
            "content-type": "text/html", "server": "AkamaiGHost",
            "x-reference-error": "redacted",
        }
        response.headers_array.return_value = []
        assert not wait_for_akamai(
            _solver(), page, 30_000, documents=[(self._URL, 403, response)]
        )
        assert page._wafer_restart is True
        page.goto.assert_not_called()

    def test_datadome_behind_the_behavioral_page_is_solved(self):
        page = _page([_STUB, self._DATADOME])
        page.url = self._URL
        response = MagicMock()
        response.all_headers.return_value = {"content-type": "text/html"}
        response.headers_array.return_value = [
            {"name": "set-cookie", "value": "datadome=redacted; Path=/"}
        ]
        documents = [(self._URL, 403, response)]

        def datadome(*_):
            documents.append((self._URL, 200, MagicMock()))
            page.evaluate.side_effect = lambda *_: json.dumps([9, "<p>part</p>"])
            return True

        solver = _solver()
        solver._on_swiftshader.return_value = False
        with patch(
            "wafer.browser._datadome.wait_for_datadome", side_effect=datadome
        ) as solve:
            assert wait_for_akamai(solver, page, 5_000, documents=documents)
        solve.assert_called_once()
