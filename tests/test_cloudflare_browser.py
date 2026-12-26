"""The Cloudflare browser handler's success conditions across challenge stages.

stackoverflow.com (2026-11-03): a non-interactive first stage sets cf_clearance,
then Cloudflare can answer the form POST carrying it with a second challenge
(429 with Turnstile, sometimes a 403 after that) before the real page.
"""

import logging
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from tests import test_browser
from wafer._challenge import ChallengeType, detect_challenge
from wafer.browser import _cloudflare
from wafer.browser._cloudflare import cleared_in_passing, wait_for_cloudflare
from wafer.browser._solver import _log_unsolved

_URL = "https://stackoverflow.com/questions/1"
_CHALLENGE_HTML = (
    "<html><head><title>Just a moment...</title></head><body>"
    "<script>window._cf_chl_opt={cType: 'managed'};</script>"
    "<script src='/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1'>"
    "</script></body></html>"
)


def _doc(status, mitigated):
    headers = {"cf-mitigated": "challenge"} if mitigated else {"server": "cloudflare"}
    return (_URL, status, SimpleNamespace(headers=headers))


class _Clock:
    """A monotonic clock that advances a little on every read."""

    def __init__(self, step=0.25):
        self.now = 0.0
        self.step = step

    def monotonic(self):
        self.now += self.step
        return self.now


def _page(cookies_fn):
    page = MagicMock()
    page.context.cookies.side_effect = cookies_fn
    page.frames = []
    page.title.return_value = "Just a moment..."
    page.content.return_value = _CHALLENGE_HTML
    return page


def _run(page, documents, timeout_ms=60_000, on_tick=None):
    solver = MagicMock()
    clock = _Clock()
    fake_time = SimpleNamespace(monotonic=clock.monotonic)
    if on_tick is not None:
        solver._replay_browse_chunk.side_effect = lambda *a, **k: on_tick(clock.now)
    with patch.object(_cloudflare, "time", fake_time):
        return wait_for_cloudflare(solver, page, timeout_ms, documents=documents)


class TestStagedClearance:
    def test_first_stage_clearance_under_a_new_challenge_is_not_solved(self):
        # cf_clearance from stage 1 is in the jar while the 429 stage-2
        # challenge is up; the real page only arrives later.
        documents = [_doc(403, True), _doc(429, True)]
        clearance = [{"name": "cf_clearance", "value": "stage1"}]
        page = _page(lambda: clearance)

        def tick(now):
            if now > 5 and len(documents) == 2:
                documents.append(_doc(200, False))

        assert _run(page, documents, on_tick=tick) is True
        assert len(documents) == 3

    def test_clearance_with_no_documents_keeps_the_old_signal(self):
        page = _page(lambda: [{"name": "cf_clearance", "value": "x"}])
        solver = MagicMock()
        assert wait_for_cloudflare(solver, page, 5_000) is True

    def test_clearance_on_a_non_challenge_document_is_solved(self):
        page = _page(lambda: [{"name": "cf_clearance", "value": "x"}])
        assert _run(page, [_doc(403, True), _doc(200, False)]) is True

    def test_challenge_title_on_a_challenge_document_is_not_content(self):
        # A stage-2 page whose title is not "Just a moment" is still a
        # challenge while its document is one.
        page = _page(lambda: [{"name": "cf_clearance", "value": "x"}])
        page.title.return_value = "Too many requests"
        assert _run(page, [_doc(403, True), _doc(429, True)], timeout_ms=3_000) is False


class TestRedirectToAnotherOrigin:
    def test_a_challenge_on_another_origin_is_not_a_next_stage(self):
        # www.glassdoor.com 301s to www.glassdoor.ca and Cloudflare challenges
        # both. Solving .ca's challenge here took ~19s, then the session threw
        # it away (another origin) and solved .ca again on the replay.
        documents = [
            ("https://www.glassdoor.com/", 403, SimpleNamespace(
                headers={"cf-mitigated": "challenge"})),
            ("https://www.glassdoor.ca/index.htm", 403, SimpleNamespace(
                headers={"cf-mitigated": "challenge"})),
        ]
        page = _page(lambda: [{"name": "cf_clearance", "value": "com"}])
        assert _run(page, documents, timeout_ms=3_000) is True

    def test_the_same_origin_on_another_path_is_still_a_next_stage(self):
        documents = [
            ("https://stackoverflow.com/questions/1", 403, SimpleNamespace(
                headers={"cf-mitigated": "challenge"})),
            ("https://stackoverflow.com/questions/1?x", 429, SimpleNamespace(
                headers={"cf-mitigated": "challenge"})),
        ]
        page = _page(lambda: [{"name": "cf_clearance", "value": "stage1"}])
        assert _run(page, documents, timeout_ms=3_000) is False


class TestPassThroughGrace:
    def test_no_iframe_on_a_challenge_document_is_not_a_pass_through(self):
        # In the emulated Linux image the non-interactive first stage
        # outlasted the 3s grace; returning None there ended a solve that
        # was still running.
        documents = [_doc(403, True)]
        page = _page(lambda: [])

        def tick(now):
            if now > 6 and len(documents) == 1:
                documents.append(_doc(200, False))

        cookies = []
        page.context.cookies.side_effect = lambda: cookies

        def tick_with_clearance(now):
            tick(now)
            if len(documents) == 2:
                cookies.append({"name": "cf_clearance", "value": "x"})

        assert _run(page, documents, on_tick=tick_with_clearance) is True

    def test_no_iframe_and_no_challenge_document_is_a_pass_through(self):
        page = _page(lambda: [])
        assert _run(page, [_doc(200, False)]) is None

    def test_a_challenge_that_never_moves_gives_up(self):
        page = _page(lambda: [])
        with patch.object(_cloudflare, "_STALLED_CHALLENGE_SECONDS", 5.0):
            assert _run(page, [_doc(403, True)]) is False


class TestStuckOnTheChallenge:
    """www.digikey.com from a server address (2026-12-22): cf_clearance is set,
    the page reloads, and Cloudflare serves the challenge again until the time
    is up. A handler that overran it had the browser closed under it by the
    caller's watchdog, and the next solve had to launch another."""

    def _stuck(self, timeout_ms, click_lands):
        page = _page(lambda: [{"name": "cf_clearance", "value": "x"}])
        widget = MagicMock()
        widget.url = "https://challenges.cloudflare.com/turnstile/f/x"
        page.frames = [widget]
        documents = [_doc(307, False), _doc(403, True), _doc(403, True)]
        solver = MagicMock()
        clock = _Clock(step=0.01)

        def click(timeout):
            if not click_lands:
                clock.now += timeout / 1000
                raise TimeoutError("another element takes the click")

        def browse(_page, _state, seconds):
            clock.now += seconds

        widget.locator.return_value.click.side_effect = click
        solver._replay_browse_chunk.side_effect = browse
        with patch.object(
            _cloudflare, "time", SimpleNamespace(monotonic=clock.monotonic)
        ):
            result = wait_for_cloudflare(
                solver, page, timeout_ms, documents=documents
            )
        return result, page, clock.now

    @pytest.mark.parametrize("seconds", [5, 6, 7, 8])
    def test_it_ends_inside_its_budget(self, seconds):
        result, _, elapsed = self._stuck(seconds * 1000, click_lands=False)
        assert result is False
        assert elapsed < seconds + 0.2

    @pytest.mark.parametrize(
        ("click_lands", "clicks"),
        [(True, "clicks landed 2, missed 0"), (False, "clicks landed 0, missed 2")],
    )
    def test_the_warning_tells_a_refusal_from_a_missed_widget(
        self, click_lands, clicks, caplog
    ):
        _, page, _ = self._stuck(7_000, click_lands=click_lands)
        with caplog.at_level(logging.WARNING, logger="wafer"):
            _log_unsolved(page, "cloudflare", [_doc(403, True)], 0.0, 7_000)
        assert "challenge documents 2, widget seen" in caplog.text
        assert clicks in caplog.text
        assert "cf_clearance first set" in caplog.text


class TestRefusedAfterClearance:
    """The same site on a browser it lets through part of the time: the round
    after a refusal never passes, a fresh context can."""

    REFUSED = "__cf_bm=a; cf_clearance=x; cf_chl_rc_ni=1"

    @staticmethod
    def _challenge(method, status=403, sent=""):
        return (_URL, status, SimpleNamespace(
            headers={"cf-mitigated": "challenge"},
            request=SimpleNamespace(
                method=method, all_headers=lambda: {"cookie": sent}
            ),
        ))

    def _wait(self, second, timeout_ms=60_000, may_restart=True, held=()):
        page = _page(lambda: [
            {"name": "cf_clearance", "value": "x"},
            {"name": "cf_chl_rc_ni", "value": "1"},
        ])
        page._wafer_may_restart = may_restart
        page._wafer_held_clearances = held
        page._wafer_restart = False
        documents = [self._challenge("GET"), second]
        result = _run(page, documents, timeout_ms=timeout_ms, on_tick=lambda now: (
            documents.append(_doc(200, False))
            if now > 10 and len(documents) == 2 else None
        ))
        return result, page._wafer_restart

    def test_a_reload_into_the_challenge_ends_the_context_early(self):
        second = self._challenge("GET", sent=self.REFUSED)
        assert self._wait(second) == (False, True)

    @pytest.mark.parametrize(
        ("second", "options"),
        [
            pytest.param(("POST", 429, REFUSED), {}, id="next stage"),
            pytest.param(
                ("GET", 403, "cf_chl_rc_ni=1"), {}, id="first round earned nothing"
            ),
            pytest.param(
                ("GET", 403, REFUSED), {"timeout_ms": 24_000}, id="short of time"
            ),
            pytest.param(
                ("GET", 403, REFUSED), {"may_restart": False}, id="last attempt"
            ),
            pytest.param(
                ("GET", 403, REFUSED), {"held": ("x",)}, id="had it before"
            ),
        ],
    )
    def test_otherwise_it_waits_for_the_page(self, second, options):
        assert self._wait(self._challenge(*second), **options) == (True, False)

    def _solve(self, passes_on=None, cancelled=False):
        navigation = test_browser.TestBrowserSolverFailClosed._cloudflare_navigation
        solver, _, _, _ = navigation()
        contexts = []

        def context(**_kwargs):
            _, opened, page, response = navigation(
                response_url=_URL,
                page_url=_URL,
                cookies=[{"name": "cf_clearance", "value": f"try-{len(contexts) + 1}"}],
            )
            page.content.return_value = (
                "<html><body>" + "the page " * 200 + "</body></html>"
            )
            response.headers = {"content-type": "text/html"}
            contexts.append(opened)
            return opened

        def dispatch(page, *_args, **_kwargs):
            page._wafer_restart = page._wafer_may_restart
            solver._browser_interrupted = cancelled
            return len(contexts) == passes_on

        report = {}
        try:
            with (
                patch.object(solver, "_create_context", side_effect=context),
                patch.object(solver, "_setup_headless_patches"),
                patch.object(solver, "_dispatch_challenge", side_effect=dispatch),
            ):
                result = solver._solve_on_worker(
                    _URL, "cloudflare", timeout=30, report=report
                )
        finally:
            solver.close()
        return result, report, contexts

    def test_a_refused_solve_passes_in_a_fresh_context(self):
        result, report, contexts = self._solve(passes_on=2)
        assert result.cookies[0]["value"] == "try-2"
        assert "outcome" not in report
        assert len(contexts) == 2
        contexts[0].close.assert_called_once()

    def test_a_second_refusal_is_the_answer(self):
        result, report, contexts = self._solve()
        assert result is None
        assert report["outcome"] == "refused"
        assert len(contexts) == 2

    def test_a_caller_that_left_gets_no_second_context(self):
        assert len(self._solve(cancelled=True)[2]) == 1


class TestSolvedOnAPageThatIsNotChallenged:
    """A solve sent to ``solve_origin`` while only the request's URL is
    challenged. The page's cf_clearance is then no sign of a pass: Cloudflare's
    JS detections set one on ordinary pages (www.canadacomputers.com,
    2026-12-25)."""

    API = "https://www.example.com/api/1"
    HOME = "https://www.example.com/"

    @staticmethod
    def _load(page, url, mitigated):
        """Have *page* answer a navigation with *url*'s document, a challenge
        when *mitigated*."""
        heard = []
        page.on.side_effect = lambda event, handler: heard.append((event, handler))
        document = SimpleNamespace(
            url=url,
            status=403 if mitigated else 200,
            headers={"cf-mitigated": "challenge"} if mitigated else {},
            request=SimpleNamespace(
                resource_type="document", frame=page.main_frame, method="GET"
            ),
        )

        def goto(*_args, **_kwargs):
            for event, handler in heard:
                if event == "response":
                    handler(document)
            return document

        page.goto.side_effect = goto

    def _solve(
        self, mitigated, api_verdict=True, api_mitigated=True, verdict=True
    ):
        solver, context, page, _ = (
            test_browser.TestBrowserSolverFailClosed._cloudflare_navigation(
                response_url=self.HOME,
                page_url=self.HOME,
                cookies=[{"name": "cf_clearance", "value": "x"}],
            )
        )
        tab = MagicMock()
        page.context = context
        context.new_page.side_effect = [page, tab]
        self._load(page, self.HOME, mitigated)
        if api_mitigated is None:
            tab.goto.side_effect = TimeoutError
        else:
            self._load(tab, self.API, api_mitigated)
        report = {}
        try:
            with (
                patch.object(solver, "_create_context", return_value=context),
                patch.object(solver, "_setup_headless_patches"),
                patch.object(
                    _cloudflare,
                    "wait_for_cloudflare",
                    side_effect=lambda _solver, shown, *_args, **_kwargs: (
                        api_verdict if shown is tab else verdict
                    ),
                ),
                patch("wafer.browser._solver._quiet_read", return_value="Home"),
            ):
                result = solver._solve_on_worker(
                    self.API,
                    "cloudflare",
                    timeout=30,
                    embedder=self.HOME,
                    report=report,
                )
        finally:
            solver.close()
        return result, report, [call.args[0] for call in tab.goto.call_args_list]

    @pytest.mark.parametrize(
        ("api_mitigated", "at_url", "unchallenged"),
        [(True, True, False), (False, True, True), (None, False, False)],
        ids=["challenged", "open", "no-answer"],
    )
    def test_the_browser_clears_the_requests_own_url(
        self, api_mitigated, at_url, unchallenged
    ):
        result, report, opened = self._solve(
            mitigated=False, api_mitigated=api_mitigated
        )
        assert opened == [self.API]
        assert result.cookies[0]["name"] == "cf_clearance"
        assert report["at_url"] is at_url
        assert report["unchallenged"] is unchallenged

    @pytest.mark.parametrize(
        ("api_verdict", "api_mitigated", "outcome"),
        # None: let through, there as on the page, and no clearance to show.
        [(False, True, "refused"), (None, False, "cleared")],
    )
    def test_a_url_it_cannot_clear_is_no_solve(
        self, api_verdict, api_mitigated, outcome
    ):
        result, report, _ = self._solve(
            mitigated=False,
            verdict=None,
            api_verdict=api_verdict,
            api_mitigated=api_mitigated,
        )
        assert result is None
        assert report["outcome"] == outcome

    def test_a_challenge_passed_on_the_page_is_enough(self):
        result, report, opened = self._solve(mitigated=True)
        assert opened == []
        assert result is not None
        assert report["at_url"] is False


class TestClearedInPassing:
    def test_a_marked_challenge_then_a_page(self):
        assert cleared_in_passing([_doc(403, True), _doc(200, False)])

    def test_an_unmarked_403_earned_nothing(self):
        assert not cleared_in_passing([_doc(403, False), _doc(200, False)])

    def test_still_on_a_challenge(self):
        assert not cleared_in_passing([_doc(403, True), _doc(429, True)])

    def test_one_document(self):
        assert not cleared_in_passing([_doc(200, False)])
        assert not cleared_in_passing([])


class TestEscalatedStageBody:
    def test_429_with_challenge_markers_is_cloudflare(self):
        # A render classifies its DOM without the real headers; the 429 stage
        # read as generic_js and never got the Turnstile handler.
        assert (
            detect_challenge(429, {"content-type": "text/html"}, _CHALLENGE_HTML)
            == ChallengeType.CLOUDFLARE
        )
