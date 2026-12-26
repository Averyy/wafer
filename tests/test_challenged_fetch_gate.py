"""A gate page whose own request Cloudflare challenges.

The page is the site's, not Cloudflare's, and its script POSTs to an endpoint
that answers ``cf-mitigated: challenge``. A ``fetch`` cannot solve that, so a
browser with no clearance stays on the gate (fccid.io, 2026-12-07). The solver
opens the challenged address in a second tab, clears it, and loads the page
again.
"""

import time
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

import pytest

from wafer._base import _solver_report_outcome
from wafer.browser import BrowserSolver
from wafer.browser._solver import (
    _challenged_gate_request,
    _track_challenged_fetches,
)

GATE = "https://example.com/record/1"
ENDPOINT = "https://example.com/.well-known/continue"


def _response(url, kind="fetch", mitigated="challenge"):
    headers = {"cf-mitigated": mitigated} if mitigated else {}
    return SimpleNamespace(
        url=url, headers=headers, request=SimpleNamespace(resource_type=kind)
    )


def _tracked(*responses):
    page = MagicMock()
    _track_challenged_fetches(page, None)
    record = page.on.call_args.args[1]
    for response in responses:
        record(response)
    return page._wafer_challenged_fetches


def test_challenged_fetches_and_xhrs_are_recorded():
    assert _tracked(_response(ENDPOINT)) == [ENDPOINT]
    assert _tracked(_response(ENDPOINT, kind="xhr")) == [ENDPOINT]
    assert _tracked(_response(ENDPOINT, mitigated=None)) == []
    assert _tracked(_response(ENDPOINT, kind="document")) == []


def _gate(status=403, seen=(ENDPOINT,)):
    page = MagicMock()
    page.url = GATE
    page._wafer_challenged_fetches = list(seen)
    return page, [(GATE, status, None)]


class TestWhichPagesAreActedOn:
    @pytest.mark.parametrize("status", [403, 429])
    def test_a_refused_page(self, status):
        assert _challenged_gate_request(*_gate(status)) == ENDPOINT

    @pytest.mark.parametrize("status", [200, 404, 503])
    def test_not_a_page_that_was_served(self, status):
        # browser_prime() and the Vercel wait share the generic wait: one
        # challenged background request must not take them off their page.
        assert _challenged_gate_request(*_gate(status)) is None

    def test_not_another_origin(self):
        other = "https://ads.example.net/x"
        assert _challenged_gate_request(*_gate(seen=[other])) is None
        assert _challenged_gate_request(*_gate(seen=[other, ENDPOINT])) == ENDPOINT

    def test_not_without_a_document_or_a_recorded_request(self):
        page, documents = _gate()
        assert _challenged_gate_request(page, None) is None
        assert _challenged_gate_request(page, []) is None
        assert _challenged_gate_request(*_gate(seen=[])) is None
        assert _challenged_gate_request(MagicMock(), documents) is None


def _dispatch(timeout_ms, status=403):
    solver = BrowserSolver()
    page, documents = _gate(status)
    with (
        patch.object(solver, "_clear_challenged_fetch", return_value=False) as clear,
        patch("wafer.browser._solver.idle"),
    ):
        result = solver._dispatch_challenge(
            page, "generic_js", timeout_ms, documents=documents
        )
    solver.close()
    return result, clear


def test_the_generic_wait_clears_it_and_keeps_time_back():
    before = time.monotonic()
    result, clear = _dispatch(20_000)
    assert result is False
    _, target, _, deadline = clear.call_args.args
    assert target == ENDPOINT
    assert deadline - before == pytest.approx(17, abs=0.5)


@pytest.mark.parametrize(("timeout_ms", "status"), [(4000, 403), (20_000, 200)])
def test_otherwise_the_wait_answers_as_before(timeout_ms, status):
    result, clear = _dispatch(timeout_ms, status)
    assert result is True
    clear.assert_not_called()


def _clear(verdict=True, reloaded=200, url=GATE, goto_error=None):
    solver = BrowserSolver()
    page, documents = _gate()
    page.url = url
    tab = page.context.new_page.return_value

    def reload(target, **kwargs):
        if reloaded is not None:
            documents.append((target, reloaded, None))
        if goto_error:
            raise goto_error

    page.goto.side_effect = reload
    wait = MagicMock(
        side_effect=verdict if isinstance(verdict, Exception) else None,
        return_value=verdict,
    )
    with (
        patch.object(solver, "_setup_headless_patches"),
        patch("wafer.browser._cloudflare.wait_for_cloudflare", wait),
        patch("wafer.browser._solver.idle"),
        patch("wafer.browser._solver._GATE_PASS_SECONDS", 0.05),
    ):
        try:
            result = solver._clear_challenged_fetch(
                page, ENDPOINT, documents, time.monotonic() + 20
            )
        finally:
            solver.close()
    return result, page, tab


class TestClearing:
    def test_clears_in_a_second_tab_then_loads_the_page_again(self):
        result, page, tab = _clear()
        assert result is True
        assert tab.goto.call_args.args == (ENDPOINT,)
        tab.close.assert_called_once()
        assert [c.args for c in page.goto.call_args_list] == [(GATE,)]

    def test_a_fragment_does_not_turn_the_reload_into_a_scroll(self):
        _, page, _ = _clear(url=GATE + "#section")
        assert page.goto.call_args.args == (GATE,)

    @pytest.mark.parametrize("verdict", [False, None])
    def test_no_clearance_leaves_the_page_where_it_was(self, verdict):
        result, page, tab = _clear(verdict)
        assert result is False
        page.goto.assert_not_called()
        tab.close.assert_called_once()

    def test_the_tab_is_closed_when_the_wait_fails(self):
        with pytest.raises(RuntimeError):
            _clear(RuntimeError("closed"))

    def test_the_gates_own_navigation_may_cut_the_reload_short(self):
        result, _, _ = _clear(goto_error=RuntimeError("interrupted"))
        assert result is True

    @pytest.mark.parametrize("reloaded", [403, None])
    def test_a_page_still_refused_is_not_a_solve(self, reloaded):
        result, _, _ = _clear(reloaded=reloaded)
        assert result is False


def test_clearing_cut_off_by_the_clock_is_no_verdict():
    solver, context, _, _ = _solver_with_page()
    report = {}

    def dispatch(page_, challenge, timeout_ms, **kwargs):
        page_._wafer_gate_out_of_time = True
        return False

    with (
        patch.object(solver, "_create_context", return_value=context),
        patch.object(solver, "_setup_headless_patches"),
        patch.object(solver, "_dispatch_challenge", side_effect=dispatch),
        patch("wafer.browser._solver._quiet_read", return_value="Blocked"),
    ):
        solver._solve_on_worker(GATE, "generic_js", timeout=20, report=report)
    solver.close()
    assert _solver_report_outcome(report, True) == "failed"


class TestTheSecondTab:
    def _run(self, verdict=True, limit=1000):
        solver = BrowserSolver()
        page, documents = _gate()
        page._wafer_max_size = limit
        tab = page.context.new_page.return_value
        steps = MagicMock()
        tab.goto.side_effect = lambda *a, **k: steps.goto()
        page.goto.side_effect = lambda url, **k: documents.append((url, 200, None))
        answered = []

        def wait(solver_, tab_, timeout_ms, documents=None):
            # The tab's own main document, as its listener would get it.
            record = tab_.on.call_args.args[1]
            request = SimpleNamespace(
                resource_type="document", frame=tab_.main_frame
            )
            record(SimpleNamespace(url=ENDPOINT, status=405, request=request))
            answered.append(documents)
            if isinstance(verdict, Exception):
                raise verdict
            return verdict

        with (
            patch.object(solver, "_setup_headless_patches", steps.harden),
            patch.object(solver, "_install_navigation_size_limit", steps.limit),
            patch("wafer.browser._cloudflare.wait_for_cloudflare", wait),
            patch("wafer.browser._solver.bind_page", steps.bind),
            patch("wafer.browser._solver.idle"),
        ):
            try:
                solver._clear_challenged_fetch(
                    page, ENDPOINT, documents, time.monotonic() + 20
                )
            except RuntimeError:
                pass
            finally:
                solver.close()
        return page, tab, steps, answered

    def test_is_hardened_and_size_limited_before_it_navigates(self):
        _, tab, steps, _ = self._run()
        assert steps.mock_calls[:3] == [
            call.harden(tab),
            call.limit(tab, 1000),
            call.goto(),
        ]

    @pytest.mark.parametrize("verdict", [True, False, RuntimeError("closed")])
    def test_gives_the_event_pump_back_to_the_page(self, verdict):
        page, _, steps, _ = self._run(verdict)
        steps.bind.assert_called_once_with(page)

    def test_the_cloudflare_wait_sees_the_tabs_documents(self):
        _, _, _, answered = self._run()
        assert [(url, status) for url, status, _ in answered[0]] == [(ENDPOINT, 405)]


def _solver_with_page():
    solver = BrowserSolver()
    solver._browser = MagicMock()
    solver._browser.is_connected.return_value = True
    solver._playwright = MagicMock()
    solver._browser_ua = "Mozilla/5.0 Chrome/158.0.0.0"
    solver._needs_screenxy_patch = False
    context = MagicMock()
    page = context.new_page.return_value
    page.url = GATE
    context.cookies.return_value = []
    listeners = []
    page.on.side_effect = lambda *listener: listeners.append(listener)
    seen = {}

    def during_the_solve(*args, **kwargs):
        for event, handler in listeners:
            if event == "response":
                handler(_response(ENDPOINT))
        seen["target"] = _challenged_gate_request(page, [(GATE, 403, None)])
        seen["limit"] = page._wafer_max_size
        return False

    return solver, context, during_the_solve, seen


@pytest.mark.parametrize(
    ("embedder", "limit"), [(None, 5000), ("https://example.com/", None)]
)
def test_a_solve_tracks_the_pages_requests_and_limit(embedder, limit):
    solver, context, during_the_solve, seen = _solver_with_page()
    with (
        patch.object(solver, "_create_context", return_value=context),
        patch.object(solver, "_setup_headless_patches"),
        patch.object(solver, "_install_navigation_size_limit") as guard,
        patch.object(solver, "_dispatch_challenge", side_effect=during_the_solve),
        patch("wafer.browser._solver._quiet_read", return_value="Blocked"),
    ):
        guard.return_value = {"exceeded": False}
        solver._solve_on_worker(
            GATE, "generic_js", timeout=20, embedder=embedder, max_size=5000
        )
    solver.close()
    assert seen == {"target": ENDPOINT, "limit": limit}


def test_a_render_tracks_the_pages_requests_and_limit():
    solver, context, during_the_solve, seen = _solver_with_page()
    with (
        patch.object(solver, "_create_context", return_value=context),
        patch.object(solver, "_setup_headless_patches"),
        patch.object(solver, "_install_navigation_size_limit") as guard,
        patch.object(solver, "_wait_for_hydration"),
        patch.object(solver, "_bounded_page_content", return_value="<html></html>"),
        patch.object(
            solver, "_solve_challenge_in_place", side_effect=during_the_solve
        ),
        patch("wafer.browser._solver._quiet_read", return_value="Blocked"),
    ):
        guard.return_value = {"exceeded": False}
        solver._render_on_worker(GATE, timeout=20, max_size=5000)
    solver.close()
    assert seen == {"target": ENDPOINT, "limit": 5000}
