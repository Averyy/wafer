"""A solve's handler ends before the watchdog does, and says what it saw.

It used to get the whole budget, ending on the instant the caller's watchdog
fired: the watchdog interrupted the driver, so a Cloudflare challenge that never
cleared logged the same lines as a stuck Playwright call (2026-12-07).
"""

import logging
import time
from unittest.mock import MagicMock, patch

import pytest

from wafer._base import _solver_report_outcome
from wafer.browser import BrowserSolver
from wafer.browser._solver import _handler_budget_ms

URL = "https://example.com/page"


@pytest.mark.parametrize(
    ("seconds", "margin"),
    [(55.0, 2.0), (30.0, 2.0), (10.0, 1.0), (1.0, 0.1)],
)
def test_the_handler_budget_leaves_a_margin(seconds, margin):
    budget = _handler_budget_ms(time.monotonic() + seconds)
    assert budget == pytest.approx((seconds - margin) * 1000, abs=50)


def test_a_spent_deadline_still_gives_a_positive_budget():
    assert _handler_budget_ms(time.monotonic() - 5) == 1


def _solve(handler, timeout, challenge="cloudflare"):
    solver = BrowserSolver()
    solver._browser = MagicMock()
    solver._browser.is_connected.return_value = True
    solver._playwright = MagicMock()
    solver._browser_ua = "Mozilla/5.0 Chrome/158.0.0.0"
    solver._needs_screenxy_patch = False
    context, page = MagicMock(), MagicMock()
    context.new_page.return_value = page
    context.cookies.return_value = [
        {"name": "__cf_bm", "value": "x", "domain": ".example.com", "path": "/"}
    ]
    page.url = URL + "?token=secret"
    report = {}
    given = []

    def dispatch(page_, challenge, timeout_ms, **kwargs):
        given.append(timeout_ms)
        return handler(timeout_ms)

    with (
        patch.object(solver, "_create_context", return_value=context),
        patch.object(solver, "_setup_headless_patches"),
        patch.object(solver, "_dispatch_challenge", side_effect=dispatch),
        patch("wafer.browser._solver._quiet_read", return_value="Just a moment..."),
    ):
        result = solver._solve_on_worker(
            URL, challenge, timeout=timeout, report=report
        )
    solver.close()
    return result, report, given


def test_a_handler_that_runs_out_of_time_is_no_verdict(caplog):
    def wait_it_out(timeout_ms):
        time.sleep(timeout_ms / 1000)
        return False

    with caplog.at_level(logging.WARNING, logger="wafer"):
        result, report, given = _solve(wait_it_out, timeout=3)
    assert result is None
    assert given[0] < 3000
    assert _solver_report_outcome(report, True) == "failed"
    line = next(m for m in caplog.messages if "ran out of time" in m)
    assert "Just a moment..." in line and "example.com/page" in line
    assert "secret" not in line


def test_a_handler_that_gives_up_early_is_still_a_refusal(caplog):
    with caplog.at_level(logging.WARNING, logger="wafer"):
        result, report, _ = _solve(lambda timeout_ms: False, timeout=20)
    assert result is None
    assert _solver_report_outcome(report, True) == "refused"
    assert any("gave up" in m for m in caplog.messages)


def test_an_accepted_slide_without_x5sec_is_cleared_not_refused():
    """So the session still tries reading the page in the browser."""
    with patch("wafer.browser._solver._TMD_CLEARANCE_POLL_SECONDS", 0.1):
        result, report, _ = _solve(lambda ms: True, timeout=20, challenge="tmd")
    assert result is None
    assert _solver_report_outcome(report, True) == "cleared"


def test_a_short_budget_does_not_turn_a_quick_refusal_into_a_timeout():
    _, report, _ = _solve(lambda ms: False, timeout=1)
    assert _solver_report_outcome(report, True) == "refused"
