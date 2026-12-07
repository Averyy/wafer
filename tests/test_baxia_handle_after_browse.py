"""The slider handle is measured after the browsing replay, which scrolls."""

import time
from unittest.mock import MagicMock, patch

from wafer.browser._drag import _attempt_baxia_drag

ISSUED = "https://www.alibaba.com/trade/search?SearchText=x"


def test_measured_where_the_page_ended_up():
    scrolled = {"by": 0}
    solver, page = MagicMock(), MagicMock()
    solver._slide_recordings = [{}]
    solver._replay_browse_chunk.side_effect = lambda *a: scrolled.update(by=300)
    solver._replay_drag.return_value = False

    def geometry(page_, frame, deadline):
        box = {"x": 400.0, "y": 600.0 - scrolled["by"], "width": 40.0, "height": 30.0}
        return frame, (box, 258.0)

    with (
        patch("wafer.browser._drag._wait_for_baxia_geometry", side_effect=geometry),
        patch(
            "wafer.browser._drag._viewport_size",
            return_value={"width": 1200.0, "height": 800.0},
        ),
        patch("wafer.browser._drag._baxia_browser_environment", return_value=None),
        patch("wafer.browser._drag._log_baxia_diagnostic"),
        patch("wafer.browser._drag._install_baxia_event_contract", return_value=False),
    ):
        _attempt_baxia_drag(
            solver,
            page,
            page,
            max_attempts=1,
            deadline=time.monotonic() + 30,
            issued_url=ISSUED,
        )

    _, handle_x, handle_y = solver._replay_drag.call_args.args[:3]
    assert (handle_x, handle_y) == (420.0, 315.0)
