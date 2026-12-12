"""F5 Shape challenge solver."""

import logging
import random
import time

from wafer._challenge import is_shape_interstitial
from wafer._urls import url_for_log

logger = logging.getLogger("wafer")


def wait_for_shape(solver, page, timeout_ms: int) -> bool:
    """Wait for F5 Shape interstitial challenge to resolve.

    Shape serves a 200-status interstitial page containing the
    ``istlWasHere`` marker. After JS VM execution (~2-5s), the page
    navigates away from the interstitial, or replaces it in place
    (nordstrom.com, 2026-12-09), and sets deployment-specific cookies. We
    poll until the page is no longer the interstitial, judged exactly as
    detection judges it (``is_shape_interstitial``): a page past it that
    quotes a marker is content.
    """
    state = solver._start_browse(
        page,
        random.uniform(400, 800),
        random.uniform(200, 400),
    )
    deadline = time.monotonic() + timeout_ms / 1000

    while time.monotonic() < deadline:
        try:
            content = page.content()
            if not is_shape_interstitial(content):
                solver._replay_browse_chunk(page, state, 1)
                # Verify we landed on real content, not a block page.
                # F5 Shape redirects blocked clients to a soft-block
                # page (e.g. siteclosed.nordstrom.com/invitation.html)
                # that also lacks istlWasHere.
                url = page.url.lower()
                if "invitation" in url or "siteclosed" in url:
                    logger.warning(
                        "Shape redirected to block page: %s",
                        url_for_log(page.url),
                    )
                    return False
                return True
        except Exception:
            pass
        solver._replay_browse_chunk(page, state, 2)

    return False
