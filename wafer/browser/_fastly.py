"""Fastly client challenge (Bot Management interstitial)."""

import logging
import random
import time

from wafer._challenge import is_fastly_challenge
from wafer.browser._solver import _navigation_pending

logger = logging.getLogger("wafer")

# The cookie the runner earns, ``_fs_ch_cp_<id>`` (Fastly's documentation calls
# it the challenge-complete token). The interstitial's own response sets the
# start cookie, ``_fs_ch_st_<id>``, under another id.
_COMPLETE_PREFIX = "_fs_ch_cp_"


def _holds_token(page) -> bool:
    """Whether the browser holds a challenge-complete cookie for the page.

    Every solve and render runs in a fresh context, and the session never
    seeds a Fastly cookie into one (``_fs_ch_`` is a WAF cookie prefix), so a
    token there was earned in this context. Only one the page's own reload
    sends counts (``cookies(url)`` filters as a request would), and the start
    cookie the interstitial's response sets is none.
    """
    return any(
        cookie["name"].startswith(_COMPLETE_PREFIX)
        for cookie in page.context.cookies(page.url)
    )


def wait_for_fastly(solver, page, timeout_ms: int) -> bool:
    """Wait for Fastly's interstitial to clear.

    Cleared once the browser holds the challenge-complete token, or once the
    page is no longer the interstitial. The runner then reloads the page; what
    the reload brings (the document, or a download for a file) is for the
    post-solve watch to see, and the token is what the session replays with.
    """
    deadline = time.monotonic() + timeout_ms / 1000
    state = solver._start_browse(
        page,
        random.uniform(400, 800),
        random.uniform(200, 400),
    )

    while time.monotonic() < deadline:
        if _holds_token(page):
            return True
        # The DOM is not read while the page's navigation is unanswered: the
        # read would wait for it, past the deadline. The reload can start
        # between the token check above and this read.
        if not _navigation_pending(page):
            try:
                # Chrome's own page for a navigation that failed has none of
                # the interstitial either, and is no clearance.
                if page.url.startswith(("http://", "https://")) and (
                    not is_fastly_challenge(page.content())
                ):
                    return True
            except Exception:
                # Mid-navigation: the reload has started; keep polling.
                pass
        solver._replay_browse_chunk(page, state, 0.5)

    logger.info("Fastly client challenge did not clear in time")
    return False
