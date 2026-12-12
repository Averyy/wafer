"""Discourse hosting's client challenge (the gate in front of sites it hosts)."""

import logging
import random
import time

from wafer.browser._solver import _navigation_pending

logger = logging.getLogger("wafer")


def _holds_clearance(page) -> bool:
    """Whether the browser holds the gate's clearance for the page.

    Every solve runs in a fresh context, and the session never seeds the
    clearance into one (it is a WAF cookie, ``wafer._cookies``), so one there
    was earned in this context. Only one a request to the page's URL carries
    counts (``cookies(url)`` filters as a request would): the cookie is
    ``__Host-``, sent to the host that set it alone.
    """
    return any(
        cookie["name"] == "__Host-cdck-clearance"
        for cookie in page.context.cookies(page.url)
    )


def _past_the_gate(page, documents) -> bool:
    """Whether the site itself answered the page: its latest main-frame
    document 2xx, and no navigation still unanswered. The gate's interstitial
    is a 403 (meta.discourse.org, 2026-12-11)."""
    if not documents or _navigation_pending(page):
        return False
    status = documents[-1][1]
    return isinstance(status, int) and 200 <= status < 300


def wait_for_discourse(solver, page, timeout_ms: int, documents=None) -> bool:
    """Wait for the interstitial to earn the clearance.

    Cleared once the browser holds ``__Host-cdck-clearance`` (0.07 s after
    the interstitial loaded at meta.discourse.org), or once the site answered
    the page with a 2xx document (the gate let the browser through without
    one). The interstitial reloads the page itself; the session resends the
    caller's request with the cookie.
    """
    deadline = time.monotonic() + timeout_ms / 1000
    state = solver._start_browse(
        page,
        random.uniform(400, 800),
        random.uniform(200, 400),
    )

    while time.monotonic() < deadline:
        if _holds_clearance(page) or _past_the_gate(page, documents):
            return True
        solver._replay_browse_chunk(page, state, 0.5)

    logger.info("Discourse client challenge did not clear in time")
    return False
