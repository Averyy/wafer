"""hCaptcha checkbox solver."""

import logging
import random
import time

from wafer.browser._pump import idle

logger = logging.getLogger("wafer")


def _find_frame(page, fragment: str):
    """Find an hCaptcha iframe by URL fragment (e.g. 'frame=checkbox')."""
    for frame in page.frames:
        if "hcaptcha" in frame.url and fragment in frame.url:
            return frame
    return None


def wait_for_hcaptcha(solver, page, timeout_ms: int, documents=None) -> bool:
    """Wait for hCaptcha checkbox challenge to resolve.

    Simulates natural browsing behavior before clicking the checkbox
    to reduce hCaptcha's risk score:

    1. Browse replay (2-4s) — natural mouse/scroll while "reading" page
    2. Mouse path to checkbox — recorded human trajectory
    3. Click + poll for token or image escalation

    If the challenge escalates to an image grid, logs a warning and
    returns False (no image solver yet).

    *documents*, the solve's live list of main-frame documents, is given
    only for a page that leaves once the captcha passes: eBay's captcha page
    submits its form from the widget's callback, possibly between two polls
    of the token. A main-frame document that arrives after the click then
    counts as the pass, and the solve judges the page it brings.
    """
    deadline = time.monotonic() + timeout_ms / 1000

    def within(seconds: float) -> float:
        """*seconds*, or what is left of the budget when that is less."""
        return min(seconds, max(0.0, deadline - time.monotonic()))

    # Phase 1: Browse replay while waiting for iframe to load.
    # Natural "reading the page" behavior before interacting.
    state = solver._start_browse(
        page,
        random.uniform(300, 600),
        random.uniform(200, 400),
    )
    solver._replay_browse_chunk(page, state, within(random.uniform(2.0, 4.0)))

    # Phase 2: Wait for checkbox frame to appear.
    grace_deadline = min(deadline, time.monotonic() + 5.0)
    cb_frame = None
    while time.monotonic() < grace_deadline:
        cb_frame = _find_frame(page, "frame=checkbox")
        if cb_frame:
            break
        idle(within(0.3))

    if not cb_frame:
        logger.info(
            "No hCaptcha checkbox iframe after wait, "
            "browser likely passed through"
        )
        return False

    # Phase 3: Move mouse naturally to checkbox, then click.
    try:
        box = cb_frame.locator("#checkbox").bounding_box(
            # Never 0, which is no timeout at all.
            timeout=max(1, int(within(3.0) * 1000))
        )
    except Exception:
        logger.debug("hCaptcha #checkbox not found in iframe")
        return False

    if not box:
        return False

    target_x = box["x"] + box["width"] / 2
    target_y = box["y"] + box["height"] / 2

    # Use recorded human mouse path to approach the checkbox
    try:
        solver._replay_path(
            page,
            state.current_x if state else random.uniform(300, 600),
            state.current_y if state else random.uniform(200, 400),
            target_x,
            target_y,
            deadline=deadline,
        )
    except Exception:
        # Fall back to direct move if no path recordings
        page.mouse.move(target_x, target_y)

    # Brief hover before clicking (humans don't click instantly)
    idle(within(random.uniform(0.1, 0.3)))
    if time.monotonic() >= deadline:
        logger.info("hCaptcha's checkbox showed as the time ran out")
        return False
    documents_at_click = len(documents) if documents is not None else None
    page.mouse.click(target_x, target_y)
    logger.debug("Clicked hCaptcha checkbox at (%.0f, %.0f)", target_x, target_y)

    # Phase 4: Poll for token or image escalation.
    while time.monotonic() < deadline:
        # Check for solved token
        try:
            token = page.eval_on_selector(
                'textarea[name="h-captcha-response"]',
                "el => el.value",
            )
            if token:
                logger.debug("hCaptcha solved, token obtained")
                return True
        except Exception:
            pass

        if documents_at_click is not None and len(documents) > documents_at_click:
            logger.info(
                "Page navigated after the hCaptcha click; it took the token, "
                "handing off to the check of the page it brought"
            )
            return True

        # Check for image challenge escalation
        ch_frame = _find_frame(page, "frame=challenge")
        if ch_frame:
            try:
                visible = ch_frame.locator(
                    ".challenge-container"
                ).is_visible(timeout=500)
                if visible:
                    logger.warning(
                        "hCaptcha escalated to image challenge, "
                        "no image solver available"
                    )
                    return False
            except Exception:
                pass

        solver._replay_browse_chunk(page, state, within(1))

    return False
