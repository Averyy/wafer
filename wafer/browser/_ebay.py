"""eBay's captcha page (``/splashui/captcha``): solve the widget it renders."""

import logging
import time
from urllib.parse import urlparse

from wafer._challenge import (
    TERMINAL_CHALLENGES,
    ChallengeType,
    detect_challenge,
    is_ebay_captcha,
)
from wafer.browser._pump import idle

logger = logging.getLogger("wafer")

# The page renders no widget of its own: it asks /captcha/init which captcha
# to show, loads eBay's captcha script and the provider's, and only then does
# a widget appear (within 1.4 and 1.7 s of the page's document, the two live
# solves, 2026-12-11). This bounds the wait for one that never comes (a
# failed init leaves an error message); it is not a measured load time.
_WIDGET_GRACE_SECONDS = 15.0

# After the widget's pass, eBay's page submits its form from the widget's
# callback, and the answer to that submit sets the site's cookies. This bounds
# the wait for the page to leave; it is not a measured submit time.
_SUBMIT_GRACE_SECONDS = 10.0

# The most of a document the handler reads per poll, in characters. eBay's
# captcha page is 41 KB; a page past this is no interstitial the handler
# waits on and is not read.
_READ_LIMIT = 1_000_000

# Whether the parser has finished the document, and the whole document, as
# the session's detection reads a body (null past _READ_LIMIT). Read
# together, so both describe the same document.
_DOCUMENT = (
    "(() => { const root = document.documentElement; "
    "const html = root ? root.outerHTML : ''; "
    f"return [document.readyState, html.length > {_READ_LIMIT} ? null : html]; "
    "})()"
)

# Pages that refuse rather than challenge. Nothing in the browser answers
# them (render's in-place solve declines them too), so they end the handler.
_DENIALS = TERMINAL_CHALLENGES | {ChallengeType.AKAMAI_DENIED}


def _rendered_widget(page) -> str | None:
    """``"hcaptcha"`` or ``"recaptcha"`` once that provider's checkbox frame
    is on the page, else None."""
    from wafer.browser._hcaptcha import _find_frame
    from wafer.browser._recaptcha import _is_recaptcha_frame

    if _find_frame(page, "frame=checkbox") is not None:
        return "hcaptcha"
    for frame in page.frames:
        if _is_recaptcha_frame(frame.url, "api2/anchor") or _is_recaptcha_frame(
            frame.url, "enterprise/anchor"
        ):
            return "recaptcha"
    return None


def _where(page, documents, judged: dict):
    """Which page the browser is on, as ``(verdict, challenge, status)``.

    ``"unsettled"``: nothing to judge yet. The document cannot be read (one
    being replaced), the parser has not finished it (a page arriving in
    parts: the captcha's markers may still be on their way), or the page is
    no web page at all (``about:blank`` before a navigation commits,
    Chrome's error page). ``"captcha"``: eBay's captcha page, the handler's
    own, whatever status came with it. ``"elsewhere"`` for a document past
    ``_READ_LIMIT``. Otherwise the page is judged as the session judges a
    response: at the status and with the headers of the latest main-frame
    document in *documents*, and at the page's address. ``"challenge"`` with
    the type detection gives, or ``"elsewhere"`` when it flags nothing.
    *status* is that latest document's (200 with none recorded).

    *judged* holds the last judgement, so a page polled unchanged is judged
    (and logged by detection) once.
    """
    from wafer.browser._solver import _detection_headers, _quiet_read

    entries = list(documents or ())
    _, status, response = entries[-1] if entries else (None, 200, None)
    try:
        state, document = _quiet_read(page, _DOCUMENT)
    except Exception:
        return "unsettled", None, status
    address = str(page.url)
    if state == "loading" or urlparse(address).scheme not in ("http", "https"):
        return "unsettled", None, status
    if document is None:
        return "elsewhere", None, status
    if is_ebay_captcha(document):
        return "captcha", None, status
    key = (status, id(response), address, document)
    if judged.get("key") != key:
        judged["key"] = key
        judged["challenge"] = detect_challenge(
            status, _detection_headers(response), document, url=address
        )
    challenge = judged["challenge"]
    if challenge is None:
        return "elsewhere", None, status
    return "challenge", challenge, status


def _wait_for_the_submit(page, documents, judged: dict, deadline: float) -> None:
    """After the widget's pass, wait (at most ``_SUBMIT_GRACE_SECONDS``, and
    the budget) for the browser to leave the captcha page and settle
    elsewhere, so ``solve()`` reads the cookies the answer to eBay's form
    submit set, not those from before it."""
    until = min(deadline, time.monotonic() + _SUBMIT_GRACE_SECONDS)
    while True:
        if _where(page, documents, judged)[0] not in ("unsettled", "captcha"):
            return
        wait = until - time.monotonic()
        if wait <= 0:
            logger.info(
                "eBay's captcha page did not move on after the captcha's pass"
            )
            return
        idle(min(0.3, wait))


def wait_for_ebay_captcha(solver, page, timeout_ms: int, documents=None) -> bool:
    """Solve whichever captcha eBay's page renders.

    The page does not name its provider: its widget posts to
    ``/captcha/init``, whose reply picks one (``hcaptcha`` with fallback
    ``recaptcha_v2``, the one reply read, 2026-12-11), and the widget may ask
    for the one a ``cpt`` cookie names. So the handler waits for a widget and
    hands the rest of the budget to that provider's handler: hCaptcha's
    checkbox, or reCAPTCHA v2's checkbox and image grid.

    *documents* is the solve's live list of main-frame ``(url, status,
    response)``. While no widget shows, the handler waits on the captcha
    page, on a page it cannot judge yet (see ``_where``), and on a page that
    can move on by itself: any other challenge served without an error
    status (eBay's splash goes back to the URL, Akamai's bm-verify page
    posts and reloads). A refusal (``akamai_denied``, ``cloudflare_block``)
    ends the handler with False. Any other challenge served with an error
    status (Akamai's refusal of eBay's search, 403) goes to that challenge's
    own handler, as the session would send it, once (with no budget left,
    False): its False ends this handler, and after anything else the handler
    looks again and waits for a widget afresh. True when the browser is on a
    page detection does not flag without having shown a widget (``solve()``
    judges that page). False when no widget appears within
    ``_WIDGET_GRACE_SECONDS`` or the budget, whichever ends first. After the
    provider's handler reports a pass, the handler waits for the page to
    leave (``_wait_for_the_submit``) and then returns True.
    """
    deadline = time.monotonic() + max(timeout_ms, 0) / 1000
    grace = min(deadline, time.monotonic() + _WIDGET_GRACE_SECONDS)
    handed_off = False
    judged: dict = {}
    while True:
        widget = _rendered_widget(page)
        if widget is not None:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                # Shown as the budget ran out: its handler would browse and
                # click past it.
                return False
            logger.info("eBay captcha rendered %s; solving it", widget)
            if widget == "hcaptcha":
                from wafer.browser._hcaptcha import wait_for_hcaptcha

                # The page submits its form from the widget's callback, so a
                # document after the click is the pass (see wait_for_hcaptcha).
                passed = wait_for_hcaptcha(
                    solver, page, remaining_ms, documents=documents
                )
            else:
                from wafer.browser._recaptcha import wait_for_recaptcha

                passed = wait_for_recaptcha(solver, page, remaining_ms)
            if passed:
                _wait_for_the_submit(page, documents, judged, deadline)
            return passed
        where, challenge, status = _where(page, documents, judged)
        if where == "elsewhere":
            logger.info("Browser is past eBay's captcha page; nothing to solve")
            return True
        if where == "challenge" and challenge in _DENIALS:
            logger.info(
                "Browser is on a %s refusal (HTTP %s), not eBay's captcha",
                challenge.value,
                status,
            )
            return False
        if where == "challenge" and status >= 400 and not handed_off:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                return False
            handed_off = True
            logger.info(
                "Browser is on a %s challenge (HTTP %s), not eBay's captcha; "
                "solving that",
                challenge.value,
                status,
            )
            if (
                solver._dispatch_challenge(
                    page, challenge.value, remaining_ms, documents=documents
                )
                is False
            ):
                return False
            grace = min(deadline, time.monotonic() + _WIDGET_GRACE_SECONDS)
            continue
        wait = grace - time.monotonic()
        if wait <= 0:
            logger.info(
                "No captcha widget from eBay's captcha page in time "
                "(the browser was last on: %s)",
                challenge.value if challenge is not None else where,
            )
            return False
        idle(min(0.3, wait))
