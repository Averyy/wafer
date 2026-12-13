"""Akamai challenge solver."""

import json
import logging
import random
import time

logger = logging.getLogger("wafer")

# The statuses Akamai serves its challenge documents under.
_CHALLENGE_STATUSES = (403, 429)
_STUB_SIZE = 10_000
_DOCUMENT_HEAD = (
    "JSON.stringify([document.documentElement.outerHTML.length,"
    " document.documentElement.outerHTML.slice(0, 10000)])"
)


def _document_head(page) -> tuple[int, str]:
    """The current document's length and its first 10,000 characters.

    Read without a user gesture (``_quiet_read``): ``page.content()`` marked
    the page user-activated on every poll.
    """
    from wafer.browser._solver import _quiet_read

    try:
        length, head = json.loads(_quiet_read(page, _DOCUMENT_HEAD))
        return int(length), str(head)
    except Exception as exc:
        # Expected while the behavioral page replaces itself with the real
        # document; the next poll reads the landed page. One line with the
        # reason, not a traceback (3 of 4 shoppersdrugmart.ca solves logged
        # one, 2026-12-09).
        logger.debug("Akamai document read failed: %s", exc)
        return 0, ""


def _challenge_then_document(documents) -> bool:
    """A challenge document was served, and the page has since landed on a 2xx.

    *documents* is the solve's list of main-frame ``(url, status)`` as they
    arrived. chewy.com's behavioral page (429) reloads and redirects to a 200
    page before the handler first looks, so the stub is gone by then
    (2026-10-06); its document history still shows the challenge.
    """
    statuses = [status for _, status, *_ in list(documents or ())]
    for index, status in enumerate(statuses):
        if status in _CHALLENGE_STATUSES:
            return index < len(statuses) - 1 and 200 <= statuses[-1] < 300
    return False


_BEHAVIORAL_GRACE = 15.0

# A refusal document: a small 403/429 that is not the behavioral stub. Akamai
# answers a cold navigation it distrusts with one (an "Error Page" loading its
# script at ``/<random path>?v=<uuid>``), and once that script has posted, the
# same navigation goes through: stock Chrome for Testing on Linux was refused
# by www.ebay.ca, and after 8s and one reload landed on eBay's splash
# challenge and then the results page (2026-11-03). Nothing else moves it, so
# polling it ran the whole solve budget (142s on homedepot.com).
#
# The navigation is retried once, when the script has posted and then been
# quiet for _DENY_QUIET, and after _DENY_SENSOR_WAIT at most. The script can
# post several times: www.ebay.com's sends a 263-byte opener, 4.9 KB 0.3s later
# and 5.8 KB 1.3s after that, and wafer used to reload 1s after the first
# (2026-12-12). A refusal of the retry is final once its own script has gone
# quiet, or after _DENY_RETRY_GRACE: a second and a third retry were refused 8
# times in 8. A denial with no script (another Akamai rule's can be the bare
# page) has nothing to wait for.
_DENY_SENSOR_WAIT = 8.0
_DENY_QUIET = 3.0
_DENY_RETRY_GRACE = 15.0
_DENY_STATIC_WAIT = 1.0


def _is_behavioral_stub(length: int, head: str) -> bool:
    return length < _STUB_SIZE and (
        "sec-if-cpt" in head or "behavioral-content" in head
    )


def _is_static(length: int, head: str) -> bool:
    """A small document with nothing in it that could post or navigate."""
    head = head.lower()
    return (
        0 < length < _STUB_SIZE
        and "<script" not in head
        and "http-equiv" not in head
    )


def _abck(page) -> str | None:
    for cookie in page.context.cookies():
        if cookie["name"] == "_abck":
            return cookie["value"]
    return None


def _latest_status(documents) -> int | None:
    entries = list(documents or ())
    return entries[-1][1] if entries else None


def _is_real_content(length: int, head: str) -> bool:
    """A document past Akamai's stub that is not itself a challenge page.

    eBay's splash is not: it clears itself, and its markers are in its first
    6 KB, inside the *head* read. eBay's captcha page counts as content here:
    Akamai has let the browser through to it, and it does not move by itself,
    so polling it would run out this handler's budget. The session's retry
    meets it and gives it a solve of its own as ``ebay_captcha`` (checked
    with a mock solver, not on eBay).
    """
    from wafer._challenge import is_ebay_splash_challenge

    return (
        length > _STUB_SIZE
        and "sec-if-cpt" not in head[:5000]
        and not is_ebay_splash_challenge(head)
    )


def _is_small_answer(page, status: int | None, length: int, head: str) -> bool:
    """A 2xx under the stub's size that has loaded and is no challenge: what
    an API URL opened in the browser answers once Akamai lets it through."""
    from wafer._challenge import detect_challenge
    from wafer.browser._solver import _quiet_read

    if (
        status is None
        or not 200 <= status < 300
        or not 0 < length <= _STUB_SIZE
        or detect_challenge(status, {}, head) is not None
    ):
        return False
    try:
        return _quiet_read(page, "document.readyState") == "complete"
    except Exception as exc:
        logger.debug("Akamai document state read failed: %s", exc)
        return False


def wait_for_akamai(solver, page, timeout_ms: int, documents=None) -> bool:
    """Wait for Akamai _abck cookie to be set/updated.

    Also detects behavioral challenge pages (sec-if-cpt) that
    auto-resolve after the browser executes the challenge JS.
    When the challenge resolves, the page navigates to real
    content - detected by the page growing beyond the stub size.
    That applies when the first look found the stub, or when *documents*
    (main-frame ``(url, status)`` of this solve) shows a challenge document
    followed by a 2xx one. Without either, the page is not taken for
    cleared on its size alone: a protected page loads Akamai's sensor and
    real content before ``_abck`` is valid.
    """
    from wafer.browser._solver import _navigation_pending

    state = solver._start_browse(
        page,
        random.uniform(400, 800),
        random.uniform(200, 400),
    )
    deadline = time.monotonic() + timeout_ms / 1000
    initial_abck = _abck(page)

    # Check if this is a behavioral challenge page (small JS stub)
    initial_length, initial_head = _document_head(page)
    is_behavioral = _is_behavioral_stub(initial_length, initial_head)

    # When _abck changes on a behavioral page, the sensor ran but the
    # server may have rejected the fingerprint. Give the page a grace
    # window to navigate; if it doesn't, bail early instead of burning
    # the full timeout.
    behavioral_deadline = None

    # A refusal document (see _DENY_SENSOR_WAIT).
    refused = (
        not is_behavioral
        and _latest_status(documents) in _CHALLENGE_STATUSES
        and initial_length < _STUB_SIZE
    )
    refused_at = time.monotonic()
    retried_at: float | None = None
    # How many documents there had been then: the retry is answered by a newer
    # one, which a navigation that errors (a timeout) may leave to come later.
    retried_after = 0
    # The last POST answered since the newest main document: the refusal's
    # script. Listened for from the start, as a refusal that follows the
    # behavioral page can post before the next look.
    script_posted: dict = {}

    def _on_post(response) -> None:
        try:
            if response.request.method != "POST":
                return
        except Exception:
            return
        script_posted.update(document=len(documents or ()), at=time.monotonic())

    page.on("response", _on_post)

    while time.monotonic() < deadline:
        status = _latest_status(documents)
        length, head = 0, ""
        # Not under an unanswered navigation: the read would wait for it, past
        # the deadline (see _MainNavigation). Nothing read changes nothing.
        if (
            is_behavioral
            or refused
            or retried_at is not None
            or status in _CHALLENGE_STATUSES
            or _challenge_then_document(documents)
        ) and not _navigation_pending(page):
            length, head = _document_head(page)

        # What is on screen can change under the handler, and is judged by the
        # document, not the status alone: the behavioral page itself can be a
        # 403 or 429, and a response arrives before its document does.
        stub = _is_behavioral_stub(length, head)
        if refused and stub:
            # The behavioral page: let it run, for a bounded time when the one
            # retry drew it.
            refused = False
            is_behavioral = True
            initial_abck = _abck(page)
            behavioral_deadline = (
                None
                if retried_at is None
                else min(deadline, retried_at + 2 * _BEHAVIORAL_GRACE)
            )
        elif (
            not refused
            and not stub
            and 0 < length < _STUB_SIZE
            and status in _CHALLENGE_STATUSES
        ):
            # The behavioral page's sensor ran and Akamai answered with a
            # refusal (shoppersdrugmart.ca from a Linux container, 2026-12-12).
            is_behavioral = False
            behavioral_deadline = None
            refused = True
            refused_at = time.monotonic()

        if behavioral_deadline and time.monotonic() >= behavioral_deadline:
            logger.info(
                "Akamai behavioral: the page did not navigate in time, giving up"
            )
            return False

        if refused and status in _CHALLENGE_STATUSES:
            # Still on a refusal: an _abck change here is the script's own
            # bookkeeping, not clearance.
            now = time.monotonic()
            static = _is_static(length, head)
            # The script has posted, and said all it will.
            heard = (
                script_posted.get("document") == len(documents or ())
                and now - script_posted["at"] >= _DENY_QUIET
            )
            if retried_at is None:
                if heard or now - refused_at >= (
                    _DENY_STATIC_WAIT if static else _DENY_SENSOR_WAIT
                ):
                    logger.info(
                        "Akamai refused the navigation (HTTP %s); retrying it once",
                        status,
                    )
                    retried_at = now
                    retried_after = len(documents or ())
                    try:
                        page.reload(
                            wait_until="domcontentloaded",
                            timeout=max(1, int((deadline - now) * 1000)),
                        )
                    except Exception as exc:
                        logger.debug(
                            "Akamai retry navigation error (%s)",
                            type(exc).__name__,
                        )
                    continue
            elif (
                heard and len(documents or ()) > retried_after
            ) or now - retried_at >= (
                _DENY_STATIC_WAIT if static else _DENY_RETRY_GRACE
            ):
                logger.info(
                    "Akamai refused the retried navigation too (HTTP %s); "
                    "giving up",
                    status,
                )
                return False
            solver._replay_browse_chunk(page, state, 0.5)
            continue

        abck = _abck(page)
        if abck is not None and abck != initial_abck:
            if not is_behavioral and not refused:
                solver._replay_browse_chunk(page, state, 1)
                return True
            if is_behavioral:
                behavioral_deadline = min(
                    behavioral_deadline or deadline,
                    time.monotonic() + _BEHAVIORAL_GRACE,
                )

        # Never on a 403 or 429, however large its page.
        if status not in _CHALLENGE_STATUSES and (
            (
                (is_behavioral or refused or _challenge_then_document(documents))
                and _is_real_content(length, head)
            )
            or (refused and _is_small_answer(page, status, length, head))
        ):
            logger.info(
                "Akamai %s challenge auto-resolved",
                "refusal" if refused else "behavioral",
            )
            return True

        solver._replay_browse_chunk(page, state, 0.5)

    return False
