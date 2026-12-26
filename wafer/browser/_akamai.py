"""Akamai challenge solver."""

import json
import logging
import random
import time
from urllib.parse import urldefrag, urlsplit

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
    """A document under the stub's size that has loaded and is no challenge or
    refusal: what an API URL opened in the browser answers, a 404 included,
    once Akamai lets it through."""
    from wafer._challenge import detect_challenge
    from wafer.browser._solver import _quiet_read

    if (
        status is None
        or status in _CHALLENGE_STATUSES
        or not 0 < length <= _STUB_SIZE
        or detect_challenge(status, {}, head) is not None
    ):
        return False
    try:
        return _quiet_read(page, "document.readyState") == "complete"
    except Exception as exc:
        logger.debug("Akamai document state read failed: %s", exc)
        return False


def note_check_page(page, documents) -> None:
    """Remember that *page* shows the behavioral page, for wait_for_akamai().

    A visitor Akamai knows is past it in a second or two, on a busy machine
    before the handler first looks. That took the site's page for one shown
    without a check, and waited 18 s for ``_abck`` to change
    (www.shoppersdrugmart.ca, 2026-12-25).
    """
    from wafer.browser._solver import _navigation_pending

    if documents and not _navigation_pending(page):
        shown = documents[-1][2]
        if _is_behavioral_stub(*_document_head(page)):
            page._wafer_check_page = shown


def wait_for_akamai(solver, page, timeout_ms: int, documents=None) -> bool:
    """Wait for Akamai _abck cookie to be set/updated.

    Also detects behavioral challenge pages (sec-if-cpt) that
    auto-resolve after the browser executes the challenge JS.
    When the challenge resolves, the page navigates to real
    content - detected by the page growing beyond the stub size.
    That applies when the first look found the stub or an earlier one did
    (:func:`note_check_page`), or when *documents* (main-frame ``(url, status,
    response)`` of this solve) shows a challenge document followed by a 2xx
    one. Without any of these, the page is not taken for cleared on its size
    alone: a protected page loads Akamai's sensor and real content before
    ``_abck`` is valid.

    Mouser's denial and DataDome's interstitial, first or behind the stub, go
    to :func:`wait_for_akamai_denial`. Kasada's check page behind the stub
    loads the site by itself, once out of a browser on SwiftShader.
    """
    from wafer._challenge import ChallengeType
    from wafer.browser._solver import (
        _may_come_as_a_new_visitor,
        _navigation_pending,
    )

    state = solver._start_browse(
        page,
        random.uniform(400, 800),
        random.uniform(200, 400),
    )
    deadline = time.monotonic() + timeout_ms / 1000
    initial_abck = _abck(page)

    # Check if this is a behavioral challenge page (small JS stub). A document
    # newer than the stub is the site's answer to it, however small; counted
    # before the read, during which the answer can arrive.
    stub_after = len(documents or ())
    initial_length, initial_head = _document_head(page)
    is_behavioral = _is_behavioral_stub(initial_length, initial_head)
    noted = getattr(page, "_wafer_check_page", None)
    for number, (_, _, *response) in enumerate(documents or (), start=1):
        if noted is not None and response and response[0] is noted:
            is_behavioral, stub_after = True, number
    # A small page with nothing in it to run stays as it is, so it is the
    # site's answer, whether or not the behavioral page was here before it.
    settled = not is_behavioral and _is_static(initial_length, initial_head)

    # When _abck changes on a behavioral page, the sensor ran but the
    # server may have rejected the fingerprint. Give the page a grace
    # window to navigate; if it doesn't, bail early instead of burning
    # the full timeout. A visitor that came back clears the page in a second
    # or two, or leaves a new one its time.
    behavioral_deadline = None
    if is_behavioral and _may_come_as_a_new_visitor(
        page, deadline - _FRESH_CONTEXT_SECONDS
    ):
        behavioral_deadline = time.monotonic() + _FRESH_CONTEXT_SECONDS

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
    # The (document count, length) already looked at for another protection.
    judged = None
    # Whose refusal is on screen, for the log.
    refuser = "Akamai"

    while time.monotonic() < deadline:
        status = _latest_status(documents)
        served = len(documents or ())
        length, head = 0, ""
        # Not under an unanswered navigation: the read would wait for it, past
        # the deadline (see _MainNavigation). Nothing read changes nothing.
        if (
            is_behavioral
            or refused
            or settled
            or retried_at is not None
            or status in _CHALLENGE_STATUSES
            or _challenge_then_document(documents)
        ) and not _navigation_pending(page):
            length, head = _document_head(page)

        if (
            status in _CHALLENGE_STATUSES
            and length
            and judged != (len(documents), length)
        ):
            # Mouser puts up its denial or DataDome's interstitial too, first
            # or behind the behavioral page (2026-12-24), and nothing below
            # moves the denial.
            judged = (len(documents), length)
            standing = standing_challenge(documents, head)
            refuser = "Kasada" if standing is ChallengeType.KASADA else "Akamai"
            if standing is ChallengeType.KASADA:
                # www.chewy.com, behind the behavioral page (2026-12-25).
                for address in (documents[0][0], page.url):
                    solver._note_no_swiftshader(address)
                if (
                    solver._on_swiftshader()
                    and deadline - time.monotonic() >= _FRESH_CONTEXT_SECONDS
                ):
                    return _leave_swiftshader(page, refuser)
            if standing in (ChallengeType.AKAMAI_DENIED, ChallengeType.DATADOME):
                return wait_for_akamai_denial(
                    solver,
                    page,
                    max(0, int((deadline - time.monotonic()) * 1000)),
                    documents=documents,
                    judged=is_behavioral,
                )

        # What is on screen can change under the handler, and is judged by the
        # document, not the status alone: the behavioral page itself can be a
        # 403 or 429, and a response arrives before its document does.
        stub = _is_behavioral_stub(length, head)
        if refused and stub:
            # The behavioral page: let it run, for a bounded time when the one
            # retry drew it.
            refused = False
            is_behavioral = True
            stub_after = served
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

        if refused and _may_come_as_a_new_visitor(page, deadline):
            logger.info("Akamai refused the visitor this browser came back as")
            return False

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
                        "%s refused the navigation (HTTP %s); retrying it once",
                        refuser,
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
                    "%s refused the retried navigation too (HTTP %s); giving up",
                    refuser,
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
            or (
                (
                    refused
                    or (is_behavioral and len(documents or ()) > stub_after)
                    or _challenge_then_document(documents)
                    or (settled and _is_static(length, head))
                )
                and _is_small_answer(page, status, length, head)
            )
        ):
            logger.info(
                "Akamai %s challenge auto-resolved",
                "refusal" if refused else "behavioral",
            )
            return True

        solver._replay_browse_chunk(page, state, 0.5)

    return False


# Mouser's denial page (``akamai_denied``) runs Akamai's sensor, and asking
# again changes nothing until it has reported mouse movement; then the same
# browser gets through to the site or to its DataDome check (measurements in
# docs/ref-akamai.md, "Explicit denial (Mouser)"). The page is asked for again
# once the sensor has posted a report since the mouse started and then been
# quiet for _DENIAL_QUIET. Its opener is no report: 383 bytes, against 4.5 KB
# and more.
_SENSOR_REPORT_BYTES = 1_000
_DENIAL_MOUSE_SECONDS = 5.0
_DENIAL_QUIET = 2.0
_DENIAL_MOUSE_MAX = 10.0
# What a solve needs left to be worth starting over in a fresh context: the
# behavioral page clears in about 4 s, the way through DataDome takes 16 s.
_FRESH_CONTEXT_SECONDS = 10.0


def standing_challenge(documents, head: str):
    """What the newest main document is, by the session's own detector, given
    the *head* of the page showing it."""
    from wafer._challenge import detect_challenge
    from wafer.browser._solver import _detection_headers

    address, status, *response = documents[-1]
    return detect_challenge(
        status,
        _detection_headers(response[0] if response else None),
        head,
        url=address,
    )


def _move_until_reported(solver, page, reports: list, deadline: float) -> bool:
    """Move the mouse until the page's sensor has reported on it. False when it
    never did."""
    from wafer.browser._solver import _page_gone

    started = time.monotonic()
    until = min(started + _DENIAL_MOUSE_MAX, deadline)
    state = None
    while True:
        now = time.monotonic()
        reported = bool(reports) and reports[-1] > started
        if now >= until or _page_gone(solver, page) or (
            reported
            and now - started >= _DENIAL_MOUSE_SECONDS
            and now - reports[-1] >= _DENIAL_QUIET
        ):
            return reported
        if state is None or state.index >= len(state.rows):
            state = solver._start_browse(
                page, random.uniform(400, 800), random.uniform(200, 400)
            )
        solver._replay_browse_chunk(page, state, min(0.5, until - now))


def _start_over(page) -> bool:
    """Ask the solve for a fresh context, in a browser without SwiftShader:
    DataDome and Kasada refuse it, and the Akamai in front of them on Mouser
    and Chewy takes a browser with no WebGL. False, which the handler returns
    with it."""
    page._wafer_restart = page._wafer_restart_without_webgl = True
    return False


def _leave_swiftshader(page, vendor: str) -> bool:
    """Start over because *vendor* stands on the page of a browser drawing
    WebGL with SwiftShader, which it refuses. False, like _start_over()."""
    logger.info(
        "%s came up in a browser on SwiftShader, which it refuses; "
        "starting over without WebGL",
        vendor,
    )
    return _start_over(page)


def wait_for_akamai_denial(
    solver, page, timeout_ms: int, documents=None, judged: bool = False
) -> bool:
    """Get past Mouser's denial page and whatever else its edge puts up.

    Goes by what the browser shows, which need not be what its session met:
    the denial, Akamai's behavioral page and DataDome's interstitial come in
    any order and can follow each other. *documents* is the solve's list of
    main-frame ``(url, status, response)``.

    *judged*: Akamai has had this context's report already, from its behavioral
    page. A denial after a report is final for the context, however it is asked
    with again, so the solve starts over in a fresh one while it may.
    """
    from wafer._challenge import ChallengeType
    from wafer.browser._datadome import wait_for_datadome
    from wafer.browser._solver import (
        _navigation_budget_ms,
        _navigation_pending,
        _page_gone,
    )

    deadline = time.monotonic() + timeout_ms / 1000

    def left() -> float:
        return max(0.0, deadline - time.monotonic())

    reports: list[float] = []

    def _on_response(response) -> None:
        try:
            if (
                response.request.method == "POST"
                and len(response.request.post_data_buffer or b"")
                >= _SENSOR_REPORT_BYTES
                and urlsplit(response.url).netloc == urlsplit(page.url).netloc
            ):
                reports.append(time.monotonic())
        except Exception:
            return

    page.on("response", _on_response)
    cleared_datadome = False
    while documents and left():
        length, head = (0, "") if _navigation_pending(page) else _document_head(page)
        if not length:
            if _page_gone(solver, page):
                return False
            # Between two documents: nothing of the new one to judge yet.
            solver._replay_browse_chunk(page, None, 0.5)
            continue
        challenge = standing_challenge(documents, head)
        if challenge in (ChallengeType.DATADOME, ChallengeType.AKAMAI_DENIED):
            # The site can have sent the browser on to another of its domains.
            for address in (documents[0][0], page.url):
                solver._note_no_swiftshader(address)
        if challenge is ChallengeType.DATADOME:
            if solver._on_swiftshader():
                if left() < _FRESH_CONTEXT_SECONDS:
                    logger.info("DataDome came up on SwiftShader, which it refuses")
                    return False
                return _leave_swiftshader(page, "DataDome")
            logger.info("Akamai let the browser through to a DataDome challenge")
            if not wait_for_datadome(solver, page, int(left() * 1000)):
                return False
            cleared_datadome = True
            judged = False
            continue
        if challenge is ChallengeType.AKAMAI:
            logger.info("Akamai answered with its own challenge")
            return wait_for_akamai(
                solver, page, int(left() * 1000), documents=documents
            )
        if challenge is not ChallengeType.AKAMAI_DENIED:
            if challenge is None and documents[-1][1] not in _CHALLENGE_STATUSES:
                return True
            break
        cleared_datadome = False
        if not judged:
            logger.info("Akamai denied the page; moving the mouse, then asking again")
            judged = True
            if _move_until_reported(solver, page, reports, deadline):
                seen = len(documents)
                try:
                    # With its fragment Chrome only scrolls to the same page.
                    page.goto(
                        urldefrag(page.url).url,
                        wait_until="domcontentloaded",
                        timeout=_navigation_budget_ms(deadline),
                    )
                except Exception as exc:
                    logger.debug("Akamai denial retry error (%s)", type(exc).__name__)
                if len(documents) > seen:
                    continue
        if (
            getattr(page, "_wafer_may_restart", False) is True
            and left() >= _FRESH_CONTEXT_SECONDS
        ):
            logger.info(
                "Akamai refused this browser context; starting over in a fresh one"
            )
            return _start_over(page)
        if _navigation_pending(page):
            # Asked with again, and the answer can still come.
            continue
        logger.info("Akamai refused this browser context")
        return False
    return cleared_datadome or solver._wait_for_generic(
        page, int(left() * 1000), documents=documents
    )
