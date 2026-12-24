"""Typed exceptions for wafer."""


def _userinfo(url) -> str:
    """The userinfo of *url* (``user:password``), or ""."""
    scheme, sep, rest = str(url).partition("://")
    if not sep:
        return ""
    ends = [i for i in (rest.find(c) for c in "/?#") if i != -1]
    authority = rest[: min(ends, default=len(rest))]
    return authority.rpartition("@")[0]


def _shown(url) -> str:
    """*url* as an error message shows it: its userinfo, a password or a key
    in the user name, as ``***``; the rest as given, query included, as wreq's
    own errors show a URL. ``.url`` keeps the URL as given."""
    text = str(url)
    userinfo = _userinfo(text)
    if not userinfo:
        return text
    scheme, _, rest = text.partition("://")
    return f"{scheme}://***@{rest[len(userinfo) + 1:]}"


class WaferError(Exception):
    """Base exception for all wafer errors."""


class ChallengeDetected(WaferError):
    """A WAF challenge was detected and could not be solved.

    ``response`` carries the final challenge ``WaferResponse`` (body,
    headers, status code) when one was in hand at raise time, else None.

    ``browser_outcome`` says how the request's browser attempt for ``url``
    ended, so a caller can tell whether loading the URL in a browser itself
    (``session.render``) could still help:

    - ``"refused"``: wafer's browser loaded this URL and the site refused it
      (the challenge did not clear, or the page was still denied). A render
      of the URL repeats that.
    - ``"cleared"``: wafer's browser got past the challenge at this URL, but
      what it earned did not get the request through over HTTP, and wafer
      could not read the page in the browser either (no time left, or not a
      plain GET). A render with more time may read it.
    - ``"other_page"``: the browser ran on another page (``solve_origin``, an
      embedder, the page the request names), not on this URL.
    - ``"failed"``: the browser reached no verdict: the shared solver was
      busy, no time was left, or it failed to launch or crashed.
    - ``None``: wafer has no report of a browser attempt at this URL. None
      was made (no ``browser_solver``, or it was not reached), or a custom
      ``browser_solver`` that does not report outcomes ran it.

    ``response.browser_outcome`` carries the same value. Under
    ``max_rotations=0`` wafer returns the challenge response instead of
    raising, and that response's ``browser_outcome`` is set the same way.

    Caution: ``response`` may carry a full WAF challenge page with
    embedded tokens/sensor data -- do not log its body or headers
    unscrubbed.
    """

    def __init__(
        self,
        challenge_type: str,
        url: str,
        status_code: int,
        response=None,
        browser_outcome: str | None = None,
    ):
        self.challenge_type = challenge_type
        self.url = url
        self.status_code = status_code
        self.response = response
        self.browser_outcome = browser_outcome
        super().__init__(self._message())

    def _message(self) -> str:
        return (
            f"{self.challenge_type} challenge detected at {_shown(self.url)} "
            f"(HTTP {self.status_code})"
        )


class RequestBlocked(ChallengeDetected):
    """A WAF rule denied the request -- there is nothing to solve.

    Raised instead of ``ChallengeDetected`` (and caught by handlers for it,
    being a subclass) when the response is a block page rather than a
    challenge. The distinction is the remedy: a challenge asks the client to
    prove it is a browser, so retrying, rotating identity, or solving in a
    browser can all change the outcome. A block means the request matched a
    rule, and every one of those returns the same denial -- so wafer spends
    none of its retry or rotation budget before raising this.

    What does help is changing the request itself: a different path, origin,
    or egress address, or state the site's own pages establish. A rule can
    block requests until they carry the site's session cookie, which its
    pages earn by running Turnstile in place (a zone whose ``/api/*`` routes
    need the session cookie its widget pages set).
    With a browser solver, wafer tries that once before raising: when the
    request names a page on the same site (``solve_origin``, else its
    ``Referer``, ``Origin`` or the session's ``embed_origin``) and a fetch of
    that page shows it runs Turnstile, the browser runs the page's widget and
    the request is retried with the cookies it earned. This is raised when no
    such page exists, the page runs no Turnstile, or the block survives.
    """

    def _message(self) -> str:
        return (
            f"{self.challenge_type} blocked the request to {_shown(self.url)} "
            f"(HTTP {self.status_code}); a WAF rule denied it, so retrying "
            "and rotating identity return the same answer"
        )


class RateLimited(WaferError):
    """Request was rate-limited (HTTP 429).

    ``response`` carries the final 429 ``WaferResponse`` (body, headers,
    status code) when one was in hand at raise time, else None.

    Caution: ``response`` may carry a full WAF challenge page with
    embedded tokens/sensor data -- do not log its body or headers
    unscrubbed.
    """

    def __init__(
        self,
        url: str,
        retry_after: float | None = None,
        response=None,
    ):
        self.url = url
        self.retry_after = retry_after
        self.response = response
        msg = f"Rate limited at {_shown(url)}"
        if retry_after is not None:
            msg += f" (retry after {retry_after}s)"
        super().__init__(msg)


class ConnectionFailed(WaferError):
    """Failed to establish a connection."""

    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason
        # A reason quoting the URL (urllib's own errors do) shows the
        # userinfo neither.
        userinfo = _userinfo(url)
        shown = reason.replace(userinfo, "***") if userinfo else reason
        super().__init__(f"Connection failed to {_shown(url)}: {shown}")


class EmptyResponse(WaferError):
    """Server returned an empty response body.

    ``response`` carries the final empty ``WaferResponse`` (headers,
    status code) when one was in hand at raise time, else None.

    Caution: ``response`` headers may include WAF cookies/tokens -- do
    not log it unscrubbed.
    """

    def __init__(self, url: str, status_code: int, response=None):
        self.url = url
        self.status_code = status_code
        self.response = response
        super().__init__(f"Empty response from {_shown(url)} (HTTP {status_code})")


class TooManyRedirects(WaferError):
    """Exceeded the maximum number of redirects."""

    def __init__(self, url: str, max_redirects: int):
        self.url = url
        self.max_redirects = max_redirects
        super().__init__(
            f"Too many redirects ({max_redirects}) for {_shown(url)}"
        )


class WaferTimeout(WaferError, TimeoutError):
    """Request exceeded its timeout deadline."""

    def __init__(self, url: str, timeout_secs: float):
        self.url = url
        self.timeout_secs = timeout_secs
        super().__init__(
            f"Request to {_shown(url)} exceeded {timeout_secs:.1f}s timeout"
        )


class WaferHTTPError(WaferError):
    """HTTP error raised by raise_for_status().

    ``response`` carries the ``WaferResponse`` that
    ``raise_for_status()`` was called on, else None.
    """

    def __init__(self, status_code: int, url: str, response=None):
        self.status_code = status_code
        self.url = url
        self.response = response
        super().__init__(
            f"HTTP {status_code} at {_shown(url)}"
        )


class ResponseTooLarge(WaferError):
    """The response body exceeded the configured ``max_response_size`` cap.

    Raised when a response is larger than the byte cap set on the session
    (``max_response_size=``) or per request (``max_response_size=`` kwarg,
    which overrides the session value). Two cases raise it:

    - **Content-Length short-circuit:** the server declared a
      ``Content-Length`` over the cap, so the body is never read.
    - **Streamed early-abort:** the body is read in chunks and aborted as
      soon as the running total exceeds the cap (no full buffering).

    ``size`` is the number of bytes seen when the cap was hit (the declared
    ``Content-Length`` in the short-circuit case, or the bytes read so far
    in the streamed case). ``limit`` is the configured cap.
    """

    def __init__(self, url: str, size: int, limit: int):
        self.url = url
        self.size = size
        self.limit = limit
        super().__init__(
            f"Response from {_shown(url)} exceeds max_response_size "
            f"({size} > {limit} bytes)"
        )


class TokenMintFailed(WaferError):
    """A token-minting flow (e.g. reCAPTCHA v3) failed to produce a token.

    Raised when an expected token cannot be extracted from a minting
    endpoint's response -- a missing anchor token, a missing reload
    token, or a non-200 status from Google's reCAPTCHA endpoints. The
    flow never silently returns None.

    ``stage`` is a short label for where it failed (``"anchor"``,
    ``"reload"``, or ``"apijs"``; ``"reddit_app"`` when Reddit did not grant
    the app token a GraphQL request or a JSON read needs). ``status_code`` is
    the HTTP status of the failing response when one was in hand, else None.
    """

    def __init__(
        self,
        message: str,
        *,
        stage: str | None = None,
        status_code: int | None = None,
    ):
        self.stage = stage
        self.status_code = status_code
        super().__init__(message)
