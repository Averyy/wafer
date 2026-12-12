"""Per-hostname rate limiting with configurable min-interval + jitter."""

import logging
import random
import time

logger = logging.getLogger("wafer")


class RateLimiter:
    """Enforces minimum intervals between requests to the same hostname.

    Tracks the last request timestamp per hostname and sleeps if a new
    request would arrive too soon.
    """

    def __init__(
        self,
        min_interval: float = 1.0,
        jitter: float = 0.5,
    ):
        self.min_interval = min_interval
        self.jitter = jitter
        self._last_request: dict[str, float] = {}

    def _delay_for(self, domain: str) -> float:
        """Calculate how long to wait before the next request to hostname."""
        last = self._last_request.get(domain)
        if last is None:
            return 0.0
        elapsed = time.monotonic() - last
        target = self.min_interval + random.uniform(0, self.jitter)
        remaining = target - elapsed
        return max(0.0, remaining)

    def record(self, domain: str) -> None:
        """Record that a request was sent to this hostname."""
        self._last_request[domain] = time.monotonic()

    def wait_sync(self, domain: str, max_wait: float | None = None) -> float:
        """Block until it's safe to send a request. Returns delay applied.

        ``max_wait`` clamps the sleep so rate-limit spacing never holds a
        caller past its overall ``timeout=`` deadline; the total budget
        takes precedence over the configured interval.
        """
        delay = self._delay_for(domain)
        if max_wait is not None:
            delay = min(delay, max(0.0, max_wait))
        if delay > 0:
            logger.debug(
                "Rate limiter: waiting %.2fs for %s", delay, domain
            )
            time.sleep(delay)
        return delay

    async def wait_async(
        self, domain: str, max_wait: float | None = None
    ) -> float:
        """Async wait until it's safe to send a request. Returns delay applied.

        ``max_wait`` clamps the sleep so rate-limit spacing never holds a
        caller past its overall ``timeout=`` deadline; the total budget
        takes precedence over the configured interval.
        """
        import asyncio

        delay = self._delay_for(domain)
        if max_wait is not None:
            delay = min(delay, max(0.0, max_wait))
        if delay > 0:
            logger.debug(
                "Rate limiter: waiting %.2fs for %s", delay, domain
            )
            await asyncio.sleep(delay)
        return delay


class HopPacer:
    """A session's rate limiter applied to each hop of one request whose
    transport follows redirects itself (native TLS, Opera Mini's urllib),
    as the request loop applies it to each hop it follows on wreq: before a
    hop is sent, the wait for its host; once its response arrives, the
    record. Without it a redirect hop, or a native retry, went out with
    neither, faster than ``rate_limit`` allows.

    *deadline* (monotonic) caps every wait, as it caps the loop's own.
    *first_waited* says the caller already waited for the first hop, so it
    is not waited for twice. Called from a worker thread on an
    ``AsyncSession``: the limiter's blocking wait holds that thread only.
    """

    def __init__(self, limiter, deadline: float | None, *, first_waited: bool = False):
        self._limiter = limiter
        self._deadline = deadline
        self._skip_wait = first_waited

    @staticmethod
    def _host(url: str) -> str:
        from wafer._cookies import extract_domain

        return extract_domain(url) or url

    def before(self, url: str) -> None:
        """Wait for *url*'s host before the hop to it is sent."""
        if self._skip_wait:
            self._skip_wait = False
            return
        self._limiter.wait_sync(
            self._host(url),
            max_wait=(
                None if self._deadline is None else self._deadline - time.monotonic()
            ),
        )

    def after(self, url: str) -> None:
        """Record the hop to *url* once its response has arrived."""
        self._skip_wait = False
        self._limiter.record(self._host(url))
