"""AsyncSession -- async HTTP client wrapping wreq.Client."""

import asyncio
import datetime
import json
import logging
import time
from urllib.parse import urljoin, urlsplit

import wreq
import wreq.exceptions
from wreq import Method

from wafer._base import (
    _CLAIM_POLL_SECONDS,
    _REDIRECT_CREDENTIAL_KWARGS,
    _RENDER_CHALLENGE_BUDGET,
    _REPLAYED_KWARGS,
    _SPENT_BODY_REASON,
    _TURNSTILE_PAGE_CHECK_BYTES,
    _TURNSTILE_PAGE_CHECK_SECONDS,
    BaseSession,
    _aread_body_capped,
    _attempt_url_key,
    _browser_attempt_key,
    _browser_attempt_timeout,
    _browser_solve_timeout,
    _callable_accepts_keyword,
    _callable_names_keyword,
    _caller_cookie_jar,
    _CapExceeded,
    _check_max_response_size,
    _check_opera_mini_options,
    _check_request_kwargs,
    _check_request_url,
    _connection_failure_reason,
    _content_length_over_cap,
    _credential_kwarg_headers,
    _decode_headers,
    _extract_location,
    _is_binary_content_type,
    _is_challengeable_content_type,
    _names_a_browser,
    _one_wreq_authorization,
    _redirect_changes_method,
    _render_takes_report,
    _solver_report_outcome,
    _solver_takes_cookies,
    _store_set_cookies,
    _streamed_body_read,
    _tmd_browser_attempt_count,
    _tmd_browser_attempt_timeout,
    _tmd_punish_url_from_body,
    _to_method,
    _turned_down_report,
    _Visitor,
    _watch_streamed_body,
    _with_authorization_slot,
    _without_authorization_slot,
    _without_trailing_dot,
    is_certificate_verify_failure,
    is_unbuildable_request,
)
from wafer._bytes import as_bytes
from wafer._challenge import (
    INLINE_CHALLENGES,
    JS_ONLY_CHALLENGES,
    TERMINAL_CHALLENGES,
    ChallengeType,
    akamai_turned_away,
    detect_challenge,
    ebay_splashui_redirect,
    is_akamai_api_refusal,
    is_cloudflare_origin_refusal,
    is_discourse_clearance_refusal,
    is_ebay_splash_challenge,
    is_kasada_api_refusal,
    is_px_block_redirect,
    is_px_captcha_page,
    is_radware_challenge_redirect,
    page_runs_turnstile,
)
from wafer._cookies import (
    browser_cookie_matches_host,
    browser_visitors,
    extract_domain,
    registrable_domain,
)
from wafer._errors import (
    ChallengeDetected,
    ConnectionFailed,
    EmptyResponse,
    RateLimited,
    ResponseTooLarge,
    TooManyRedirects,
    WaferTimeout,
)
from wafer._fingerprint import (
    chrome_full_version_from_ua,
    chrome_version_from_ua,
)
from wafer._native_tls import NATIVE_MAX_RETRIES
from wafer._profiles import Profile
from wafer._ratelimit import HopPacer
from wafer._reddit_app import (
    REDDIT_APP_OUTCOME_REDIRECT,
    REDDIT_APP_OUTCOME_TOKEN,
    REDDIT_APP_OUTCOME_UNAUTHORIZED,
    REDDIT_APP_READ_MARGIN,
    REDDIT_APP_TOKEN_MAX_BYTES,
    REDDIT_APP_TOKEN_URL,
    caller_location,
    is_gate_response,
    mint_backoff,
    reddit_app_redirect,
    web_url,
)
from wafer._response import HistoryEntry, WaferResponse, resolve_charset
from wafer._retry import RetryState, calculate_backoff, parse_retry_after
from wafer._searchguard import solve_searchguard
from wafer._solvers import (
    REDDIT_BROWSER_OUTCOME_ESTABLISHED,
    REDDIT_BROWSER_OUTCOME_FAILED,
    REDDIT_BROWSER_OUTCOME_NO_TIME_BUDGET,
    REDDIT_BROWSER_OUTCOME_UNAVAILABLE,
    REDDIT_CACHE_DOMAIN,
    REDDIT_GATE_MAX_BYTES,
    REDDIT_OUTCOME_CLIENT_ROTATED,
    REDDIT_OUTCOME_COOKIE_EVIDENCE,
    REDDIT_OUTCOME_ESTABLISHED,
    REDDIT_OUTCOME_SUBMISSION_STATUS,
    REDDIT_OUTCOME_TRANSPORT,
    REDDIT_OUTCOME_VERIFICATION_ENCODING,
    REDDIT_OUTCOME_VERIFICATION_STATUS,
    REDDIT_OUTCOME_VERIFICATION_STRUCTURE,
    REDDIT_OUTCOME_VERIFICATION_TOO_LARGE,
    REDDIT_VERIFICATION_MAX_BYTES,
    akamai_interstitial_next,
    amazon_session_url,
    ebay_splash_answer,
    ebay_splash_deadline,
    ebay_splash_wait,
    format_reddit_cookie_names,
    is_linkedin_gate,
    is_reddit_captcha_gate,
    parse_akamai_interstitial,
    parse_amazon_captcha,
    parse_ebay_splash,
    parse_reddit_verification,
    reddit_cookie_names,
    reddit_has_cookie_evidence,
    reddit_solve_origin,
    reddit_submission_url,
    solve_acw,
    solve_cookie_gate,
    solve_ebay_splash,
    solve_linkedin_gate,
    solve_pow,
    tmd_homepage_url,
)
from wafer._urls import url_for_log

logger = logging.getLogger("wafer")

# Bound on closing a solver the session created itself, so a wedged
# browser worker cannot hang the caller during shutdown.
_OWNED_SOLVER_CLOSE_SECONDS = 10.0

# A request that queued for another's browser solve starts none of its own
# with less than this left: it would only be cut off mid-solve. Not Kasada,
# whose solves and signed calls take 4-6s and are worth that try.
_MIN_QUEUED_SOLVE_SECONDS = 8.0


_LOOKUP_WAIT_SECONDS = 3.0


class _LoopLock:
    """An ``asyncio.Lock`` for a session that outlives an event loop.

    A contended ``asyncio.Lock`` is bound to its loop for good, so a new one is
    made whenever nothing holds or awaits the last, or the loop has changed.
    """

    def __init__(self):
        self._loop = None
        self._lock = None
        self.users = 0  # holding or awaiting

    def in_use(self) -> bool:
        """Whether an acquire on the running loop would have to queue."""
        return self.users > 0 and self._loop is asyncio.get_running_loop()

    def locked(self) -> bool:
        return self.users > 0 and self._lock.locked()

    async def acquire(self) -> asyncio.Lock:
        """Wait for the turn. Pass what this returns to ``release``."""
        if not self.in_use():
            self._loop = asyncio.get_running_loop()
            self._lock = asyncio.Lock()
            self.users = 0
        lock = self._lock
        self.users += 1
        try:
            await lock.acquire()
        except BaseException:
            self._leave(lock)
            raise
        return lock

    def release(self, held: asyncio.Lock) -> None:
        """End the turn *held* stands for. One whose loop was dropped, and
        replaced since, ends no other request's."""
        if held is self._lock:
            held.release()
            self._leave(held)

    def _leave(self, lock: asyncio.Lock) -> None:
        if lock is not self._lock:
            return
        self.users -= 1
        if not self.users:
            self._loop = None


class AsyncSession(BaseSession):
    """Asynchronous HTTP session with anti-detection defaults."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._client_generation = 0
        if self._profile is Profile.OPERA_MINI:
            self._client = None  # Opera Mini bypasses wreq entirely
        else:
            self._client = wreq.Client(**self._build_client_kwargs())
            self._hydrate_jar_from_cache()
        self._rotate_lock = asyncio.Lock()
        self._reddit_bootstrap_lock = _LoopLock()
        self._reddit_bootstrap_generation = 0
        self._reddit_bootstrap_client_generation: int | None = None
        # See _browser_solve_in_turn; both are keyed by (challenge type,
        # host). A turn is kept while a request holds or awaits it, and the
        # time a solve last left reusable cookies while any request is out.
        self._solve_turns: dict[tuple[str, str], _LoopLock] = {}
        self._solved_at: dict[tuple[str, str], float] = {}
        self._requests_in_flight = 0

    def _hydrate_jar_from_cache(self) -> None:
        """Load cached cookies from disk into the client's new jar."""
        self._browser_cookies_at.clear()
        if self._cookie_cache is None:
            return
        safari_hosts = set()
        try:
            for domain in self._cookie_cache.list_domains():
                cookies = self._cookie_cache.load(domain)
                if self._has_left(cookies):
                    continue
                self._akamai_visitors.update(browser_visitors(cookies))
                if cookies and all(c.get("identity") == "safari" for c in cookies):
                    safari_hosts.add(domain)
                for cookie in cookies:
                    try:
                        self._record_cookie_scope(cookie["raw"], cookie["url"])
                        self._client.cookie_jar.add(cookie["raw"], cookie["url"])
                    except Exception as exc:
                        logger.debug(
                            "Failed to hydrate cookie %s (%s)",
                            cookie.get("name", "?"),
                            type(exc).__name__,
                        )
        except Exception:
            logger.debug("Failed to hydrate cookies from cache")
        self._safari_hosts = frozenset(safari_hosts)

    async def _cache_response_cookies(
        self,
        url: str,
        resp,
        cache_domain: str | None = None,
    ) -> None:
        """Write-through: save Set-Cookie headers to disk cache."""
        raw_cookies = self._record_response_cookie_scopes(url, resp)
        if self._cookie_cache is None:
            return
        try:
            domain = cache_domain or extract_domain(url)
            if not domain:
                return
            if raw_cookies:
                await asyncio.to_thread(
                    self._cookie_cache.save_from_headers,
                    domain,
                    raw_cookies,
                    url,
                )
        except Exception:
            logger.debug("Failed to cache response cookies")

    def _rebuild_client(self, *, keep_cookies: bool = False) -> None:
        """Rebuild the wreq client with a fresh TLS session and cookie jar.

        Creates a new wreq.Client, discarding the old client's connection
        pool, TLS session tickets, and in-memory cookie jar. Only cookies
        persisted to disk cache (via _cache_response_cookies or browser
        solve) survive the rebuild; normal HTTP response cookies that were
        only in the in-memory jar are intentionally lost.

        This is correct for rotation/retirement: cookies are bound to the
        TLS fingerprint that earned them, and replaying them on a different
        fingerprint can trigger WAF flags. For rotate_every (unlinkable
        request sequences), cookie loss is the desired isolation property.

        ``keep_cookies`` keeps the jar instead (the new client shares it), for
        a browser solve: the session adopts the solving browser's identity
        rather than abandoning one, so its own cookies are not the identity
        being discarded. Emptying the jar there dropped app state the solve
        never touched: MTop's ``_m_h5_tk`` vanished across a TMD solve and the
        signed retry answered ``FAIL_SYS_TOKEN_EMPTY`` (fetchaller,
        2026-10-08). The browser's cookies then replace same-name ones.
        """
        if self._profile is Profile.OPERA_MINI:
            return  # It has no wreq client.
        jar = (
            getattr(self._client, "cookie_jar", None) if keep_cookies else None
        )

        def build():
            kwargs = self._build_client_kwargs()
            if jar is not None:
                kwargs.pop("cookie_store", None)
                kwargs["cookie_provider"] = jar
            return wreq.Client(**kwargs)

        self._client = self._publish_under_generation(build)
        self._client_generation += 1
        if jar is None:
            # A kept jar already holds what the cache had, and re-adding the
            # cached copies would overwrite newer values set since.
            self._hydrate_jar_from_cache()
        logger.debug("Client rebuilt with emulation=%s", self.emulation)

    async def _retire_session(self, domain: str) -> None:
        """Full identity reset: new fingerprint, empty jar, clear cache."""
        # First, as it yields: the identity and its client change together, and
        # a request that looks at both in between sends one's headers over the
        # other.
        if self._cookie_cache:
            await asyncio.to_thread(self._clear_cached_cookies, domain)
        # Restore Chrome if rotated to Safari (not explicit Safari profile)
        if self._safari_identity is not None and self._profile is not Profile.SAFARI:
            self._switch_to_chrome()
        if self._fingerprint is not None:
            self._fingerprint.reset()
            self._sync_headers_to_fingerprint()
        self._client = self._publish_under_generation(
            lambda: wreq.Client(**self._build_client_kwargs())
        )
        self._client_generation += 1
        self._hydrate_jar_from_cache()
        self._domain_failures.pop(domain, None)
        logger.warning(
            "Session retired for %s: emulation=%s",
            domain,
            self.emulation,
        )

    async def _paced(self, url: str, deadline: float | None) -> None:
        """Wait the rate limiter's turn before a request of wafer's own to
        *url* (an inline answer, a bootstrap leg), as the request loop waits
        before each of its own. ``_record_paced`` records it."""
        if self._rate_limiter:
            await self._rate_limiter.wait_async(
                extract_domain(url) or url,
                max_wait=(
                    deadline - time.monotonic() if deadline is not None else None
                ),
            )

    @staticmethod
    def _reddit_subrequest_kwargs(
        url: str,
        deadline: float | None,
        total_timeout: float,
    ) -> dict:
        if deadline is None:
            return {}
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WaferTimeout(url, total_timeout)
        return {"timeout": datetime.timedelta(seconds=remaining)}

    def _reddit_client_changed(self, client, generation: int) -> bool:
        return client is not self._client or generation != self._client_generation

    async def _reddit_bootstrap_on_client(
        self,
        client,
        client_generation: int,
        url: str,
        deadline: float | None,
        total_timeout: float,
        request_proxy=None,
        *,
        signed_in: bool = False,
    ) -> bool | None:
        """Solve on one captured client; None means the client changed."""
        origin = reddit_solve_origin(url)
        if origin is None:
            return False
        proxy_kwargs = self._proxy_kwargs(request_proxy)
        try:
            # Each leg waits its rate-limit turn first. Then build the kwargs:
            # they raise WaferTimeout when the budget is already spent, and
            # that attempt never reaches the network, so counting it would
            # leave a bumped count beside a stale outcome.
            await self._paced(origin, deadline)
            request_kwargs = self._reddit_subrequest_kwargs(
                url, deadline, total_timeout
            )
            self._record_reddit_bootstrap_attempt()
            leg_headers, leg_kwargs = self._reddit_leg_headers(origin)
            verification_resp = await client.get(
                origin,
                headers=leg_headers,
                **leg_kwargs,
                **request_kwargs,
                **proxy_kwargs,
            )
            self._record_paced(origin)
            if self._reddit_client_changed(client, client_generation):
                return None
            verification_cookies = verification_resp.headers.get_all("set-cookie")
            await self._cache_response_cookies(
                origin,
                verification_resp,
                cache_domain=REDDIT_CACHE_DOMAIN,
            )
            if self._reddit_client_changed(client, client_generation):
                await asyncio.to_thread(
                    self._clear_cached_cookies,
                    REDDIT_CACHE_DOMAIN,
                )
                return None
            verification_status = verification_resp.status.as_int()
            verification_names = reddit_cookie_names(verification_cookies)
            if not 200 <= verification_status < 300:
                self._record_reddit_bootstrap_outcome(
                    REDDIT_OUTCOME_VERIFICATION_STATUS,
                    status=verification_status,
                    cookie_names=verification_names,
                )
                logger.warning(
                    "Reddit bootstrap failed: GET %s answered HTTP %d "
                    "(cookies=%s)",
                    origin,
                    verification_status,
                    format_reddit_cookie_names(verification_names),
                )
                return False
            if reddit_has_cookie_evidence(verification_names):
                self._record_reddit_bootstrap_outcome(
                    REDDIT_OUTCOME_ESTABLISHED,
                    status=verification_status,
                    cookie_names=verification_names,
                )
                logger.info("Reddit anonymous cookies established")
                return True

            logger.info("Reddit verification page fetched")
            try:
                verification_bytes = await _aread_body_capped(
                    verification_resp,
                    REDDIT_VERIFICATION_MAX_BYTES,
                )
            except _CapExceeded as exc:
                if self._reddit_client_changed(client, client_generation):
                    return None
                if not signed_in and self._reddit_web_session_stands(url):
                    self._record_reddit_bootstrap_outcome(
                        REDDIT_OUTCOME_ESTABLISHED,
                        status=verification_status,
                        cookie_names=verification_names,
                    )
                    logger.info("Reddit anonymous cookies are already in place")
                    return True
                self._record_reddit_bootstrap_outcome(
                    REDDIT_OUTCOME_VERIFICATION_TOO_LARGE,
                    status=verification_status,
                    cookie_names=verification_names,
                )
                logger.warning(
                    "Reddit bootstrap failed: %s body passed the %d-byte "
                    "verification cap (bytes=%d, cookies=%s)",
                    origin,
                    REDDIT_VERIFICATION_MAX_BYTES,
                    exc.size,
                    format_reddit_cookie_names(verification_names),
                )
                return False
            try:
                verification_body = verification_bytes.decode("utf-8")
            except UnicodeDecodeError:
                self._record_reddit_bootstrap_outcome(
                    REDDIT_OUTCOME_VERIFICATION_ENCODING,
                    status=verification_status,
                    cookie_names=verification_names,
                )
                logger.warning(
                    "Reddit bootstrap failed: %s body was not UTF-8 "
                    "(bytes=%d)",
                    origin,
                    len(verification_bytes),
                )
                return False
            if self._reddit_client_changed(client, client_generation):
                return None
            verification = parse_reddit_verification(verification_body)
            if verification is None:
                self._record_reddit_bootstrap_outcome(
                    REDDIT_OUTCOME_VERIFICATION_STRUCTURE,
                    status=verification_status,
                    cookie_names=verification_names,
                )
                logger.warning(
                    "Reddit bootstrap failed: %s served no recognizable "
                    "verification form (bytes=%d, cookies=%s)",
                    origin,
                    len(verification_bytes),
                    format_reddit_cookie_names(verification_names),
                )
                return False

            submission_url = reddit_submission_url(verification)
            # Sent the way the page's script submits the form.
            self._record_accept_ch(origin, verification_resp.headers)
            leg_headers, leg_kwargs = self._reddit_leg_headers(submission_url, origin)
            await self._paced(submission_url, deadline)
            solved_resp = await client.get(
                submission_url,
                headers=leg_headers,
                **leg_kwargs,
                **self._reddit_subrequest_kwargs(url, deadline, total_timeout),
                **proxy_kwargs,
            )
            self._record_paced(submission_url)
            if self._reddit_client_changed(client, client_generation):
                return None
            solved_cookies = solved_resp.headers.get_all("set-cookie")
            await self._cache_response_cookies(
                origin,
                solved_resp,
                cache_domain=REDDIT_CACHE_DOMAIN,
            )
            if self._reddit_client_changed(client, client_generation):
                await asyncio.to_thread(
                    self._clear_cached_cookies,
                    REDDIT_CACHE_DOMAIN,
                )
                return None
            solved_status = solved_resp.status.as_int()
            solved_names = reddit_cookie_names(solved_cookies)
            # Log the validated action URL, never ``submission_url``: the query
            # carries the verification token and its solution.
            if not 200 <= solved_status < 300:
                self._record_reddit_bootstrap_outcome(
                    REDDIT_OUTCOME_SUBMISSION_STATUS,
                    status=solved_status,
                    cookie_names=solved_names,
                )
                logger.warning(
                    "Reddit bootstrap failed: verification submitted to %s "
                    "answered HTTP %d (cookies=%s)",
                    url_for_log(verification.action_url),
                    solved_status,
                    format_reddit_cookie_names(solved_names),
                )
                return False
            if not reddit_has_cookie_evidence(solved_names):
                self._record_reddit_bootstrap_outcome(
                    REDDIT_OUTCOME_COOKIE_EVIDENCE,
                    status=solved_status,
                    cookie_names=solved_names,
                )
                logger.warning(
                    "Reddit bootstrap failed: %s accepted the verification "
                    "(HTTP %d) but set no anonymous cookies (cookies=%s, "
                    "expected loid plus token_v2 or csv)",
                    url_for_log(verification.action_url),
                    solved_status,
                    format_reddit_cookie_names(solved_names),
                )
                return False
            logger.info("Reddit verification submitted")
            self._record_reddit_bootstrap_outcome(
                REDDIT_OUTCOME_ESTABLISHED,
                status=solved_status,
                cookie_names=solved_names,
            )
            logger.info("Reddit anonymous cookies established")
            return True
        except WaferTimeout:
            raise
        except Exception as exc:
            if deadline is not None and time.monotonic() >= deadline:
                raise WaferTimeout(url, total_timeout) from None
            # Same check every other leg makes, and for the same reason: a
            # concurrent rotation retired this client, so the exception says
            # nothing about Reddit. Hand it back for a retry on the replacement
            # instead of labeling it a transport failure and burning the
            # browser fallback on it.
            if self._reddit_client_changed(client, client_generation):
                return None
            # Report the exception type only -- never exc_info or the message:
            # a transport exception may contain the solved URL and its hidden
            # verification values.
            self._record_reddit_bootstrap_outcome(REDDIT_OUTCOME_TRANSPORT)
            logger.warning(
                "Reddit bootstrap failed during transport (%s)",
                type(exc).__name__,
            )
            return False

    async def _try_reddit_bootstrap(
        self,
        url: str,
        deadline: float | None,
        total_timeout: float,
        observed_bootstrap_generation: int,
        request_proxy=None,
        *,
        signed_in: bool = False,
    ) -> int | None:
        """Deduplicate a bootstrap and return its client generation."""
        if reddit_solve_origin(url) is None:
            return None
        if deadline is None:
            turn = await self._reddit_bootstrap_lock.acquire()
        else:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WaferTimeout(url, total_timeout)
            try:
                turn = await asyncio.wait_for(
                    self._reddit_bootstrap_lock.acquire(),
                    timeout=remaining,
                )
            except TimeoutError:
                raise WaferTimeout(url, total_timeout) from None
        try:
            if (
                self._reddit_bootstrap_generation > observed_bootstrap_generation
                and self._reddit_bootstrap_client_generation == self._client_generation
            ):
                return self._client_generation

            # A different coroutine may rotate the shared session while a
            # network leg is in flight. Retry on the replacement client under
            # the same overall deadline; never submit or replay cookies across
            # client generations.
            while True:
                client = self._client
                client_generation = self._client_generation
                solved = await self._reddit_bootstrap_on_client(
                    client,
                    client_generation,
                    url,
                    deadline,
                    total_timeout,
                    request_proxy,
                    signed_in=signed_in,
                )
                if solved is None:
                    # Abandoned, not failed: another coroutine swapped the
                    # client mid-leg. Label it so an incremented attempt count
                    # never sits next to a stale outcome.
                    self._record_reddit_bootstrap_outcome(
                        REDDIT_OUTCOME_CLIENT_ROTATED,
                    )
                    logger.debug(
                        "Reddit bootstrap restarted on a replacement client",
                    )
                    self._reddit_subrequest_kwargs(url, deadline, total_timeout)
                    continue
                if not solved:
                    solved = await self._try_reddit_browser_bootstrap(
                        url,
                        deadline,
                        request_proxy,
                    )
                    if not solved:
                        return None
                    client = self._client
                    client_generation = self._client_generation
                if self._reddit_client_changed(client, client_generation):
                    continue
                self._reddit_bootstrap_generation += 1
                self._reddit_bootstrap_client_generation = client_generation
                return client_generation
        finally:
            self._reddit_bootstrap_lock.release(turn)

    async def _try_reddit_browser_bootstrap(
        self,
        url: str,
        deadline: float | None,
        request_proxy=None,
    ) -> bool:
        """Recover a failed inline bootstrap on Reddit's fixed HTML origin."""

        origin = reddit_solve_origin(url)
        if origin is None:
            return False
        if self._browser_solver is None:
            self._record_reddit_browser_outcome(
                REDDIT_BROWSER_OUTCOME_UNAVAILABLE,
            )
            logger.debug("No browser solver to recover the Reddit bootstrap")
            return False
        # A browser solve that starts with no budget left is skipped inside
        # _try_browser_solve on the same predicate and the same helper; classify
        # it here so the failure is not reported as "the browser tried and could
        # not solve it". Keep the two in step if either changes. Report the
        # budget either way: a solve given two seconds cannot load Reddit's
        # root, and that is indistinguishable from a blocked browser without
        # the number.
        budget = (
            None
            if deadline is None
            else _browser_solve_timeout(deadline - time.monotonic())
        )
        no_budget = budget is not None and budget <= 0
        if not no_budget:
            self._record_reddit_browser_attempt(budget)
        # Deliberately do not pass the caller's max_response_size. This fixed
        # HTML root is internal challenge overhead and is never returned; the
        # cap still applies to the original response replayed through wreq.
        result = await self._try_browser_solve(
            ChallengeType.REDDIT,
            url,
            deadline,
            embedder=origin,
            use_solve_origin=False,
            request_proxy=request_proxy,
        )
        if not result:
            self._record_reddit_browser_outcome(
                REDDIT_BROWSER_OUTCOME_NO_TIME_BUDGET
                if no_budget
                else REDDIT_BROWSER_OUTCOME_FAILED,
                budget=budget,
            )
            logger.warning(
                "Reddit browser bootstrap established no anonymous cookies "
                "(reason=%s, budget=%s)",
                "no_time_budget" if no_budget else "solve_failed",
                "unbounded" if budget is None else f"{budget:.1f}s",
            )
            return False
        self._record_reddit_browser_outcome(
            REDDIT_BROWSER_OUTCOME_ESTABLISHED,
            budget=budget,
        )
        logger.info("Reddit anonymous cookies established in browser")
        return True

    async def _answer_ebay_splash(
        self,
        splash_url: str,
        body: str | None,
        deadline: float | None,
        drop_credentials: bool,
        request_proxy,
        visitor: _Visitor,
        referer: str,
    ) -> bool:
        """Answer eBay's splash at *splash_url* (``_ebay_splash_at``) as its
        page's script does (see ``parse_ebay_splash``). *body* is the page, or
        the 307 to it for a caller that does not follow redirects; *referer* is
        what the request that met it was sent with, as a hop of it keeps.

        True as well when another request rotated the session meanwhile: its
        headers are no longer those of *visitor*, whose splash this was, and
        the page is asked for again as the new identity."""
        proxy_kw = self._proxy_kwargs(request_proxy)
        client = visitor.client
        try:
            if not is_ebay_splash_challenge(body or ""):
                await self._paced(splash_url, deadline)
                if self._client is not client:
                    return True
                sub_kw = self._paced_timeout(splash_url, deadline)
                page_headers, page_kw = self._request_headers(
                    splash_url,
                    {"Referer": referer},
                    drop_credentials=drop_credentials,
                    redirected=True,
                    request_proxy=request_proxy,
                )
                page = await client.get(
                    self._pinned_url(splash_url),
                    headers=page_headers,
                    **page_kw,
                    **sub_kw,
                    **proxy_kw,
                )
                self._record_paced(splash_url)
                body = (await _aread_body_capped(page, 64_000)).decode(
                    "utf-8", errors="replace"
                )
                visitor.hold(
                    splash_url,
                    self._record_response_cookie_scopes(splash_url, page),
                )
            shown_at = time.time()
            splash = parse_ebay_splash(body, splash_url)
            if splash is None:
                return False
            # The time it waits for a free thread counts too.
            stop = ebay_splash_deadline(deadline)
            answers = await asyncio.wait_for(
                asyncio.to_thread(solve_ebay_splash, splash, stop),
                max(0.0, stop - time.monotonic()),
            )
            if answers is None:
                return False
            await asyncio.sleep(
                self._clamp_delay(ebay_splash_wait(shown_at, time.time()), deadline)
            )
            await self._paced(splash.answer_url, deadline)
            if self._client is not client:
                return True
            sub_kw = self._paced_timeout(splash.answer_url, deadline)
            # jQuery's $.ajax from the page.
            xhr_headers, xhr_kw = self._page_xhr_headers(
                splash.answer_url,
                splash_url,
                {
                    "Accept": "application/json, text/javascript, */*; q=0.01",
                    "Content-Type": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                },
                request_proxy,
            )
            posted = await client.post(
                self._pinned_url(splash.answer_url),
                body=ebay_splash_answer(splash, answers, shown_at, time.time()),
                headers=self._sub_request_headers(xhr_headers, drop_credentials),
                **xhr_kw,
                **sub_kw,
                **proxy_kw,
            )
            self._record_paced(splash.answer_url)
            status = posted.status.as_int()
            if 200 <= status < 300:
                visitor.hold(
                    splash.answer_url,
                    self._record_response_cookie_scopes(splash.answer_url, posted),
                )
                visitor.answered = True
                logger.info("eBay splash answered inline")
                return True
            logger.debug("eBay splash answer got HTTP %d", status)
        except Exception as exc:
            logger.debug("eBay splash answer failed (%s)", type(exc).__name__)
        return False

    async def _try_inline_solve(
        self,
        challenge: ChallengeType | None,
        body: str,
        url: str,
        deadline: float | None = None,
        origin_url: str | None = None,
        seen_clearance: str | None = None,
        request_user_agent: str | None = None,
        drop_credentials: bool = False,
        request_proxy=None,
        splash_url: str | None = None,
        visitor: _Visitor | None = None,
        referer: str = "",
    ) -> bool | str:
        """Attempt inline challenge solving. Returns True or a retry URL.

        ``url`` is where the challenge was served, which after a redirect is
        not necessarily what the caller asked for. ``origin_url`` carries the
        original request URL for solvers whose clearance belongs to the origin
        host rather than the WAF's own (Radware). ``seen_clearance`` is the
        clearance fingerprint a previous attempt in THIS request already
        replayed with, so an unchanged one is not mistaken for a fresh solve.
        ``request_proxy`` is the request's own ``proxy=``, which every
        sub-request is sent through. ``splash_url`` is where eBay's splash is,
        when that is the challenge, ``visitor`` who answers it and ``referer``
        what the request that met it was sent with.
        """
        # Nothing to do with no budget left. Each solver sub-request (Akamai
        # verify, Amazon submit, TMD homepage) is bounded by what is left of
        # it after its rate-limit wait (_paced_timeout), so a slow response
        # can't overshoot the overall timeout. ACW is pure computation.
        if deadline is not None and deadline - time.monotonic() <= 0:
            return False
        proxy_kw = self._proxy_kwargs(request_proxy)
        if challenge == ChallengeType.SEARCHGUARD:
            result = await asyncio.to_thread(
                solve_searchguard,
                body,
                url,
                request_user_agent or self._serving_user_agent() or "",
                self._document_cookie(url),
            )
            if result:
                cookie, handoff_url = result
                self._record_cookie_scope(cookie, url)
                self._client.cookie_jar.add(cookie, url)
                logger.info("Google SearchGuard VM executed; replaying sei handoff")
                return handoff_url

        elif challenge == ChallengeType.ACW:
            cookie_value = solve_acw(body)
            if cookie_value:
                cookie_str = f"acw_sc__v2={cookie_value}; Path=/"
                self._record_cookie_scope(cookie_str, url)
                self._client.cookie_jar.add(cookie_str, url)
                # Persist to disk cache
                if self._cookie_cache:
                    domain = extract_domain(url)
                    if domain:
                        await asyncio.to_thread(
                            self._cookie_cache.save,
                            domain,
                            [
                                {
                                    "name": "acw_sc__v2",
                                    "raw": cookie_str,
                                    "url": url,
                                    "expires": 0,
                                    "last_used": time.time(),
                                }
                            ],
                        )
                logger.info("ACW challenge solved inline")
                return True

        elif challenge == ChallengeType.POW:
            # Pure computation like ACW, but the hash loop is bounded by the
            # caller's deadline: difficulty is data the page chooses, so the
            # work is not known to be trivial until the page has been read.
            # Off the event loop: at the measured difficulty the loop is
            # microseconds, but difficulty is the page's choice and a hard
            # one would otherwise stall every other coroutine until the
            # deadline.
            solution = await asyncio.to_thread(solve_pow, body, url, deadline)
            if solution:
                self._record_cookie_scope(solution.cookie, url)
                self._client.cookie_jar.add(solution.cookie, url)
                # The page sets the cookie for cookie_duration seconds (an
                # hour, measured) on the parent domain it names, so one solve
                # covers every host of the site. Persist it with that expiry
                # rather than as a session cookie, which the cache drops on
                # load. The cache file is keyed by request host; hydration
                # loads every domain file, so the sibling host finds it.
                if self._cookie_cache:
                    domain = extract_domain(url)
                    if domain:
                        await asyncio.to_thread(
                            self._cookie_cache.save,
                            domain,
                            [
                                {
                                    "name": solution.name,
                                    "raw": solution.cookie,
                                    "url": url,
                                    "expires": time.time() + solution.max_age,
                                    "last_used": time.time(),
                                }
                            ],
                        )
                logger.info(
                    "PoW challenge solved inline (%d hashes)", solution.iterations
                )
                return True

        elif challenge == ChallengeType.COOKIE_GATE:
            # A site-owned gate whose script writes a fixed cookie and
            # reloads (fccid.io's Continue button): write the same cookie and
            # let the caller replay. Persisted for the page's own Max-Age.
            gate_cookies = solve_cookie_gate(body, url)
            if gate_cookies:
                entries = self._add_gate_cookies(gate_cookies, url)
                if self._cookie_cache and entries:
                    domain = extract_domain(url)
                    if domain:
                        await asyncio.to_thread(
                            self._cookie_cache.save, domain, entries
                        )
                logger.info(
                    "Cookie gate solved inline (%s)",
                    ", ".join(c.name for c in gate_cookies),
                )
                return True

        elif challenge == ChallengeType.GENERIC_JS and splash_url and visitor:
            return await self._answer_ebay_splash(
                splash_url,
                body,
                deadline,
                drop_credentials,
                request_proxy,
                visitor,
                referer,
            )

        elif challenge == ChallengeType.GENERIC_JS and is_linkedin_gate(body, url):
            cookie = solve_linkedin_gate(self._document_cookie(url))
            if cookie:
                self._record_cookie_scope(cookie, url)
                self._client.cookie_jar.add(cookie, url)
            logger.info(
                "LinkedIn guest challenge %s",
                "answered inline" if cookie else "left no cookie to answer; replaying",
            )
            return True

        elif challenge == ChallengeType.AKAMAI:
            # Akamai's bm-verify interstitial: make the page's own POST over
            # the transport and replay (see parse_akamai_interstitial). Every
            # other Akamai challenge is the browser's.
            target = parse_akamai_interstitial(body, url)
            if target:
                try:
                    # Paced like any request; its budget is read after the wait.
                    await self._paced(target["url"], deadline)
                    sub_kw = self._paced_timeout(target["url"], deadline)
                    # The script's synchronous XHR from the page, its body as
                    # JSON.stringify writes it.
                    xhr_headers, xhr_kw = self._page_xhr_headers(
                        target["url"],
                        url,
                        {"Content-Type": "application/json"},
                        request_proxy,
                    )
                    verify = await self._client.post(
                        self._pinned_url(target["url"]),
                        body=json.dumps(target["json"], separators=(",", ":")),
                        headers=self._sub_request_headers(
                            xhr_headers, drop_credentials
                        ),
                        **xhr_kw,
                        **sub_kw,
                        **proxy_kw,
                    )
                    self._record_paced(target["url"])
                    status = verify.status.as_int()
                    answer = (await _aread_body_capped(verify, 64_000)).decode(
                        "utf-8", errors="replace"
                    )
                    if 200 <= status < 300:
                        await self._cache_response_cookies(target["url"], verify)
                        logger.info("Akamai interstitial answered inline")
                        following = akamai_interstitial_next(answer, url)
                        return True if following == url else following
                    logger.debug(
                        "Akamai interstitial verify answered HTTP %d", status
                    )
                except Exception:
                    logger.debug("Akamai interstitial inline answer failed")

        elif challenge == ChallengeType.AMAZON:
            target = parse_amazon_captcha(body, url)
            if target:
                # The page the click is made on, as the browser writes it.
                page = self._page_url(url) or ""
                try:
                    # Paced like any request; its budget is read after the wait.
                    await self._paced(target["url"], deadline)
                    sub_kw = self._paced_timeout(target["url"], deadline)
                    # The "Continue shopping" click on the page: a navigation
                    # from it, so its Sec-Fetch-Site follows the Referer.
                    if target["method"] == "POST":
                        answer_headers, answer_kw = self._request_headers(
                            target["url"],
                            {"Referer": page},
                            method="POST",
                            drop_credentials=drop_credentials,
                            request_proxy=request_proxy,
                        )
                        solve_resp = await self._client.post(
                            self._pinned_url(target["url"]),
                            form=target["params"],
                            headers=answer_headers,
                            **answer_kw,
                            **sub_kw,
                            **proxy_kw,
                        )
                    else:
                        target_url = self._apply_params(target["url"], target["params"])
                        answer_headers, answer_kw = self._request_headers(
                            target_url,
                            {"Referer": page},
                            drop_credentials=drop_credentials,
                            request_proxy=request_proxy,
                        )
                        solve_resp = await self._client.get(
                            self._pinned_url(target_url),
                            headers=answer_headers,
                            **answer_kw,
                            **sub_kw,
                            **proxy_kw,
                        )
                    self._record_paced(target["url"])
                    await self._cache_response_cookies(target["url"], solve_resp)
                    logger.info(
                        "Amazon captcha submitted inline",
                    )
                    return True
                except Exception:
                    logger.debug("Amazon inline solve failed")

        elif challenge == ChallengeType.RADWARE:
            # No sub-request and no JS: the interstitial already banked the
            # __uzm* clearance on the origin host during the 302 that fronted
            # it, so the solve is simply to let the caller replay on this jar.
            #
            # Two things have to hold before claiming a solve. The clearance
            # must exist - an interstitial that handed over nothing leaves
            # nothing to replay with. And it must DIFFER from the clearance the
            # last attempt already rode on: a deployment whose clearance does
            # not work re-serves the block with the same cookies, and replaying
            # those cannot produce a different answer. Checking only existence
            # would spend the whole inline budget rediscovering that.
            #
            # The lookup MUST use the origin, not ``url``: by the time the
            # captcha page is in hand the request has been redirected to
            # validate.perfdrive.com, which sets a __uzm* family of its own.
            # Reading those would confirm a clearance for the WAF's host while
            # the origin still had none.
            target = origin_url or url
            cleared = self._radware_clearance_cookies(target)
            if cleared and self._radware_fingerprint(cleared) == seen_clearance:
                logger.debug(
                    "Radware re-issued an identical clearance, not replaying"
                )
                return False
            if cleared:
                if self._cookie_cache:
                    domain = extract_domain(target)
                    if domain:
                        await asyncio.to_thread(
                            self._cookie_cache.save, domain, cleared
                        )
                logger.info(
                    "Radware clearance banked (%s), replaying",
                    ",".join(entry["name"] for entry in cleared),
                )
                return True
            logger.debug("Radware interstitial issued no clearance cookies")

        elif challenge == ChallengeType.TMD:
            homepage = tmd_homepage_url(url)
            try:
                # Paced like any request; its budget is read after the wait.
                await self._paced(homepage, deadline)
                sub_kw = self._paced_timeout(homepage, deadline)
                # Typed into the address bar: no Referer.
                homepage_headers, homepage_kw = self._request_headers(
                    homepage,
                    {"Referer": ""},
                    drop_credentials=drop_credentials,
                    request_proxy=request_proxy,
                )
                homepage_resp = await self._client.get(
                    self._pinned_url(homepage),
                    headers=homepage_headers,
                    **homepage_kw,
                    **sub_kw,
                    **proxy_kw,
                )
                self._record_paced(homepage)
                homepage_status = homepage_resp.status.as_int()
                homepage_headers = _decode_headers(homepage_resp.headers)
                homepage_content = await _aread_body_capped(homepage_resp, 1_000_000)
                homepage_body = homepage_content.decode(
                    resolve_charset(homepage_headers, homepage_content),
                    errors="replace",
                )
                homepage_challenge = detect_challenge(
                    homepage_status, homepage_headers, homepage_body, url=homepage
                )
                if 200 <= homepage_status < 300 and homepage_challenge is None:
                    await self._cache_response_cookies(homepage, homepage_resp)
                    logger.info("TMD session warmed")
                    return True
                logger.debug("TMD homepage remained challenged")
            except Exception:
                logger.debug("TMD homepage fetch failed")

        return False

    async def _arender_via_solver(
        self,
        url: str,
        timeout: float | None,
        max_size: int | None,
        challenge_budget: float | None = None,
        cookies: list[dict] | None = None,
        report: dict | None = None,
    ):
        """Await the solver's render, preferring its native async entry point.

        ``cookies`` (the caller's, to start the browser with) is passed only
        when non-empty; ``_try_browser_solve`` empties it first for a solver
        whose render cannot take it. ``report`` says what became of them.
        """

        render_callable, is_async = self._render_callable()
        kwargs = {"timeout": timeout}
        if max_size is not None and _callable_accepts_keyword(
            render_callable,
            "max_size",
        ):
            kwargs["max_size"] = max_size
        if challenge_budget is not None and _callable_accepts_keyword(
            render_callable,
            "challenge_budget",
        ):
            kwargs["challenge_budget"] = challenge_budget
        if cookies:
            kwargs["cookies"] = cookies
            if _render_takes_report(self._browser_solver):
                kwargs["report"] = report

        async def render():
            if is_async:
                return await render_callable(url, **kwargs)
            return await asyncio.to_thread(render_callable, url, **kwargs)

        try:
            return await render()
        except TypeError as exc:
            if not _turned_down_report(exc, kwargs):
                raise
            return await render()

    def _render_callable(self):
        """The solver's render entry point, and whether it is ``arender``."""

        async_render = getattr(self._browser_solver, "arender", None)
        if callable(async_render):
            return async_render, True
        return self._browser_solver.render, False

    async def _warm_amazon_session(
        self,
        homepage: str,
        deadline: float | None,
        drop_credentials: bool = False,
        request_proxy=None,
    ) -> bool:
        """Visit Amazon's homepage after its error page answered a request.

        Returns whether the session now holds the homepage's cookies. The
        homepage may itself be an AWS WAF challenge, which only the browser
        solver can answer. Every step leaves through the request's own
        ``proxy=`` (*request_proxy*) when it has one.
        """
        domain = extract_domain(homepage) or homepage
        try:
            if self._rate_limiter:
                await self._rate_limiter.wait_async(
                    domain,
                    max_wait=(
                        deadline - time.monotonic() if deadline is not None else None
                    ),
                )
            request_kwargs = {}
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                request_kwargs["timeout"] = datetime.timedelta(seconds=remaining)
            homepage_headers, homepage_kw = self._request_headers(
                homepage,
                {"Referer": ""},
                drop_credentials=drop_credentials,
                request_proxy=request_proxy,
            )
            resp = await self._client.get(
                self._pinned_url(homepage),
                headers=homepage_headers,
                **homepage_kw,
                **request_kwargs,
                **self._proxy_kwargs(request_proxy),
            )
            if self._rate_limiter:
                self._rate_limiter.record(domain)
            status = resp.status.as_int()
            headers = _decode_headers(resp.headers)
            content = await _aread_body_capped(resp, 5_000_000, truncate=True)
            body = content.decode(
                resolve_charset(headers, content), errors="replace"
            )
            challenge = detect_challenge(status, headers, body, url=homepage)
            await self._cache_response_cookies(homepage, resp)
        except Exception as exc:
            logger.debug("Amazon homepage fetch failed (%s)", type(exc).__name__)
            return False
        proxied = {} if request_proxy is None else {"request_proxy": request_proxy}
        if challenge == ChallengeType.AMAZON:
            # The homepage itself asks to "Continue shopping" first.
            if not await self._try_inline_solve(
                challenge,
                body,
                homepage,
                deadline,
                **({"drop_credentials": True} if drop_credentials else {}),
                **proxied,
            ):
                return False
        elif challenge == ChallengeType.AWSWAF and self._browser_solver is not None:
            if not await self._try_browser_solve(
                challenge, homepage, deadline, use_solve_origin=False, **proxied
            ):
                return False
        elif challenge is not None or not 200 <= status < 300:
            logger.debug("Amazon homepage gave no session (HTTP %d)", status)
            return False
        # The replay is a navigation on from the homepage, and says so.
        self._record_url(homepage)
        logger.info("Amazon session established from the homepage")
        return True

    async def _page_runs_turnstile(
        self, page: str, url: str, deadline: float | None, request_proxy=None
    ) -> bool:
        """Whether *page* runs a Turnstile widget of its own, read over HTTP.

        One GET of the page before a browser is spent on it, so a refusal
        whose page has no widget to run (a real ban, where the page is refused
        too) costs a request, not a browser visit. See ``page_runs_turnstile``.
        A redirect is followed only as far as ``_turnstile_page_redirects``
        allows and only to where ``_turnstile_page_target`` lets wafer go for
        *url*; any other redirect ends the check with no.
        """
        target = page
        for _hop in range(self._turnstile_page_redirects() + 1):
            # The same pacing, DNS pin and cookie bookkeeping as the loop's
            # own requests: this is a request to the site like any other.
            target_domain = extract_domain(target) or target
            try:
                if self._rate_limiter:
                    await self._rate_limiter.wait_async(
                        target_domain,
                        max_wait=(
                            deadline - time.monotonic()
                            if deadline is not None
                            else None
                        ),
                    )
                # The budget is read after the pacing wait, which can spend it.
                request_kwargs = {}
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return False
                    request_kwargs["timeout"] = datetime.timedelta(
                        seconds=min(remaining, _TURNSTILE_PAGE_CHECK_SECONDS)
                    )
                page_headers, page_kw = self._request_headers(
                    target, {"Referer": ""}, request_proxy=request_proxy
                )
                resp = await self._client.get(
                    self._pinned_url(target),
                    headers=page_headers,
                    **page_kw,
                    **request_kwargs,
                    **self._proxy_kwargs(request_proxy),
                )
                self._record_response_cookie_scopes(target, resp)
                if self._rate_limiter:
                    self._rate_limiter.record(target_domain)
                status = resp.status.as_int()
                headers = _decode_headers(resp.headers)
                location = headers.get("location", "")
                if 300 <= status < 400 and location:
                    target = self._turnstile_page_target(
                        urljoin(target, location), url
                    )
                    if target is None:
                        break
                    continue
                # Only the document can answer (see page_runs_turnstile): a
                # site's CSP is the same on every page.
                runs = False
                if 200 <= status < 300:
                    # A page past the cap is judged on its first
                    # _TURNSTILE_PAGE_CHECK_BYTES, not read as no Turnstile.
                    content = await _aread_body_capped(
                        resp, _TURNSTILE_PAGE_CHECK_BYTES, truncate=True
                    )
                    body = content.decode(
                        resolve_charset(headers, content), errors="replace"
                    )
                    runs = page_runs_turnstile(status, headers, body)
            except Exception as exc:
                logger.debug(
                    "Turnstile page check failed (%s)", type(exc).__name__
                )
                return False
            logger.info(
                "Page %s %s (HTTP %d)",
                urlsplit(page).path or "/",
                "runs Turnstile" if runs else "shows no Turnstile",
                status,
            )
            return runs
        return False

    async def _browser_solve_in_turn(
        self,
        challenge: ChallengeType,
        url: str,
        deadline: float,
        *,
        sent_at: float | None,
        state: RetryState,
        attempt_log: list,
        defer_cache: list,
        pass_taken: bool,
        **solve_kwargs,
    ) -> WaferResponse | bool | None:
        """``_try_browser_solve``, one at a time per challenge type and host.

        Requests challenged together otherwise each ran their own solve, one
        after another on the solver's single worker, each inside its own
        timeout, so the last in line was cut off mid-solve although the first
        had already earned cookies all of them could use.

        Returns None when another request's solve left reusable cookies after
        *sent_at* (when this request went out; None to solve regardless): the
        caller sends again with them. A request that queued and has no time for
        a solve of its own counts as a failed one and rotates no further: that
        would change the session under whoever is solving.

        Where the solve earns a pass that the sessions on this ``cache_dir``
        share (``_shares_akamai_pass``), it queues for theirs as well, and None
        also means that this session can go on with what one of them earned
        meanwhile. Not where such a pass was no use to this request already
        (*pass_taken*).
        """
        key = _browser_attempt_key(challenge, url)
        turn = self._solve_turns.setdefault(key, _LoopLock())
        queued = turn.in_use()
        held = None
        shares = False
        site = registrable_domain(extract_domain(url) or "")
        try:
            if not queued:
                # Free: taken at once, however little time is left.
                held = await turn.acquire()
            else:
                try:
                    held = await asyncio.wait_for(
                        turn.acquire(),
                        _browser_solve_timeout(deadline - time.monotonic()),
                    )
                except TimeoutError:
                    pass
            if held and sent_at is not None:
                if self._solved_at.get(key, 0.0) > sent_at:
                    return None
            shares = (
                held
                and not pass_taken
                and self._shares_akamai_pass(challenge, url)
            )
            if shares:
                until = time.monotonic() + _browser_solve_timeout(
                    deadline - time.monotonic()
                )
                while (
                    not self._cookie_cache.claim(
                        site, self._browser_solver, self, deadline
                    )
                    and time.monotonic() < until
                ):
                    await asyncio.sleep(_CLAIM_POLL_SECONDS)
                saved = await asyncio.to_thread(self._later_pass, challenge, url)
                if saved:
                    self._take_over_pass(saved, url)
                    self._solved_at[key] = time.monotonic()
                    return None
            too_late = (
                queued
                and challenge is not ChallengeType.KASADA
                and deadline - time.monotonic() < _MIN_QUEUED_SOLVE_SECONDS
            )
            if not held or too_late:
                logger.warning(
                    "Skipping browser solve for %s: too little time left after "
                    "waiting for another request's solve (challenge_type=%s)",
                    url_for_log(url),
                    challenge.value,
                )
                self._new_browser_attempt(attempt_log).update(
                    url=_attempt_url_key(url), result="failed"
                )
                state.max_rotations = state.rotation_retries
                return False
            attempt = self._new_browser_attempt(attempt_log)
            result = await self._try_browser_solve(
                challenge,
                url,
                deadline,
                attempt=attempt,
                defer_cache=defer_cache,
                **solve_kwargs,
            )
            if attempt.get("reusable"):
                self._solved_at[key] = time.monotonic()
            return result
        finally:
            if shares:
                self._cookie_cache.let_go(
                    site, self._browser_solver, self, defer_cache
                )
            if held:
                turn.release(held)
            if not turn.users and self._solve_turns.get(key) is turn:
                del self._solve_turns[key]

    async def _try_browser_solve(
        self,
        challenge: ChallengeType,
        url: str,
        deadline: float | None = None,
        embedder: str | None = None,
        replay: dict | None = None,
        max_size: int | None = None,
        use_solve_origin: bool = True,
        challenge_url: str | None = None,
        render: bool = False,
        render_challenge_budget: float | None = None,
        defer_cache: list | None = None,
        state_only: bool = False,
        attempt: dict | None = None,
        persist: bool = True,
        request_proxy=None,
        comes_back: bool = False,
    ) -> WaferResponse | bool:
        """Attempt browser-based challenge solving.

        Args:
            deadline: monotonic-clock deadline for the overall request.
                When set (a per-request ``timeout=`` was passed), the
                browser solve is clamped to the remaining budget so it
                can't block the caller past their timeout. ``None`` means
                use the solver's own ``solve_timeout`` default.
            request_proxy: the request's own ``proxy=``. The solve is not
                run unless the browser is known to leave through it too
                (``_browser_proxy_refusal``).
            embedder: a same-site origin page to navigate/solve on instead
                of the API ``url``. Fed by the session-level ``solve_origin``
                (any challenge type) or the Imperva heuristic embedder
                (``imperva_embedder``). For a generic embedder no passthrough
                body is returned - the earned cookies come back so the session
                retries the real ``url``.
            replay: Imperva embedder only - ``{method, body, content_type}``
                replayed as a same-site XHR for a passthrough response.
            max_size: effective ``max_response_size`` (bytes). When a
                passthrough body exceeds it, ``ResponseTooLarge`` is raised
                instead of returning the oversize body.
            render: navigate and capture the settled document instead of
                answering a challenge wafer already detected. The result is
                always a passthrough body; everything downstream (cookie
                scoping, persistence, jar injection, and the identity pin when
                the render had to solve an interstitial in place) is shared
                with the solve path. A render whose settled document is still
                a challenge comes back with ``challenge_type`` set and none of
                its cookies kept.
            persist: False keeps the cookies out of ``cache_dir`` entirely,
                passthrough included (``_render_after_cleared``: they are
                the ones the HTTP retry was just refused with).
            comes_back: the browser goes as the visitor the site's Akamai let
                one through as before (``_browser_seed_cookies``): for a render,
                a prime, and a check page that asks for that visitor's proof.
            defer_cache: a list that receives the ``(cache_domain, entries)``
                to persist instead of writing them to ``cache_dir``, for a
                caller that retries and persists only once the retry proves
                the clearance (see ``_validated_browser_cookies``). A
                passthrough is proven by its own body and is written at once.
            state_only: return whether target-domain cookies were imported
                instead of a passthrough document (``browser_prime``: a
                page with no challenge earns state without a solve).

        Returns:
            WaferResponse: browser got real content without challenge
                (passthrough - caller should return this directly).
            True: challenge solved, cookies injected - caller should
                retry the TLS request.
            False: browser solve failed (or no time budget remained).
        """
        from wafer.browser import format_cookie_str

        def _mark(result: str | None) -> None:
            # How this attempt ended, for ChallengeDetected.browser_outcome
            # (see BaseSession._browser_outcome).
            if attempt is not None:
                attempt["result"] = result

        if attempt is not None:
            attempt["url"] = _attempt_url_key(url)
            attempt["on_url"] = True
            # Which challenge it was sent to (_render_after_cleared_allowed).
            attempt["challenge"] = challenge
        # solve_origin generalizes the Imperva embedder to every challenge:
        # navigate the browser to the caller-supplied origin page (where the
        # WAF token is mintable) instead of the API ``url`` (raw JSON would
        # never run the challenge JS). For Imperva it overrides the auto-derived
        # embedder; for all other challenge types it is passed as the embedder
        # so the solver navigates it, runs the challenge there, then the
        # registrable-domain cookies replay to the API session on retry. The
        # original ``url`` is still used below for cookie-domain filtering and
        # caching so the token lands on the API host's registrable domain.
        if use_solve_origin and self._solve_origin:
            embedder = self._solve_origin
        refusal = self._browser_proxy_refusal(request_proxy, (url, embedder))
        if refusal is not None:
            # Solved from any other address, the clearance is earned from the
            # address the proxy hides, and replayed from another one.
            logger.warning(
                "Skipping browser solve for %s: %s (challenge_type=%s)",
                url_for_log(url),
                refusal,
                challenge.value,
            )
            _mark("failed")
            # The browser never ran: nothing was learned about the page.
            if attempt is not None:
                attempt["skipped"] = True
            return False
        solve_timeout: float | None = None
        if deadline is not None:
            remaining = deadline - time.monotonic()
            solve_timeout = _browser_solve_timeout(remaining)
            if solve_timeout <= 0:
                # Warning, not debug: this is the one path where a detected
                # challenge produces no solver output at all, and at INFO the
                # silence reads as "the solver never engaged" rather than
                # "the budget was already spent".
                logger.warning(
                    "Skipping browser solve for %s: no time budget left "
                    "(challenge_type=%s)",
                    url_for_log(url),
                    challenge.value,
                )
                _mark("failed")
                # The browser never ran: nothing was learned about the page.
                if attempt is not None:
                    attempt["skipped"] = True
                return False

        page_load = (replay or {}).get("page_load", True)
        if attempt is not None:
            attempt["on_url"] = embedder is None
            attempt["page_load"] = page_load
        if challenge is ChallengeType.BRAVE:
            replay = self._brave_browser_replay(replay)
        solve_kwargs = {
            "timeout": solve_timeout,
            "embedder": embedder,
            "replay": replay,
        }
        async_solve = getattr(self._browser_solver, "asolve", None)
        solve_callable = (
            async_solve if callable(async_solve) else self._browser_solver.solve
        )
        if max_size is not None and _callable_accepts_keyword(
            solve_callable,
            "max_size",
        ):
            solve_kwargs["max_size"] = max_size
        # A BrowserSolver says why a solve came back empty (refused, or no
        # verdict); a solver that does not name the keyword is not sent it.
        report: dict = {}
        reported = not render and _callable_names_keyword(solve_callable, "report")
        if comes_back:
            saved = await asyncio.to_thread(
                self._later_pass, ChallengeType.AKAMAI, url
            )
            if saved:
                self._take_over_pass(saved, url)
        # The browser starts with the caller's own cookies for the site, as
        # the session's requests carry them (see _browser_seed_cookies).
        seeded = self._browser_seed_cookies(
            url, embedder, challenge=None if comes_back else challenge
        )
        if seeded and not _solver_takes_cookies(
            self._browser_solver,
            self._render_callable()[0] if render else solve_callable,
            "render" if render else "solve",
        ):
            seeded = []
        if seeded and not render:
            solve_kwargs["cookies"] = seeded
        browser_attempts = 1
        if challenge is ChallengeType.TMD and deadline is not None:
            # Classify from the issued punishment URL when one is available:
            # ``challenge_url`` is extracted from the response body (MTop
            # answers an API call with the action already on the URL), and
            # falls back to ``url`` for a caller that requested a punishment
            # URL directly. A plain page navigation carries neither -- MTop
            # issues the action only after the browser navigates -- so that
            # case keeps the disposable-slider budget, which is correct for
            # the slider and merely not optimal for a reCAPTCHA punishment.
            browser_attempts = _tmd_browser_attempt_count(
                deadline - time.monotonic(),
                challenge_url or url,
            )
        result = None
        if render:
            result = await self._arender_via_solver(
                url, solve_timeout, max_size, render_challenge_budget, seeded, report
            )
            browser_attempts = 0
        for browser_attempt in range(browser_attempts):
            # A fresh report per solve: one that timed out may still be
            # writing its own after the next attempt has started.
            report = {}
            if reported:
                solve_kwargs["report"] = report
            if deadline is not None:
                if challenge is ChallengeType.TMD:
                    solve_timeout = _tmd_browser_attempt_timeout(
                        deadline - time.monotonic(),
                        browser_attempts - browser_attempt,
                    )
                else:
                    solve_timeout = _browser_attempt_timeout(
                        deadline - time.monotonic(),
                        browser_attempts - browser_attempt,
                    )
                if solve_timeout <= 0:
                    break
                solve_kwargs["timeout"] = solve_timeout
            if callable(async_solve):
                result = await async_solve(
                    url,
                    challenge.value,
                    **solve_kwargs,
                )
            else:
                result = await asyncio.to_thread(
                    solve_callable,
                    url,
                    challenge.value,
                    **solve_kwargs,
                )
            if result is not None:
                break
            if browser_attempt + 1 < browser_attempts:
                logger.info(
                    "TMD browser solve failed; retrying in a fresh context "
                    "(attempt %d/%d)",
                    browser_attempt + 2,
                    browser_attempts,
                )
        if attempt is not None:
            # Sent to another page, the browser can go on to *url* itself.
            attempt["at_url"] = report.get("at_url") is True
        if result is None:
            # A browser that never asked for the page, or did not finish one the
            # site had answered with, says nothing against its visitor.
            if report.get("navigated", True) and not report.get("welcome"):
                await asyncio.to_thread(self._forget_akamai_visitor, seeded)
            _mark(_solver_report_outcome(report, reported))
            return False
        if challenge is ChallengeType.BRAVE:
            from wafer.browser._brave import capture_brave_response

            # Enforce the search contract even for a custom browser_solver,
            # before importing or caching any of its state.
            captured = result.response
            if captured is None or capture_brave_response(
                captured, captured.url, url, max_size,
                allow_pow_reload=not getattr(result, "challenge_absent", False),
            ) is None:
                _mark("refused")
                return False

        domain = extract_domain(url) or ""

        # Filter cookies to the target's registrable domain (browser context
        # returns cookies for all domains including CDN/challenge subdomains
        # like challenges.cloudflare.com). Match on the registrable domain, not
        # the exact host: an Imperva embedder solve earns the WAF token on
        # ``.realtor.ca`` while the request URL is ``api2.realtor.ca``, so a
        # host-exact match would drop ``reese84``.
        reg = registrable_domain(domain)
        target_cookies = self._without_seeded_cookies(
            [
                c
                for c in result.cookies or ()
                if browser_cookie_matches_host(c.get("domain", ""), domain)
            ],
            seeded,
        )
        if challenge == ChallengeType.REDDIT and not reddit_has_cookie_evidence(
            {
                str(cookie.get("name", ""))
                for cookie in target_cookies
                if isinstance(cookie, dict)
            }
        ):
            logger.warning(
                "Reddit browser solve produced no authoritative cookie evidence"
            )
            _mark("refused")
            return False
        if not target_cookies and result.response is None:
            logger.warning("Browser solve produced no cookies scoped to %s", reg)
            # The browser got through, but nothing it earned is the site's
            # (e.g. it was sent to another site): a render may read the page.
            _mark("cleared")
            return False

        challenge_absent_passthrough = (
            getattr(result, "challenge_absent", False)
            and result.response is not None
        )
        # TMD normally replays a new x5sec through wreq, but some Alibaba pages
        # mint no transferable token; BrowserSolver marks only a challenge-free,
        # exact-URL GET as a no-clearance passthrough. Never return an
        # unvalidated TMD shell. The page at the URL is no answer to a request
        # that a page load does not make (_page_load_sends); Kasada's signed
        # one, made from another page, was sent with the caller's headers.
        passthrough = (
            result.response is not None
            and challenge is not ChallengeType.REDDIT
            and (
                challenge is not ChallengeType.TMD
                or challenge_absent_passthrough
            )
            and (
                page_load
                or challenge is ChallengeType.BRAVE
                or (challenge is ChallengeType.KASADA and embedder is not None)
            )
        )

        # A render is classified like a transport response, and one that
        # settled on a challenge earned nothing: its cookies come from a sensor
        # the WAF rejected. Keeping them poisoned every session sharing
        # cache_dir until they expired (homedepot.com's Akamai page in an
        # environment Akamai refuses: the federation gateway answered 206 to
        # every request carrying them, 2026-10-08). Hand the document back for
        # render() to report, without persisting, pinning or injecting. A site
        # gate the session answers inline is the exception: reaching it means
        # the browser got past the WAF, so its cookies are kept as before and
        # render() still reports the gate.
        leftover = None
        if render and passthrough:
            rendered = self._browser_passthrough_response(result)
            leftover = detect_challenge(
                rendered.status_code,
                rendered.headers,
                rendered.text,
                url=rendered.url,
            )
            if leftover is not None and leftover not in INLINE_CHALLENGES:
                self._cap_browser_body(result, max_size)
                rendered.challenge_type = leftover.value
                logger.info(
                    "Render ended on a %s challenge; keeping none of its "
                    "%d cookies",
                    leftover.value,
                    len(target_cookies),
                )
                await asyncio.to_thread(self._forget_akamai_visitor, seeded)
                _mark("refused")
                return rendered

        # Whether the next browser may come back as this one's Akamai visitor,
        # and since when. Not after a refusal, nor after a prime that did not
        # end on a page of the site's: that succeeds on any page that goes
        # quiet, Akamai's check page too. A solver that takes no report has not
        # said, which leaves a visitor that is known already as it was.
        let_through = (
            result.response.status not in (403, 429)
            if passthrough
            else challenge is not ChallengeType.GENERIC_JS
            or report.get("welcome") is True
        )
        let_through_at = time.time() if let_through else 0.0
        if not let_through and (passthrough or reported):
            await asyncio.to_thread(self._forget_akamai_visitor, seeded)

        # Persist browser cookies to disk cache
        if persist and self._cookie_cache and domain and target_cookies:
            cache_domain = (
                REDDIT_CACHE_DOMAIN
                if challenge == ChallengeType.REDDIT
                else domain
            )
            cache_entries = []
            for cookie in target_cookies:
                raw = format_cookie_str(cookie)
                expires = cookie.get("expires", -1)
                cache_entries.append(
                    {
                        "name": cookie["name"],
                        "raw": raw,
                        "url": url,
                        "domain": cookie.get("domain", domain),
                        "path": cookie.get("path", "/"),
                        "expires": (
                            time.time() + 86400 if expires <= 0 else float(expires)
                        ),
                        "last_used": time.time(),
                        "browser": let_through_at,
                    }
                )
            if defer_cache is not None and not passthrough:
                defer_cache.append((cache_domain, cache_entries, reg))
            else:
                try:
                    await asyncio.to_thread(
                        self._cookie_cache.save,
                        cache_domain,
                        cache_entries,
                    )
                except Exception:
                    logger.debug("Failed to persist browser cookies")

        # Cache Kasada CT/ST tokens for per-request CD generation
        if result.extras and "ct" in result.extras:
            from wafer._kasada import store_session

            store_session(
                domain,
                ct=result.extras["ct"],
                st=result.extras.get("st", 0),
                cookies=target_cookies,
            )

        # Align the replay identity to the browser that solved and pin it.
        # WAF clearance cookies are bound to the solving browser's TLS shape
        # AND its UA/client-hints (Cloudflare cf_clearance, DataDome), so wafer
        # pins the closest Chrome emulation (for the TLS shape) and replays the
        # browser's EXACT UA + sec-ch-ua version. Patchright's Chromium is often
        # newer than wreq's newest Emulation; the UA/hints must follow it anyway,
        # or the freshly minted cookie is rejected on the first replay and the
        # session rotates away from the identity the cookie belongs to. (The TLS
        # can then lag the browser's; see FingerprintManager.pin_to_browser.)
        # Skip Imperva (its token rides an unpinned wreq/native path — see
        # below), Reddit (its anonymous cookies are not UA-bound, and a
        # session-wide pin would disable the fallback rotation escape hatch),
        # and Safari (self._fingerprint is None; keep the Safari TLS).
        if (
            not challenge_absent_passthrough
            and self._fingerprint is not None
            and challenge
            not in (
                ChallengeType.IMPERVA,
                ChallengeType.REDDIT,
            )
        ):
            chrome_ver = chrome_version_from_ua(result.user_agent)
            if chrome_ver:
                full_ver = result.browser_version or chrome_full_version_from_ua(
                    result.user_agent
                )
                self._fingerprint.pin_to_browser(
                    result.user_agent, chrome_ver, full_ver
                )
                # The pin moves the TLS identity to Chrome; a session the
                # ladder had put on Firefox needs Chrome's headers with it.
                self._sync_headers_to_fingerprint()

        # A real solve changes the replay identity and needs a rebuilt client,
        # on the same jar (see _rebuild_client).
        # A challenge-absent passthrough earned no clearance identity: rebuilding
        # there would discard unrelated in-memory cookies. Merge its browser
        # cookies into the existing jar below instead.
        if not challenge_absent_passthrough:
            self._rebuild_client(keep_cookies=True)

        # Also inject directly into jar (covers cache-disabled case). The jar
        # was kept, so each browser cookie replaces the session's same-name
        # one rather than joining it.
        self._note_browser_solve(url, attempt, report, target_cookies)
        self._adopt_akamai_visitor(
            target_cookies, url, let_through_at=let_through_at
        )
        for cookie in target_cookies:
            try:
                raw = format_cookie_str(cookie)
                cookie_domain = cookie.get("domain")
                self._drop_jar_cookie(
                    cookie.get("name", ""), url, cookie_domain, cookie.get("path")
                )
                self._record_cookie_scope(
                    raw,
                    url,
                    domain=cookie_domain,
                    path=cookie.get("path"),
                    host_only=(
                        not bool(cookie_domain)
                        or not str(cookie_domain).startswith(".")
                    ),
                )
                self._client.cookie_jar.add(raw, url)
            except Exception as exc:
                logger.debug(
                    "Failed to inject cookie %s (%s)",
                    cookie.get("name", "?"),
                    type(exc).__name__,
                )

        # Imperva: the earned reese84/incap token replays over OpenSSL, so
        # seed the native jar - a later native-TLS probe (e.g. after load
        # eases) then carries the token. We deliberately do NOT pin native
        # here: the browser solve only fires under rate escalation, where the
        # OpenSSL free pass is revoked and native+token is itself challenged,
        # while wreq carries the token fine (the documented heavy-state path).
        # The immediate retry is left unpinned so it rides wreq; the existing
        # per-request native probe re-pins later if/when the free pass returns.
        if challenge == ChallengeType.IMPERVA and self._native_tls_usable(url):
            try:
                self._native_transport().add_cookies(target_cookies)
            except Exception as exc:
                logger.debug("Failed to seed native-TLS jar (%s)", type(exc).__name__)

        if use_solve_origin and not render and (self._solve_origin or state_only):
            self._record_url(getattr(result, "page_url", None) or embedder or url)

        # Passthrough: browser got validated real content.
        if passthrough:
            # Whether another request can use what this left in the jar. A
            # Brave token cookie is spent by one search, and a signed Kasada
            # call (made in the page) earns nothing: each signature is
            # single-use.
            if attempt is not None:
                attempt["reusable"] = (
                    bool(target_cookies)
                    and not challenge_absent_passthrough
                    and challenge is not ChallengeType.BRAVE
                    and not (challenge is ChallengeType.KASADA and embedder)
                )
            if state_only:
                # A TMD page that passed through without a challenge minted no
                # x5sec; reporting it as solved sent callers back to a punish
                # page with nothing earned.
                cleared = bool(target_cookies) and not (
                    challenge is ChallengeType.TMD and challenge_absent_passthrough
                )
                _mark("cleared" if cleared else "refused")
                return cleared
            self._cap_browser_body(result, max_size)
            response = self._browser_passthrough_response(result)
            if leftover is not None:
                response.challenge_type = leftover.value
            if render:
                # A render was never told a challenge type; naming the
                # placeholder read as a classification of the page.
                logger.info(
                    "Render passthrough (%d cookies injected, %d bytes)",
                    len(target_cookies),
                    len(response.content),
                )
            else:
                logger.info(
                    "Browser passthrough challenge_type=%s "
                    "(%d cookies injected, %d bytes)",
                    challenge.value,
                    len(target_cookies),
                    len(response.content),
                )
            _mark("passthrough")
            return response

        # The solver has already logged "Browser solved" with the browser's
        # own cookie count; this is what reached the session's jar.
        logger.info(
            "Browser solve applied challenge_type=%s (%d cookies injected)",
            challenge.value,
            len(target_cookies),
        )
        _mark("cleared")
        if attempt is not None:
            attempt["reusable"] = True
        return True

    async def _render_after_cleared(
        self,
        log: list,
        challenge,
        url: str,
        method,
        kwargs: dict,
        deadline: float | None,
        max_size: int | None,
        start_time: float,
        history: list,
        request_proxy=None,
    ) -> WaferResponse | None:
        """The page at *url*, read in the browser, when a solve there got past
        the challenge but the HTTP retry with what it earned was refused (see
        ``_render_after_cleared_allowed``), else None.

        A solve hands back only cookies when the page it reached is not one
        it passes through (under 1 KB, a redirect to another site or one
        the request would not follow, a page at another path that the
        browser went to by itself, a slow load); a refused retry then left
        the page unread although the browser had reached it. A render that
        settles on the challenge marks the attempt ``"refused"``; one that
        produces no document, an HTTP error with nothing in it, or a page
        ``_render_landing_allowed`` does not return (another origin, a
        redirect the request would not follow, a page that is not the URL's
        answer by the solve's own rules) leaves it ``"cleared"``. The
        browser's redirects follow the request's in ``history``.
        """
        if not self._render_after_cleared_allowed(log, challenge, url, method, kwargs):
            return None
        # A custom browser_solver need not render.
        if not any(
            callable(getattr(self._browser_solver, name, None))
            for name in ("arender", "render")
        ):
            return None
        attempt = self._new_browser_attempt(log)
        attempt["render_fallback"] = True
        logger.info(
            "%s refused the retry after the browser cleared it; reading the "
            "page in the browser",
            challenge.value,
        )
        rendered = await self._try_browser_solve(
            ChallengeType.GENERIC_JS,
            url,
            deadline,
            max_size=max_size,
            use_solve_origin=False,
            render=True,
            attempt=attempt,
            # The HTTP retry was refused with these cookies: other sessions
            # sharing cache_dir must not load them, and the browser goes as a
            # new visitor.
            persist=False,
            request_proxy=request_proxy,
        )
        if not isinstance(rendered, WaferResponse):
            attempt["result"] = "cleared"
            return None
        if rendered.challenge_type is not None:
            attempt["result"] = "refused"
            return None
        if rendered.status_code >= 400 and not rendered.content:
            # Chrome's error page for an HTTP error with nothing in it, which
            # render reports as that status with no body: there is no page to
            # return, and returning it dropped the challenge from the answer.
            logger.info(
                "Browser read of %s got an empty %d; not returning it",
                urlsplit(url).path or "/",
                rendered.status_code,
            )
            attempt["result"] = "cleared"
            return None
        if not self._render_landing_allowed(
            url,
            rendered.url,
            len(rendered.history),
            len(history),
            rendered._another_page,
        ):
            # The browser follows redirects; a get() returns another origin's
            # page only by following them itself, and none at all under
            # follow_redirects=False. Nor a page the render found is not the
            # URL's answer (one the browser went to by itself, one a
            # challenge's own redirect led to). A render remains the caller's
            # call.
            logger.info(
                "Browser read of %s ended on another page; not returning it",
                urlsplit(url).path or "/",
            )
            attempt["result"] = "cleared"
            return None
        rendered.elapsed = time.monotonic() - start_time
        # The browser's own redirects follow this request's.
        rendered.history = [*history, *rendered.history]
        return rendered

    async def _try_native_tls(
        self,
        method: str,
        url: str,
        extra_headers: dict[str, str] | None,
        kwargs: dict,
        deadline: float | None,
        start_time: float,
        state,
        max_size: int | None = None,
        drop_credentials: bool = False,
        first_waited: bool = False,
    ) -> WaferResponse | None:
        """Replay a request over system OpenSSL (urllib), off the wreq path.

        Returns a WaferResponse for any HTTP reply (its ``challenge_type``
        is set if the bypass itself got challenged), or None on a transport
        error or exhausted time budget. ``max_size`` (the effective
        ``max_response_size``) bounds the native body read + decompression.
        The rate limiter paces every hop the transport sends (``HopPacer``,
        in the worker thread); ``first_waited`` says the caller already
        waited for the first.
        """
        timeout = self.timeout.total_seconds()
        if deadline is not None:
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                return None
        headers, body = self._native_prepare(
            extra_headers, kwargs, drop_credentials=drop_credentials
        )
        transport = self._native_transport()
        pace = (
            HopPacer(self._rate_limiter, deadline, first_waited=first_waited)
            if self._rate_limiter
            else None
        )
        try:
            # *rest keeps older 4-tuple transports (test fakes) working;
            # the real transport returns the Set-Cookie list as 5th item.
            caller_cookie = self._native_caller_cookie(
                extra_headers, kwargs, drop_credentials
            )
            status, hdrs, body_bytes, final_url, *rest = await asyncio.to_thread(
                transport.request,
                method,
                url,
                headers,
                body,
                timeout,
                max_size,
                **({"cookie": caller_cookie} if caller_cookie else {}),
                **({"pace": pace} if pace is not None else {}),
            )
        except (ResponseTooLarge, TooManyRedirects, WaferTimeout):
            # Hard limits (size cap, redirect loop, total-budget timeout),
            # not transport hiccups: propagate rather than swallowing into a
            # None (which would fall back to the wreq path and silently
            # bypass the limit). The native per-hop timeout IS the remaining
            # total budget, so a WaferTimeout here means the deadline is
            # spent -- surfacing it matches the wreq-path rule (hang past
            # the deadline -> WaferTimeout, never ConnectionFailed).
            raise
        except Exception as exc:
            logger.warning("Native-TLS request failed (%s)", type(exc).__name__)
            return None
        return self._native_make_response(
            status,
            hdrs,
            body_bytes,
            final_url,
            start_time,
            state,
            raw_set_cookie=rest[0] if rest else None,
        )

    def _make_response(
        self,
        *,
        status_code: int,
        headers: dict[str, str],
        url: str,
        start_time: float,
        was_retried: bool,
        content: bytes | None = None,
        text: str | None = None,
        challenge_type: str | None = None,
        state: RetryState | None = None,
        history: list | None = None,
        raw=None,
    ) -> WaferResponse:
        if content is None and text is not None:
            content = text.encode("utf-8")
        return WaferResponse(
            status_code=status_code,
            content=content or b"",
            text=text,
            headers=headers,
            url=url,
            history=history,
            elapsed=time.monotonic() - start_time,
            was_retried=was_retried,
            retries=state.normal_retries if state else 0,
            rotations=state.rotation_retries if state else 0,
            inline_solves=state.inline_solves if state else 0,
            challenge_type=challenge_type,
            emulation=self._serving_emulation_repr(),
            raw=raw,
        )

    async def browser_prime(
        self,
        url: str,
        *,
        timeout: float | datetime.timedelta | None = None,
        max_response_size: int | None = None,
    ) -> bool:
        """Deliberately visit an origin in the configured browser solver.

        This is for API-level bot rejections delivered as ordinary JSON, where
        automatic HTML challenge detection cannot trigger. Browser cookies are
        imported, scoped, persisted, and fingerprint-pinned through the same
        path as a detected challenge. The caller must still retry and validate
        its application response; ``True`` only means browser state was earned.
        """
        _check_max_response_size(max_response_size)
        url = _without_trailing_dot(url)

        if self._browser_solver is None:
            return False
        timeout_secs = (
            timeout.total_seconds()
            if hasattr(timeout, "total_seconds")
            else float(timeout)
            if timeout is not None
            else self.timeout.total_seconds()
        )
        if timeout_secs <= 0:
            return False
        effective_max_size = (
            self.max_response_size if max_response_size is None else max_response_size
        )
        result = await self._try_browser_solve(
            ChallengeType.GENERIC_JS,
            url,
            time.monotonic() + timeout_secs,
            max_size=effective_max_size,
            state_only=True,
            comes_back=True,
        )
        # ``browser_prime`` promises browser state was earned, so success means
        # imported target-domain cookies. A page with no challenge (the usual
        # case: AliExpress's homepage, priming _baxia_sec_cookie_) returns them
        # through the passthrough path, which state_only reports as such.
        return result is True

    async def browser_solve_challenge(
        self,
        url: str,
        challenge_type: str,
        *,
        timeout: float | datetime.timedelta | None = None,
        max_response_size: int | None = None,
    ) -> bool:
        """Solve an already-issued browser challenge and import its state.

        Unlike :meth:`browser_prime`, this intentionally navigates ``url``
        itself.  It is for a challenge URL returned by an application API
        (for example AliExpress MTop's one-time TMD punishment URL), where a
        session-level ``solve_origin`` would bypass the actual widget.
        ``True`` means wafer verified the browser solver's authoritative
        completion and imported the target-domain cookies; callers must still
        retry and validate their application response.
        """
        _check_max_response_size(max_response_size)
        url = _without_trailing_dot(url)

        try:
            challenge = ChallengeType(challenge_type)
        except ValueError:
            return False
        if self._browser_solver is None:
            return False
        timeout_secs = (
            timeout.total_seconds()
            if hasattr(timeout, "total_seconds")
            else float(timeout)
            if timeout is not None
            else self.timeout.total_seconds()
        )
        if timeout_secs <= 0:
            return False
        effective_max_size = (
            self.max_response_size if max_response_size is None else max_response_size
        )
        result = await self._try_browser_solve(
            challenge,
            url,
            time.monotonic() + timeout_secs,
            max_size=effective_max_size,
            use_solve_origin=False,
            # A solve whose page passes through has still imported its
            # state; without this it reported False with 23 cookies earned
            # (shoppersdrugmart.ca's Akamai, 2026-12-09).
            state_only=True,
        )
        return result is True

    async def render(
        self,
        url: str,
        *,
        timeout: float | datetime.timedelta | None = None,
        max_response_size: int | None = None,
    ) -> WaferResponse:
        """Fetch ``url`` by rendering it in a real browser.

        Async counterpart to :meth:`SyncSession.render`. When a page writes
        its own content with client-side JavaScript the server ships a shell,
        and no fingerprint recovers what was never in the bytes. This
        navigates the browser solver to ``url``, waits for rendering to
        settle, and returns the resulting document.

        The browser follows redirects regardless of ``follow_redirects``:
        ``WaferResponse.url`` is the address of the page it ended on (as the
        page's own script left it), and ``history`` lists the server
        redirects it followed from ``url``. Cookies the page set are merged
        into the session jar, so a following :meth:`get` reuses them. A
        rendered HTML page becomes its host's next automatic Referer, as a
        fetched page does.

        A non-HTML resource (JSON, XML, an image) comes back as the bytes the
        server sent under its real content type, so :meth:`WaferResponse.json`
        works on a rendered API URL; Chrome would otherwise wrap those in a
        viewer document and the serialized DOM would be that wrapper.

        An interstitial is solved in place with the same per-WAF handlers the
        transport path uses, and the session then pins its replay identity to
        the solving browser so the earned clearance survives the next request.

        A session with no ``browser_solver=`` creates one on the first render
        and closes it on exit; from then on the session can also browser-solve
        challenges on ordinary requests.

        Raises ``ChallengeDetected`` if the document is still a WAF challenge
        after that attempt, and ``ConnectionFailed`` if the browser produced
        no document within the timeout, could not reach the server, or would
        have to leave without the proxy wreq uses for ``url``.
        """
        _check_max_response_size(max_response_size)
        url = _without_trailing_dot(url)

        self._ensure_browser_solver()
        refusal = self._browser_proxy_refusal(None, (url,))
        if refusal is not None:
            logger.warning("Refusing render of %s: %s", url_for_log(url), refusal)
            raise ConnectionFailed(url, refusal)
        start_time = time.monotonic()
        timeout_secs = (
            timeout.total_seconds()
            if hasattr(timeout, "total_seconds")
            else float(timeout)
            if timeout is not None
            else self.timeout.total_seconds()
        )
        if timeout_secs <= 0:
            raise WaferTimeout(url, timeout_secs)
        effective_max_size = (
            self.max_response_size if max_response_size is None else max_response_size
        )
        result = await self._try_browser_solve(
            ChallengeType.GENERIC_JS,
            url,
            start_time + timeout_secs,
            max_size=effective_max_size,
            use_solve_origin=False,
            render=True,
            comes_back=True,
            # A reCAPTCHA that escalates to image grids outruns the session
            # timeout; let it finish unless the caller set a timeout.
            render_challenge_budget=(
                _RENDER_CHALLENGE_BUDGET if timeout is None else None
            ),
        )
        if not isinstance(result, WaferResponse):
            raise ConnectionFailed(url, "browser render produced no document")
        result.elapsed = time.monotonic() - start_time
        # _try_browser_solve classified the rendered body exactly like a
        # transport response: a WAF interstitial that outlived the render is a
        # challenge, not content, and the caller must be able to tell the two
        # apart.
        if result.challenge_type is not None:
            # The browser loaded the URL and settled on the challenge.
            result.browser_outcome = "refused"
            raise ChallengeDetected(
                result.challenge_type,
                url,
                result.status_code,
                response=result,
                browser_outcome=result.browser_outcome,
            )
        # The page the browser now shows is where the next link click starts,
        # as for a fetched page: a shown status and an HTML document only.
        self._record_response_url(url, result)
        return result

    def _reddit_app_http(self):
        """The app's OkHttp stack: token mints and REST reads."""
        if self._reddit_app_client is None:
            self._reddit_app_client = wreq.Client(
                **self._reddit_app_client_kwargs("okhttp")
            )
        return self._reddit_app_client

    def _reddit_app_gql_http(self):
        """The app's Cronet stack: GraphQL."""
        if self._reddit_app_gql_client is None:
            self._reddit_app_gql_client = wreq.Client(
                **self._reddit_app_client_kwargs("cronet")
            )
        return self._reddit_app_gql_client

    async def _reddit_app_pace(self, domain: str, deadline: float) -> None:
        if self._rate_limiter:
            await self._rate_limiter.wait_async(
                domain, max_wait=deadline - time.monotonic()
            )

    async def _connection_failure_reason(
        self,
        url: str,
        error: Exception,
        deadline: float | None,
        *,
        note: str | None = None,
        request_proxy=None,
    ) -> str:
        """``_connection_failure_reason`` with its lookup off the event loop,
        which a resolver that does not answer would stop. Given up after
        ``_LOOKUP_WAIT_SECONDS``, or the request's own time if that is less."""
        if self._resolves_locally(url, request_proxy):
            wait = _LOOKUP_WAIT_SECONDS
            if deadline is not None:
                wait = min(wait, deadline - time.monotonic())
            try:
                return await asyncio.wait_for(
                    asyncio.to_thread(_connection_failure_reason, url, error, note),
                    wait,
                )
            except TimeoutError:
                pass
        return _connection_failure_reason(url, error, note, lookup=False)

    async def _reddit_app_no_answer(
        self, sent_to: str, error: Exception, deadline: float
    ) -> str:
        reason = await self._connection_failure_reason(sent_to, error, deadline)
        return f"no answer from {urlsplit(sent_to).hostname}: {reason}"

    async def _reddit_app_mint(
        self,
        domain: str,
        deadline: float,
        attempt_secs: float | None,
        timeout_secs: float,
        url: str,
    ):
        """Mint an anonymous token, as the app does on first launch.

        Returns ``(token, status)``: the token or None, and the HTTP status of
        the answer, None when none arrived (a transport error). A 5xx and no
        answer are asked again within the retries. Concurrent reads on a cold
        session share one mint.
        """
        if self._reddit_app_mint_lock is None:
            self._reddit_app_mint_lock = _LoopLock()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WaferTimeout(url, timeout_secs)
        try:
            turn = await asyncio.wait_for(
                self._reddit_app_mint_lock.acquire(), remaining
            )
        except TimeoutError:
            raise WaferTimeout(url, timeout_secs) from None
        try:
            token = self._reddit_app_fresh_token()
            if token is not None:
                return token, None
            if time.monotonic() < self._reddit_app_backoff_until:
                # A request queued behind a mint that just failed: the route
                # is held now, so this one does not ask again.
                return None, self._reddit_app_last_mint_status
            retries = 0
            while True:
                token, status, error = await self._reddit_app_mint_once(
                    domain, deadline, attempt_secs, timeout_secs, url
                )
                if error is None and (token is not None or status < 500):
                    return token, status
                if time.monotonic() >= deadline:
                    raise WaferTimeout(url, timeout_secs) from error
                delay = self._reddit_app_transport_delay(retries, deadline, None)
                if delay is None:
                    reason = "" if error is None else await self._reddit_app_no_answer(
                        REDDIT_APP_TOKEN_URL, error, deadline
                    )
                    return self._reddit_app_mint_given_up(
                        url, status, error, reason, retries
                    )
                retries += 1
                await asyncio.sleep(delay)
        finally:
            self._reddit_app_mint_lock.release(turn)

    async def _reddit_app_mint_once(
        self,
        domain: str,
        deadline: float,
        attempt_secs: float | None,
        timeout_secs: float,
        url: str,
    ):
        self._reddit_app_mint_stated_wait = 0.0
        headers, body = self._reddit_app_token_request()
        await self._reddit_app_pace(domain, deadline)
        limit = self._reddit_app_attempt_limit(
            deadline, attempt_secs, timeout_secs, url
        )
        try:
            resp = await self._reddit_app_http().post(
                REDDIT_APP_TOKEN_URL,
                headers=headers,
                body=body,
                timeout=datetime.timedelta(seconds=limit),
            )
            status = resp.status.as_int()
            resp_headers = _decode_headers(resp.headers)
            raw = await _aread_body_capped(resp, REDDIT_APP_TOKEN_MAX_BYTES)
        except _CapExceeded:
            return None, status, None
        except Exception as e:
            logger.debug("Reddit app token request failed: %s", type(e).__name__)
            return None, None, e
        finally:
            if self._rate_limiter:
                self._rate_limiter.record(domain)
        token = self._reddit_app_accept_token(status, resp_headers, raw)
        return token, status, None

    async def _try_reddit_app(
        self,
        url: str,
        api_url: str,
        *,
        deadline: float,
        attempt_secs: float | None,
        timeout_secs: float,
        max_response_size: int | None,
        start_time: float,
        gql_payload: bytes | None = None,
    ) -> WaferResponse | None:
        """Read a Reddit JSON URL, or send a GraphQL POST (``gql_payload``
        is its body), through the Android app API.

        Returns None to hand the request to the web path (docs/ref-reddit.md
        has the table): a token Reddit will not grant, a refused fresh token, or
        a redirect somewhere the app route does not read. So is a mint that
        failed for now, which the caller raises (``_reddit_app_unserved``).
        Everything else ends here, since the web path refuses anonymous JSON:
        a gate as a block (``_reddit_app_refused``), a rate-limit window that
        will not reset within the deadline as ``RateLimited``
        (``_reddit_app_rate_limited``), and no answer after the retries as
        ``ConnectionFailed`` (``_reddit_app_unreachable``).
        """
        domain = extract_domain(url) or url
        current = api_url
        history: list[HistoryEntry] = []
        retries = 0
        reminted = False
        try:
            client = (
                self._reddit_app_http()
                if gql_payload is None
                else self._reddit_app_gql_http()
            )
        except Exception as e:
            logger.debug("Reddit app client unavailable: %s", type(e).__name__)
            raise ConnectionFailed(
                url, f"the Reddit app client could not be built: {e}"
            ) from e
        while True:
            token = self._reddit_app_fresh_token()
            if token is None and time.monotonic() < self._reddit_app_backoff_until:
                # The route is held after a failed mint: asking again for
                # every request would hammer the token endpoint.
                self._reddit_app_fall_back(
                    REDDIT_APP_OUTCOME_TOKEN,
                    status=self._reddit_app_last_mint_status,
                    backoff=0,
                )
                return None
            if token is None:
                token, mint_status = await self._reddit_app_mint(
                    domain, deadline, attempt_secs, timeout_secs, url
                )
                if token is None:
                    self._reddit_app_fall_back(
                        REDDIT_APP_OUTCOME_TOKEN,
                        status=mint_status,
                        backoff=mint_backoff(
                            mint_status, self._reddit_app_mint_stated_wait
                        ),
                    )
                    return None
            wait = self._reddit_app_ratelimit_wait()
            if wait > 0:
                if wait >= deadline - time.monotonic() - REDDIT_APP_READ_MARGIN:
                    raise self._reddit_app_rate_limited(url)
                await asyncio.sleep(wait)
            await self._reddit_app_pace(domain, deadline)
            limit = self._reddit_app_attempt_limit(
                deadline, attempt_secs, timeout_secs, url
            )
            try:
                if gql_payload is None:
                    resp = await client.get(
                        current,
                        headers=self._reddit_app_read_headers(token),
                        timeout=datetime.timedelta(seconds=limit),
                    )
                else:
                    resp = await client.post(
                        current,
                        headers=self._reddit_app_gql_headers(
                            token, gql_payload, retries
                        ),
                        body=gql_payload,
                        timeout=datetime.timedelta(seconds=limit),
                    )
            except Exception as e:
                if self._rate_limiter:
                    self._rate_limiter.record(domain)
                if time.monotonic() >= deadline:
                    raise WaferTimeout(url, timeout_secs) from e
                logger.debug("Reddit app read failed: %s", type(e).__name__)
                delay = self._reddit_app_transport_delay(
                    retries, deadline, gql_payload
                )
                if delay is None:
                    raise self._reddit_app_unreachable(
                        url, await self._reddit_app_no_answer(current, e, deadline)
                    ) from e
                retries += 1
                await asyncio.sleep(delay)
                continue
            if self._rate_limiter:
                self._rate_limiter.record(domain)
            status = resp.status.as_int()
            headers = _decode_headers(resp.headers)
            self._reddit_app_note_ratelimit(headers)

            redirected = 300 <= status < 400 and status != 304
            location = headers.get("location") if redirected else None
            if location and self.follow_redirects and gql_payload is None:
                target = reddit_app_redirect(current, location)
                if target is None:
                    self._reddit_app_fall_back(
                        REDDIT_APP_OUTCOME_REDIRECT, status=status, backoff=0
                    )
                    return None
                if len(history) >= self.max_redirects:
                    raise TooManyRedirects(url, self.max_redirects)
                history.append(HistoryEntry(status, web_url(url, current)))
                current = target
                continue
            if location:
                headers["location"] = caller_location(url, current, location)

            final_url = web_url(url, current)
            if max_response_size is not None:
                declared = _content_length_over_cap(resp, max_response_size)
                if declared is not None:
                    raise ResponseTooLarge(final_url, declared, max_response_size)
            try:
                content = (
                    as_bytes(await resp.bytes())
                    if max_response_size is None
                    else await _aread_body_capped(resp, max_response_size)
                )
            except _CapExceeded as ce:
                raise ResponseTooLarge(
                    final_url, ce.size, max_response_size
                ) from None
            except Exception as e:
                if time.monotonic() >= deadline:
                    raise WaferTimeout(url, timeout_secs) from e
                logger.debug("Reddit app body read failed: %s", type(e).__name__)
                delay = self._reddit_app_transport_delay(
                    retries, deadline, gql_payload
                )
                if delay is None:
                    raise self._reddit_app_unreachable(
                        url,
                        await self._reddit_app_no_answer(current, e, deadline),
                        status,
                    ) from e
                retries += 1
                await asyncio.sleep(delay)
                continue

            if status == 401:
                if not reminted and not token.recent():
                    # Revoked or expired early: one fresh token, then retry.
                    reminted = True
                    self._reddit_app_drop_token()
                    continue
                # A fresh token refused is the API's answer for an endpoint
                # that needs an account. A read tries the web path's
                # logged-out session; a GraphQL POST has none, so the 401 is
                # returned.
                if gql_payload is None:
                    self._reddit_app_fall_back(
                        REDDIT_APP_OUTCOME_UNAUTHORIZED, status=401, backoff=0
                    )
                    return None
            elif status != 429 and is_gate_response(status, headers, content):
                # Reddit's edge refuses this one request: its rules are per
                # path (r/all and threads are refused while listings are
                # served), and the web path refuses anonymous JSON too, so
                # the gate is final for this request and nothing else.
                return self._reddit_app_refused(
                    status=status,
                    content=content,
                    headers=headers,
                    url=final_url,
                    history=history,
                    start_time=start_time,
                    retries=retries,
                )
            if (status == 429 or 500 <= status < 600) and retries < self.max_retries:
                delay = self._reddit_app_retry_delay(status, headers, retries)
                if time.monotonic() + delay < deadline - REDDIT_APP_READ_MARGIN:
                    retries += 1
                    logger.debug(
                        "Reddit app read %d, retry %d/%d in %.1fs",
                        status,
                        retries,
                        self.max_retries,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
            if status == 429:
                limited = self._reddit_app_answer(
                    status=status,
                    content=content,
                    headers=headers,
                    url=final_url,
                    history=history,
                    start_time=start_time,
                    retries=retries,
                )
                error = self._reddit_app_rate_limited(url, limited)
                if gql_payload is None and self.max_rotations == 0:
                    return limited
                raise error
            return self._reddit_app_response(
                status=status,
                content=content,
                headers=headers,
                url=final_url,
                history=history,
                start_time=start_time,
                retries=retries,
            )

    async def request(self, method: str, url: str, **kwargs) -> WaferResponse:
        """Send an HTTP request with retry, backoff, and challenge handling."""
        _check_request_url(url)
        _check_request_kwargs(kwargs)
        url = self._wire_url(url)
        # Cookies a browser solve earned, held back from cache_dir until the
        # retry answers. Whatever no answer rejected is written however the
        # call ends: a timeout or an exhausted retry right after a solve must
        # not cost the next call a solve.
        pending_browser_cookies: list = []
        self._requests_in_flight += 1
        try:
            return await self._request_loop(
                method, url, pending_browser_cookies, **kwargs
            )
        finally:
            self._requests_in_flight -= 1
            if not self._requests_in_flight:
                # Nothing sent before a recorded solve is still out.
                self._solved_at.clear()
            self._flush_browser_cookies(pending_browser_cookies)

    async def _request_loop(
        self,
        method: str,
        url: str,
        pending_browser_cookies: list,
        **kwargs,
    ) -> WaferResponse:
        start_time = time.monotonic()

        # Extract per-request overrides (popped once, reused)
        extra_headers = kwargs.pop("headers", None)
        params = kwargs.pop("params", None)
        req_timeout = kwargs.pop("timeout", None)
        req_attempt_timeout = kwargs.pop("attempt_timeout", None)
        # Per-request response-size cap overrides the session value.
        max_response_size = kwargs.pop("max_response_size", self.max_response_size)
        if self._resolve and kwargs.get("proxy") is not None:
            # The same contract the constructor enforces: a proxy resolves
            # the target itself, so the session's pins would not apply.
            raise ValueError(
                "proxy= cannot be passed to a session with resolve= (SSRF DNS "
                "pinning): the proxy resolves the target host, so the pin "
                "would be silently ignored."
            )
        # The request's own proxy=, handed to wreq as a wreq.Proxy and to
        # every follow-up wafer makes for this request.
        request_proxy = self._request_proxy(kwargs)
        if params:
            url = self._apply_params(url, params)

        # `timeout=` is the TOTAL budget for the whole call - every retry,
        # rotation, and browser solve - whether it is passed per-request or
        # taken from the session default. It is always a hard deadline; use
        # `attempt_timeout=` to bound each individual try so retries/rotations
        # fire instead of one hung attempt eating the whole budget.
        if req_timeout is not None:
            timeout_secs = (
                req_timeout.total_seconds()
                if hasattr(req_timeout, "total_seconds")
                else float(req_timeout)
            )
        else:
            timeout_secs = self.timeout.total_seconds()
        deadline = start_time + timeout_secs

        # Per-attempt timeout: bounds each individual wreq attempt so
        # retries/rotations can fire within the total budget. The
        # per-request value overrides the session default.
        if req_attempt_timeout is None:
            req_attempt_timeout = self.attempt_timeout
        if req_attempt_timeout is not None:
            attempt_secs = (
                req_attempt_timeout.total_seconds()
                if hasattr(req_attempt_timeout, "total_seconds")
                else float(req_attempt_timeout)
            )
        else:
            attempt_secs = None  # no per-attempt cap (legacy behavior)

        # Opera Mini: bypass wreq entirely, use stdlib urllib (OpenSSL).
        # No challenge detection, no fingerprint rotation, no retries.
        # Opera Mini is a no-JS proxy browser — only GET navigations.
        if self._profile is Profile.OPERA_MINI:
            if method.upper() != "GET":
                raise ValueError(
                    f"Opera Mini profile only supports GET, got {method!r}"
                )
            # urllib applies few of wreq's options: with a per-request proxy=
            # the request would leave from the real address while the caller
            # believes it proxied, and so on (_OPERA_MINI_OPTIONS).
            _check_opera_mini_options(kwargs)
            extra_headers = {
                **_credential_kwarg_headers(kwargs),
                **(extra_headers or {}),
            }
            url = self._url_with_query(url, kwargs.get("query"))
            domain = extract_domain(url) or url
            if self._rate_limiter:
                await self._rate_limiter.wait_async(
                    domain,
                    max_wait=(
                        deadline - time.monotonic() if deadline is not None else None
                    ),
                )
            logger.debug(
                "%s host=%s (Opera Mini)",
                method,
                extract_domain(url) or "unknown",
            )
            # Single request, no retries -- bound it by the remaining total
            # budget (the rate-limit wait above may have eaten some of it).
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise WaferTimeout(url, timeout_secs)
            loop = asyncio.get_running_loop()
            _fr = self.follow_redirects
            _mr = self.max_redirects
            # urllib follows the redirects itself: each hop is paced (the
            # wait above was the first's) and recorded once its answer is in.
            _pace = (
                {"pace": HopPacer(self._rate_limiter, deadline, first_waited=True)}
                if self._rate_limiter
                else {}
            )
            (
                status,
                resp_headers,
                body_bytes,
                final_url,
                set_cookies,
            ) = await loop.run_in_executor(
                None,
                lambda: self._om_identity.request(
                    url,
                    headers=extra_headers,
                    timeout=timeout,
                    max_size=max_response_size,
                    follow_redirects=_fr,
                    max_redirects=_mr,
                    **_pace,
                ),
            )
            return WaferResponse(
                status_code=status,
                content=body_bytes,
                text=None,
                headers=resp_headers,
                url=final_url,
                elapsed=time.monotonic() - start_time,
                was_retried=False,
                challenge_type=None,
                emulation=self._serving_emulation_repr(),
                raw=None,
                raw_set_cookie=set_cookies,
            )

        # Reddit JSON reads and GraphQL POSTs go through the Android app API
        # when they can: logged-out web JSON is gated, and the app reads it
        # with its anonymous token.
        reddit_app_url = self._reddit_app_target(method, url, extra_headers, kwargs)
        if reddit_app_url is None:
            unroutable = self._reddit_app_gql_unroutable(
                method, url, extra_headers, kwargs
            )
            if unroutable is not None:
                raise unroutable
        if reddit_app_url is not None:
            gql_payload = self._reddit_app_gql_payload(reddit_app_url, kwargs)
            app_resp = await self._try_reddit_app(
                url,
                reddit_app_url,
                deadline=deadline,
                attempt_secs=attempt_secs,
                timeout_secs=timeout_secs,
                max_response_size=max_response_size,
                start_time=start_time,
                gql_payload=gql_payload,
            )
            if app_resp is not None:
                return app_resp
            if gql_payload is not None or self._reddit_app_mint_failed_for_now():
                # The web identity cannot make a GraphQL request, and is
                # refused anonymous JSON.
                if time.monotonic() >= deadline:
                    raise WaferTimeout(url, timeout_secs)
                raise self._reddit_app_unserved(url)

        # wreq's query= as part of the address, for whatever else goes by it:
        # the browser, an inline solve, the response's url. (The app route
        # above steps aside for it.)
        url = self._url_with_query(url, kwargs.pop("query", None))

        # A stream body= can be sent once: sent again after a transport read
        # it, it is what is left of it (nothing), and the server answers as
        # for that. Once read, every path that would send the request again
        # (a retry, rotation, solve, warm-up, Critical-CH resend or 307/308
        # hop) ends it instead, as it ends when its retries are spent.
        _watch_streamed_body(kwargs)
        spent_noted = False

        def body_spent() -> bool:
            nonlocal spent_noted
            if not _streamed_body_read(kwargs):
                return False
            if not spent_noted:
                spent_noted = True
                logger.info(
                    "Not sending %s again: its streamed body= was read by "
                    "the last attempt (pass bytes to allow retries)",
                    url_for_log(current_url),
                )
            return True

        state = RetryState(self.max_retries, self.max_rotations, spent=body_spent)
        m = _to_method(method) if isinstance(method, str) else method
        domain = extract_domain(url) or url
        # Who the site lets in here: Safari, where it turned the session's own
        # identity away, or whoever answers eBay's splash.
        visitor: _Visitor | None = None
        if self._may_return_as_safari:
            # Only a session's first request: it keeps one identity after.
            self._may_return_as_safari = False
            if self._returns_as_safari(domain, extra_headers):
                logger.info("Back as Safari, which earned the cookies cached here")
                self._switch_to_safari()
                self._rebuild_client(keep_cookies=True)
                visitor = self._new_visitor(url)
        current_url = url
        # The page the request is for, which a challenge reached through
        # redirects goes back to: the caller's URL, or the page that eBay's
        # splash, asked for directly, goes back to.
        request_page = url
        searchguard_replay_from: str | None = None

        # Snapshot of the caller's request as it stood before any redirect.
        # Following a 301/302/303 downgrades a POST to GET per RFC, drops the
        # body, and strips sensitive headers - correct for a real redirect, but
        # a Radware challenge is not one, and its replay has to go back out as
        # the request the caller actually made.
        original_m = m
        original_method = method
        replayed_kwargs = (*_REPLAYED_KWARGS, *_REDIRECT_CREDENTIAL_KWARGS)
        original_body_kwargs = {k: kwargs[k] for k in replayed_kwargs if k in kwargs}
        original_extra_headers = extra_headers

        # One browser solve per (challenge type, host): a redirect onto
        # another host behind the same WAF needs that host's own clearance.
        browser_attempted: set[tuple[str, str]] = set()
        # Whether this request goes on with no (other) pass of another session,
        # and whether it left the visitor it came as (_leave_akamai_visitor).
        pass_taken = left_visitor = False
        asked_at = time.time()
        sent_at = 0.0
        # One retry on a clearance another request earned, per request.
        shared_clearance_used = False
        # How each browser attempt of this request ended, for
        # ChallengeDetected.browser_outcome (BaseSession._browser_outcome).
        browser_attempt_log: list[dict] = []
        # The page a Turnstile recovery went to, per refusal key (None: none).
        turnstile_tried: dict[tuple[str, str], str | None] = {}
        critical_ch_retried = False
        reddit_bootstrap_attempted = False
        # The bootstrap ran and earned the anonymous cookie set this request.
        reddit_bootstrap_solved = False
        tmd_inline_attempted = False
        amazon_warmed = False
        # Clearance the last Radware replay rode on, so an identical reissue is
        # not counted as a fresh solve.
        radware_clearance_seen: str | None = None
        observed_reddit_bootstrap_generation = self._reddit_bootstrap_generation
        reddit_replay_client_generation: int | None = None
        native_attempted = False
        native_retries = 0
        redirects_followed = 0
        # The request that was redirected to Radware's captcha, as it was sent.
        radware_met: tuple | None = None
        history: list[HistoryEntry] = []
        # The first request's Referer, kept across its redirects as a browser
        # keeps it (see _redirect_referer); None until a redirect is followed.
        first_referer: str | None = None
        redirect_referer: str | None = None
        chain_fetch_site: str | None = None
        # A navigation POST's Origin across 307/308 hops (_redirect_origin).
        chain_origin: tuple[str, bool] | None = None
        # Set once a redirect is followed: a Chromium navigation sends its
        # hints after Sec-Fetch-Dest on every hop (Chrome 159, 2026-12-10).
        redirected = False
        # The URLs of the redirect chain before the current one, which
        # decide a Safari hop's https order (_request_headers).
        chain_urls: list[str] = []
        # Set once a navigation POST (PUT, ...) is redirected: Chrome keeps its
        # Cache-Control: max-age=0 on every later hop, a GET one too.
        revalidate = False
        # Set once a redirect leaves the credentials' origin: the session's
        # own Authorization/Cookie stay out of the rest of the chain too.
        credentials_dropped = False

        logger.debug("%s host=%s", method, extract_domain(url) or "unknown")

        while True:
            # Per-request deadline: abort retry loop if exceeded
            if deadline is not None and time.monotonic() > deadline:
                raise WaferTimeout(url, timeout_secs)

            # A hop whose environment proxy wafer cannot read would fail at
            # the proxy wreq is given for it the same way on every attempt:
            # refused now, not after max_retries of backoff.
            unsendable = self._unreadable_proxy_note(current_url, request_proxy)
            if unsendable is not None:
                raise ConnectionFailed(current_url, unsendable)

            # Rate limiting: wait if too soon since last request to this domain
            if self._rate_limiter:
                await self._rate_limiter.wait_async(
                    domain,
                    max_wait=(
                        deadline - time.monotonic() if deadline is not None else None
                    ),
                )

            # Sticky native-TLS: this host was proven to need OpenSSL
            # (Imperva fingerprints wreq's BoringSSL stack and challenges it
            # even with valid cookies). Route straight through urllib — and
            # the native jar, not wreq's, holds the WAF cookies.
            # A per-request proxy=, binding or multipart= is wreq's to honour
            # (_native_tls_takes).
            if domain in self._native_tls_domains and self._native_tls_takes(kwargs):
                # The transport paces each hop it sends; the wait just above
                # was this one's first.
                native_resp = await self._try_native_tls(
                    method,
                    current_url,
                    extra_headers,
                    kwargs,
                    deadline,
                    start_time,
                    state,
                    max_response_size,
                    drop_credentials=credentials_dropped,
                    first_waited=True,
                )
                if native_resp is not None:
                    native_resp.history = history
                if native_resp is not None and native_resp.challenge_type is None:
                    self._record_success(domain)
                    self._record_response_url(current_url, native_resp)
                    return native_resp
                # Transport error or a transient (rate-based) reese84 page.
                # OpenSSL is the only path that works for this pinned host, so
                # back off and retry native rather than reverting to wreq
                # (which is always challenged). The loop-top deadline check
                # bounds total wait.
                native_retries += 1
                if native_retries <= NATIVE_MAX_RETRIES:
                    delay = calculate_backoff(
                        native_retries - 1, base=2.0, max_delay=15.0
                    )
                    if deadline is not None:
                        delay = min(delay, max(0.0, deadline - time.monotonic()))
                    logger.debug(
                        "Native-TLS retry %d/%d for %s in %.1fs",
                        native_retries,
                        NATIVE_MAX_RETRIES,
                        url_for_log(current_url),
                        delay,
                    )
                    await asyncio.sleep(self._clamp_delay(delay, deadline))
                    continue
                if native_resp is None:
                    raise ConnectionFailed(current_url, "native-TLS request failed")
                # Native retries exhausted on a persistent reese84 challenge
                # (the heavy state where even OpenSSL must present a token).
                # If a browser is available, un-pin and fall back to the wreq
                # path: it escalates to the browser solve, which earns a
                # reese84 token that wreq then carries through. Without a
                # browser there's no way to mint the token, so surface it.
                if self._browser_solver is not None:
                    logger.info(
                        "Native-TLS exhausted; reverting to wreq + browser solve",
                    )
                    self._native_tls_domains.discard(domain)
                    native_attempted = True
                    # Skip the wreq fingerprint rotations (Safari is also
                    # BoringSSL and also challenged here) so the next wreq
                    # attempt goes straight to the last-resort browser solve.
                    state.rotation_retries = state.max_rotations
                    # Fall through to the wreq request below, which waits its
                    # turn after the native attempt like any other request.
                    if self._rate_limiter:
                        await self._rate_limiter.wait_async(
                            domain,
                            max_wait=(
                                deadline - time.monotonic()
                                if deadline is not None
                                else None
                            ),
                        )
                # No browser to mint the reese84 token. Mirror the usual
                # contract: under no-rotation/.bulk() return the challenge
                # response, otherwise raise.
                else:
                    return self._challenge_outcome(
                        native_resp, current_url, browser_attempt_log
                    )

            # TLS session rotation for unlinkable requests
            if self._rotate_every:
                async with self._rotate_lock:
                    self._request_count += 1
                    if self._request_count % self._rotate_every == 0:
                        self._rebuild_client()

            # Rebuild merged headers each iteration (fingerprint may rotate)
            hop_headers = extra_headers
            if redirect_referer is not None and self._profile not in (
                Profile.OPERA_MINI,
                Profile.DART,
            ):
                # Whatever set the first request's Referer (wafer, the caller,
                # embed mode), a hop sends it trimmed as browsers do.
                hop_headers = {
                    k: v
                    for k, v in (extra_headers or {}).items()
                    if k.lower() != "referer"
                }
                hop_headers["Referer"] = redirect_referer
            # The Authorization wreq writes itself, if any, is ordered and
            # spelled as a header of the request's own.
            wreq_authorization = self._wreq_written_authorization(
                current_url, hop_headers, kwargs, credentials_dropped
            )
            # Decided again on every hop: http and https differ. The options
            # never go into kwargs, which every later hop and retry reuses.
            kwargs["headers"], hop_options = self._request_headers(
                current_url,
                _with_authorization_slot(hop_headers, wreq_authorization),
                method=method,
                drop_credentials=credentials_dropped,
                chain_fetch_site=None if self._embed else chain_fetch_site,
                chain_origin=None if self._embed else chain_origin,
                redirected=redirected,
                revalidate=revalidate,
                callers=True,
                request_proxy=request_proxy,
                chain=tuple(chain_urls),
            )
            kwargs["headers"] = _without_authorization_slot(
                kwargs["headers"], wreq_authorization
            )

            # Clamp per-attempt timeout to remaining deadline so a
            # single slow response can't overshoot the user's budget.
            # attempt_timeout additionally caps each individual try
            # (clamped to the remaining total budget when both are set).
            attempt_limit = None
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise WaferTimeout(url, timeout_secs)
                attempt_limit = min(timeout_secs, remaining)
            if attempt_secs is not None:
                attempt_limit = (
                    attempt_secs
                    if attempt_limit is None
                    else min(attempt_secs, attempt_limit)
                )
            if attempt_limit is not None:
                kwargs["timeout"] = datetime.timedelta(seconds=attempt_limit)

            # Withdraw any anchor that has passed its notAfter before using
            # the client. A trust anchor's own validity is not checked by the
            # verifier, and a session that never rotates would otherwise hold
            # an expired one for as long as it lives. One timestamp compare
            # when nothing is due, and nothing at all when nothing was chased.
            self._expire_aia_anchors_if_due()

            # Make the request, its path and query as the browser writes
            # them. When a resolve pin is set, canonicalize the URL host
            # (lowercase + trailing-dot strip) so wreq's DnsOptions - which
            # matches its map against the URL host verbatim - can't miss the
            # pin on a mixed-case/trailing-dot host and fall through to real
            # DNS (the SSRF-rebinding hole).
            wreq_url = self._pinned_url(current_url)
            if (
                reddit_replay_client_generation is not None
                and self._client_generation != reddit_replay_client_generation
            ):
                # A concurrent rotation replaced the solved client before
                # replay. Do not send mismatched cookies; let this request
                # detect the gate on the new client and bootstrap it once.
                reddit_replay_client_generation = None
                reddit_bootstrap_attempted = False
                reddit_bootstrap_solved = False
                continue
            request_client = self._client
            reddit_replay_client_generation = None
            # A caller's own per-request orig_headers= or default_headers=
            # is theirs to set, on any hop.
            request_kwargs = {**hop_options, **kwargs} if hop_options else kwargs
            if searchguard_replay_from is not None:
                script_headers, script_options = self._script_navigation_headers(
                    current_url,
                    searchguard_replay_from,
                    _with_authorization_slot(extra_headers, wreq_authorization),
                )
                request_kwargs = {
                    **kwargs,
                    **script_options,
                    "headers": _without_authorization_slot(
                        script_headers, wreq_authorization
                    ),
                }
            wreq_url, request_kwargs = _one_wreq_authorization(
                wreq_url, request_kwargs, hop_headers
            )
            # One Cookie line over HTTP/1.1, one field per cookie over
            # HTTP/2, as Chrome sends the caller's cookies.
            request_kwargs, caller_jar = _caller_cookie_jar(
                wreq_url, request_kwargs, http1_only=self._profile is Profile.DART
            )
            if _streamed_body_read(kwargs):
                # Never what is left of a read stream (see body_spent).
                raise ConnectionFailed(current_url, _SPENT_BODY_REASON)
            try:
                sent_at = time.monotonic()
                resp = await request_client.request(m, wreq_url, **request_kwargs)
                if caller_jar:
                    _store_set_cookies(request_client.cookie_jar, resp, wreq_url)
            except TypeError:
                # wreq checks every option before it sends anything: a
                # wrong one is the caller's, and the same on every retry.
                raise
            except Exception as e:
                # A request wreq could not build was never sent, and every
                # attempt builds it the same way: no backoff can change it.
                if is_unbuildable_request(e):
                    raise ConnectionFailed(current_url, str(e)) from e
                # Every attempt now carries a timeout kwarg -- attempt_timeout
                # if set, else the remaining-budget clamp -- so any wreq
                # TimeoutError stems from OUR deadline, not the network. Treat
                # it as retryable (the per-attempt cap exists precisely so
                # retries/rotations fire instead of one hung attempt eating the
                # whole budget) and, when finally giving up, surface it as a
                # WaferTimeout rather than a bare ConnectionFailed. The loop-top
                # deadline check still bounds the total time.
                attempt_timed_out = isinstance(e, wreq.exceptions.TimeoutError)
                # A certificate path failure is not a network problem and no
                # amount of retrying or rotating fixes it -- the server sent an
                # incomplete chain. Complete it from the intermediate the leaf
                # names, then retry on the same budget. The probe and the AIA
                # fetch are blocking socket work, so they go to a thread rather
                # than stalling the event loop for every other request in
                # flight. Only runs after a handshake already failed
                # verification, and only once per host.
                if is_certificate_verify_failure(e):
                    if await asyncio.to_thread(
                        self._complete_chain_via_aia,
                        current_url,
                        max(0.0, deadline - time.monotonic()),
                        request_proxy,
                    ):
                        # The chase installed certificates and republished the
                        # client, so this is worth one more attempt.
                        continue
                    # The chase could not help. Fall through to the ordinary
                    # retry path rather than failing outright: a certificate
                    # error is deterministic for one server, but a host behind
                    # several addresses can have a single node serving a stale
                    # certificate after a partial deploy, and a retry
                    # re-resolves onto a healthy one. Multi-address hosts are
                    # common, so treating this as terminal would trade a
                    # few seconds of waste for lost recovery.
                # The wall-clock limit this attempt actually ran under (for
                # logging); attempt_limit is the min(cap, remaining) bound.
                timed_out_after = (
                    attempt_limit if attempt_limit is not None else timeout_secs
                )
                if not state.can_retry:
                    # Normal retries exhausted. A timed-out attempt may
                    # still consume rotation budget: a hanging connection
                    # is often fingerprint-linked (WAF tarpit), so a
                    # fresh TLS identity can escape it.
                    if attempt_timed_out and state.can_rotate:
                        # Mirror the 403/429 path: a hung attempt is a failure
                        # strike, so a persistent tarpit accrues strikes and
                        # eventually retires the session (gated the same way -
                        # check budget first, retire on the threshold).
                        should_retire = self._record_failure(domain)
                        state.use_rotation()
                        if should_retire:
                            await self._retire_session(domain)
                            delay = self._rotation_delay()
                            if deadline is not None:
                                delay = min(
                                    delay,
                                    max(0.0, deadline - time.monotonic()),
                                )
                            logger.debug(
                                "Attempt timed out after %.1fs, retired "
                                "session, retrying in %.1fs",
                                timed_out_after,
                                delay,
                            )
                            await asyncio.sleep(self._clamp_delay(delay, deadline))
                            continue
                        pinned = self._identity_locked()
                        # Mirror the 403 path: clear cookies (unless pinned)
                        # and advance the cross-family ladder / fingerprint_pool
                        # rather than only cycling Chrome versions. Going
                        # through _advance_rotation keeps self.headers coherent
                        # with the TLS identity for non-Chrome sessions.
                        if self._cookie_cache and not self._rotation_keeps_cookies(
                            state.rotation_retries
                        ):
                            await asyncio.to_thread(self._clear_cached_cookies, domain)
                        if not pinned:
                            self._advance_rotation(state.rotation_retries)
                        self._rebuild_client()
                        delay = self._rotation_delay()
                        if deadline is not None:
                            delay = min(
                                delay,
                                max(0.0, deadline - time.monotonic()),
                            )
                        logger.debug(
                            "Attempt timed out after %.1fs, rotated "
                            "(rotation %d/%d), retrying in %.1fs",
                            timed_out_after,
                            state.rotation_retries,
                            state.max_rotations,
                            delay,
                        )
                        await asyncio.sleep(self._clamp_delay(delay, deadline))
                        continue
                    if attempt_timed_out:
                        # Report the attempt cap only when IT -- not the total
                        # deadline -- was the binding limit and no explicit
                        # per-request total was given; otherwise the total
                        # budget is the headline. attempt_limit == attempt_secs
                        # means the cap (not the deadline) bounded this try.
                        attempt_cap_bound = (
                            attempt_secs is not None
                            and attempt_limit is not None
                            and attempt_limit == attempt_secs
                        )
                        raise WaferTimeout(
                            current_url,
                            attempt_secs
                            if (req_timeout is None and attempt_cap_bound)
                            else timeout_secs,
                        ) from e
                    raise ConnectionFailed(
                        current_url,
                        await self._connection_failure_reason(
                            current_url,
                            e,
                            deadline,
                            note=self._cert_failure_note(current_url)
                            if is_certificate_verify_failure(e)
                            else None,
                            request_proxy=request_proxy,
                        ),
                    ) from e
                state.use_retry()
                delay = calculate_backoff(state.normal_retries - 1)
                if deadline is not None:
                    delay = min(delay, max(0.0, deadline - time.monotonic()))
                logger.debug(
                    "Connection error, retry %d/%d in %.1fs: %s",
                    state.normal_retries,
                    state.max_retries,
                    delay,
                    e,
                )
                await asyncio.sleep(self._clamp_delay(delay, deadline))
                continue

            status = resp.status.as_int()
            searchguard_replay_from = None
            raw_cookies = self._record_response_cookie_scopes(current_url, resp)
            if visitor is not None and visitor.is_at(request_client, current_url):
                visitor.hold(current_url, raw_cookies)

            # Record request timestamp for rate limiting
            if self._rate_limiter:
                self._rate_limiter.record(domain)

            # Client Hints: remember what this origin asks for, and resend
            # once when Critical-CH names a hint the request lacked, as
            # Chrome does before it uses the response.
            self._record_accept_ch(current_url, resp.headers)
            if (
                not critical_ch_retried
                and self._critical_ch_missing(
                    current_url, resp.headers, kwargs["headers"]
                )
                and not body_spent()
            ):
                critical_ch_retried = True
                logger.debug("Critical-CH from %s; resending with its hints", domain)
                continue

            # 3xx → follow redirect
            if self.follow_redirects and 300 <= status < 400 and status != 304:
                location = _extract_location(resp.headers)
                if (
                    method.upper() == "HEAD"
                    and self._profile is not Profile.DART
                    and ebay_splashui_redirect(location, current_url) is not None
                ):
                    # eBay's splash answers a HEAD with a bare 200, nothing to
                    # know it by: judged by this redirect instead, below.
                    location = None
                if (
                    location
                    and not _redirect_changes_method(method, status)
                    and body_spent()
                ):
                    # The hop would send the body again: the redirect is
                    # returned as it is, as with follow_redirects=False.
                    location = None
                if location:
                    if redirects_followed >= self.max_redirects:
                        raise TooManyRedirects(current_url, self.max_redirects)
                    try:
                        new_url = self._resolve_redirect_url(current_url, location)
                    except ValueError:
                        # Fetch makes this a network error; retrying the same
                        # hop would get the same Location.
                        raise ConnectionFailed(
                            current_url,
                            f"HTTP {status} redirect Location is not a URL: "
                            f"{location[:200]!r}",
                        ) from None
                    if radware_met is None and is_radware_challenge_redirect(new_url):
                        radware_met = (
                            current_url, m, method, extra_headers,
                            {k: kwargs[k] for k in replayed_kwargs if k in kwargs},
                            credentials_dropped, list(history), redirects_followed,
                            first_referer, redirect_referer, chain_fetch_site,
                            chain_origin, redirected, list(chain_urls), revalidate,
                        )
                    redirects_followed += 1
                    # Record the hop: the 3xx status and the URL that
                    # returned it (requests-style history chain).
                    history.append(HistoryEntry(status, current_url))
                    logger.debug(
                        "%d redirect %d/%d: %s → %s",
                        status,
                        redirects_followed,
                        self.max_redirects,
                        url_for_log(current_url),
                        url_for_log(new_url),
                    )
                    # A browser keeps the first request's Referer across
                    # redirects; the redirecting URL never becomes one.
                    if first_referer is None:
                        first_referer = self._sent_referer(kwargs["headers"])
                    if first_referer:
                        chain_fetch_site = self._chain_fetch_site(
                            first_referer, (current_url, new_url), chain_fetch_site
                        )
                    chain_origin = self._redirect_origin(
                        chain_origin, kwargs["headers"], method, status,
                        current_url, new_url,
                    )
                    # Each hop trims what the previous one sent, as Chromium
                    # does: once cut to an origin, it stays cut.
                    redirect_referer = self._redirect_referer(
                        first_referer if redirect_referer is None else redirect_referer,
                        new_url,
                    )
                    cross_origin = self._is_cross_origin(current_url, new_url)
                    drop_credentials = self._redirect_drops_credentials(
                        current_url, new_url
                    )
                    chain_urls.append(current_url)
                    redirected = True
                    if method.upper() not in ("GET", "HEAD"):
                        revalidate = True
                    current_url = new_url
                    domain = extract_domain(current_url) or current_url
                    # A redirect to a new host gets its own native-TLS probe
                    # budget (Imperva often bounces between portal and API
                    # subdomains; the target may need the bypass too).
                    if cross_origin:
                        native_attempted = False
                        native_retries = 0
                    # A POST a 301 or 302 moved, and any method but GET and
                    # HEAD a 303 moved, goes on as a GET with no body,
                    # multipart= included; any other hop keeps its method and
                    # body (Fetch, as browsers and native TLS follow).
                    method_changed = _redirect_changes_method(method, status)
                    if method_changed:
                        m = Method.GET
                        method = "GET"
                        for name in ("body", "form", "json", "multipart"):
                            kwargs.pop(name, None)
                    # Credentials stay with their host and off cleartext;
                    # body headers go on a method change (Fetch spec).
                    if drop_credentials:
                        self._drop_redirect_credentials(kwargs)
                        credentials_dropped = True
                    if drop_credentials or method_changed:
                        extra_headers = self._strip_sensitive_headers(
                            extra_headers, drop_credentials, method_changed
                        )
                    continue

            # Decode headers eagerly for all remaining paths
            headers = _decode_headers(resp.headers)
            was_retried = (
                state.normal_retries > 0
                or state.rotation_retries > 0
                or state.inline_solves > 0
                or bool(browser_attempted)
                or amazon_warmed
            )
            content_type = headers.get("content-type", "")
            reddit_response = reddit_solve_origin(current_url) is not None
            reddit_gate_probe = (
                max_response_size is not None
                and status in (200, 403)
                and reddit_response
                and _is_challengeable_content_type(content_type)
            )
            body_read_cap = max_response_size
            if reddit_gate_probe:
                # The 403 gate and the reCAPTCHA page (~170 KB) are both
                # internal challenge overhead, like the verification page.
                body_read_cap = max(max_response_size, REDDIT_GATE_MAX_BYTES)

            # Response-size cap: short-circuit on a declared Content-Length
            # over the cap before reading the body at all.
            if body_read_cap is not None:
                declared = _content_length_over_cap(resp, body_read_cap)
                if declared is not None:
                    raise ResponseTooLarge(current_url, declared, max_response_size)

            # Read body: wreq's bytes() returns the DECOMPRESSED body
            # (gzip/br/zstd already handled), so raw_content is the true
            # byte stream. Text content is decoded charset-aware (header
            # charset -> <meta charset> sniff -> UTF-8) -- the same
            # resolution WaferResponse.text uses -- instead of wreq's
            # text(), which never meta-sniffs.
            is_binary = _is_binary_content_type(headers.get("content-type", ""))
            try:
                if body_read_cap is not None:
                    # Streamed early-abort: stop the moment the running total
                    # passes the cap, never buffering the whole oversize body.
                    raw_content = await _aread_body_capped(resp, body_read_cap)
                else:
                    raw_content = as_bytes(await resp.bytes())
                if is_binary:
                    body = None
                else:
                    body = raw_content.decode(
                        resolve_charset(headers, raw_content),
                        errors="replace",
                    )
            except _CapExceeded as ce:
                raise ResponseTooLarge(
                    current_url, ce.size, max_response_size
                ) from None
            except Exception as e:
                # Decompression errors (e.g. malformed gzip from eBay)
                if not state.can_retry:
                    raise ConnectionFailed(current_url, f"body decode: {e}") from e
                state.use_retry()
                delay = calculate_backoff(state.normal_retries - 1)
                logger.debug(
                    "Body decode error, retry %d/%d in %.1fs: %s",
                    state.normal_retries,
                    state.max_retries,
                    delay,
                    e,
                )
                await asyncio.sleep(self._clamp_delay(delay, deadline))
                continue

            # Amazon's error page can mean "no session yet": earn one from the
            # homepage, once, and send the request again. Failing that it is
            # the server error it looks like.
            if (
                status == 503
                and not amazon_warmed
                and m == Method.GET
                and not self._embed
                and self._profile not in (Profile.OPERA_MINI, Profile.DART)
            ):
                homepage = amazon_session_url(status, current_url, body)
                if homepage is not None and not body_spent():
                    amazon_warmed = True
                    logger.info("Amazon error page; visiting the homepage")
                    if await self._warm_amazon_session(
                        homepage, deadline, credentials_dropped, request_proxy
                    ):
                        # The retry is a navigation on from the homepage, not a
                        # hop of the earlier redirect chain.
                        first_referer = None
                        redirect_referer = None
                        chain_fetch_site = None
                        chain_origin = None
                        redirected = False
                        chain_urls = []
                        revalidate = False
                        continue

            # General challenge detection is limited to HTML. API refusal
            # shapes are checked separately below. Skip the general path for:
            # - Binary content (images, PDFs, etc.)
            # - Non-HTML text (JSON, XML) — API endpoints may have
            #   challenge markers in cookies/headers but browser-solving
            #   the API URL itself can't work (renders raw JSON).
            # - Opera Mini / Dart -- non-browser profiles.
            challenge = (
                detect_challenge(status, headers, body, url=current_url)
                if body is not None
                and self._profile not in (Profile.OPERA_MINI, Profile.DART)
                and _is_challengeable_content_type(content_type)
                else None
            )

            # 5xx → backoff + normal retry. A challenge served at 5xx is a
            # challenge, handled below as at 403.
            if 500 <= status < 600 and challenge is None:
                if not state.can_retry:
                    # The site's error page, which a browser shows and links
                    # from (Chrome 159 names it as the next Referer).
                    self._record_page(
                        current_url, status, content_type, empty=not raw_content
                    )
                    return self._make_response(
                        status_code=status,
                        content=raw_content,
                        text=body,
                        headers=headers,
                        url=current_url,
                        start_time=start_time,
                        was_retried=was_retried,
                        state=state,
                        history=history,
                        raw=resp,
                    )
                state.use_retry()
                delay = calculate_backoff(state.normal_retries - 1)
                logger.debug(
                    "%d server error, retry %d/%d in %.1fs",
                    status,
                    state.normal_retries,
                    state.max_retries,
                    delay,
                )
                await asyncio.sleep(self._clamp_delay(delay, deadline))
                continue

            if (
                challenge is None
                and 300 <= status < 400
                and self._profile not in (Profile.OPERA_MINI, Profile.DART)
            ):
                # A redirect into a challenge is judged by its Location alone,
                # whatever its own content type (walmart.ca's PerimeterX hop
                # may be text/plain): only a follow_redirects=False caller, or
                # a HEAD to eBay's splash, reaches here with one.
                location = headers.get("location", "")
                if is_px_block_redirect(location):
                    challenge = ChallengeType.PERIMETERX
                elif is_radware_challenge_redirect(location):
                    challenge = ChallengeType.RADWARE
                else:
                    # eBay's 307 to its splash or captcha (www.ebay.com,
                    # 2026-12-11): the page there answers every client alike,
                    # so the URL that answered the hop is the one to clear.
                    challenge = ebay_splashui_redirect(location, current_url)
                    if challenge is not None:
                        logger.info(
                            "Challenge detected (redirect): ebay %s",
                            "captcha"
                            if challenge is ChallengeType.EBAY_CAPTCHA
                            else "splash",
                        )
            if (
                challenge is None
                and self._profile not in (Profile.OPERA_MINI, Profile.DART)
                and is_kasada_api_refusal(status, headers, content_type)
            ):
                # A signed Kasada API refuses an unsigned call with a bare
                # 403/429 in its own content type (costco.com: empty
                # text/plain). The x-kpsdk headers are Kasada's, never an
                # origin API's, so the content-type exemption does not apply.
                logger.info(
                    "Challenge detected (header): kasada API refusal (%s)",
                    content_type or "no content type",
                )
                challenge = ChallengeType.KASADA
            # Akamai's edge refusing an API call answers 206 JSON (the
            # homedepot.com gateway), which content-type exemption would
            # hand back as a success with nothing in it. Like Kasada's API
            # refusal it is cleared in the browser, on the page the call
            # comes from, not by rotating into the refusal again.
            akamai_api_refusal = (
                challenge is None
                and self._profile not in (Profile.OPERA_MINI, Profile.DART)
                and is_akamai_api_refusal(status, headers, body)
            )
            if akamai_api_refusal:
                logger.info(
                    "Challenge detected (body): akamai API refusal (HTTP %d)",
                    status,
                )
                challenge = ChallengeType.AKAMAI
            # Discourse's hosting refuses a request without its challenge
            # clearance with a plain-text 403 (meta.discourse.org), which the
            # content-type exemption would hand back as an ordinary 403. Its
            # clearance is a cookie a page's interstitial earns, so it is
            # cleared in the browser and the request resent, never rotated.
            discourse_refusal = (
                challenge is None
                and self._profile not in (Profile.OPERA_MINI, Profile.DART)
                and is_discourse_clearance_refusal(status, headers, body)
            )
            if discourse_refusal:
                logger.info(
                    "Challenge detected (body): discourse clearance refusal "
                    "(HTTP %d)",
                    status,
                )
                challenge = ChallengeType.DISCOURSE
            api_refusal = akamai_api_refusal or discourse_refusal
            if challenge == ChallengeType.REDDIT and not reddit_response:
                challenge = None
            # A cold Reddit page can get the reCAPTCHA gate (a fresh real
            # browser does too) while the root still serves the JS
            # verification, whose cookies clear the page. Bootstrap first;
            # only a captcha that survives it is solved as one.
            reddit_captcha = (
                challenge == ChallengeType.RECAPTCHA
                and reddit_response
                and is_reddit_captcha_gate(body)
            )
            if reddit_captcha and not reddit_bootstrap_attempted:
                challenge = ChallengeType.REDDIT
            unsettled = list(pending_browser_cookies)
            for cache_domain, cache_entries in self._validated_browser_cookies(
                unsettled, status, challenge, domain
            ):
                try:
                    await asyncio.to_thread(
                        self._cookie_cache.save,
                        cache_domain,
                        cache_entries,
                    )
                except Exception:
                    logger.debug("Failed to persist browser cookies")
            # Only now: other sessions look here first (CookieCache.later_pass).
            pending_browser_cookies[:] = unsettled
            if (
                max_response_size is not None
                and len(raw_content) > max_response_size
                and not (
                    (challenge == ChallengeType.REDDIT or reddit_captcha)
                    and reddit_response
                )
            ):
                raise ResponseTooLarge(
                    current_url,
                    len(raw_content),
                    max_response_size,
                )

            # Terminal WAF block: report it before touching the retry,
            # rotation, or session-health budget. Every one of those would
            # buy another identical denial, and retiring the session would
            # throw away state that was never the reason for the block.
            # Reddit's 403 gate after a solved bootstrap, or on a request
            # whose gate is final, is Reddit refusing this read to logged-out
            # clients: a block, the same answer for any identity or browser.
            reddit_blocked = (
                challenge == ChallengeType.REDDIT
                and status == 403
                and (
                    reddit_bootstrap_solved
                    or self._reddit_web_gate_is_final(
                        current_url, extra_headers, kwargs
                    )
                )
            )
            # A refusal the site's own page can clear (see
            # _turnstile_recovery_page): Cloudflare's block page, or the
            # origin's own 403 behind Cloudflare. The page is checked over
            # HTTP first; only one that runs Turnstile gets the browser, once,
            # and then the retry with what it earned. What that retry gets
            # stands: a block is raised below, an origin 403 takes the usual
            # 403 path.
            turnstile_refusal = challenge is ChallengeType.CLOUDFLARE_BLOCK or (
                challenge is None
                and body is not None
                and self._profile not in (Profile.OPERA_MINI, Profile.DART)
                and _is_challengeable_content_type(content_type)
                and is_cloudflare_origin_refusal(status, headers)
            )
            if turnstile_refusal:
                refusal_key = _browser_attempt_key(
                    ChallengeType.CLOUDFLARE_BLOCK, current_url
                )
                if refusal_key in turnstile_tried:
                    if turnstile_tried[refusal_key] is not None:
                        # The page's solve did not change the answer.
                        self._note_turnstile_miss(
                            turnstile_tried[refusal_key], solved=True
                        )
                else:
                    turnstile_tried[refusal_key] = None
                    turnstile_page = self._turnstile_recovery_page(
                        current_url, extra_headers
                    )
                    # The solve is for the retry, which could not be sent.
                    if turnstile_page is not None and not body_spent():
                        if not await self._page_runs_turnstile(
                            turnstile_page, current_url, deadline, request_proxy
                        ):
                            self._note_turnstile_miss(turnstile_page)
                        else:
                            turnstile_tried[refusal_key] = turnstile_page
                            browser_attempted.add(refusal_key)
                            logger.info(
                                "%s (HTTP %d); solving the Turnstile on the "
                                "page the request comes from",
                                "Cloudflare block"
                                if challenge is not None
                                else "Origin refusal behind Cloudflare",
                                status,
                            )
                            turnstile_attempt = self._new_browser_attempt(
                                browser_attempt_log
                            )
                            turnstile_result = await self._try_browser_solve(
                                ChallengeType.CLOUDFLARE_BLOCK,
                                current_url,
                                deadline,
                                embedder=turnstile_page,
                                max_size=max_response_size,
                                defer_cache=pending_browser_cookies,
                                attempt=turnstile_attempt,
                                request_proxy=request_proxy,
                            )
                            if turnstile_result is not False:
                                continue
                            # A failed or timed-out solve stays with this
                            # session; a later refusal of this request must
                            # not read it as a solve that passed. A solve
                            # that never ran (this request's proxy is not
                            # the browser's, no time left) says nothing
                            # about the page, for later requests either.
                            if not turnstile_attempt.get("skipped"):
                                self._note_turnstile_miss(turnstile_page)
                            turnstile_tried[refusal_key] = None

            if challenge is not None and (
                challenge in TERMINAL_CHALLENGES or reddit_blocked
            ):
                if reddit_blocked:
                    if reddit_bootstrap_solved:
                        self._reddit_note_web_json_refused(
                            current_url, extra_headers, kwargs
                        )
                    self._enforce_final_cap(
                        raw_content, current_url, max_response_size
                    )
                blocked = self._make_response(
                    status_code=status,
                    content=raw_content,
                    text=body,
                    headers=headers,
                    url=current_url,
                    start_time=start_time,
                    was_retried=was_retried,
                    challenge_type=challenge.value,
                    state=state,
                    history=history,
                    raw=resp,
                )
                return self._challenge_outcome(
                    blocked, current_url, browser_attempt_log, blocked=True
                )

            # 429 without detected challenge → rate limit retry
            if status == 429 and challenge is None:
                retry_after = parse_retry_after(headers.get("retry-after", ""))
                # A wait the deadline cannot cover ends now, as the rate limit
                # it is. Sleeping out the budget ended in WaferTimeout, which
                # told the caller nothing about when to come back.
                cannot_wait = (
                    retry_after is not None
                    and deadline is not None
                    and retry_after >= deadline - time.monotonic()
                )
                if not state.can_rotate or cannot_wait:
                    if self.max_rotations == 0:
                        self._record_page(
                            current_url, status, content_type, empty=not raw_content
                        )
                        return self._make_response(
                            status_code=status,
                            content=raw_content,
                            text=body,
                            headers=headers,
                            url=current_url,
                            start_time=start_time,
                            was_retried=was_retried,
                            state=state,
                            history=history,
                            raw=resp,
                        )
                    raise RateLimited(
                        current_url,
                        retry_after,
                        response=self._make_response(
                            status_code=status,
                            content=raw_content,
                            text=body,
                            headers=headers,
                            url=current_url,
                            start_time=start_time,
                            was_retried=was_retried,
                            state=state,
                            history=history,
                            raw=resp,
                        ),
                    )

                # Session health: track failure (only retire if
                # we still have budget — avoids destroying state
                # right before raising)
                retired = self._record_failure(domain)
                if retired:
                    await self._retire_session(domain)

                state.use_rotation()
                # Advance the identity BEFORE computing the rotation delay so
                # that _rotation_delay() (pool mode) reads the INCOMING
                # identity's strike count, not the outgoing just-failed one --
                # matching the 403 / empty-200 paths. Sleep stays after the
                # advance.
                if not retired:
                    # Clear domain cookies on rotation unless the
                    # fingerprint is pinned (browser-solve matched the
                    # emulation to the browser's TLS identity, so the
                    # cookies belong to THIS fingerprint).
                    pinned = self._identity_locked()
                    if self._cookie_cache and not self._rotation_keeps_cookies(
                        state.rotation_retries
                    ):
                        await asyncio.to_thread(self._clear_cached_cookies, domain)
                    if not pinned:
                        # Cross-family ladder (or fingerprint_pool when set).
                        # rotation 1 = fresh TLS session on the same family;
                        # 2+ escalate Firefox -> Safari -> Edge -> version
                        # cycling, swapping the header envelope on each family
                        # switch. Pinned = keep the TLS identity the cookies
                        # are bound to (browser-solve matched the emulation).
                        self._advance_rotation(state.rotation_retries)
                    self._rebuild_client()
                rotation_floor = self._rotation_delay()
                delay = (
                    max(retry_after, rotation_floor)
                    if retry_after is not None
                    else rotation_floor
                )
                logger.debug(
                    "429 rate limited, waiting %.1fs (rotation %d/%d)",
                    delay,
                    state.rotation_retries,
                    state.max_rotations,
                )
                await asyncio.sleep(self._clamp_delay(delay, deadline))
                continue

            # Challenge or bare 403 → try inline solver, then rotate
            if challenge is not None or (status == 403 and body is not None):
                # Radware serves its interstitial from its OWN host, so by now
                # the loop is parked on validate.perfdrive.com with the request
                # rewritten for a redirect that was never a real one. Rewind
                # before anything else looks at this state: the resource the
                # caller wants is the original URL, the failure belongs to the
                # origin's health record rather than the WAF's, and every path
                # out of here - inline replay, rotation, or the raised error -
                # has to name the caller's request, not the captcha page.
                # PerimeterX's captcha can be a redirect target too:
                # www.samsclub.com answers a product page with a 307 to
                # /are-you-human, whose 200 body is the captcha. The verdict
                # was reached for the original request, and the page that
                # asked is what a browser must load -- a stock Chrome loading
                # the product URL is served it directly, while the redirect
                # target shows the captcha to everyone. Rewind the same way,
                # but only a read: a POST the server answered with a redirect
                # may have been processed, and rewinding would send it again.
                # eBay's captcha page is reached by a redirect too (a 307 to
                # /splashui/captcha, www.ebay.com, 2026-12-10) and is rewound
                # the same way: the browser loads the caller's URL and follows
                # eBay's redirects itself, and the error names the caller's
                # request, not the captcha URL (whose iid differed between
                # the two visits recorded). So is eBay's splash (a 307 to
                # /splashui/challenge): that URL answers its page to every
                # client, cleared or not, and the page's script then goes
                # back to the caller's URL. Retried there with the cookies
                # the browser earned, it was the splash again and again,
                # while the browser had gone on (www.ebay.com, 2026-12-11).
                # A caller that asked for the splash URL itself (fetchaller,
                # one session per hop) goes on to the page its ru= names,
                # on the same origin, as if eBay had redirected it there.
                ebay_splash = (
                    challenge is ChallengeType.GENERIC_JS
                    and isinstance(body, str)
                    and is_ebay_splash_challenge(body)
                )
                # Where the page is, what met it, and whether the chain had
                # dropped the caller's credentials by then, before the request
                # goes back to the caller's URL: the answer goes to the page's
                # origin, not to that one.
                splash_url = None
                if challenge is ChallengeType.GENERIC_JS and str(
                    original_method
                ).upper() in ("GET", "HEAD"):
                    splash_url = self._ebay_splash_at(
                        current_url, status, headers, ebay_splash
                    )
                splash_met_at = current_url
                splash_drops_credentials = credentials_dropped
                splash_return = (
                    self._ebay_splash_return(current_url)
                    if ebay_splash and not history
                    else None
                )
                if (
                    str(original_method).upper() in ("GET", "HEAD")
                    and splash_return is not None
                ):
                    logger.info(
                        "Asked for eBay's splash; going on to the page it "
                        "returns to (%s)",
                        url_for_log(splash_return),
                    )
                    request_page = current_url = splash_return
                    domain = extract_domain(current_url) or current_url
                elif (
                    str(original_method).upper() in ("GET", "HEAD")
                    and current_url != request_page
                    and history
                    and (
                        challenge is ChallengeType.EBAY_CAPTCHA
                        or ebay_splash
                        or (
                            challenge is ChallengeType.PERIMETERX
                            and isinstance(body, str)
                            and is_px_captcha_page(body)
                        )
                    )
                ):
                    current_url = request_page
                    domain = extract_domain(current_url) or current_url
                    redirects_followed = 0
                    history = []
                    first_referer = None
                    redirect_referer = None
                    credentials_dropped = False
                    chain_fetch_site = None
                    chain_origin = None
                    redirected = False
                    chain_urls = []
                    revalidate = False
                    m = original_m
                    method = original_method
                    kwargs.update(original_body_kwargs)
                    extra_headers = original_extra_headers

                if challenge is ChallengeType.RADWARE and current_url != url:
                    # Clearing it, the session asks again. For the caller's own
                    # URL, a read; for anything else only what Radware stood in
                    # front of: the site may have taken the request and sent
                    # the browser on (a 303 after an order), and sent again it
                    # would be a second one.
                    again = radware_met
                    if str(original_method).upper() in ("GET", "HEAD"):
                        again = (
                            url, original_m, original_method, original_extra_headers,
                            original_body_kwargs, False, [], 0,
                            None, None, None, None, False, [], False,
                        )
                    if again is not None:
                        (
                            current_url, m, method, extra_headers, sent,
                            credentials_dropped, history, redirects_followed,
                            first_referer, redirect_referer, chain_fetch_site,
                            chain_origin, redirected, chain_urls, revalidate,
                        ) = again
                        kwargs.update(sent)
                        domain = extract_domain(current_url) or current_url
                    radware_met = None

                # Session health: track failure (defer retirement
                # until after budget check to avoid destroying
                # state before raising)
                should_retire = self._record_failure(domain)

                # Reddit's gate response establishes half of the anonymous
                # cookie set (csv/edgebucket); persist that leg alongside the
                # verification cookies so cache_dir survives a process restart.
                if challenge == ChallengeType.REDDIT and not reddit_bootstrap_attempted:
                    await self._cache_response_cookies(
                        current_url,
                        resp,
                        cache_domain=REDDIT_CACHE_DOMAIN,
                    )

                # Try inline solver first (no fingerprint rotation,
                # does NOT consume rotation budget — separate cap). Reddit
                # gets exactly one bootstrap + replay; repeating the same
                # navigation cannot improve a failed bootstrap.
                inline_allowed = (
                    challenge != ChallengeType.REDDIT or not reddit_bootstrap_attempted
                ) and (challenge != ChallengeType.TMD or not tmd_inline_attempted)
                if challenge == ChallengeType.REDDIT:
                    reddit_bootstrap_attempted = True
                elif challenge == ChallengeType.TMD:
                    tmd_inline_attempted = True
                inline_solved = False
                solved_client_generation = None
                if (
                    challenge == ChallengeType.REDDIT
                    and inline_allowed
                    and state.can_inline_solve
                ):
                    solved_client_generation = await self._try_reddit_bootstrap(
                        current_url,
                        deadline,
                        timeout_secs,
                        observed_reddit_bootstrap_generation,
                        request_proxy,
                        signed_in=self._reddit_speaks_for_account(
                            extra_headers, kwargs
                        ),
                    )
                    inline_solved = solved_client_generation is not None
                elif (
                    challenge is not None
                    and inline_allowed
                    and state.can_inline_solve
                ):
                    inline_kwargs = {
                        # Where the clearance is: what the replay asks for.
                        "origin_url": (
                            current_url if challenge is ChallengeType.RADWARE else url
                        ),
                        "seen_clearance": radware_clearance_seen,
                    }
                    if credentials_dropped:
                        inline_kwargs["drop_credentials"] = True
                    if request_proxy is not None:
                        inline_kwargs["request_proxy"] = request_proxy
                    if splash_url is not None:
                        if visitor is None or not visitor.is_at(
                            request_client, splash_met_at
                        ):
                            visitor = self._new_visitor(splash_met_at, request_client)
                            visitor.hold(splash_met_at, raw_cookies)
                        inline_kwargs["splash_url"] = splash_url
                        inline_kwargs["visitor"] = visitor
                        inline_kwargs["referer"] = self._sent_referer(
                            kwargs["headers"]
                        )
                        if splash_drops_credentials:
                            inline_kwargs["drop_credentials"] = True
                    if challenge is ChallengeType.SEARCHGUARD:
                        inline_kwargs["request_user_agent"] = next(
                            (value for key, value in kwargs["headers"].items()
                             if key.lower() == "user-agent"),
                            None,
                        )
                    inline_solved = await self._try_inline_solve(
                        challenge,
                        body,
                        current_url,
                        deadline,
                        **inline_kwargs,
                    )
                if challenge is not None and inline_solved:
                    state.inline_solves += 1
                    if splash_url is not None and visitor.answered:
                        # Not a failure of this identity.
                        self._record_success(domain)
                    if challenge == ChallengeType.REDDIT:
                        reddit_bootstrap_solved = True
                    if isinstance(inline_solved, str):
                        if challenge is ChallengeType.SEARCHGUARD:
                            self._record_url(current_url)
                            searchguard_replay_from = current_url
                        current_url = inline_solved
                        # A navigation of its own, not a redirect hop.
                        redirected = False
                        chain_urls = []
                        revalidate = False
                    if challenge is ChallengeType.RADWARE:
                        # Remember what this replay rides on, so a block that
                        # comes back with the same cookies stops the loop.
                        radware_clearance_seen = (
                            self._radware_clearance_fingerprint(current_url)
                        )
                    if solved_client_generation is not None:
                        reddit_replay_client_generation = solved_client_generation
                    delay = calculate_backoff(
                        state.inline_solves - 1,
                        base=0.5,
                        max_delay=10.0,
                    )
                    logger.debug(
                        "%s solved inline (%d/%d), retrying in %.1fs",
                        challenge.value,
                        state.inline_solves,
                        state.max_inline_solves,
                        delay,
                    )
                    await asyncio.sleep(self._clamp_delay(delay, deadline))
                    continue
                if reddit_captcha:
                    # The bootstrap could not clear it: now it is a reCAPTCHA.
                    challenge = ChallengeType.RECAPTCHA

                # Imperva: try the native-TLS (OpenSSL) bypass before
                # burning rotations or a browser. Imperva free-passes
                # non-BoringSSL clients that omit Sec-Fetch-*; wreq can't
                # be one, urllib can. On success, pin this host to native.
                if (
                    challenge == ChallengeType.IMPERVA
                    and domain not in self._native_tls_domains
                    and not native_attempted
                    and self._native_tls_takes(kwargs)
                    and self._native_tls_usable(current_url)
                ):
                    native_attempted = True
                    native_resp = await self._try_native_tls(
                        method,
                        current_url,
                        extra_headers,
                        kwargs,
                        deadline,
                        start_time,
                        state,
                        max_response_size,
                        drop_credentials=credentials_dropped,
                    )
                    if native_resp is not None:
                        native_resp.history = history
                    # A non-challenge reply means the OpenSSL client got past
                    # the WAF — pin the host regardless of HTTP status (a real
                    # 404/500 from the origin still proves the bypass works).
                    if native_resp is not None and native_resp.challenge_type is None:
                        self._native_tls_domains.add(domain)
                        self._record_success(domain)
                        self._record_response_url(current_url, native_resp)
                        logger.info(
                            "Imperva bypassed via native-TLS (host pinned)",
                        )
                        return native_resp
                    logger.debug(
                        "Native-TLS did not bypass Imperva at %s",
                        url_for_log(current_url),
                    )
                    # Fingerprint rotation can't help an Imperva TLS-stack
                    # challenge (Safari is BoringSSL too, and re-challenged),
                    # so when a browser is available skip the rotations and go
                    # straight to the last-resort browser solve below.
                    if self._browser_solver is not None:
                        state.rotation_retries = state.max_rotations

                # Another session's browser has been let through meanwhile. Not
                # for a request that is to go out once.
                saved = (
                    []
                    if pass_taken
                    or body_spent()
                    or (self.max_rotations == 0 and self._browser_solver is None)
                    or not self._shares_akamai_pass(challenge, current_url)
                    else await asyncio.to_thread(
                        self._later_pass, challenge, current_url
                    )
                )
                if saved:
                    pass_taken = self._pass_is_no_use_twice(saved, asked_at)
                    self._take_over_pass(saved, current_url)
                    self._solved_at[
                        _browser_attempt_key(challenge, current_url)
                    ] = time.monotonic()
                    self._record_success(domain)
                    continue

                # Early browser solve for JS-only challenges (rotation
                # can't help — these require JS execution). Not for a request
                # that cannot be sent again (body_spent), which the solve is
                # for.
                proof = self._is_asked_for_proof(challenge, body, current_url)
                if (
                    challenge is not None
                    and (challenge in JS_ONLY_CHALLENGES or api_refusal or proof)
                    and _browser_attempt_key(challenge, current_url)
                    not in browser_attempted
                    and self._browser_solver is not None
                    and not body_spent()
                ):
                    browser_result = await self._browser_solve_in_turn(
                        challenge,
                        current_url,
                        deadline,
                        sent_at=None if shared_clearance_used else sent_at,
                        state=state,
                        attempt_log=browser_attempt_log,
                        embedder=self._solve_embedder(
                            challenge, current_url, extra_headers, kwargs, body,
                            method, content_type,
                            api_refusal=api_refusal,
                        ),
                        replay=self._browser_replay(
                            method,
                            kwargs,
                            extra_headers,
                            redirects_followed,
                            drop_credentials=credentials_dropped,
                        ),
                        max_size=max_response_size,
                        challenge_url=(
                            _tmd_punish_url_from_body(body, current_url)
                            if challenge is ChallengeType.TMD
                            else None
                        ),
                        defer_cache=pending_browser_cookies,
                        request_proxy=request_proxy,
                        comes_back=proof,
                        pass_taken=pass_taken,
                    )
                    if browser_result is None:
                        shared_clearance_used = pass_taken = True
                        self._record_success(domain)
                        continue
                    browser_attempted.add(
                        _browser_attempt_key(challenge, current_url)
                    )
                    if isinstance(browser_result, WaferResponse):
                        self._record_success(domain)
                        self._record_response_url(current_url, browser_result)
                        browser_result.elapsed = time.monotonic() - start_time
                        # The browser's own redirects follow this request's.
                        browser_result.history = [*history, *browser_result.history]
                        return browser_result
                    if browser_result:
                        # Browser solved and injected cookies — reset
                        # failure counter so the retry starts clean.
                        self._record_success(domain)
                        continue

                # A Cloudflare challenge served as 429 is also a rate limit
                # (metro.ca). Once the browser has had its one solve, rotating
                # only adds requests to the count, and costs the session its
                # identity and cookies.
                cloudflare_429_tried = (
                    status == 429
                    and challenge is ChallengeType.CLOUDFLARE
                    and _browser_attempt_key(challenge, current_url)
                    in browser_attempted
                )

                # Still the check page that asks for this visitor's proof, after
                # its browser's turn if it had one.
                asked = self._is_asked_for_proof(challenge, body, current_url)
                proof_owed = asked and self._proof_ends_the_request(
                    browser_attempt_log, challenge, current_url, method, kwargs,
                    deadline, start_time,
                )

                # An API refusal (Akamai's, or Discourse's clearance refusal)
                # is final after the single browser attempt (or immediately
                # without a browser). Rotating here discards the clearance
                # identity and repeats the refused API call. So is Discourse's
                # interstitial: its clearance is a cookie, which a rotation
                # drops, and a new identity meets the gate again. eBay's
                # captcha is interactive and ends after its one browser solve
                # too: nothing measured shows a new identity answered
                # differently, and each rotation is one more trip to it. The
                # render below declines a request that has had a browser
                # attempt at it (a render would solve it again).
                if (
                    (self._browser_solver is None and challenge in JS_ONLY_CHALLENGES)
                    or cloudflare_429_tried
                    or api_refusal
                    or proof_owed
                    or challenge
                    in (
                        ChallengeType.AKAMAI_DENIED,
                        ChallengeType.BRAVE,
                        ChallengeType.DISCOURSE,
                        ChallengeType.EBAY_CAPTCHA,
                    )
                ):
                    rendered = await self._render_after_cleared(
                        browser_attempt_log, challenge, current_url, method, kwargs,
                        deadline, max_response_size, start_time, history,
                        request_proxy=request_proxy,
                    )
                    if rendered is not None:
                        self._record_success(domain)
                        self._record_response_url(current_url, rendered)
                        return rendered
                    self._enforce_final_cap(raw_content, current_url, max_response_size)
                    return self._challenge_outcome(
                        self._make_response(
                            status_code=status,
                            content=raw_content,
                            text=body,
                            headers=headers,
                            url=current_url,
                            start_time=start_time,
                            was_retried=was_retried,
                            challenge_type=challenge.value,
                            state=state,
                            history=history,
                            raw=resp,
                        ),
                        current_url,
                        browser_attempt_log,
                    )

                # Fallback: rotate fingerprint
                if not state.can_rotate:
                    # Last resort: browser solve (once per challenge type)
                    if (
                        challenge is not None
                        and challenge != ChallengeType.REDDIT
                        and _browser_attempt_key(challenge, current_url)
                    not in browser_attempted
                        and self._browser_solver is not None
                        and not body_spent()
                    ):
                        browser_result = await self._browser_solve_in_turn(
                            challenge,
                            current_url,
                            deadline,
                            sent_at=None if shared_clearance_used else sent_at,
                            state=state,
                            attempt_log=browser_attempt_log,
                            embedder=self._solve_embedder(
                                challenge,
                                current_url,
                                extra_headers,
                                kwargs,
                                body,
                                method,
                                content_type,
                                api_refusal=api_refusal,
                            ),
                            replay=self._browser_replay(
                                method,
                                kwargs,
                                extra_headers,
                                redirects_followed,
                                drop_credentials=credentials_dropped,
                            ),
                            max_size=max_response_size,
                            defer_cache=pending_browser_cookies,
                            request_proxy=request_proxy,
                            pass_taken=pass_taken,
                        )
                        if browser_result is None:
                            shared_clearance_used = pass_taken = True
                            self._record_success(domain)
                            continue
                        browser_attempted.add(
                            _browser_attempt_key(challenge, current_url)
                        )
                        if isinstance(browser_result, WaferResponse):
                            self._record_success(domain)
                            self._record_response_url(current_url, browser_result)
                            browser_result.elapsed = time.monotonic() - start_time
                            # The browser's own redirects follow this request's.
                            browser_result.history = [*history, *browser_result.history]
                            return browser_result
                        if browser_result:
                            self._record_success(domain)
                            continue
                    if challenge:
                        rendered = await self._render_after_cleared(
                            browser_attempt_log, challenge, current_url, method, kwargs,
                            deadline, max_response_size, start_time, history,
                            request_proxy=request_proxy,
                        )
                        if rendered is not None:
                            self._record_success(domain)
                            self._record_response_url(current_url, rendered)
                            return rendered
                        self._enforce_final_cap(
                            raw_content, current_url, max_response_size
                        )
                        return self._challenge_outcome(
                            self._make_response(
                                status_code=status,
                                content=raw_content,
                                text=body,
                                headers=headers,
                                url=current_url,
                                start_time=start_time,
                                was_retried=was_retried,
                                challenge_type=challenge.value,
                                state=state,
                                history=history,
                                raw=resp,
                            ),
                            current_url,
                            browser_attempt_log,
                        )
                    if challenge is None:
                        # A plain refusal page, returned as the page it is.
                        self._record_page(
                            current_url, status, content_type, empty=not raw_content
                        )
                    return self._make_response(
                        status_code=status,
                        content=raw_content,
                        text=body,
                        headers=headers,
                        url=current_url,
                        start_time=start_time,
                        was_retried=was_retried,
                        state=state,
                        history=history,
                        raw=resp,
                    )
                state.use_rotation()
                if asked:
                    self._leave_akamai_visitor(current_url)
                    pass_taken = left_visitor = True
                if should_retire:
                    await self._retire_session(domain)
                else:
                    # Clear domain cookies on rotation unless the
                    # fingerprint is pinned (browser-solve matched the
                    # emulation, so cookies belong to THIS fingerprint).
                    pinned = self._identity_locked()
                    # Not the identity's doing when the caller names one.
                    turned_away = (
                        challenge is ChallengeType.AKAMAI
                        and akamai_turned_away(status, headers, body)
                        and not self._names_its_browser
                        and not _names_a_browser(extra_headers)
                    )
                    let_in = (
                        visitor is not None
                        and visitor.answered
                        and visitor.is_at(request_client, current_url)
                    )
                    if self._cookie_cache and not self._rotation_keeps_cookies(
                        state.rotation_retries, turned_away=turned_away
                    ):
                        await asyncio.to_thread(self._clear_cached_cookies, domain)
                    if not pinned:
                        # Cross-family ladder (or fingerprint_pool when set).
                        # rotation 1 = fresh TLS session on the same family;
                        # 2+ escalate Firefox -> Safari -> Edge -> version
                        # cycling, swapping the header envelope on each family
                        # switch. Pinned = keep the TLS identity the cookies
                        # are bound to (browser-solve matched the emulation).
                        self._advance_rotation(
                            state.rotation_retries,
                            turned_away=turned_away,
                            let_in=let_in,
                        )
                    self._rebuild_client()
                    if turned_away and self._earning_identity() is not None:
                        visitor = self._new_visitor(current_url)
                delay = self._rotation_delay()
                logger.debug(
                    "%s at %s, rotated (rotation %d/%d), waiting %.1fs",
                    challenge.value if challenge else "403",
                    url_for_log(current_url),
                    state.rotation_retries,
                    self.max_rotations,
                    delay,
                )
                await asyncio.sleep(self._clamp_delay(delay, deadline))
                continue

            # 200 with empty text body → normal retry (skip for binary, and
            # for HEAD, whose answer never has a body: every HEAD was retried
            # and raised EmptyResponse)
            if (
                body is not None
                and status == 200
                and not body.strip()
                and method.upper() != "HEAD"
            ):
                if not state.can_retry:
                    # max_retries=0 or max_rotations=0 (.bulk()): the
                    # documented contract is to RETURN the empty-200 response,
                    # never to rotate — matching the 429/challenge no-rotation
                    # gates. This must be checked BEFORE the 200-capable
                    # rotation branch below, which would otherwise rotate a
                    # max_retries=0 caller that still has rotation budget.
                    if self.max_retries == 0 or self.max_rotations == 0:
                        return self._make_response(
                            status_code=status,
                            content=raw_content,
                            text=body,
                            headers=headers,
                            url=current_url,
                            start_time=start_time,
                            was_retried=was_retried,
                            state=state,
                            history=history,
                            raw=resp,
                        )
                    # Empty 200 from a host that ALREADY served real content
                    # this session is bell's primary "this identity is hot"
                    # signal. Once same-identity retries are spent, escalate to
                    # a fresh identity (within max_rotations) before giving up:
                    # a different fingerprint often gets the real body back.
                    if domain in self._body_capable_domains and state.can_rotate:
                        state.use_rotation()
                        pinned = self._identity_locked()
                        if self._cookie_cache and not self._rotation_keeps_cookies(
                            state.rotation_retries
                        ):
                            await asyncio.to_thread(self._clear_cached_cookies, domain)
                        if not pinned:
                            self._advance_rotation(state.rotation_retries)
                        self._rebuild_client()
                        delay = self._rotation_delay()
                        logger.debug(
                            "Empty 200 from 200-capable host %s, rotated "
                            "(rotation %d/%d), retrying in %.1fs",
                            domain,
                            state.rotation_retries,
                            self.max_rotations,
                            delay,
                        )
                        await asyncio.sleep(self._clamp_delay(delay, deadline))
                        continue
                    raise EmptyResponse(
                        current_url,
                        status,
                        response=self._make_response(
                            status_code=status,
                            content=raw_content,
                            text=body,
                            headers=headers,
                            url=current_url,
                            start_time=start_time,
                            was_retried=was_retried,
                            state=state,
                            history=history,
                            raw=resp,
                        ),
                    )
                state.use_retry()
                delay = calculate_backoff(state.normal_retries - 1)
                logger.debug(
                    "Empty 200 body, retry %d/%d in %.1fs",
                    state.normal_retries,
                    state.max_retries,
                    delay,
                )
                await asyncio.sleep(self._clamp_delay(delay, deadline))
                continue

            # Success — reset failure counter, pin fingerprint, track URL
            self._record_success(domain)
            if left_visitor and (status < 400 or status in (404, 410)):
                await asyncio.to_thread(self._drop_left_visitor, current_url)
            if self._visitor_was_answered(visitor, request_client, current_url, status):
                await asyncio.to_thread(self._keep_visitor, visitor)
            if method.upper() == "HEAD":
                # It shows no page to be the next request's Referer.
                self._record_requested_host(current_url)
            else:
                self._record_page(
                    current_url, status, content_type, empty=not raw_content
                )
            # Mark host 200-capable (non-empty 2xx body) so a later empty 200
            # is treated as an identity-hot signal worth a rotation.
            if 200 <= status < 300 and body and body.strip():
                self._body_capable_domains.add(domain)
            if state.rotation_retries > 0 and self._fingerprint is not None:
                self._fingerprint.pin()

            return self._make_response(
                status_code=status,
                content=raw_content,
                text=body,
                headers=headers,
                url=current_url,
                start_time=start_time,
                was_retried=was_retried,
                state=state,
                history=history,
                raw=resp,
            )

    async def get(self, url: str, **kwargs) -> WaferResponse:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> WaferResponse:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs) -> WaferResponse:
        return await self.request("PUT", url, **kwargs)

    async def delete(self, url: str, **kwargs) -> WaferResponse:
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: str, **kwargs) -> WaferResponse:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs) -> WaferResponse:
        return await self.request("OPTIONS", url, **kwargs)

    async def patch(self, url: str, **kwargs) -> WaferResponse:
        return await self.request("PATCH", url, **kwargs)

    def add_cookie(self, raw_set_cookie: str, url: str) -> None:
        """Inject a Set-Cookie header value into the session's cookie jar.

        The cookie is the caller's: a browser render or solve on its site
        starts with its current value (WAF clearance cookies excepted), so the
        page loads with it as the session's own requests do.
        """
        url = _without_trailing_dot(url)
        if self._profile is Profile.OPERA_MINI:
            raise NotImplementedError(
                "add_cookie() is not supported with Opera Mini profile"
            )
        self._record_cookie_scope(raw_set_cookie, url)
        self._remember_caller_cookie(raw_set_cookie, url)
        self._client.cookie_jar.add(raw_set_cookie, url)

    async def mint_recaptcha_v3(
        self,
        sitekey: str,
        action: str,
        *,
        origin: str | None = None,
        referer: str | None = None,
        v: str | None = None,
        enterprise: bool = False,
    ) -> str:
        """Mint a browser-free reCAPTCHA v3 score token.

        Async parity of :meth:`SyncSession.mint_recaptcha_v3`. Performs
        the cross-origin anchor + reload flow against Google's reCAPTCHA
        endpoints using this session's own TLS-emulated client, so the
        token is minted under a real browser fingerprint. This is
        reCAPTCHA v3 (score tokens) -- distinct from the browser-based v2
        grid solver.

        Args:
            sitekey: the site's reCAPTCHA key (readable from the page).
            action: the action name (rides in the ``sa`` reload param).
            origin: site origin the sitekey is bound to, e.g.
                ``https://www.example.com``. If None, derived from
                ``referer``.
            referer: the page embedding the widget; defaults to ``origin``.
            v: the api.js release token. If None, scraped from Google's
                api.js (or enterprise.js) and cached on the session.
            enterprise: use the reCAPTCHA Enterprise anchor/reload paths
                and enterprise.js instead of the standard v3 paths.

        Returns:
            The reCAPTCHA response token (a non-empty string).

        Raises:
            TokenMintFailed: if an anchor/reload/api.js token cannot be
                extracted, or an endpoint returns a non-200 status. Never
                silently returns None.

        Note:
            Minting always produces a token, but the *score* Google
            assigns depends on request reputation (IP, TLS, cookies).
            wafer mints the token; it cannot guarantee the site's score
            threshold passes.
        """
        from wafer import _recaptcha_v3

        cache_key = "ent" if enterprise else "std"

        async def scrape_v() -> str:
            cached = self._recaptcha_v.get(cache_key)
            if cached is not None:
                return cached
            scraped = await _recaptcha_v3._scrape_v_async(self.request, enterprise)
            self._recaptcha_v[cache_key] = scraped
            return scraped

        # Suspend embed mode for the cross-origin Google requests: in embed
        # mode the client-level Accept / X-Requested-With would leak to or
        # duplicate against google.com. No-op for a non-embed session.
        # (_embed_suspended is sync: it only rebuilds the client, never
        # awaits, so wrapping the awaited mint in a `with` is correct.)
        with self._embed_suspended():
            return await _recaptcha_v3.mint_async(
                self.request,
                sitekey,
                action,
                origin=origin,
                referer=referer,
                v=v,
                enterprise=enterprise,
                scrape_v=scrape_v,
            )

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        # Close the browser solver only if this session created it.
        # A solver passed in via browser_solver= is shared: closing it
        # here would tear it down for every other session holding it.
        if self._browser_solver is not None and self._owns_solver:
            try:
                # Bounded: close() defaults to waiting forever, and a worker
                # wedged on a dead browser then hangs the caller on the way
                # out -- turning a render that correctly honoured its own
                # timeout into a process that never returns. The queued close
                # stays ordered behind the stuck task and reaps the browser
                # when it unwedges; the caller does not wait for it.
                # A custom solver whose close() takes no timeout still gets
                # closed rather than dying on an unexpected keyword.
                if _callable_accepts_keyword(
                    self._browser_solver.close,
                    "timeout",
                ):
                    self._browser_solver.close(
                        timeout=_OWNED_SOLVER_CLOSE_SECONDS
                    )
                else:
                    self._browser_solver.close()
            except Exception:
                logger.debug("BrowserSolver.close() failed")
