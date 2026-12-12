"""Tests for rate limiting and session health (increment 7)."""

import time
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import (
    MockResponse,
    make_async_session,
    make_sync_session,
)
from wafer._errors import ChallengeDetected, RateLimited
from wafer._ratelimit import RateLimiter

# ---------------------------------------------------------------------------
# RateLimiter unit tests
# ---------------------------------------------------------------------------


class TestRateLimiter:
    def test_first_request_no_delay(self):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        delay = rl._delay_for("example.com")
        assert delay == 0.0

    def test_immediate_second_request_delays(self):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        rl.record("example.com")
        delay = rl._delay_for("example.com")
        assert delay > 0.0
        assert delay <= 1.0

    def test_different_domains_independent(self):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        rl.record("a.com")
        delay_b = rl._delay_for("b.com")
        assert delay_b == 0.0

    def test_jitter_adds_randomness(self):
        with patch("wafer._ratelimit.random.uniform", return_value=0.3):
            rl = RateLimiter(min_interval=1.0, jitter=0.5)
            rl.record("example.com")
            delay = rl._delay_for("example.com")
            # Should be approximately min_interval + jitter - elapsed
            # Since record just happened, elapsed ≈ 0, so delay ≈ 1.3
            assert delay > 1.0

    def test_after_interval_no_delay(self):
        rl = RateLimiter(min_interval=0.01, jitter=0.0)
        rl.record("example.com")
        time.sleep(0.02)
        delay = rl._delay_for("example.com")
        assert delay == 0.0

    @patch("wafer._ratelimit.time.sleep")
    def test_wait_sync_sleeps_when_needed(self, mock_sleep):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        rl.record("example.com")
        delay = rl.wait_sync("example.com")
        assert delay > 0.0
        mock_sleep.assert_called_once()

    @patch("wafer._ratelimit.time.sleep")
    def test_wait_sync_no_sleep_first_request(self, mock_sleep):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        delay = rl.wait_sync("example.com")
        assert delay == 0.0
        mock_sleep.assert_not_called()

    @pytest.mark.asyncio
    async def test_wait_async_no_delay_first_request(self):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        with patch("asyncio.sleep", return_value=None):
            delay = await rl.wait_async("example.com")
        assert delay == 0.0

    @pytest.mark.asyncio
    async def test_wait_async_delays_when_needed(self):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        rl.record("example.com")
        with patch("asyncio.sleep", return_value=None) as mock_sleep:
            delay = await rl.wait_async("example.com")
        assert delay > 0.0
        mock_sleep.assert_called_once()


# ---------------------------------------------------------------------------
# Session health: BaseSession._record_failure / _record_success
# ---------------------------------------------------------------------------


class TestSessionHealth:
    def test_record_failure_increments(self):
        from wafer._base import BaseSession

        session = BaseSession.__new__(BaseSession)
        session.max_failures = 3
        session._domain_failures = {}
        session._fingerprint_pool = None

        assert not session._record_failure("example.com")
        assert session._domain_failures["example.com"] == 1

    def test_record_failure_threshold_triggers(self):
        from wafer._base import BaseSession

        session = BaseSession.__new__(BaseSession)
        session.max_failures = 3
        session._domain_failures = {}
        session._fingerprint_pool = None

        session._record_failure("example.com")
        session._record_failure("example.com")
        result = session._record_failure("example.com")
        assert result is True

    def test_record_failure_pool_never_retires(self):
        # With a fingerprint_pool the session is never retired on N strikes:
        # the per-identity pool backoff is the entire health model.
        from wafer._base import BaseSession

        session = BaseSession.__new__(BaseSession)
        session.max_failures = 3
        session._domain_failures = {}
        session._fingerprint_pool = [object(), object()]  # any non-empty list

        results = [session._record_failure("example.com") for _ in range(6)]
        assert results == [False] * 6
        assert session._domain_failures["example.com"] == 6

    def test_record_failure_per_domain(self):
        from wafer._base import BaseSession

        session = BaseSession.__new__(BaseSession)
        session.max_failures = 3
        session._domain_failures = {}
        session._fingerprint_pool = None

        session._record_failure("a.com")
        session._record_failure("a.com")
        session._record_failure("b.com")

        assert session._domain_failures["a.com"] == 2
        assert session._domain_failures["b.com"] == 1

    def test_record_success_resets_counter(self):
        from wafer._base import BaseSession

        session = BaseSession.__new__(BaseSession)
        session.max_failures = 3
        session._domain_failures = {}
        session._fingerprint_pool = None

        session._record_failure("example.com")
        session._record_failure("example.com")
        session._record_success("example.com")

        assert "example.com" not in session._domain_failures

    def test_record_success_noop_for_unknown_domain(self):
        from wafer._base import BaseSession

        session = BaseSession.__new__(BaseSession)
        session.max_failures = 3
        session._domain_failures = {}

        # Should not raise
        session._record_success("unknown.com")


# ---------------------------------------------------------------------------
# Session retirement in SyncSession
# ---------------------------------------------------------------------------


@patch("wafer._sync.time.sleep")
class TestSyncSessionRetirement:
    def test_403_retirement_after_threshold(self, mock_sleep):
        """3 consecutive 403s should trigger session retirement."""
        session, mock = make_sync_session(
            [
                MockResponse(403, body="Denied"),
                MockResponse(403, body="Denied"),
                MockResponse(403, body="Denied"),
                MockResponse(200, body="OK after retire"),
            ],
            max_failures=3,
        )
        retired = False

        def track_retire(domain):
            nonlocal retired
            retired = True
            # Reset fingerprint and clear failures like real retire
            if session._fingerprint is not None:
                session._fingerprint.reset()
            session._domain_failures.pop(domain, None)

        session._retire_session = track_retire
        resp = session.get("https://example.com")
        assert resp.status_code == 200
        assert retired

    def test_success_resets_failure_counter(self, mock_sleep):
        """A successful response should clear the failure counter."""
        session, mock = make_sync_session(
            [
                MockResponse(403, body="Denied"),
                MockResponse(200, body="OK"),
            ],
            max_failures=3,
        )
        session.get("https://example.com")
        assert "example.com" not in session._domain_failures

    def test_429_also_tracks_failures(self, mock_sleep):
        """429 responses also count toward session health failures."""
        session, mock = make_sync_session(
            [
                MockResponse(429, body="Rate limited"),
                MockResponse(429, body="Rate limited"),
                MockResponse(429, body="Rate limited"),
                MockResponse(200, body="OK"),
            ],
            max_failures=3,
        )
        retired = False

        def track_retire(domain):
            nonlocal retired
            retired = True
            if session._fingerprint is not None:
                session._fingerprint.reset()
            session._domain_failures.pop(domain, None)

        session._retire_session = track_retire
        session.get("https://example.com")
        assert retired

    def test_mixed_domains_independent_health(self, mock_sleep):
        """Failures on one domain don't affect another's health."""

        session, mock = make_sync_session(
            [MockResponse(200, body="OK")],
            max_failures=3,
        )
        # Manually track failures for different domains
        session._record_failure("a.com")
        session._record_failure("a.com")
        # b.com should be unaffected
        assert session._domain_failures.get("b.com", 0) == 0
        assert session._domain_failures["a.com"] == 2

    def test_retirement_clears_cookie_cache(self, mock_sleep):
        """Session retirement should clear the disk cache for the domain."""
        mock_cache = MagicMock()
        session, mock = make_sync_session(
            [
                MockResponse(403, body="Denied"),
                MockResponse(403, body="Denied"),
                MockResponse(403, body="Denied"),
                MockResponse(200, body="OK"),
            ],
            max_failures=3,
            cookie_cache=mock_cache,
        )

        # Wire up real _retire_session (needs to use cookie_cache)
        def real_retire(domain):
            if session._fingerprint is not None:
                session._fingerprint.reset()
            if session._cookie_cache:
                session._cookie_cache.clear(domain)
            session._domain_failures.pop(domain, None)

        session._retire_session = real_retire
        session.get("https://example.com")
        mock_cache.clear.assert_called_with("example.com")

    def test_retirement_resets_fingerprint(self, mock_sleep):
        """Session retirement should reset the fingerprint (unpin + new profile)."""
        session, mock = make_sync_session(
            [
                MockResponse(403, body="Denied"),
                MockResponse(403, body="Denied"),
                MockResponse(403, body="Denied"),
                MockResponse(200, body="OK"),
            ],
            max_failures=3,
        )
        # Pin the fingerprint first
        session._fingerprint.pin()
        assert session._fingerprint.pinned

        was_reset = False

        def real_retire(domain):
            nonlocal was_reset
            if session._fingerprint is not None:
                session._fingerprint.reset()
            was_reset = True
            session._domain_failures.pop(domain, None)

        session._retire_session = real_retire
        session.get("https://example.com")
        # reset() was called during retirement
        assert was_reset
        # Failure counter cleared for the domain
        assert "example.com" not in session._domain_failures

    def test_below_threshold_no_retirement(self, mock_sleep):
        """Below threshold, no retirement should happen."""
        session, mock = make_sync_session(
            [
                MockResponse(403, body="Denied"),
                MockResponse(200, body="OK"),
            ],
            max_failures=3,
        )
        retired = False

        def track_retire(domain):
            nonlocal retired
            retired = True

        session._retire_session = track_retire
        session.get("https://example.com")
        assert not retired

    def test_no_retire_before_budget_exhaustion_challenge(self, mock_sleep):
        """Session should NOT be retired when rotation budget is exhausted.

        When max_rotations is hit on a real challenge, ChallengeDetected is
        raised. Retirement should not fire on the final iteration.

        Uses Akamai (not JS_ONLY) so the rotation loop actually runs.
        DataDome is JS_ONLY and goes to browser immediately.
        """
        ak_resp = MockResponse(
            403,
            headers={"Set-Cookie": "_abck=abc123; Path=/"},
            body="<html>akamai challenge</html>",
        )
        session, mock = make_sync_session(
            [ak_resp] * 10,
            max_rotations=2,
            max_failures=5,  # high threshold so retirement doesn't
        )                        # interfere with the budget test
        retired = False

        def track_retire(domain):
            nonlocal retired
            retired = True

        session._retire_session = track_retire
        with pytest.raises(ChallengeDetected):
            session.get("https://example.com")
        # Budget exhausted before health threshold → no retirement
        assert not retired
        assert mock.request_count == 3  # 2 rotations + 1 final attempt

    def test_no_retire_before_budget_exhaustion_429(self, mock_sleep):
        """429 with exhausted budget should not retire session."""
        session, mock = make_sync_session(
            [MockResponse(429, body="Rate limited")] * 10,
            max_rotations=2,
            max_failures=5,  # high so retirement doesn't trigger
        )
        retired = False

        def track_retire(domain):
            nonlocal retired
            retired = True

        session._retire_session = track_retire
        with pytest.raises(RateLimited):
            session.get("https://example.com")
        # Session was never retired (budget exhausted before threshold)
        assert not retired


# ---------------------------------------------------------------------------
# Rate limiting integration in SyncSession
# ---------------------------------------------------------------------------


@patch("wafer._sync.time.sleep")
class TestSyncRateLimitIntegration:
    def test_rate_limiter_called_before_request(self, mock_sleep):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        rl.wait_sync = MagicMock(return_value=0.0)
        rl.record = MagicMock()

        session, mock = make_sync_session(
            [MockResponse(200, body="OK")],
            rate_limiter=rl,
        )
        session.get("https://example.com")
        # The session now also passes a deadline-derived max_wait so rate-limit
        # spacing can't overshoot the total timeout; assert the domain plus a
        # bounded max_wait kwarg.
        rl.wait_sync.assert_called_once()
        assert rl.wait_sync.call_args.args == ("example.com",)
        assert "max_wait" in rl.wait_sync.call_args.kwargs

    def test_rate_limiter_records_after_response(self, mock_sleep):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        rl.wait_sync = MagicMock(return_value=0.0)
        rl.record = MagicMock()

        session, mock = make_sync_session(
            [MockResponse(200, body="OK")],
            rate_limiter=rl,
        )
        session.get("https://example.com")
        rl.record.assert_called_with("example.com")

    def test_no_rate_limiter_no_calls(self, mock_sleep):
        """When rate_limiter is None, no rate limiting happens."""
        session, mock = make_sync_session(
            [MockResponse(200, body="OK")],
            rate_limiter=None,
        )
        # Should not raise
        session.get("https://example.com")


# ---------------------------------------------------------------------------
# Async session health and rate limiting
# ---------------------------------------------------------------------------


class TestAsyncSessionRetirement:
    @pytest.mark.asyncio
    async def test_403_retirement_after_threshold(self):
        session, mock = make_async_session(
            [
                MockResponse(403, body="Denied"),
                MockResponse(403, body="Denied"),
                MockResponse(403, body="Denied"),
                MockResponse(200, body="OK"),
            ],
            max_failures=3,
        )
        retired = False

        async def track_retire(domain):
            nonlocal retired
            retired = True
            if session._fingerprint is not None:
                session._fingerprint.reset()
            session._domain_failures.pop(domain, None)

        session._retire_session = track_retire
        with patch("wafer._async.asyncio.sleep", return_value=None):
            resp = await session.get("https://example.com")
        assert resp.status_code == 200
        assert retired

    @pytest.mark.asyncio
    async def test_success_resets_failure_counter(self):
        session, mock = make_async_session(
            [
                MockResponse(403, body="Denied"),
                MockResponse(200, body="OK"),
            ],
            max_failures=3,
        )
        with patch("wafer._async.asyncio.sleep", return_value=None):
            await session.get("https://example.com")
        assert "example.com" not in session._domain_failures

    @pytest.mark.asyncio
    async def test_async_rate_limiter_called(self):
        rl = RateLimiter(min_interval=1.0, jitter=0.0)
        called = False

        async def mock_wait(domain, max_wait=None):
            nonlocal called
            called = True
            return 0.0

        rl.wait_async = mock_wait
        rl.record = MagicMock()

        session, mock = make_async_session(
            [MockResponse(200, body="OK")],
            rate_limiter=rl,
        )
        with patch("wafer._async.asyncio.sleep", return_value=None):
            await session.get("https://example.com")
        assert called


class TestRateLimitValidation:
    """``rate_limit`` is a float where 0.0 disables it.

    A caller reaching for ``None`` to mean "off" used to get a bare
    ``TypeError`` from a comparison deep inside ``BaseSession.__init__``,
    which named neither the parameter nor the expected type.
    """

    @pytest.mark.parametrize("value", [None, "1.0", True, [], object()])
    def test_non_numeric_rate_limit_names_the_parameter(self, value):
        from wafer import SyncSession

        with pytest.raises(TypeError, match="rate_limit must be a number"):
            SyncSession(rate_limit=value)

    def test_negative_rate_limit_rejected(self):
        from wafer import SyncSession

        with pytest.raises(ValueError, match="rate_limit must be non-negative"):
            SyncSession(rate_limit=-1)

    @pytest.mark.parametrize("value", [0, 0.0, 2, 1.5])
    def test_valid_rate_limits_accepted(self, value):
        from wafer import SyncSession

        session = SyncSession(rate_limit=value)
        assert (session._rate_limiter is not None) is (value > 0)


# ---------------------------------------------------------------------------
# Every request on the wire is paced, whatever sends it
# ---------------------------------------------------------------------------
#
# A loopback site answers from a script and notes when each request arrived on
# a fake clock, which moves only when wafer sleeps. With rate_limit=5 and no
# jitter, consecutive arrivals at one host must be at least 5 apart, and the
# limiter must record each request exactly once.

INTERVAL = 5.0
_IMPERVA = (403, {"x-cdn": "Imperva", "Content-Type": "text/html"}, b"<html>incapsula")
_JSON = (200, {"Content-Type": "application/json"}, b'{"ok": 1}')
_HTML = (200, {"Content-Type": "text/html"}, b"<html><body>real page</body></html>")


def _moved(location):
    return (302, {"Location": location, "Content-Type": "text/html"}, b"")


@pytest.fixture
def paced_site(monkeypatch):
    """Yields ``serve(script) -> (url, arrivals)`` on a fake clock: *script*
    is the answer to each request in turn, *arrivals* the clock reading as
    each came in. Every sleep (the limiter's, wafer's backoff) moves the clock
    instead of waiting."""
    import asyncio
    import os
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from types import SimpleNamespace

    import wafer._ratelimit

    clock = SimpleNamespace(now=time.monotonic())

    def sleep(seconds):
        clock.now += max(0.0, seconds)

    real_asleep = asyncio.sleep

    async def asleep(seconds, result=None):
        clock.now += max(0.0, seconds)
        await real_asleep(0)
        return result

    monkeypatch.setattr(
        wafer._ratelimit,
        "time",
        SimpleNamespace(monotonic=lambda: clock.now, sleep=sleep),
    )
    monkeypatch.setattr(time, "sleep", sleep)
    monkeypatch.setattr(asyncio, "sleep", asleep)
    for name in [n for n in os.environ if "proxy" in n.lower()]:
        monkeypatch.delenv(name)
    servers = []

    def serve(script):
        answers = list(script)
        arrivals: list[float] = []

        class Site(BaseHTTPRequestHandler):
            def _answer(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                arrivals.append(clock.now)
                status, headers, body = answers.pop(0)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}", arrivals

    try:
        yield serve
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()


def _assert_paced(arrivals, records, expected):
    assert len(arrivals) == expected
    gaps = [later - earlier for earlier, later in zip(arrivals, arrivals[1:])]
    assert all(gap >= INTERVAL - 1e-6 for gap in gaps), gaps
    # Each request recorded once: a second record would push the next wait
    # later, a missing one lets the next request go early.
    assert records.call_count == expected


@pytest.mark.parametrize("asynchronous", [False, True])
async def test_native_tls_hops_and_retries_are_paced(paced_site, asynchronous):
    # The native-TLS attempt after wreq's Imperva page, its redirect hop and
    # its retry went out with no wait (only the backoff, 2-3 s) and were not
    # recorded, so they came faster than rate_limit allows.
    from wafer import AsyncSession, SyncSession

    origin, arrivals = paced_site(
        # wreq's request; native: /api moved to /next, then the data.
        [_IMPERVA, _moved("/next"), _JSON]
        # The pinned host's next request: native challenged, then retried.
        + [_IMPERVA, _JSON]
    )
    cls = AsyncSession if asynchronous else SyncSession
    session = cls(rate_limit=INTERVAL, max_retries=0, max_rotations=0, timeout=600)
    limiter = session._rate_limiter
    with patch.object(limiter, "record", wraps=limiter.record) as records:
        for _ in range(2):
            resp = session.get(f"{origin}/api")
            resp = await resp if asynchronous else resp
            assert resp.status_code == 200
    assert "127.0.0.1" in session._native_tls_domains
    _assert_paced(arrivals, records, 5)


@pytest.mark.parametrize("asynchronous", [False, True])
async def test_opera_mini_redirect_hops_are_paced(paced_site, asynchronous):
    # urllib followed the redirect with no wait, and the session recorded
    # the request once, after the last hop.
    from wafer import AsyncSession, Profile, SyncSession

    origin, arrivals = paced_site([_moved("/b"), _HTML])
    cls = AsyncSession if asynchronous else SyncSession
    session = cls(profile=Profile.OPERA_MINI, rate_limit=INTERVAL, timeout=600)
    limiter = session._rate_limiter
    with patch.object(limiter, "record", wraps=limiter.record) as records:
        resp = session.get(f"{origin}/a")
        resp = await resp if asynchronous else resp
    assert resp.status_code == 200
    _assert_paced(arrivals, records, 2)


@pytest.mark.parametrize(
    ("options", "script", "expected"),
    [
        # urllib's opener for follow_redirects=False: the 3xx is the answer.
        ({"follow_redirects": False}, [_moved("/b"), _moved("/b")], 2),
        # Its opener for any max_redirects other than 10.
        ({"max_redirects": 3}, [_moved("/b"), _HTML, _moved("/b"), _HTML], 4),
    ],
    ids=["no-redirects", "max-redirects"],
)
async def test_every_opera_mini_opener_paces_its_hops(
    paced_site, options, script, expected
):
    # Only the default opener carried the hop pacing under test; the other
    # two sent unrecorded.
    from wafer import Profile, SyncSession

    origin, arrivals = paced_site(script)
    session = SyncSession(
        profile=Profile.OPERA_MINI, rate_limit=INTERVAL, timeout=600, **options
    )
    limiter = session._rate_limiter
    with patch.object(limiter, "record", wraps=limiter.record) as records:
        for _ in range(2):
            session.get(f"{origin}/a")
    _assert_paced(arrivals, records, expected)


@pytest.mark.parametrize("asynchronous", [False, True])
async def test_wafers_own_follow_up_requests_are_paced(paced_site, asynchronous):
    # Akamai's interstitial answered inline: wafer's verify POST went out the
    # moment the page arrived, unrecorded. The site is reached as a proxy
    # here, so the page's own host keeps its name.
    from pathlib import Path

    from wafer import AsyncSession, SyncSession

    fixtures = Path(__file__).parent / "fixtures"
    page = (fixtures / "amazon_akamai_interstitial_2026-11-03.html").read_bytes()
    proxy, arrivals = paced_site(
        [
            (200, {"Content-Type": "text/html"}, page),
            (200, {"Content-Type": "application/json"}, b'{"reload": true}'),
            _HTML,
        ]
    )
    cls = AsyncSession if asynchronous else SyncSession
    session = cls(rate_limit=INTERVAL, max_retries=0, proxy=proxy, timeout=600)
    limiter = session._rate_limiter
    with patch.object(limiter, "record", wraps=limiter.record) as records:
        resp = session.get("http://site.test/s?k=x")
        resp = await resp if asynchronous else resp
    assert "real page" in resp.text
    _assert_paced(arrivals, records, 3)


def _counting(limiter):
    """Wrap *limiter* to note every wait and record: ([waited], [recorded])."""
    waits, records = [], []
    wait_sync, wait_async, record = (
        limiter.wait_sync,
        limiter.wait_async,
        limiter.record,
    )

    def counted_wait(domain, max_wait=None):
        waits.append(domain)
        return wait_sync(domain, max_wait)

    async def counted_async_wait(domain, max_wait=None):
        waits.append(domain)
        return await wait_async(domain, max_wait)

    def counted_record(domain):
        records.append(domain)
        return record(domain)

    limiter.wait_sync = counted_wait
    limiter.wait_async = counted_async_wait
    limiter.record = counted_record
    return waits, records


def _reddit_flow(asynchronous):
    from tests.conftest import AsyncMockResponse
    from tests.test_reddit import (
        _JSON_URL,
        _async_gate_response,
        _async_solved_response,
        _gate_response,
        _solved_response,
        _verification_html,
    )

    if asynchronous:
        return _JSON_URL, [
            _async_gate_response(),
            AsyncMockResponse(200, {}, _verification_html()),
            _async_solved_response(),
            AsyncMockResponse(200, {"content-type": "application/json"}, "{}"),
        ]
    return _JSON_URL, [
        _gate_response(),
        MockResponse(200, {}, _verification_html()),
        _solved_response(),
        MockResponse(200, {"content-type": "application/json"}, "{}"),
    ]


def _amazon_flow(asynchronous):
    html = {"content-type": "text/html"}
    error = (
        "<!doctype html><html><head><title>Amazon.ca Something Went Wrong"
        '</title></head><body><img src="https://m.media-amazon.com/images/G/'
        '15/error/500-title._TTD_.png"></body></html>'
    )
    captcha = (
        '<html><body><form method="post" action="/errors/validateCaptcha">'
        '<input type="hidden" name="amzn" value="abc">'
        "<button>Continue shopping</button></form></body></html>"
    )
    return "https://www.amazon.ca/s?k=x", [
        MockResponse(503, headers=html, body=error),
        MockResponse(200, headers=html, body=captcha),
        MockResponse(200, headers=html, body="<html>ok</html>"),
        MockResponse(200, headers=html, body="<html>results</html>"),
    ]


def _tmd_flow(asynchronous):
    from tests.test_solvers import _TMD_BODY

    return "https://example.com/deep/page", [
        MockResponse(200, {}, _TMD_BODY),
        MockResponse(
            200, {"set-cookie": "session=abc123; Path=/"}, "<html>homepage</html>"
        ),
        MockResponse(200, {}, "<html>real content</html>"),
    ]


@pytest.mark.parametrize("flow", [_reddit_flow, _amazon_flow, _tmd_flow])
@pytest.mark.parametrize("asynchronous", [False, True])
async def test_each_inline_follow_up_waits_its_turn_and_counts_once(
    flow, asynchronous
):
    # Reddit's bootstrap legs, Amazon's captcha answer and a TMD homepage
    # visit: no test sent one through a session with a limiter, so dropping
    # any of their waits or records went unnoticed.
    url, responses = flow(asynchronous)
    limiter = RateLimiter(min_interval=0.0, jitter=0.0)
    waits, records = _counting(limiter)
    make = make_async_session if asynchronous else make_sync_session
    session, mock = make(
        responses,
        max_retries=0,
        max_rotations=0,
        rate_limiter=limiter,
        use_cookie_jar=True,
    )
    with patch("time.sleep"):
        resp = session.get(url)
        resp = await resp if asynchronous else resp
    assert resp.status_code == 200
    sent = len(mock.request_log)
    assert sent == len(responses)
    assert len(waits) == sent
    assert len(records) == sent


@pytest.mark.parametrize("asynchronous", [False, True])
async def test_the_wreq_request_after_native_tls_gives_up_waits_its_turn(
    asynchronous,
):
    # A pinned host that native TLS cannot get past falls back to wreq and a
    # browser solve. That wreq request went out on the native attempt's turn.
    pytest.importorskip("wafer.browser")
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from tests.test_native_tls import (
        HDRS,
        NATIVE_CHALLENGE,
        URL,
        FakeNativeTransport,
        _imperva_403,
    )

    class Solver:
        def solve(self, url, challenge_type=None, timeout=None, **_):
            cookie = {
                "name": "reese84", "value": "t", "domain": ".realtor.ca",
                "path": "/", "expires": -1, "secure": True, "httpOnly": True,
                "sameSite": "None",
            }
            return SimpleNamespace(
                cookies=[cookie], user_agent="Mozilla/5.0 Chrome/147.0.0.0",
                extras=None, response=None,
            )

        def close(self):
            pass

    limiter = RateLimiter(min_interval=0.0, jitter=0.0)
    waits, records = _counting(limiter)
    make = make_async_session if asynchronous else make_sync_session
    session, client = make(
        [_imperva_403(), MockResponse(200, body='{"ok": 1}')],
        max_rotations=2,
        browser_solver=Solver(),
        use_cookie_jar=True,
        rate_limiter=limiter,
    )
    class PacedNative(FakeNativeTransport):
        # Paces its one hop as the real transport does.
        def request(self, method, url, headers, body=None, timeout=30.0,
                    max_size=None, pace=None, **_):
            if pace is not None:
                pace.before(url)
            answer = super().request(method, url, headers, body, timeout, max_size)
            if pace is not None:
                pace.after(url)
            return answer

    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = PacedNative([NATIVE_CHALLENGE] * 6)
    with patch("time.sleep"), patch("asyncio.sleep", new=AsyncMock()):
        resp = session.get(URL, headers=HDRS)
        resp = await resp if asynchronous else resp
    assert resp.status_code == 200
    # Every request sent, native or wreq, waited once before it went.
    sent = len(session._native_tls.calls) + len(client.request_log)
    assert len(session._native_tls.calls) == 4
    assert len(waits) == len(records) == sent


def test_a_hop_already_waited_for_is_not_waited_for_again(monkeypatch):
    # The request loop waits for a native-TLS request's first hop. Waiting
    # again drew a second jitter: with rate_jitter > 0 the hop went out later
    # than the limiter's own draw allowed.
    from types import SimpleNamespace

    import wafer._ratelimit
    from wafer._ratelimit import HopPacer

    clock = [0.0]

    def sleep(seconds):
        clock[0] += seconds

    draws = [0.5, 2.0]
    monkeypatch.setattr(
        wafer._ratelimit,
        "time",
        SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep),
    )
    monkeypatch.setattr(
        wafer._ratelimit, "random", SimpleNamespace(uniform=lambda a, b: draws.pop(0))
    )
    limiter = RateLimiter(min_interval=5.0, jitter=2.0)
    limiter.record("a.test")
    limiter.wait_sync("a.test")  # the loop's wait, drawing 0.5
    assert clock[0] == 5.5
    pacer = HopPacer(limiter, None, first_waited=True)
    pacer.before("https://a.test/x")
    assert clock[0] == 5.5
    pacer.after("https://a.test/x")
    # The next hop waits its own turn.
    pacer.before("https://a.test/y")
    assert clock[0] == 5.5 + 7.0


def test_a_follow_up_whose_budget_the_wait_spent_is_not_sent(monkeypatch):
    # Amazon's captcha answer waits its rate-limit turn first, clamped to the
    # request's deadline. When that wait spends the budget the answer is not
    # sent: it would go out with no time left (or a negative timeout).
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    limiter = RateLimiter(min_interval=0.0, jitter=0.0)
    waits = []

    def wait_sync(domain, max_wait=None):
        waits.append(domain)
        if len(waits) == 3:
            # The answer's turn comes only as the budget runs out.
            clock[0] += max_wait
        return 0.0

    limiter.wait_sync = wait_sync
    url, responses = _amazon_flow(False)
    session, mock = make_sync_session(
        responses, max_retries=0, max_rotations=0, rate_limiter=limiter
    )
    with patch("time.sleep"):
        try:
            session.get(url, timeout=30)
        except Exception:
            pass
    assert len(waits) == 3
    assert not any("/errors/validateCaptcha" in u for _, u, _ in mock.request_log)
