"""Tests for the native-TLS (urllib/OpenSSL) Imperva fallback."""

import gzip
import os
import zlib
from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from wafer._base import BaseSession
from wafer._errors import ChallengeDetected
from wafer._fingerprint import host_user_agent
from wafer._native_tls import _decompress, sanitize_headers

from .conftest import (
    FETCH_REDIRECT_METHODS,
    MockResponse,
    make_async_session,
    make_sync_session,
)

# ---------------------------------------------------------------------------
# Header sanitization
# ---------------------------------------------------------------------------


def test_sanitize_reduces_to_minimal_shape():
    out = sanitize_headers(
        {
            "User-Agent": "UA",
            "Origin": "https://www.realtor.ca",
            "Referer": "https://www.realtor.ca/",
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br, zstd",
            "sec-fetch-mode": "cors",
            "Sec-Fetch-Site": "same-site",
            "Sec-Fetch-Dest": "empty",
            "sec-ch-ua": '"Chrome"',
            "Sec-Ch-Ua-Platform": '"macOS"',
            "Upgrade-Insecure-Requests": "1",
            "Cache-Control": "max-age=0",
            "priority": "u=0, i",
        }
    )
    # Everything browser-typical and navigation-only is gone
    lowered = {k.lower() for k in out}
    assert not any(k.startswith("sec-fetch-") for k in lowered)
    assert not any(k.startswith("sec-ch-ua") for k in lowered)
    assert "upgrade-insecure-requests" not in lowered
    assert "cache-control" not in lowered
    assert "priority" not in lowered
    assert "accept-language" not in lowered
    assert "accept-encoding" not in lowered
    # Only the minimal API-client set survives
    assert out == {
        "User-Agent": "UA",
        "Origin": "https://www.realtor.ca",
        "Referer": "https://www.realtor.ca/",
        "Accept": "*/*",
    }


def test_host_user_agent_shape():
    ua = host_user_agent(147)
    assert ua.startswith("Mozilla/5.0")
    assert "Chrome/147.0.0.0" in ua
    assert ua.endswith("Safari/537.36")


# ---------------------------------------------------------------------------
# Body extraction
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def body_recorder():
    """A loopback HTTP server recording each POST's target and body, and a
    bare wreq client that sends to it."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import wreq.blocking

    seen: list = []

    class Recorder(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            seen.append(
                (self.path, self.headers.get("Content-Type"), self.rfile.read(size))
            )
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/p"
    yield wreq.blocking.Client(no_proxy=True), url, seen
    server.shutdown()
    server.server_close()


_PARAMS = [
    ("b", True), ("n", 7), ("big", 2**64), ("f", 1.5), ("small", 1e-5),
    ("tiny", 2.5e-8), ("large", 1e16), ("nan", float("nan")), ("s", "a b~*é&="),
]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"json": {"a": 1, "l": [True, None, 1e-5, 2.5e-8, 1e16, -0.0, 2**64],
                  "s": "é \x00\x7f\"\\/", "nan": float("nan"), "t": (1, 2)}},
        {"form": _PARAMS},
        {"query": _PARAMS},
        {"form": {"n": None}},
        {"json": {1: "int key"}},
        # body= takes containers too: form-shaped ones form-encoded, any
        # other JSON, neither with a Content-Type.
        {"body": {"a": 1, "b": True}},
        {"body": [1, {"x": 2.5e-8}]},
        {"body": memoryview(b"123")},
    ],
    ids=[
        "json", "form", "query", "form-none", "json-int-key", "body-form",
        "body-json", "body-memoryview",
    ],
)
def test_native_bodies_are_wreqs_bytes(body_recorder, kwargs):
    # The native transport and a browser replay write the body (and query)
    # wreq sent for the same request: Python's json and urlencode wrote
    # '{"a": 1}' and 'b=True', where wreq writes '{"a":1}' and 'b=true'.
    # What wreq refuses, they refuse too.
    client, url, seen = body_recorder
    seen.clear()
    try:
        client.post(url, **kwargs)
    except TypeError:
        with pytest.raises(TypeError):
            BaseSession._extract_native_body(kwargs)
        return
    target, content_type, body = seen[0]
    assert BaseSession._extract_native_body(kwargs) == (
        body if body or content_type else None,
        content_type,
    )
    native_url = BaseSession._url_with_query(url, kwargs.get("query"))
    assert native_url[len(url) - 2:] == target


def test_extract_body_raw_str_and_bytes():
    assert BaseSession._extract_native_body({"body": "x"}) == (b"x", None)
    assert BaseSession._extract_native_body({"body": b"x"}) == (b"x", None)


def test_extract_body_none():
    assert BaseSession._extract_native_body({}) == (None, None)


# ---------------------------------------------------------------------------
# Decompression
# ---------------------------------------------------------------------------


def test_decompress_gzip_and_deflate():
    assert _decompress(gzip.compress(b"hello"), "gzip") == b"hello"
    assert _decompress(zlib.compress(b"hello"), "deflate") == b"hello"
    # raw deflate (no zlib header)
    co = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw = co.compress(b"hi") + co.flush()
    assert _decompress(raw, "deflate") == b"hi"


def test_decompress_identity_and_bad():
    assert _decompress(b"plain", "") == b"plain"
    assert _decompress(b"not-gzip", "gzip") == b"not-gzip"


# ---------------------------------------------------------------------------
# _native_prepare on a real session
# ---------------------------------------------------------------------------


def test_native_prepare_builds_clean_request():
    session, _ = make_sync_session([])
    headers, body = session._native_prepare(
        {
            "Origin": "https://www.realtor.ca",
            "Referer": "https://www.realtor.ca/",
            "Sec-Fetch-Mode": "cors",
        },
        {"form": {"Area": "Ottawa"}},
    )
    assert "Chrome/" in headers["User-Agent"]
    assert headers["Origin"] == "https://www.realtor.ca"
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert not any(k.lower().startswith("sec-fetch") for k in headers)
    assert body == b"Area=Ottawa"


@pytest.mark.parametrize(
    ("emulation", "token"),
    [
        ("Chrome154", "Chrome/159.0.0.0 Safari/537.36"),
        ("Edge148", "Edg/148.0.0.0"),
        ("Firefox152", "Firefox/152.0"),
    ],
)
def test_native_user_agent_is_the_presented_browsers(emulation, token):
    # The native path keeps the session's own browser UA, the one its cookies
    # were earned under; Edge and Firefox sessions used to send Chrome's.
    from wreq import Emulation

    from wafer._fingerprint import FingerprintManager

    session, _ = make_sync_session([])
    session._fingerprint = FingerprintManager(getattr(Emulation, emulation))
    ua = session._native_user_agent({})
    assert token in ua
    if emulation == "Firefox152":
        assert "Chrome/" not in ua


# ---------------------------------------------------------------------------
# Fake transport for integration tests
# ---------------------------------------------------------------------------


class FakeNativeTransport:
    """Stand-in for NativeTLSTransport that returns canned tuples."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []
        self.seeded = []

    def request(
        self, method, url, headers, body=None, timeout=30.0, max_size=None
    ):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
                "max_size": max_size,
            }
        )
        return self._responses.pop(0)

    def add_cookies(self, cookies):
        self.seeded.extend(cookies)


def _imperva_403():
    return MockResponse(
        403, {"x-cdn": "Imperva"}, "<html>Incapsula incident</html>"
    )


URL = "https://api2.realtor.ca/Location.svc/SubAreaSearch"
JSON_OK = (200, {"content-type": "application/json"}, b'{"ok": true}', URL)
NATIVE_CHALLENGE = (
    403, {"x-cdn": "Imperva", "content-type": "text/html"},
    b"<html>incapsula</html>", URL,
)
HDRS = {"Origin": "https://www.realtor.ca", "Referer": "https://www.realtor.ca/"}

# Real transports return a 5th element: the individual Set-Cookie values
# (the flat headers dict joins them with "; ", lossy for cookies).
MULTI_SET_COOKIE = [
    "reese84=tok123; Path=/; Secure; HttpOnly",
    "incap_ses_1226_9=abc; Path=/",
]
JSON_OK_MULTI_COOKIE = (
    200,
    {
        "content-type": "application/json",
        "set-cookie": "; ".join(MULTI_SET_COOKIE),
    },
    b'{"ok": true}',
    URL,
    MULTI_SET_COOKIE,
)


# ---------------------------------------------------------------------------
# Async integration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_imperva_bypassed_via_native_and_pinned():
    session, client = make_async_session([_imperva_403()], max_rotations=0)
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = await session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    assert resp.challenge_type is None
    assert resp.json() == {"ok": True}
    # Host pinned to native for the rest of the session
    assert "api2.realtor.ca" in session._native_tls_domains
    # Native request carried sanitized headers + the Origin
    sent = session._native_tls.calls[0]["headers"]
    assert sent["Origin"] == "https://www.realtor.ca"
    assert not any(k.lower().startswith("sec-fetch") for k in sent)


@pytest.mark.asyncio
async def test_async_sticky_skips_wreq():
    # No wreq responses queued: if the wreq client were hit, it would error.
    session, client = make_async_session([], max_rotations=0)
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = await session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    assert len(session._native_tls.calls) == 1


def test_a_per_request_proxy_goes_through_wreq_even_on_a_sticky_host():
    # The native transport never reads proxy=, so it would have sent the
    # request from the real address while the caller believed it proxied.
    from wreq import Proxy

    session, client = make_sync_session([MockResponse(200, body="ok")])
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = session.get(URL, headers=HDRS, proxy=Proxy.all("http://127.0.0.1:9"))

    assert resp.status_code == 200
    assert session._native_tls.calls == []
    assert client.request_count == 1


def wreq_only_options():
    """A value for each per-request wreq option that no transport but wreq
    applies, by name."""
    import datetime

    import wreq
    import wreq.redirect

    return {
        "interface": "lo0",
        "local_address": ip_address("127.0.0.1"),
        "local_addresses": (ip_address("127.0.0.1"), None),
        "multipart": wreq.Multipart(wreq.Part("field", "value")),
        "read_timeout": datetime.timedelta(seconds=5),
        "emulation": wreq.Profile.Chrome140,
        "version": wreq.Version.HTTP_11,
        "orig_headers": ["User-Agent"],
        "default_headers": False,
        "redirect": wreq.redirect.Policy.none(),
        "cookie_provider": wreq.Jar(),
        "gzip": False,
        "brotli": False,
        "deflate": False,
        "zstd": False,
    }


@pytest.mark.parametrize("name", [*wreq_only_options(), "stream"])
def test_options_urllib_cannot_apply_go_through_wreq_on_a_sticky_host(name):
    # The native transport dropped them: a bound request left from the
    # default address, a multipart= upload arrived as an empty POST, a
    # streamed body= (it needs the length) failed every native retry, and
    # the HTTP version, redirect policy, emulation, header order, cookie jar
    # and encodings asked for were never applied.
    if name == "stream":
        option = {"body": iter([b"a", b"b"])}
    else:
        option = {name: wreq_only_options()[name]}
    session, client = make_sync_session([MockResponse(200, body="ok")])
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = session.post(URL, headers=HDRS, **option)

    assert resp.status_code == 200
    assert session._native_tls.calls == []
    assert client.request_count == 1


@pytest.mark.asyncio
async def test_async_native_challenge_does_not_pin():
    session, client = make_async_session([_imperva_403()], max_rotations=0)
    # Native also gets challenged (bypass not available on this site)
    session._native_tls = FakeNativeTransport(
        [(403, {"x-cdn": "Imperva", "content-type": "text/html"},
          b"<html>incapsula</html>", URL)]
    )

    resp = await session.get(URL, headers=HDRS)

    assert resp.status_code == 403
    assert resp.challenge_type == "imperva"
    assert "api2.realtor.ca" not in session._native_tls_domains


@pytest.mark.asyncio
async def test_async_post_form_goes_native():
    session, client = make_async_session([_imperva_403()], max_rotations=0)
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = await session.post(
        "https://api2.realtor.ca/Listing.svc/PropertySearch_Post",
        form={"GeoIds": "g30", "CurrentPage": "1"},
        headers=HDRS,
    )

    assert resp.status_code == 200
    call = session._native_tls.calls[0]
    assert call["method"] == "POST"
    assert call["body"] == b"GeoIds=g30&CurrentPage=1"
    assert call["headers"]["Content-Type"] == "application/x-www-form-urlencoded"


@pytest.mark.asyncio
async def test_async_sticky_rides_out_transient_challenge():
    # Pinned host hits a transient (rate-based) challenge, then recovers.
    session, client = make_async_session([], max_rotations=0)
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([NATIVE_CHALLENGE, JSON_OK])

    with patch("asyncio.sleep", new=AsyncMock()):
        resp = await session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    # Retried native (challenge then success), never reverted to wreq.
    assert len(session._native_tls.calls) == 2
    assert "api2.realtor.ca" in session._native_tls_domains


@pytest.mark.asyncio
async def test_async_sticky_raises_after_native_retries_exhausted():
    # Pinned host stays challenged and NO browser_solver: retry native
    # NATIVE_MAX_RETRIES times, then raise (the token can't be minted).
    session, client = make_async_session([], max_rotations=2)
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([NATIVE_CHALLENGE] * 6)

    with patch("asyncio.sleep", new=AsyncMock()):
        with pytest.raises(ChallengeDetected) as exc:
            await session.get(URL, headers=HDRS)

    assert exc.value.challenge_type == "imperva"
    # initial attempt + NATIVE_MAX_RETRIES retries
    assert len(session._native_tls.calls) == 4


@pytest.mark.asyncio
async def test_async_sticky_exhausted_reaches_browser_solve():
    # Pinned host stays challenged (heavy reese84 state) AND a browser_solver
    # is set: un-pin, fall through to wreq, and -because the rotation budget is
    # force-exhausted- the very first wreq Imperva 403 goes straight to the
    # browser solve (no wasted Safari/Chrome rotations). The browser injects
    # the token and the retried wreq request succeeds.
    pytest.importorskip("wafer.browser")  # _try_browser_solve needs [browser]

    class _Solver:
        def __init__(self):
            self.solve_calls = []

        def solve(self, url, challenge_type=None, timeout=None,
                  embedder=None, replay=None):
            self.solve_calls.append((url, challenge_type))
            return SimpleNamespace(
                cookies=[{"name": "reese84", "value": "t",
                          "domain": ".realtor.ca", "path": "/", "expires": -1,
                          "secure": True, "httpOnly": True, "sameSite": "None"}],
                user_agent="Mozilla/5.0 Chrome/147.0.0.0",
                extras=None, response=None,
            )

        def close(self):
            pass

    solver = _Solver()
    # wreq sees an Imperva 403 after the fall-through, then 200 post-solve.
    session, client = make_async_session(
        [_imperva_403(), MockResponse(200, body='{"ok": 1}')],
        max_rotations=2, browser_solver=solver, use_cookie_jar=True,
    )
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([NATIVE_CHALLENGE] * 6)

    with patch("asyncio.sleep", new=AsyncMock()):
        resp = await session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    assert "api2.realtor.ca" not in session._native_tls_domains  # un-pinned
    assert len(session._native_tls.calls) == 4  # native exhausted first
    assert len(solver.solve_calls) == 1  # browser reached, no wasted rotations
    assert solver.solve_calls[0][1] == "imperva"


@pytest.mark.asyncio
async def test_async_trigger_native_fail_reaches_browser_not_rotation():
    # Unpinned host, native probe fails (heavy/non-free-pass), browser set:
    # rotation can't help Imperva (BoringSSL), so the browser solve must be
    # reached directly. With [403, 200] queued, a *rotation* would resolve on
    # the second wreq (solve_calls==0); the rotation-skip routes to the browser
    # instead (solve_calls==1).
    pytest.importorskip("wafer.browser")

    class _Solver:
        def __init__(self):
            self.solve_calls = []

        def solve(self, url, challenge_type=None, timeout=None,
                  embedder=None, replay=None):
            self.solve_calls.append((url, challenge_type))
            return SimpleNamespace(
                cookies=[{"name": "reese84", "value": "t",
                          "domain": ".realtor.ca", "path": "/", "expires": -1,
                          "secure": True, "httpOnly": True, "sameSite": "None"}],
                user_agent="Mozilla/5.0 Chrome/147.0.0.0",
                extras=None, response=None,
            )

        def close(self):
            pass

    solver = _Solver()
    session, client = make_async_session(
        [_imperva_403(), MockResponse(200, body='{"ok": 1}')],
        max_rotations=2, browser_solver=solver, use_cookie_jar=True,
    )
    session._native_tls = FakeNativeTransport([NATIVE_CHALLENGE] * 2)

    with patch("asyncio.sleep", new=AsyncMock()):
        resp = await session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    assert len(solver.solve_calls) == 1  # browser reached, not a lucky rotation
    assert "api2.realtor.ca" not in session._native_tls_domains


@pytest.mark.asyncio
async def test_async_sticky_exhausted_skips_native_with_socks_proxy():
    # A socks proxy can't be tunnelled by the native path, so a fresh Imperva
    # challenge must never probe/pin native -it goes straight to wreq.
    session, client = make_async_session(
        [_imperva_403(), MockResponse(200, body='{"ok": 1}')],
        max_rotations=0,
    )
    session._proxy_url = "socks5://127.0.0.1:9050"
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = await session.get(URL, headers=HDRS)

    # native never used; the 403 is returned (max_rotations=0, no browser)
    assert len(session._native_tls.calls) == 0
    assert "api2.realtor.ca" not in session._native_tls_domains
    assert resp.challenge_type == "imperva"


# ---------------------------------------------------------------------------
# Sync integration
# ---------------------------------------------------------------------------


def test_sync_imperva_bypassed_via_native_and_pinned():
    session, client = make_sync_session([_imperva_403()], max_rotations=0)
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    assert resp.challenge_type is None
    assert "api2.realtor.ca" in session._native_tls_domains


def test_sync_sticky_skips_wreq():
    session, client = make_sync_session([], max_rotations=0)
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    assert len(session._native_tls.calls) == 1


def test_native_sends_the_callers_query_as_wreq_would():
    # The native transport was handed the bare URL, so a query= caller got
    # the wrong resource from every native-pinned host.
    session, client = make_sync_session([], max_rotations=0)
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([JSON_OK])

    session.get(URL + "?old=1", headers=HDRS, query={"id": "a b", "flag": True})

    assert session._native_tls.calls[0]["url"].endswith("?id=a+b&flag=true")


def test_sync_native_threads_max_size_into_transport():
    """FIX 1: the session's max_response_size reaches the native transport."""
    session, _ = make_sync_session(
        [_imperva_403()], max_rotations=0, max_response_size=4096
    )
    session._native_tls = FakeNativeTransport([JSON_OK])
    session.get(URL, headers=HDRS)
    assert session._native_tls.calls[0]["max_size"] == 4096


def test_sync_native_response_too_large_propagates():
    """FIX 1: a ResponseTooLarge from the native transport must propagate,
    not be swallowed into a None that falls back to the (challenged) wreq
    path and silently bypasses the cap."""
    from wafer import ResponseTooLarge

    class RaisingTransport:
        def request(self, *a, **k):
            raise ResponseTooLarge(URL, 9999, 500)

        def add_cookies(self, cookies):
            pass

    # Pin the host so the request routes straight to native.
    session, _ = make_sync_session(
        [], max_rotations=0, max_response_size=500
    )
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = RaisingTransport()
    with pytest.raises(ResponseTooLarge) as ei:
        session.get(URL, headers=HDRS)
    assert ei.value.limit == 500


def test_sync_native_wafer_timeout_propagates():
    """A WaferTimeout from the native transport must propagate, not be
    swallowed into a None that burns backoff sleeps (or surfaces later as
    ConnectionFailed). The native per-hop timeout is the remaining total
    budget, so a timeout there means the deadline is spent."""
    from wafer import WaferTimeout

    class RaisingTransport:
        def request(self, *a, **k):
            raise WaferTimeout(URL, 5.0)

        def add_cookies(self, cookies):
            pass

    # Pin the host so the request routes straight to native.
    session, _ = make_sync_session([], max_rotations=0)
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = RaisingTransport()
    with pytest.raises(WaferTimeout):
        session.get(URL, headers=HDRS)


def test_native_redirect_chain_bounded_by_total_timeout():
    """The transport's ``timeout`` bounds the WHOLE redirect chain: a
    redirecting tarpit must raise WaferTimeout once the budget is spent,
    not run max_redirects hops at the full timeout each. Each hop takes
    0.05 s of a fake clock."""
    from wafer import WaferTimeout, _native_tls
    from wafer._native_tls import NativeTLSTransport

    transport = NativeTLSTransport()
    now = [100.0]
    hop_timeouts = []

    def fake_send(method, url, headers, body, timeout, max_size):
        hop_timeouts.append(timeout)
        now[0] += 0.05
        return 302, {"location": "https://example.com/next"}, b"", []

    transport._send = fake_send
    clock = SimpleNamespace(monotonic=lambda: now[0])
    with patch.object(_native_tls, "time", clock), pytest.raises(WaferTimeout):
        transport.request("GET", "https://example.com/", {}, timeout=0.12)
    # Three hops fit, well under the 11-hop redirect cap, each with what
    # the ones before it left.
    assert hop_timeouts == pytest.approx([0.12, 0.07, 0.02])


def test_native_never_follows_a_redirect_off_http():
    """wreq refuses a hop to another scheme (BadScheme). The OpenSSL
    transport sent it as plain HTTP, Authorization and all, past the proxy,
    which has no slot for the scheme."""
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from wafer import ConnectionFailed
    from wafer._native_tls import NativeTLSTransport

    target = socket.create_server(("127.0.0.1", 0))
    reached = []

    def accept():
        try:
            conn, _ = target.accept()
        except OSError:
            return
        with conn:
            reached.append(conn.recv(4096))

    threading.Thread(target=accept, daemon=True).start()

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"ws://127.0.0.1:{target.getsockname()[1]}/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        with pytest.raises(ConnectionFailed):
            NativeTLSTransport().request(
                "GET",
                f"http://127.0.0.1:{origin.server_address[1]}/",
                {"Authorization": "Bearer t"},
                timeout=5,
            )
    finally:
        origin.shutdown()
        origin.server_close()
        target.close()
    assert reached == []


def test_sync_native_multi_set_cookie_preserved():
    """Native-TLS responses keep EVERY Set-Cookie (reese84 + incap_ses_*),
    not just the first one of the '; '-joined header dict."""
    session, client = make_sync_session([_imperva_403()], max_rotations=0)
    session._native_tls = FakeNativeTransport([JSON_OK_MULTI_COOKIE])

    resp = session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    assert resp.get_all("set-cookie") == MULTI_SET_COOKIE
    assert resp.cookies == {
        "reese84": "tok123",
        "incap_ses_1226_9": "abc",
    }


@pytest.mark.asyncio
async def test_async_native_multi_set_cookie_preserved():
    session, client = make_async_session([_imperva_403()], max_rotations=0)
    session._native_tls = FakeNativeTransport([JSON_OK_MULTI_COOKIE])

    resp = await session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    assert resp.get_all("set-cookie") == MULTI_SET_COOKIE
    assert resp.cookies == {
        "reese84": "tok123",
        "incap_ses_1226_9": "abc",
    }


def test_native_transport_returns_individual_set_cookies():
    """End-to-end over loopback HTTP: NativeTLSTransport.request returns
    the individual Set-Cookie values alongside the joined header dict."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from wafer._native_tls import NativeTLSTransport

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "reese84=tok; Path=/")
            self.send_header("Set-Cookie", "incap_ses_1=abc; Path=/")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        t = NativeTLSTransport()
        status, headers, body, final_url, set_cookies = t.request(
            "GET", f"http://127.0.0.1:{port}/x", {"Accept": "*/*"}
        )
        assert status == 200
        assert set_cookies == [
            "reese84=tok; Path=/",
            "incap_ses_1=abc; Path=/",
        ]
        # joined form still present in the flat dict
        assert headers["set-cookie"] == (
            "reese84=tok; Path=/; incap_ses_1=abc; Path=/"
        )
        # both cookies landed in the jar for replay
        assert {c.name for c in t._jar} == {"reese84", "incap_ses_1"}
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def test_sync_non_imperva_challenge_never_uses_native():
    # A Cloudflare challenge must not trigger the native fallback.
    session, client = make_sync_session(
        [MockResponse(403, {"cf-mitigated": "challenge"},
                      "<html>Just a moment...</html>")],
        max_rotations=0,
    )
    session._native_tls = FakeNativeTransport([JSON_OK])

    resp = session.get("https://example.com/x", headers=HDRS)

    assert resp.challenge_type == "cloudflare"
    assert len(session._native_tls.calls) == 0
    assert "example.com" not in session._native_tls_domains


# ---------------------------------------------------------------------------
# Imperva embedder derivation + browser-solve wiring (Error 15 fix)
# ---------------------------------------------------------------------------


def test_imperva_embedder_derivation():
    pytest.importorskip("wafer.browser")
    from wafer.browser._imperva import imperva_embedder

    # API host called as a same-site XHR -> navigate the real origin page.
    assert imperva_embedder(URL, HDRS) == "https://www.realtor.ca/"
    # A deep Referer collapses to the origin root.
    assert imperva_embedder(
        URL, {"Referer": "https://www.realtor.ca/map/listing/9"}
    ) == "https://www.realtor.ca/"
    # No Referer/Origin: an API subdomain still maps to its www origin.
    assert imperva_embedder(URL, None) == "https://www.realtor.ca/"
    # A normal www page is already navigable -> direct nav (no embedder).
    assert imperva_embedder("https://www.realtor.ca/page", HDRS) is None
    assert imperva_embedder("https://www.amadeus.com/x", None) is None
    # Apex host -> direct nav.
    assert imperva_embedder("https://realtor.ca/x", None) is None
    # A cross-site Referer is ignored; falls back to the www heuristic.
    assert imperva_embedder(
        URL, {"Referer": "https://evil.com/"}
    ) == "https://www.realtor.ca/"


def test_imperva_embedder_hardening():
    pytest.importorskip("wafer.browser")
    from wafer.browser._imperva import imperva_embedder

    # IP-address targets have no registrable domain -> direct nav.
    assert imperva_embedder("https://192.168.1.1/x", None) is None
    assert imperva_embedder("https://[::1]/x", None) is None
    # Referer userinfo + port are stripped (must never reach goto()/logs).
    assert imperva_embedder(
        URL, {"Referer": "https://user:pass@www.realtor.ca:8443/p"}
    ) == "https://www.realtor.ca/"
    # A non-http(s) Referer scheme is ignored -> www heuristic.
    assert imperva_embedder(
        URL, {"Referer": "ftp://www.realtor.ca/"}
    ) == "https://www.realtor.ca/"
    # The embedder scheme follows the TARGET's scheme (no https->http downgrade,
    # no http->https surprise): an http Referer can't downgrade an https target.
    assert imperva_embedder(
        URL, {"Referer": "http://www.realtor.ca/"}
    ) == "https://www.realtor.ca/"
    # An http target keeps http for the embedder.
    assert imperva_embedder(
        "http://api2.realtor.ca/x", {"Referer": "http://www.realtor.ca/"}
    ) == "http://www.realtor.ca/"


# The reese sensor interstitial support.lutron.com serves (HTTP 200, ~6.2KB),
# reduced to the structural hooks. Imperva handing us this page means the
# challenged host will let a browser solve in place.
LUTRON_INTERSTITIAL = """<!DOCTYPE html><html><head>
    <noscript><title>Pardon Our Interruption</title></noscript>
    <script>window.reeseSkipExpirationCheck = true;</script>
    <script>scriptElement.src = "/eaftend-that-Sir/6syJkRl2?s=lF9GD";</script>
</head><body><div id="interstitial-inprogress" style="display: none">
    <style>#interstitial-inprogress { background:white
      url("/_Incapsula_Resource?NWFURVBO=images/error_pages/bg.png"); }</style>
</div></body></html>"""

# What api2.realtor.ca actually returns (HTTP 403, ~960B): the Imperva resource
# loader and edet=15, but NO interstitial hook - there is no sensor to run, so
# navigating the challenged URL cannot solve it.
REALTOR_EDET15_BLOCK = (
    "<html><head><meta name=\"robots\" content=\"noindex,nofollow\"/>"
    "<script src=\"/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3\">"
    "</script></head><body>Request unsuccessful. Incapsula incident ID: "
    "9056018-0#edet=15</body></html>"
)


def test_imperva_embedder_skips_sibling_host_for_solvable_interstitial():
    """A host serving the reese interstitial is solved in place, not via a sibling.

    Regression: support.lutron.com (Imperva site 2477703) was routed to
    www.lutron.com, a DIFFERENT Imperva site (1555970) that never challenges.
    The solve "succeeded" against the wrong site and the replay stayed blocked.
    """
    pytest.importorskip("wafer.browser")
    from wafer.browser._imperva import imperva_embedder

    lutron = (
        "https://support.lutron.com/us/en/product/casetawireless"
        "/article/product-selection/Diva-Smart-Dimmer"
    )
    # Without the body, the www heuristic still fires (unchanged behaviour).
    assert imperva_embedder(lutron, None) == "https://www.lutron.com/"
    # With the interstitial body, direct navigation wins.
    assert imperva_embedder(lutron, None, LUTRON_INTERSTITIAL) is None
    # A same-site Referer cannot override it either: the interstitial is proof
    # the target host itself is navigable, and it owns the right Imperva site.
    assert imperva_embedder(
        lutron, {"Referer": "https://www.lutron.com/us/en"}, LUTRON_INTERSTITIAL
    ) is None


def test_imperva_embedder_still_derived_for_hookless_block():
    """The edet=15 API-host block keeps the embedder path (no in-place sensor)."""
    pytest.importorskip("wafer.browser")
    from wafer.browser._imperva import imperva_embedder

    assert imperva_embedder(URL, HDRS, REALTOR_EDET15_BLOCK) == (
        "https://www.realtor.ca/"
    )
    assert imperva_embedder(URL, None, REALTOR_EDET15_BLOCK) == (
        "https://www.realtor.ca/"
    )
    # An empty/binary body (body=None) must not disturb the derivation.
    assert imperva_embedder(URL, None, None) == "https://www.realtor.ca/"
    assert imperva_embedder(URL, None, "") == "https://www.realtor.ca/"


def test_imperva_interstitial_predicate():
    """Both signals are required: the loader alone is on real pages too."""
    from wafer._challenge import is_imperva_interstitial

    assert is_imperva_interstitial(LUTRON_INTERSTITIAL)
    assert not is_imperva_interstitial(REALTOR_EDET15_BLOCK)
    # Real protected page: embeds the sensor loader, no interstitial hook.
    assert not is_imperva_interstitial(
        '<html><body>real content<script src="/_Incapsula_Resource?SWJIYLWA=1">'
        "</script></body></html>"
    )
    assert not is_imperva_interstitial("")


def test_registrable_domain_and_cookie_match():
    from wafer._cookies import cookie_domain_matches, registrable_domain

    assert registrable_domain("api2.realtor.ca") == "realtor.ca"
    assert registrable_domain("realtor.ca") == "realtor.ca"
    assert registrable_domain("a.b.c.example.com") == "example.com"
    assert registrable_domain("") == ""
    # Boundary-aware cookie matching.
    assert cookie_domain_matches(".realtor.ca", "realtor.ca")
    assert cookie_domain_matches("api2.realtor.ca", "realtor.ca")
    assert cookie_domain_matches("realtor.ca", "realtor.ca")
    assert not cookie_domain_matches("evil-realtor.ca", "realtor.ca")
    assert not cookie_domain_matches("cloudflare.com", "realtor.ca")
    assert not cookie_domain_matches(".realtor.ca", "")


def test_native_add_cookies_seeds_jar_for_subdomain():
    from urllib.request import Request

    from wafer._native_tls import NativeTLSTransport

    t = NativeTLSTransport()
    t.add_cookies([
        {"name": "reese84", "value": "tok", "domain": ".realtor.ca",
         "path": "/", "secure": True, "expires": -1},
    ])
    # A .realtor.ca cookie must be sent to the api2 subdomain.
    req = Request("https://api2.realtor.ca/Location.svc/X")
    t._jar.add_cookie_header(req)
    assert "reese84=tok" in (req.get_header("Cookie") or "")


def test_imperva_embedder_helper_only_for_imperva():
    from wafer._challenge import ChallengeType

    session, _ = make_sync_session([])
    # Non-Imperva challenge -> no embedder regardless of headers.
    assert session._imperva_embedder(
        ChallengeType.CLOUDFLARE, URL, HDRS, {}
    ) is None
    # No browser solver -> no embedder (nothing to solve with).
    assert session._browser_solver is None
    assert session._imperva_embedder(
        ChallengeType.IMPERVA, URL, HDRS, {}
    ) is None


@pytest.mark.asyncio
async def test_async_browser_solve_uses_embedder_and_seeds_native():
    # The Error 15 fix: when the heavy path reaches the browser solve for an
    # api2 host, it must solve on the www *embedder* (not the API URL), seed
    # the native jar with the earned token, and NOT re-pin native (the retry
    # rides wreq, which carries the token).
    pytest.importorskip("wafer.browser")

    class _Solver:
        def __init__(self):
            self.calls = []

        def solve(self, url, challenge_type=None, timeout=None,
                  embedder=None, replay=None):
            self.calls.append({"url": url, "type": challenge_type,
                               "embedder": embedder})
            return SimpleNamespace(
                cookies=[{"name": "reese84", "value": "t",
                          "domain": ".realtor.ca", "path": "/", "expires": -1,
                          "secure": True, "httpOnly": True, "sameSite": "None"}],
                user_agent="Mozilla/5.0 Chrome/147.0.0.0",
                extras=None, response=None,
            )

        def close(self):
            pass

    solver = _Solver()
    session, client = make_async_session(
        [_imperva_403(), MockResponse(200, body='{"ok": 1}')],
        max_rotations=2, browser_solver=solver, use_cookie_jar=True,
    )
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([NATIVE_CHALLENGE] * 6)

    with patch("asyncio.sleep", new=AsyncMock()):
        resp = await session.get(URL, headers=HDRS)

    assert resp.status_code == 200
    # Solved on the www embedder, not the API URL.
    assert solver.calls[0]["embedder"] == "https://www.realtor.ca/"
    assert solver.calls[0]["type"] == "imperva"
    # Native jar seeded with the earned token...
    assert any(c["name"] == "reese84" for c in session._native_tls.seeded)
    # ...but the host is left un-pinned (retry rides wreq).
    assert "api2.realtor.ca" not in session._native_tls_domains


@pytest.mark.asyncio
async def test_embedder_solve_keeps_reese84_despite_api_host_cookie():
    # Regression (review High finding): the cookie filter must match the
    # registrable domain, not the exact host. The embedder earns reese84 on
    # .realtor.ca; if an api2.realtor.ca-scoped cookie is ALSO present, a
    # host-exact filter would match only that one, suppress the all-cookies
    # fallback, and silently DROP reese84 from both the wreq jar and native jar.
    pytest.importorskip("wafer.browser")

    class _Solver:
        def solve(self, url, challenge_type=None, timeout=None,
                  embedder=None, replay=None):
            return SimpleNamespace(
                cookies=[
                    {"name": "reese84", "value": "tok",
                     "domain": ".realtor.ca", "path": "/", "expires": -1,
                     "secure": True},
                    # host-scoped cookie that the old filter would match:
                    {"name": "incap_ses_1226_9", "value": "s",
                     "domain": "api2.realtor.ca", "path": "/", "expires": -1,
                     "secure": True},
                ],
                user_agent="Mozilla/5.0 Chrome/147.0.0.0",
                extras=None, response=None,
            )

        def close(self):
            pass

    session, _ = make_async_session(
        [_imperva_403(), MockResponse(200, body='{"ok": 1}')],
        max_rotations=2, browser_solver=_Solver(), use_cookie_jar=True,
    )
    session._native_tls_domains.add("api2.realtor.ca")
    session._native_tls = FakeNativeTransport([NATIVE_CHALLENGE] * 6)

    with patch("asyncio.sleep", new=AsyncMock()):
        await session.get(URL, headers=HDRS)

    seeded = {c["name"] for c in session._native_tls.seeded}
    assert "reese84" in seeded  # the token survived the filter
    assert "incap_ses_1226_9" in seeded


def test_browser_replay_descriptor():
    from wafer._challenge import ChallengeType  # noqa: F401

    session, _ = make_sync_session([])
    # GET: no body.
    r = session._browser_replay("GET", {})
    assert r == {
        "method": "GET", "body": None, "body_b64": None, "content_type": None,
        "body_unavailable": False, "headers": {}, "page_load": True,
        "follow_redirects": True, "max_redirects": 10, "redirects_left": 10,
    }
    # Redirects the session already followed come off the budget.
    assert session._browser_replay("GET", {}, None, 4)["redirects_left"] == 6
    assert session._browser_replay("GET", {}, None, 12)["redirects_left"] == 0
    # A multipart= body is wreq's own object and cannot be remade in a page.
    assert session._browser_replay("POST", {"multipart": object()})[
        "body_unavailable"
    ] is True
    # The caller's own request headers ride along (a Kasada signed replay
    # sends them).
    r = session._browser_replay("GET", {"bearer_auth": "t"}, {"client_id": "USBC"})
    assert r["headers"] == {"Authorization": "Bearer t", "client_id": "USBC"}
    # POST form: urlencoded body + content type, method upper-cased.
    r = session._browser_replay("post", {"form": {"Area": "Ottawa"}})
    assert r["method"] == "POST"
    assert r["body"] == "Area=Ottawa"
    assert r["content_type"] == "application/x-www-form-urlencoded"
    # POST json, as wreq wrote it.
    r = session._browser_replay("POST", {"json": {"a": 1}})
    assert r["content_type"] == "application/json"
    assert r["body"] == '{"a":1}'
    # A streamed body= was used up sending it: it cannot be remade.
    r = session._browser_replay("POST", {"body": iter([b"a", b"b"])})
    assert r["body_unavailable"] and r["body"] is None and r["body_b64"] is None


# ---------------------------------------------------------------------------
# Environment proxies
# ---------------------------------------------------------------------------


@pytest.fixture
def tunnel():
    """A loopback origin and an HTTP proxy in front of it: CONNECT tunnels,
    an absolute-form request is forwarded. Yields the two ports and the
    lists of proxy requests (CONNECT targets and absolute URLs) and origin
    requests."""
    import http.client
    import select
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlsplit

    connects: list[str] = []
    origin_hits: list[str] = []

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            origin_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "8")
            self.end_headers()
            self.wfile.write(b'{"ok":1}')

        def log_message(self, *args):
            pass

    class Connect(BaseHTTPRequestHandler):
        def do_CONNECT(self):
            connects.append(self.path)
            host, port = self.path.rsplit(":", 1)
            upstream = socket.create_connection((host, int(port)))
            self.send_response(200, "Connection established")
            self.end_headers()
            pair = [self.connection, upstream]
            done = False
            while not done:
                ready, _, _ = select.select(pair, [], [], 5)
                if not ready:
                    break
                for sock in ready:
                    data = sock.recv(65536)
                    if not data:
                        done = True
                        break
                    other = upstream if sock is self.connection else self.connection
                    other.sendall(data)
            upstream.close()

        def do_GET(self):
            connects.append(self.path)
            target = urlsplit(self.path)
            upstream = http.client.HTTPConnection(target.hostname, target.port)
            upstream.request("GET", target.path or "/")
            answer = upstream.getresponse()
            body = answer.read()
            self.send_response(answer.status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            upstream.close()

        def log_message(self, *args):
            pass

    servers = [
        ThreadingHTTPServer(("127.0.0.1", 0), Origin),
        ThreadingHTTPServer(("127.0.0.1", 0), Connect),
    ]
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield (
            servers[0].server_address[1],
            servers[1].server_address[1],
            connects,
            origin_hits,
        )
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()


@pytest.mark.parametrize("bypassed", [False, True])
def test_a_native_host_follows_the_environment_proxy(tunnel, monkeypatch, bypassed):
    # wreq sends this host through HTTP_PROXY; the native transport went
    # direct, from the address the proxy was hiding.
    from wafer import SyncSession

    origin_port, proxy_port, connects, origin_hits = tunnel
    for name in [n for n in os.environ if "proxy" in n.lower()]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy_port}")
    if bypassed:
        monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    session = SyncSession(max_retries=0)
    session._native_tls_domains.add("127.0.0.1")

    resp = session.get(f"http://127.0.0.1:{origin_port}/api")

    assert resp.status_code == 200
    assert origin_hits == ["/api"]
    # A plain-http URL goes to the proxy in absolute form, as wreq sends it.
    assert connects == ([] if bypassed else [f"http://127.0.0.1:{origin_port}/api"])


@pytest.fixture
def recording_proxy():
    """An HTTP proxy on loopback that records each request head verbatim and
    answers it itself; a CONNECT is answered and the tunnel closed. Yields
    the port and the list of heads."""
    import socket
    import threading

    heads: list[str] = []
    server = socket.create_server(("127.0.0.1", 0))

    def serve(conn):
        with conn:
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            heads.append(head)
            if head.startswith("CONNECT "):
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    def accept():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield server.getsockname()[1], heads
    finally:
        server.close()


def test_an_ipv6_host_keeps_its_brackets_in_the_host_header():
    # The native transport sent "Host: ::1:<port>", which names no host.
    import socket
    import threading

    from wafer._native_tls import NativeTLSTransport

    server = socket.create_server(("::1", 0), family=socket.AF_INET6)
    port = server.getsockname()[1]
    heads: list[bytes] = []

    def serve():
        conn, _ = server.accept()
        with conn:
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += conn.recv(65536)
            heads.append(buf)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

    threading.Thread(target=serve, daemon=True).start()
    try:
        NativeTLSTransport().request("GET", f"http://[::1]:{port}/x", {}, timeout=5)
    finally:
        server.close()
    assert f"\r\nHost: [::1]:{port}\r\n".encode() in heads[0]


@pytest.mark.parametrize(
    "url", ["http://plain.test:8080/a?b=1", "https://capture.test/a"]
)
def test_native_reaches_an_http_proxy_as_wreq_does(recording_proxy, url):
    # wreq sends a plain-http URL to an HTTP proxy in absolute form with the
    # proxy's credentials last; the native transport tunnelled it with
    # CONNECT. An https URL is a CONNECT on both, Host first (wreq 0.13 on
    # loopback, 2026-12-10).
    import wreq
    import wreq.blocking

    from wafer._native_tls import NativeTLSTransport

    port, heads = recording_proxy
    proxy = f"http://us%40r:p%3Ass@127.0.0.1:{port}"
    for send in (
        lambda: wreq.blocking.Client(proxies=[wreq.Proxy.all(proxy)]).get(url),
        lambda: NativeTLSTransport(proxy_url=proxy).request(
            "GET", url, {"Accept": "*/*"}, timeout=5
        ),
    ):
        try:
            send()
        except Exception:
            # The https tunnel closes before any TLS: only its CONNECT counts.
            assert url.startswith("https:")

    wreq_head, native_head = heads
    if url.startswith("https:"):
        assert native_head == wreq_head
    else:
        # The request line and the credentials; the rest is each transport's
        # own header set.
        assert native_head.split("\r\n")[0] == wreq_head.split("\r\n")[0]
        assert native_head.split("\r\n")[-1] == wreq_head.split("\r\n")[-1]
        assert wreq_head.endswith("proxy-authorization: Basic dXNAcjpwOnNz")


@pytest.mark.parametrize(
    "url",
    ["https://bücher.test/a", "http://bücher.test/a?b=1", "https://straße.test/a"],
)
def test_an_idn_host_reaches_the_proxy_as_wreq_names_it(recording_proxy, url):
    # wreq names an IDN host in punycode on the CONNECT line, the Host header
    # and the absolute-form request line, ß and all (UTS 46: straße.test is
    # xn--strae-oqa.test, not strasse.test). The native transport sent the
    # Unicode host as a latin-1 Host header, and failed on an http:// URL.
    import wreq
    import wreq.blocking

    from wafer._native_tls import NativeTLSTransport

    port, heads = recording_proxy
    proxy = f"http://u:p@127.0.0.1:{port}"
    for send in (
        lambda: wreq.blocking.Client(proxies=[wreq.Proxy.all(proxy)]).get(url),
        lambda: NativeTLSTransport(proxy_url=proxy).request(
            "GET", url, {"Accept": "*/*"}, timeout=5
        ),
    ):
        try:
            send()
        except Exception:
            # The https tunnel closes before any TLS: only its CONNECT counts.
            assert url.startswith("https:")

    wreq_head, native_head = heads
    assert "xn--" in wreq_head.split("\r\n")[0]
    if url.startswith("https:"):
        assert native_head == wreq_head
    else:
        native_lines, wreq_lines = native_head.split("\r\n"), wreq_head.split("\r\n")
        assert native_lines[0] == wreq_lines[0]
        host = next(line for line in wreq_lines if line.lower().startswith("host:"))
        assert native_lines[1].lower() == host.lower()


@pytest.mark.parametrize("proxied", [False, True])
@pytest.mark.parametrize("own", [None, "Bearer mine"])
def test_a_urls_credentials_go_as_wreq_sends_them(recording_proxy, proxied, own):
    # wreq sends a URL's user:password as Basic credentials, percent-decoded,
    # unless the request has its own Authorization; the native transport left
    # them out. Neither puts them in the request line or Host.
    import wreq
    import wreq.blocking

    from wafer._native_tls import NativeTLSTransport

    port, heads = recording_proxy
    host = "plain.test:8080" if proxied else f"127.0.0.1:{port}"
    url = f"http://us%40r:p%3Ass@{host}/a?b=1"
    proxy = f"http://127.0.0.1:{port}" if proxied else None
    headers = {"Accept": "*/*", **({"Authorization": own} if own else {})}
    route = {"proxies": [wreq.Proxy.all(proxy)]} if proxy else {"no_proxy": True}
    wreq.blocking.Client(**route).get(url, headers=headers)
    NativeTLSTransport(proxy_url=proxy).request("GET", url, headers, timeout=5)

    def wire(head):
        lines = head.split("\r\n")
        named = [line.split(":", 1) for line in lines[1:]]
        return (
            lines[0],
            [v.strip() for k, v in named if k.lower() == "host"],
            [v.strip() for k, v in named if k.lower() == "authorization"],
        )

    wreq_wire, native_wire = (wire(head) for head in heads)
    assert native_wire == wreq_wire
    assert wreq_wire[2] == [own or "Basic dXNAcjpwOnNz"]


@pytest.mark.parametrize("method, status, then", FETCH_REDIRECT_METHODS)
def test_native_redirects_change_the_method_as_fetch_does(method, status, then):
    # The native transport made every method but GET and HEAD a GET on a 301
    # or 302, dropping the body of a PUT, DELETE or PATCH a 301 moved.
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from wafer._native_tls import NativeTLSTransport

    seen = []

    class Origin(BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            seen.append((self.command, self.path, self.rfile.read(length)))
            self.send_response(status if self.path == "/old" else 200)
            if self.path == "/old":
                self.send_header("Location", "/new")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _answer

        def log_message(self, *args):
            pass

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    try:
        NativeTLSTransport().request(
            method,
            f"http://127.0.0.1:{origin.server_address[1]}/old",
            {"Content-Type": "text/plain"},
            body=b"x",
            timeout=5,
        )
    finally:
        origin.shutdown()
        origin.server_close()
    assert seen == [
        (method, "/old", b"x"),
        (then, "/new", b"x" if then == method else b""),
    ]


def test_a_cookie_earned_at_a_url_with_credentials_is_the_hosts(recording_proxy):
    # The jar read the host of http://user:pw@host/ as "user:pw@host": a
    # cookie the host holds (a browser-earned token included) never went to
    # such a URL, and one it set there went nowhere else.
    from wafer._native_tls import NativeTLSTransport

    port, heads = recording_proxy
    transport = NativeTLSTransport()
    transport.add_cookies(
        [{"name": "seeded", "value": "1", "domain": "127.0.0.1", "secure": False}]
    )
    transport.request("GET", f"http://user:pw@127.0.0.1:{port}/a", {}, timeout=5)

    assert "\r\nCookie: seeded=1" in heads[0]
