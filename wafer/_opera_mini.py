"""Opera Mini Extreme mode profile — identity generation and HTTP transport.

Opera Mini in Extreme/Mini mode routes through Opera's Presto proxy servers,
which render pages server-side and return compressed OBML. Google detects the
Presto UA string and serves server-rendered result HTML instead of the
JS-required shell served to Chrome/Chromium.

This module generates realistic Opera Mini header sets with:
- Confirmed real Opera Mini client versions (from APKMirror + real UA captures)
- Confirmed real device models (from whatmyuseragent.com + StatCounter Africa)
- Confirmed real server/transcoder versions (from live UA captures)
- Correlated device + stock Chrome versions (reflects emerging market update lag)
- Randomized X-OperaMini-Features per device capability

HTTP transport: bypasses wreq entirely, using Python's urllib (system OpenSSL).
This gives perfect header control (no Chrome Sec-Ch-Ua/Sec-Fetch-* leakage)
and a more realistic TLS fingerprint — real Opera Mini routes through
nginx/OpenSSL proxy infrastructure, not BoringSSL/Chrome.
"""

import gzip
import http.client
import io
import logging
import random
import socket
import ssl
import urllib.error
import zlib
from datetime import date
from http.cookiejar import CookieJar
from urllib.parse import urlsplit
from urllib.request import (
    BaseHandler,
    HTTPCookieProcessor,
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from wafer._proxy import EnvProxies, EnvProxyHandler, SessionProxyHandler
from wafer._urls import split_userinfo

logger = logging.getLogger("wafer")

# ---------------------------------------------------------------------------
# Frozen components (haven't changed since 2015, unlikely to ever change)
# ---------------------------------------------------------------------------
_PRESTO_VERSION = "2.12.423"      # Server-side rendering engine
_EQUIV_DESKTOP = "12.16"          # Equivalent desktop Opera version (frozen)

# ---------------------------------------------------------------------------
# Confirmed Opera Mini client versions (proxy-mode Presto UA format)
#
# Sources: APKMirror release dates + real UA captures on whatmyuseragent.com
# and useragents.io. Format: MAJOR.MINOR.2254 (2254 is fixed product line).
# All entries confirmed from real data — no guessed/extrapolated versions.
# ---------------------------------------------------------------------------
_OM_VERSIONS = [
    "98.0.2254",   # Feb 2026 (APKMirror, useragents.io)
    "97.1.2254",   # Feb 2026 (APKMirror, whatmyuseragent)
    "97.0.2254",   # Dec 2025 (APKMirror)
    "96.1.2254",   # Dec 2025 (useragents.io)
    "96.0.2254",   # Oct 2025 (APKMirror)
    "95.0.2254",   # Sep 2025 (APKMirror)
    "94.0.2254",   # Aug 2025 (APKMirror)
    "93.0.2254",   # Jul 2025 (whatmyuseragent)
    "92.0.2254",   # Jun 2025 (whatmyuseragent)
    "91.0.2254",   # May 2025 (whatmyuseragent)
    "90.1.2254",   # Apr 2025 (whatmyuseragent)
    "90.0.2254",   # Apr 2025 (whatmyuseragent)
    "89.0.2254",   # Mar 2025 (APKMirror)
    "88.0.2254",   # Feb 2025 (whatmyuseragent)
    "87.1.2254",   # Dec 2024 (whatmyuseragent)
    "87.0.2254",   # Dec 2024 (whatmyuseragent)
    "86.0.2254",   # Dec 2024 (whatmyuseragent)
    "85.0.2254",   # Oct 2024 (whatmyuseragent)
    "84.0.2254",   # Aug 2024 (whatmyuseragent)
    "83.1.2254",   # Jul 2024 (whatmyuseragent)
]

# ---------------------------------------------------------------------------
# Confirmed server/transcoder proxy versions from real UAs.
# These appear after the slash: Opera Mini/XX.X.2254/SERVER_VERSION.
# Server updates independently — newer versions appear with older clients.
#
# Sources: whatmyuseragent.com, useragents.io
# ---------------------------------------------------------------------------
_SERVER_VERSIONS = [
    "191.396",   # newest; seen with 96.1, 98.0
    "191.379",   # most common; seen with 71-93, widespread
    "191.376",   # seen with 87.1, 88.0
    "191.370",   # seen with 80.0, 87.0, 88.0
    "191.361",   # seen with 80.0, 85.0, 86.0, 87.1
    "191.359",   # seen with 84.0, 85.0
    "191.356",   # seen with 85.0
    "191.347",   # seen with 82.0, 83.0, 83.1, 84.0
    "191.343",   # seen with 80.0
    "191.340",   # seen with 78.0, 79.0, 80.0
]

# Weight toward newer/common server versions
_SERVER_VERSION_WEIGHTS = [
    3,   # 191.396
    10,  # 191.379 (dominant)
    2,   # 191.376
    2,   # 191.370
    2,   # 191.361
    1,   # 191.359
    1,   # 191.356
    1,   # 191.347
    1,   # 191.343
    1,   # 191.340
]

# ---------------------------------------------------------------------------
# Chrome version derivation for Device-Stock-UA
# ---------------------------------------------------------------------------

# Anchor: Chrome 133 released ~Jan 15, 2025
_CHROME_ANCHOR_VERSION = 133
_CHROME_ANCHOR_DATE = date(2025, 1, 15)
_CHROME_BUILD_ANCHOR = 6099       # Chrome 120.0.6099.x
_CHROME_BUILD_PER_VER = 65        # ~65 build increment per major version


def _stock_chrome_ua(model: str, android_ver: int, lag_months: int) -> str:
    """Generate a stock device Chrome UA with realistic version lag.

    Emerging market Opera Mini users typically lag 3-12 months behind
    the latest Chrome due to manual/delayed updates.
    """
    today = date.today()
    months = (
        (today.year - _CHROME_ANCHOR_DATE.year) * 12
        + (today.month - _CHROME_ANCHOR_DATE.month)
    )
    chrome_ver = _CHROME_ANCHOR_VERSION + max(months - lag_months, 0)
    build = _CHROME_BUILD_ANCHOR + (chrome_ver - 120) * _CHROME_BUILD_PER_VER
    patches = [144, 105, 193, 143, 112, 101, 164, 127]
    patch = patches[chrome_ver % len(patches)]
    return (
        f"Mozilla/5.0 (Linux; Android {android_ver}; {model}) "
        f"AppleWebKit/537.36 (KHTML, like Gecko) "
        f"Chrome/{chrome_ver}.0.{build}.{patch} Mobile Safari/537.36"
    )


# ---------------------------------------------------------------------------
# Device pool — confirmed from real Opera Mini user agents
#
# Sources:
#   whatmyuseragent.com (real UAs per device model)
#   StatCounter Africa (vendor + Android version share, Jan 2026)
#   Counterpoint/IDC Africa smartphone shipments 2024
#   GSMArena device specs (model codes, Android versions)
#   APKMirror (Opera Mini release versions)
#
# Format: (build_model, x_operamini_phone, android_version)
# ---------------------------------------------------------------------------
_DEVICES = [
    # Samsung (~35% Africa web traffic, StatCounter Jan 2026)
    ("SM-A065F",  "Samsung # SM-A065F",  14),   # Galaxy A06 — #1 seller SA 2025
    ("SM-A155F",  "Samsung # SM-A155F",  14),   # Galaxy A15 — top seller Africa
    ("SM-A057F",  "Samsung # SM-A057F",  14),   # Galaxy A05s — budget
    ("SM-A145F",  "Samsung # SM-A145F",  14),   # Galaxy A14 — huge installed base
    ("SM-A515F",  "Samsung # SM-A515F",  13),   # Galaxy A51 — legacy mid-range
    ("SM-A127F",  "Samsung # SM-A127F",  13),   # Galaxy A12 Exynos — massive base
    ("SM-A125F",  "Samsung # SM-A125F",  12),   # Galaxy A12 Snapdragon
    ("SM-A346E",  "Samsung # SM-A346E",  14),   # Galaxy A34 5G — mid-range
    # TECNO (Transsion #1 vendor Africa by units, IDC 2024)
    ("TECNO KJ5",  "TECNO # TECNO KJ5",  13),  # Spark 20 — mega-seller
    ("TECNO CK6",  "TECNO # TECNO CK6",  13),  # Camon 20 — mid-range flagship
    ("TECNO BG6h", "TECNO # TECNO BG6h", 13),  # Pop 8 — ultra-budget
    ("TECNO KI5",  "TECNO # TECNO KI5",  12),  # Spark Go 2023
    ("TECNO BF7",  "TECNO # TECNO BF7",  13),  # Spark Go 2024
    # Infinix (Transsion sub-brand)
    ("Infinix X6528", "Infinix # Infinix X6528", 13),  # Hot 40i — budget
    ("Infinix X6836", "Infinix # Infinix X6836", 13),  # Hot 40
    ("Infinix X6525", "Infinix # Infinix X6525", 13),  # Smart 8
    # Xiaomi (7.6% Africa web traffic)
    ("23028RNCAG", "Xiaomi # Redmi Note 12", 13),
    ("23053RN02A", "Xiaomi # Redmi 12",      14),
    # itel (Transsion ultra-budget brand)
    ("itel A665L", "itel # itel A665L",  13),   # A70
    ("itel P662L", "itel # itel P662L",  12),   # P40
    # Nokia (HMD budget)
    ("Nokia C22",  "Nokia # Nokia C22",  13),
]

# Feature set combinations (varies by device capability)
_FEATURE_SETS = [
    "advanced, file_system, secure, touch, viewport",
    "advanced, camera, file_system, secure, touch, viewport",
    "advanced, camera, download, file_system, secure, touch, viewport",
    "advanced, download, file_system, routing, secure, touch, viewport",
    "advanced, camera, download, file_system, folding, secure, touch, viewport",
]

# Chrome version lag tiers (months behind latest)
# Reflects emerging market update behavior
_LAG_TIERS = [3, 7, 12]

# Locales weighted by Opera Mini's actual user geography.
# Opera Mini is dominant in Africa, India, SE Asia, Russia, Eastern Europe.
_LOCALES = [
    "en", "en", "en",           # English (global)
    "id",                        # Indonesian (huge user base)
    "ru",                        # Russian
    "vi",                        # Vietnamese
    "fr",                        # French (West Africa)
    "tr",                        # Turkish
    "uk",                        # Ukrainian
    "th",                        # Thai
    "pl",                        # Polish
]

# Accept-Language with region codes to avoid duplicate bare tags.
# e.g. "fr-FR,fr;q=0.9,en;q=0.5" not "fr,fr;q=0.9,en;q=0.5".
_LOCALE_ACCEPT_LANG = {
    "en": "en-US,en;q=0.9",
    "id": "id-ID,id;q=0.9,en;q=0.5",
    "ru": "ru-RU,ru;q=0.9,en;q=0.5",
    "vi": "vi-VN,vi;q=0.9,en;q=0.5",
    "fr": "fr-FR,fr;q=0.9,en;q=0.5",
    "tr": "tr-TR,tr;q=0.9,en;q=0.5",
    "uk": "uk-UA,uk;q=0.9,en;q=0.5",
    "th": "th-TH,th;q=0.9,en;q=0.5",
    "pl": "pl-PL,pl;q=0.9,en;q=0.5",
}


class _NoRedirectHandler(HTTPRedirectHandler):
    """Redirect handler that refuses to follow, letting urllib raise."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_CREDENTIAL_HEADERS = ("authorization", "cookie", "proxy-authorization")


class _HopPacing(BaseHandler):
    """Paces every hop urllib sends with the request's ``HopPacer`` (its
    ``_wafer_pace``; the redirect handler hands it to each next hop): the
    wait before the hop goes out, the record when its response is in."""

    # Responses are seen before HTTPErrorProcessor (1000) turns a 3xx into
    # the next hop's request, so each hop is recorded before the next waits.
    handler_order = 900

    def http_request(self, req):
        pace = getattr(req, "_wafer_pace", None)
        if pace is not None:
            pace.before(req.full_url)
        return req

    def http_response(self, req, response):
        pace = getattr(req, "_wafer_pace", None)
        if pace is not None:
            pace.after(req.full_url)
        return response

    https_request = http_request
    https_response = http_response


class _SafeRedirectHandler(HTTPRedirectHandler):
    """urllib's redirects, held to the wreq path's rules.

    The stock handler copies every header to the next hop whatever its host
    or scheme, and follows to ftp://, which bypasses the pins and the proxy.
    Only http(s) is followed, and credentials stay with their origin (see
    BaseSession._redirect_drops_credentials).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme.lower() not in ("http", "https"):
            return None
        from wafer._base import BaseSession, _without_trailing_dot

        # A host without its trailing dot, as every hop wafer sends.
        newurl = _without_trailing_dot(newurl)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None

        if BaseSession._redirect_drops_credentials(req.full_url, newurl):
            for store in (new.headers, new.unredirected_hdrs):
                for name in [k for k in store if k.lower() in _CREDENTIAL_HEADERS]:
                    del store[name]
        new._wafer_pace = getattr(req, "_wafer_pace", None)
        return new


class _PinnedHTTPHandler(HTTPHandler):
    """urllib's HTTP handler with the session's resolve= pins applied."""

    def __init__(self, resolve: dict[str, list[str]]):
        super().__init__()
        self._resolve = resolve

    def http_open(self, req):
        return self.do_open(self._connection, req)

    def _connection(self, host, **kwargs):
        from wafer._native_tls import pin_connection

        conn = http.client.HTTPConnection(host, **kwargs)
        pin_connection(conn, conn.host, conn.port, self._resolve)
        return conn


class _PinnedHTTPSHandler(HTTPSHandler):
    """urllib's HTTPS handler with the session's resolve= pins applied."""

    def __init__(self, context: ssl.SSLContext, resolve: dict[str, list[str]]):
        super().__init__(context=context)
        self._resolve = resolve

    def https_open(self, req):
        return self.do_open(self._connection, req, context=self._context)

    def _connection(self, host, **kwargs):
        from wafer._native_tls import pin_connection

        conn = http.client.HTTPSConnection(host, **kwargs)
        pin_connection(conn, conn.host, conn.port, self._resolve)
        return conn


def _opener(*handlers):
    """An opener that adds none of urllib's own headers: a request with no
    User-Agent (its "" keeps Opera Mini's off) went out as
    ``Python-urllib/3.x``."""
    opener = build_opener(*handlers)
    opener.addheaders = []
    return opener


class OperaMiniIdentity:
    """A bound Opera Mini device identity for a session.

    Created once per session. Device, locale, and features are fixed for the
    session lifetime (a real phone doesn't change identity mid-session).
    Server version varies per-request (different proxy instances).
    """

    def __init__(self):
        self.om_version = random.choice(_OM_VERSIONS)
        model, self.phone_header, android_ver = random.choice(_DEVICES)
        lag = random.choice(_LAG_TIERS)
        self.stock_ua = _stock_chrome_ua(model, android_ver, lag)
        self.features = random.choice(_FEATURE_SETS)
        self._locale = random.choice(_LOCALES)
        self._accept_lang = _LOCALE_ACCEPT_LANG[self._locale]

        # ~40% of real UAs include "Android {ver}", rest just "Android"
        if random.random() < 0.4:
            self._platform = f"Android {android_ver}"
        else:
            self._platform = "Android"

        # HTTP transport: stdlib urllib with system OpenSSL.
        # Gives perfect header control and realistic TLS fingerprint.
        from wafer._base import _system_ssl_context

        self._ssl_ctx = _system_ssl_context()
        self._cookie_jar = CookieJar()
        self.use_transport(None, {})

    def use_transport(
        self,
        proxy_url: str | None,
        resolve: dict[str, list[str]],
        env: EnvProxies | None = None,
    ) -> None:
        """Apply the session's ``proxy=`` and ``resolve=`` to this transport.

        urllib knew neither: a ``proxy=`` session sent Opera Mini requests
        direct from the real address, and a ``resolve=`` session resolved the
        host through real DNS, bypassing the pin (2026-12-09, loopback tests).
        urllib can only reach a proxy over plain HTTP, so any other scheme is
        refused rather than sent direct. With pins and no proxy, environment
        and OS proxy settings are switched off, as on the wreq path, since a
        proxy resolves the host itself.

        With neither, the environment's proxies apply by wreq's rules
        (*env*, read now when not given), not urllib's: urllib ignored
        ALL_PROXY, matched NO_PROXY differently and read the macOS system
        settings, so the same session's requests left by different routes.
        """
        transport: list = []
        if proxy_url:
            scheme = proxy_url.split("://", 1)[0].lower() if "://" in proxy_url else ""
            if scheme != "http":
                # The scheme only: the URL can carry the proxy's credentials.
                raise ValueError(
                    "Profile.OPERA_MINI reaches a proxy through urllib, which "
                    "supports only http:// proxies; got "
                    + (repr(scheme) if scheme else "a URL with no scheme")
                )
            transport.append(
                SessionProxyHandler({"http": proxy_url, "https": proxy_url})
            )
        elif resolve:
            transport.append(ProxyHandler({}))
        else:
            transport.append(
                EnvProxyHandler(EnvProxies.from_environ() if env is None else env)
            )
        if resolve and not proxy_url:
            transport.append(_PinnedHTTPHandler(resolve))
            transport.append(_PinnedHTTPSHandler(self._ssl_ctx, resolve))
        else:
            transport.append(HTTPSHandler(context=self._ssl_ctx))
        self._transport = transport
        self._build_openers()

    def _build_openers(self) -> None:
        self._opener = _opener(
            *self._transport,
            HTTPCookieProcessor(self._cookie_jar),
            _SafeRedirectHandler(),
            _HopPacing(),
        )
        self._no_redirect_opener = _opener(
            *self._transport,
            HTTPCookieProcessor(self._cookie_jar),
            _NoRedirectHandler,
            _HopPacing(),
        )

    def _build_ua(self) -> str:
        """Build UA string with a random server version (varies per request).

        Real Opera Mini routes through a pool of transcoder proxy servers,
        each running a slightly different build. The server version in the
        UA string changes between requests.
        """
        server_ver = random.choices(
            _SERVER_VERSIONS, weights=_SERVER_VERSION_WEIGHTS, k=1
        )[0]
        return (
            f"Opera/9.80 ({self._platform}; Opera Mini/"
            f"{self.om_version}/{server_ver}; U; {self._locale}) "
            f"Presto/{_PRESTO_VERSION} Version/{_EQUIV_DESKTOP}"
        )

    @property
    def user_agent(self) -> str:
        """Current UA string (server version varies per access)."""
        return self._build_ua()

    def headers(self) -> dict[str, str]:
        """Return the full Opera Mini header set for this identity."""
        return {
            "User-Agent": self._build_ua(),
            "Accept": (
                "text/html, application/xml;q=0.9, application/xhtml+xml, "
                "image/png, image/webp, image/jpeg, image/gif, "
                "image/x-xbitmap, */*;q=0.1"
            ),
            "Accept-Language": self._accept_lang,
            "Accept-Encoding": "deflate, gzip, x-gzip, identity, *;q=0",
            "Connection": "Keep-Alive",
            "X-OperaMini-Features": self.features,
            "X-OperaMini-Phone": self.phone_header,
            "X-OperaMini-Phone-UA": self.stock_ua,
            "Device-Stock-UA": self.stock_ua,
        }

    def request(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
        max_size: int | None = None,
        follow_redirects: bool = True,
        max_redirects: int = 10,
        pace=None,
    ) -> tuple[int, dict[str, str], bytes, str, list[str]]:
        """Send an HTTP GET via stdlib urllib (bypasses wreq).

        *pace* (a ``wafer._ratelimit.HopPacer``) paces every hop, redirects
        included, by the session's rate limiter.

        Returns (status_code, headers_dict, body_bytes, final_url,
        set_cookies). body_bytes is the decompressed body - the caller
        builds a WaferResponse with text=None so charset resolution
        happens lazily (header/meta-tag aware, not hardcoded UTF-8) and
        binary bodies survive byte-exact. final_url reflects the actual
        URL after any redirects (for SSRF checks). set_cookies holds the
        individual Set-Cookie header values (the flat headers_dict joins
        multi-value headers with "; ", which is lossy for Set-Cookie).
        Uses system OpenSSL for TLS - no Chrome header leakage,
        more realistic fingerprint for Opera Mini proxy.

        ``max_size`` (bytes) caps the response body: an over-cap declared
        Content-Length short-circuits before reading, the wire read is
        bounded, and the decompressor output is bounded too (gzip-bomb
        safe). ``ResponseTooLarge`` is raised when exceeded. ``None``
        (default) = no cap, behavior byte-identical to before.
        """
        if urlsplit(url).scheme.lower() not in ("http", "https"):
            # urllib would read a file:// URL off disk, or dial ftp:// past
            # the session's pins and proxy; Opera Mini fetches web pages.
            from wafer._errors import ConnectionFailed

            raise ConnectionFailed(url, "Opera Mini fetches only http(s) URLs")
        from wafer._base import _ascii_wire_url, _headers_over
        from wafer._urls import url_for_log

        # The URL's credentials go as wreq sends them, in Authorization,
        # unless the request has its own; never in the URL urllib reads.
        bare, userinfo_auth = split_userinfo(url)
        try:
            # As the browser writes it; urllib refused a path past ASCII and
            # sent an IDN host by IDNA 2003 (straße.test as strasse.test).
            wire = _ascii_wire_url(bare)
        except (UnicodeError, ValueError):
            from wafer._errors import ConnectionFailed

            raise ConnectionFailed(url, "the host name cannot be encoded") from None
        # The request's headers replace this identity's under any spelling. A
        # "" keeps that header off the wire (a URL's credentials too, for
        # Authorization), as on the wreq path, except Accept-Encoding, which
        # keeps the identity's as wreq keeps its own.
        merged = _headers_over(
            self.headers(),
            {
                k: v
                for k, v in (headers or {}).items()
                if not (v == "" and k.lower() == "accept-encoding")
            },
        )
        if userinfo_auth and not any(k.lower() == "authorization" for k in merged):
            merged["Authorization"] = userinfo_auth

        req = Request(wire)
        for k, v in merged.items():
            if v != "":
                req.add_header(k, v)
        req._wafer_pace = pace

        if not follow_redirects:
            opener = self._no_redirect_opener
        elif max_redirects != 10:
            handler = _SafeRedirectHandler()
            handler.max_redirections = max_redirects
            opener = _opener(
                *self._transport,
                HTTPCookieProcessor(self._cookie_jar),
                handler,
                _HopPacing(),
            )
        else:
            opener = self._opener

        logger.debug("Opera Mini GET %s", url_for_log(url))
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            # urllib raises on non-2xx. Catch and return as normal
            # response so callers get a WaferResponse (same as Chrome path).
            resp = e
        except socket.timeout as e:
            from wafer._errors import WaferTimeout

            raise WaferTimeout(url, timeout) from e
        except urllib.error.URLError as e:
            # urllib surfaces CONNECT-phase timeouts as URLError(reason=
            # TimeoutError) rather than raising socket.timeout directly
            # (only read timeouts do). Unwrap so a hang past the budget is
            # WaferTimeout, never ConnectionFailed (total-budget rule).
            if isinstance(e.reason, TimeoutError):
                from wafer._errors import WaferTimeout

                raise WaferTimeout(url, timeout) from e
            from wafer._errors import ConnectionFailed

            raise ConnectionFailed(url, str(e.reason)) from e

        # Content-Length short-circuit: declared length over the cap aborts
        # before reading the body at all.
        if max_size is not None:
            declared = resp.headers.get("Content-Length")
            if declared is not None:
                try:
                    declared_n = int(declared)
                except (TypeError, ValueError):
                    declared_n = None
                if declared_n is not None and declared_n > max_size:
                    from wafer._errors import ResponseTooLarge

                    raise ResponseTooLarge(url, declared_n, max_size)

        try:
            if max_size is None:
                raw = resp.read()
            else:
                # Bounded chunked read: stop once the running total passes
                # the cap (the compressed body is never fully buffered).
                chunks = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    chunks.append(chunk)
                    if total > max_size:
                        from wafer._errors import ResponseTooLarge

                        raise ResponseTooLarge(url, total, max_size)
                raw = b"".join(chunks)
        except socket.timeout as e:
            from wafer._errors import WaferTimeout

            raise WaferTimeout(url, timeout) from e
        except OSError as e:
            from wafer._errors import ConnectionFailed

            raise ConnectionFailed(url, str(e)) from e
        encoding = resp.headers.get("Content-Encoding", "")
        if encoding in ("gzip", "x-gzip"):
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                    if max_size is None:
                        raw = gz.read()
                    else:
                        # Bound the decompressed output too: read at most
                        # cap+1 bytes so a gzip-bomb can't expand past the
                        # cap (the full expansion is never buffered).
                        out = gz.read(max_size + 1)
                        if len(out) > max_size:
                            from wafer._errors import ResponseTooLarge

                            raise ResponseTooLarge(url, len(out), max_size)
                        raw = out
            except (gzip.BadGzipFile, EOFError, OSError):
                pass  # return raw bytes — will decode with replacement
        elif encoding == "deflate":
            for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    if max_size is None:
                        raw = zlib.decompress(raw, wbits)
                    else:
                        dec = zlib.decompressobj(wbits)
                        out = dec.decompress(raw, max_size + 1)
                        # Over the cap if the output already exceeds it, or
                        # if zlib stopped at the cap+1 limit with input still
                        # pending (unconsumed_tail) -> a larger body.
                        if len(out) > max_size or dec.unconsumed_tail:
                            from wafer._errors import ResponseTooLarge

                            raise ResponseTooLarge(url, len(out), max_size)
                        raw = out
                    break
                except zlib.error:
                    continue  # try raw deflate, then return raw bytes

        resp_headers: dict[str, str] = {}
        set_cookies: list[str] = []
        for k, v in resp.headers.items():
            kl = k.lower()
            if kl == "set-cookie":
                set_cookies.append(v)
            # Join duplicate headers instead of last-wins overwrite.
            resp_headers[kl] = (
                resp_headers[kl] + "; " + v if kl in resp_headers else v
            )
        # Your spelling unless a redirect moved the request elsewhere.
        final_url = resp.url if resp.url and resp.url != wire else url
        return resp.status, resp_headers, raw, final_url, set_cookies
