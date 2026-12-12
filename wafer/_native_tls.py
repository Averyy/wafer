"""Native-TLS fallback transport (stdlib http.client over system OpenSSL).

Some WAFs fingerprint the TLS stack itself. Imperva/Incapsula in
particular challenges BoringSSL-based clients (which is what wreq, and
therefore every Chrome/Safari/Edge emulation, is) and gives a free pass
to generic OpenSSL clients that arrive *without* ``Sec-Fetch-*`` headers
— i.e. things that look like a plain HTTP/API client rather than a
browser impersonator. A real browser passes by running the WAF's JS
sensor (reese84) to earn a token; a curl/urllib client is simply not held
to that standard.

wreq cannot produce an OpenSSL fingerprint, so wafer reaches for Python's
stdlib over system OpenSSL (same as curl) when it detects a site doing
this. We drive ``http.client`` directly rather than ``urllib.request``
because urllib leaves an unmistakable fingerprint on the wire: it emits
``Accept-Encoding: identity`` and ``Content-Length`` *before* ``Host``
(real clients send ``Host`` first) plus ``Connection: close``. Imperva
flags that the moment a request looks non-trivial (notably POSTs). Driving
http.client lets us send a curl-identical request: ``Host`` first, the
exact minimal header set in order, no urllib tells.

This is a last-resort fallback, wired in only when a challenge that wafer
would otherwise have to browser-solve is detected (see ``_async``/``_sync``
Imperva handling). It is not a general request path. A per-session cookie
jar persists WAF cookies across a multi-call flow.
"""

import gzip
import http.client
import io
import logging
import socket
import time
import zlib
from http.cookiejar import Cookie, CookieJar
from urllib.parse import urljoin, urlparse
from urllib.request import Request as _CookieRequest

logger = logging.getLogger("wafer")

# Max times the sticky path retries a pinned host's native request when it
# hits a transient (rate-based) Imperva challenge before giving up. Backs off
# between tries; OpenSSL is the only path that works for a pinned host, so
# retrying native beats reverting to wreq (which is always challenged).
NATIVE_MAX_RETRIES = 3

# Header name prefixes that betray a Chromium browser context.
_BROWSER_ONLY_PREFIXES = ("sec-fetch-", "sec-ch-ua")

# Exact header names to strip. Beyond the obvious navigation-only ones, this
# drops Accept-Language and Accept-Encoding: live testing on api2.realtor.ca
# showed that under WAF rate pressure Imperva challenges an OpenSSL client
# the moment it sends those browser-typical headers, while waving through the
# bare "API client" shape (curl's default: UA + Origin + Referer + Accept).
# So we present exactly that minimal set. Omitting Accept-Encoding also means
# the server replies uncompressed, so no br/zstd we couldn't decode.
_NAV_ONLY_HEADERS = (
    "upgrade-insecure-requests",
    "cache-control",
    "priority",
    "accept-language",
    "accept-encoding",
    # Stripped because we set these ourselves, in order, on the wire.
    "host",
    "content-length",
    "connection",
    "cookie",
)

_REDIRECT_CODES = (301, 302, 303, 307, 308)


def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    """Reduce a header set to the minimal generic-HTTP-client shape.

    Strips browser-fingerprint headers (Sec-Fetch-*, Sec-Ch-Ua) and the
    browser-typical Accept-Language / Accept-Encoding / navigation headers,
    leaving the bare set (UA, Origin, Referer, Accept) that Imperva treats
    as a low-risk API client even under rate pressure. Connection-managed
    headers (Host, Content-Length, Connection, Cookie) are dropped too -
    the transport sets them itself, in the right order.
    """
    out: dict[str, str] = {}
    for k, v in headers.items():
        kl = k.lower()
        if kl.startswith(_BROWSER_ONLY_PREFIXES):
            continue
        if kl in _NAV_ONLY_HEADERS:
            continue
        out[k] = v
    return out


def _decompress(
    raw: bytes, encoding: str, url: str = "", max_size: int | None = None
) -> bytes:
    """Decode gzip/deflate response bodies; return raw on any failure.

    When ``max_size`` is set, the *decompressed* output is bounded: at most
    ``max_size + 1`` bytes are produced, and if the decompressor yields more
    (a compression bomb that would expand a tiny body past the cap) a
    ``ResponseTooLarge`` is raised instead of buffering the full expansion.
    ``max_size is None`` leaves the output byte-identical to before.
    """
    enc = encoding.lower()
    if enc in ("gzip", "x-gzip"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                if max_size is None:
                    return gz.read()
                # Read at most cap+1 bytes: if the decompressor produced
                # more than that, the body is over the cap (bomb-safe -
                # the full expansion is never buffered).
                out = gz.read(max_size + 1)
                if len(out) > max_size:
                    from wafer._errors import ResponseTooLarge

                    raise ResponseTooLarge(url, len(out), max_size)
                return out
        except (gzip.BadGzipFile, EOFError, OSError):
            return raw
    if enc == "deflate":
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                if max_size is None:
                    return zlib.decompress(raw, wbits)
                # Incremental inflate with a max-length cap: decompressobj
                # lets us stop after cap+1 bytes regardless of input size.
                dec = zlib.decompressobj(wbits)
                out = dec.decompress(raw, max_size + 1)
                # Over the cap if the output already exceeds it, or if zlib
                # stopped at the cap+1 limit with input still pending
                # (unconsumed_tail) -> a larger body was being produced.
                if len(out) > max_size or dec.unconsumed_tail:
                    from wafer._errors import ResponseTooLarge

                    raise ResponseTooLarge(url, len(out), max_size)
                return out
            except zlib.error:
                continue
        return raw
    return raw


def _with_authorization(headers: dict[str, str], value: str) -> dict[str, str]:
    """*headers* with ``Authorization: value`` where the session puts its own
    credentials (``BaseSession._native_prepare``): after User-Agent and
    Accept, before the request's other headers, as wreq puts a URL's
    credentials before the request's own headers."""
    items = list(headers.items())
    at = 0
    while at < len(items) and items[at][0].lower() in ("user-agent", "accept"):
        at += 1
    items.insert(at, ("Authorization", value))
    return dict(items)


def pin_connection(conn, host: str, port: int, resolve: dict[str, list[str]]) -> None:
    """Pin ``conn``'s socket to a resolve-mapped IP, keeping SNI on host.

    No-op when ``host`` is not in the resolve map. When it is, we redirect
    only the socket's connect target to the pinned IP by shadowing the
    connection's ``_create_connection`` with a closure; ``conn.host`` is
    left as the hostname, so ``HTTPSConnection.connect`` still wraps the
    socket with ``server_hostname=<host>`` (correct SNI + cert check) and
    the ``Host`` header (built from the hostname) is unchanged. This closes
    the DNS-rebinding window on an http.client path: the socket goes to the
    exact pre-validated IP, never a re-resolved one. Shared by the
    native-TLS transport and the Opera Mini profile's urllib transport.
    """
    from wafer._base import _canonical_host

    pinned = resolve.get(_canonical_host(host))
    if not pinned:
        return
    # Pre-validated IPs (fetchaller vets each as public before handing them
    # over). Tried in order so a dead first entry fails over to the rest,
    # matching the wreq path instead of hard-failing on pinned[0].
    pinned_ips = [str(a) for a in pinned]

    def _connect_to_pinned(address, timeout=None, source_address=None):
        # http.client calls this as (address, self.timeout, source_address).
        # Ignore the hostname-based address entirely; dial the pinned IPs.
        last_err = None
        for ip in pinned_ips:
            try:
                return socket.create_connection(
                    (ip, port), timeout, source_address
                )
            except OSError as exc:
                last_err = exc
        raise last_err

    # Shadow the class-level staticmethod on this instance. Since it is a
    # plain function stored on the instance (not via the descriptor
    # protocol), ``conn._create_connection(...)`` calls it without passing
    # ``self`` -matching the staticmethod contract http.client expects.
    conn._create_connection = _connect_to_pinned


class NativeTLSTransport:
    """Blocking http.client transport over system OpenSSL with a cookie jar.

    One instance per session (created lazily). The cookie jar persists
    across requests so WAF cookies earned on the first call are replayed
    on subsequent ones. ``http.cookiejar.CookieJar`` is internally locked,
    so concurrent use from a thread pool (AsyncSession) is safe.
    """

    def __init__(
        self,
        follow_redirects: bool = True,
        proxy_url: str | None = None,
        max_redirects: int = 10,
        resolve: dict[str, list[str]] | None = None,
        extra_ca_pems: list[bytes] | None = None,
        proxy_for=None,
    ):
        """``proxy_url`` sends every hop through one proxy. ``proxy_for``
        instead names the proxy for each hop's URL (None: direct, or
        ``wafer._proxy.UNKNOWN``, which is never sent): a session passes its
        ``_egress_for``, so a redirect onto a NO_PROXY host goes direct and
        any other leaves through the proxy, as wreq routes them."""
        from wafer._base import _system_ssl_context

        self._ctx = _system_ssl_context()
        if extra_ca_pems:
            # Intermediates the session already proved are signed by a root in
            # the trust store (see wafer/_aia.py). Without these, a host whose
            # incomplete chain the wreq path completed would still fail here,
            # so the same URL would succeed or fail depending on which
            # transport happened to carry it.
            try:
                self._ctx.load_verify_locations(
                    cadata=b"\n".join(extra_ca_pems).decode("ascii")
                )
            except Exception:
                logger.debug("Could not load AIA intermediates", exc_info=True)
        self._jar = CookieJar()
        self._follow_redirects = follow_redirects
        self._proxy_url = proxy_url
        self._proxy_for = proxy_for
        # Hop budget for the native redirect chain. Aligned with the session
        # ``max_redirects`` so the bypass and the wreq path agree.
        self._max_redirects = max_redirects
        # SSRF-safe DNS pinning (host->IPs). This transport does its own
        # getaddrinfo (wreq's dns_options does nothing here), so it must honor
        # the pin itself: connect the socket to the pinned IP while the TLS
        # wrap still passes server_hostname=<host> for correct SNI/cert. Not
        # applied through a proxy tunnel (the socket goes to the proxy, which
        # resolves the target itself), matching where the wreq path's pin also
        # doesn't run. Keys are canonicalized here too (BaseSession already
        # hands over canonical keys, but this makes the contract self-enforcing
        # so a direct construction with a mixed-case/IDN key can't silently
        # miss the pin and fall open to real DNS).
        from wafer._base import _canonical_host

        self._resolve: dict[str, list[str]] = {
            _canonical_host(h): v for h, v in (resolve or {}).items()
        }

    def _pin_socket(self, conn, host: str, port: int) -> None:
        """Pin ``conn``'s socket to a resolve-mapped IP (see ``pin_connection``)."""
        pin_connection(conn, host, port, self._resolve)

    def add_cookies(self, cookies: list[dict]) -> None:
        """Seed the jar from Playwright-style cookie dicts.

        Lets a browser-earned WAF token (e.g. Imperva ``reese84``) replay on
        the OpenSSL path: the browser solves the challenge on the site's
        origin page, and these cookies carry the proof to the API host over
        native TLS. Each dict has ``name``/``value``/``domain`` (Playwright's
        ``BrowserContext.cookies()`` shape); ``path``/``secure``/``expires``
        are honoured when present.
        """
        for c in cookies:
            name = c.get("name")
            if not name:
                continue
            domain = c.get("domain", "") or ""
            expires = c.get("expires", -1)
            self._jar.set_cookie(
                Cookie(
                    version=0,
                    name=name,
                    value=c.get("value", ""),
                    port=None,
                    port_specified=False,
                    domain=domain,
                    domain_specified=bool(domain),
                    domain_initial_dot=domain.startswith("."),
                    path=c.get("path", "/") or "/",
                    path_specified=True,
                    secure=bool(c.get("secure", True)),
                    expires=int(expires) if expires and expires > 0 else None,
                    discard=not (expires and expires > 0),
                    comment=None,
                    comment_url=None,
                    rest={},
                    rfc2109=False,
                )
            )

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None = None,
        timeout: float = 30.0,
        max_size: int | None = None,
        cookie: str | None = None,
        pace=None,
    ) -> tuple[int, dict[str, str], bytes, str, list[str]]:
        """Send a request via http.client.

        *cookie* is the caller's own cookies (``Cookie`` header, ``cookies=``),
        sent instead of the jar's, as wreq sends them, until a hop leaves
        their origin.
        *pace* (a ``wafer._ratelimit.HopPacer``) paces every hop, redirects
        included, by the session's rate limiter.

        Returns ``(status, headers, body, url, set_cookies)`` where
        ``set_cookies`` is the final response's individual Set-Cookie
        header values (the flat ``headers`` dict joins multi-value
        headers with ``"; "``, which is lossy for Set-Cookie).

        ``headers`` is sent as-is after ``Host`` (caller sanitizes via
        ``sanitize_headers``). Follows redirects when configured;
        ``timeout`` bounds the whole redirect chain, not each hop. Raises
        ``WaferTimeout``/``ConnectionFailed`` on network errors; non-2xx
        HTTP responses are returned normally (not raised).

        ``max_size`` (bytes) caps the response body: an over-cap declared
        Content-Length short-circuits before reading, the wire read is
        bounded chunk-by-chunk, and the decompressor output is bounded
        too (gzip-bomb safe). ``ResponseTooLarge`` is raised when exceeded.
        ``None`` (default) = no cap, behavior byte-identical to before.
        """
        from wafer._base import _redirect_changes_method, _without_trailing_dot
        from wafer._errors import TooManyRedirects, WaferTimeout
        from wafer._urls import split_userinfo

        # The host without a trailing dot, as on the wreq path: OpenSSL checks
        # the certificate against the name as given, which none names.
        url = _without_trailing_dot(url)
        method = method.upper()
        # One initial request + up to max_redirects follow-ups, aligned with
        # the session's redirect budget (the wreq path uses the same cap).
        max_hops = (self._max_redirects + 1) if self._follow_redirects else 1
        # ``timeout`` bounds the WHOLE redirect chain, not each hop: a
        # redirecting tarpit must not stretch the caller's budget by
        # max_redirects x timeout.
        deadline = time.monotonic() + timeout
        requested = url
        status: int = 0
        resp_headers: dict[str, str] = {}
        raw = b""
        set_cookies: list[str] = []
        for _hop in range(max_hops):
            if pace is not None:
                # Before the hop's budget is read: the wait can spend it.
                pace.before(url)
            hop_timeout = deadline - time.monotonic()
            if hop_timeout <= 0:
                raise WaferTimeout(url, timeout)
            requested = url
            # The URL's credentials go as wreq sends them, in Authorization,
            # unless the request has its own; never in the request line, Host
            # or the cookie jar's view of the host. A hop the Location names
            # keeps them only where the URL does, as on the wreq path.
            wire_url, userinfo_auth = split_userinfo(requested)
            hop_headers = headers
            if userinfo_auth and not any(
                k.lower() == "authorization" for k in headers
            ):
                hop_headers = _with_authorization(headers, userinfo_auth)
            status, resp_headers, raw, set_cookies = self._send(
                method,
                wire_url,
                hop_headers,
                body,
                hop_timeout,
                max_size,
                **({"caller_cookie": cookie} if cookie else {}),
                **({"pace": pace} if pace is not None else {}),
            )
            if (
                self._follow_redirects
                and status in _REDIRECT_CODES
                and resp_headers.get("location")
            ):
                url = _without_trailing_dot(
                    urljoin(requested, resp_headers["location"])
                )
                if urlparse(url).scheme.lower() not in ("http", "https"):
                    # wreq refuses such a hop (BadScheme); this transport sent
                    # it as plain HTTP, past the proxy (which has no slot for
                    # the scheme) and with the credentials.
                    from wafer._errors import ConnectionFailed

                    raise ConnectionFailed(
                        url, "a redirect to a URL that is not http(s) is not followed"
                    )
                from wafer._base import BaseSession

                if BaseSession._redirect_drops_credentials(requested, url):
                    # As on the wreq path: credentials stay with their origin.
                    headers = {
                        k: v
                        for k, v in headers.items()
                        if k.lower() not in ("authorization", "proxy-authorization")
                    }
                    cookie = None
                # A POST a 301 or 302 moved, and any method but GET and HEAD
                # a 303 moved, goes on as a GET with no body; any other hop
                # keeps its method and body (Fetch, as browsers follow).
                if _redirect_changes_method(method, status):
                    method = "GET"
                    body = None
                    headers = {
                        k: v
                        for k, v in headers.items()
                        if k.lower() != "content-type"
                    }
                continue
            return status, resp_headers, raw, requested, set_cookies
        # Hop budget exhausted while still on a redirect: a redirect loop /
        # tarpit. Raise rather than returning the dangling 3xx (mirrors the
        # wreq path, which raises TooManyRedirects). A non-redirecting final
        # response would have returned inside the loop above.
        raise TooManyRedirects(requested, self._max_redirects)

    def _send(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        max_size: int | None = None,
        caller_cookie: str | None = None,
        pace=None,
    ) -> tuple[int, dict[str, str], bytes, list[str]]:
        from wafer._base import _request_target
        from wafer._errors import (
            ConnectionFailed,
            ResponseTooLarge,
            WaferTimeout,
        )
        from wafer._urls import ascii_host, url_for_log

        parsed = urlparse(url)
        # The host as wreq names it on the wire, in the CONNECT line, Host
        # header, SNI and DNS lookup alike: an IDN in punycode, by UTS 46
        # (http.client wrote Host in latin-1 and the CONNECT line, SNI and
        # lookup in IDNA 2003, which made straße.test strasse.test).
        try:
            host = ascii_host(parsed.hostname or "")
        except (UnicodeError, ValueError):
            raise ConnectionFailed(
                url, "native-TLS cannot encode the host name"
            ) from None
        default_port = 443 if parsed.scheme == "https" else 80
        port = parsed.port or default_port
        # As a browser requests it: http.client refused a path past ASCII.
        path = _request_target(
            parsed.path, parsed.query if "?" in url.split("#", 1)[0] else None
        )
        # An IPv6 literal keeps its brackets in an authority: "::1:8080" is
        # not one.
        authority_host = f"[{host}]" if ":" in host else host
        host_header = (
            authority_host if port == default_port else f"{authority_host}:{port}"
        )
        # The request line's target: origin form, or absolute form to a proxy.
        target = path
        # Credentials for a proxy that reads the request itself (plain http).
        forward_credentials = None

        # The jar's cookies (browser-like replay), unless the caller gave
        # cookies of its own, which replace them as on the wreq path.
        cookie_req = _CookieRequest(url)
        self._jar.add_cookie_header(cookie_req)
        cookie_header = caller_cookie or cookie_req.get_header("Cookie")

        secure = parsed.scheme == "https"
        conn_cls = (
            http.client.HTTPSConnection if secure
            else http.client.HTTPConnection
        )
        proxy_url = (
            self._proxy_for(url) if self._proxy_for is not None else self._proxy_url
        )
        if proxy_url is not None and not isinstance(proxy_url, str):
            # wafer._proxy.UNKNOWN: a direct connection could be the very one
            # the proxy exists to prevent.
            raise ConnectionFailed(
                url, "native-TLS cannot tell which proxy this request uses"
            )
        if proxy_url:
            # Honor the proxy the way wreq reaches it (measured on wreq 0.13
            # over loopback, 2026-12-10): an https URL through a CONNECT
            # tunnel that sends Host and then Proxy-Authorization, a plain
            # http URL as an absolute-form request to the proxy with
            # "proxy-authorization" as its last header. http.client reaches
            # only plain http proxies; for socks/https ones it would silently
            # leak the real IP, so fail loud instead (the caller falls back to
            # the wreq path, which does honor the proxy).
            pp = urlparse(proxy_url)
            if pp.scheme == "http" and pp.hostname:
                from wafer._proxy import proxy_authorization

                credentials = proxy_authorization(proxy_url)
                if secure:
                    conn = conn_cls(
                        pp.hostname, pp.port or 80, context=self._ctx, timeout=timeout
                    )
                    tunnel_headers = {"Host": f"{authority_host}:{port}"}
                    if credentials:
                        tunnel_headers["Proxy-Authorization"] = credentials
                    conn.set_tunnel(host, port, headers=tunnel_headers)
                else:
                    conn = conn_cls(pp.hostname, pp.port or 80, timeout=timeout)
                    target = f"http://{host_header}{path}"
                    forward_credentials = credentials
            else:
                raise ConnectionFailed(
                    url,
                    f"native-TLS cannot tunnel through a {pp.scheme!r} proxy",
                )
        elif secure:
            conn = conn_cls(host, port, context=self._ctx, timeout=timeout)
            self._pin_socket(conn, host, port)
        else:
            conn = conn_cls(host, port, timeout=timeout)
            self._pin_socket(conn, host, port)

        logger.debug("Native-TLS %s %s", method, url_for_log(url))
        try:
            # Low-level so we control header order and omit urllib's tells
            # (no auto Host/Accept-Encoding). Host goes first, like a browser.
            conn.putrequest(
                method, target, skip_host=True, skip_accept_encoding=True
            )
            conn.putheader("Host", host_header)
            for k, v in headers.items():
                # A "" keeps the header off the wire, as on the wreq path.
                if v != "":
                    conn.putheader(k, v)
            if cookie_header:
                conn.putheader("Cookie", cookie_header)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            if forward_credentials:
                conn.putheader("proxy-authorization", forward_credentials)
            conn.endheaders(message_body=body)
            resp = conn.getresponse()
            if pace is not None:
                # Recorded once the response is in, as the wreq path records.
                pace.after(url)
            # Extract cookies from the headers now, before the body read: if
            # read() fails mid-body, a Set-Cookie token would otherwise be lost.
            self._jar.extract_cookies(resp, cookie_req)
            # Content-Length short-circuit: if the server declared a length
            # over the cap, abort before reading the body at all.
            if max_size is not None:
                declared = resp.getheader("Content-Length")
                if declared is not None:
                    try:
                        declared_n = int(declared)
                    except (TypeError, ValueError):
                        declared_n = None
                    if declared_n is not None and declared_n > max_size:
                        raise ResponseTooLarge(url, declared_n, max_size)
            if max_size is None:
                raw = resp.read()
            else:
                # Bounded chunked read: stop the moment the running total
                # passes the cap (the wire body is never fully buffered past
                # it). Compressed length is checked here; the decompressed
                # length is bounded separately in _decompress (bomb-safe).
                chunks = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    chunks.append(chunk)
                    if total > max_size:
                        raise ResponseTooLarge(url, total, max_size)
                raw = b"".join(chunks)
        except (socket.timeout, TimeoutError) as e:
            raise WaferTimeout(url, timeout) from e
        except (OSError, http.client.HTTPException) as e:
            raise ConnectionFailed(url, str(e)) from e
        finally:
            conn.close()

        resp_headers: dict[str, str] = {}
        set_cookies: list[str] = []
        for k, v in resp.getheaders():
            kl = k.lower()
            if kl == "set-cookie":
                # Preserve individual values: the "; "-joined dict form
                # is ambiguous (cookie attributes use the same separator).
                set_cookies.append(v)
            resp_headers[kl] = (
                resp_headers[kl] + "; " + v if kl in resp_headers else v
            )
        raw = _decompress(
            raw, resp_headers.get("content-encoding", ""), url, max_size
        )
        return resp.status, resp_headers, raw, set_cookies
