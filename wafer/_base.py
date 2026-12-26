"""BaseSession -- shared configuration and logic, zero I/O."""

import base64
import binascii
import contextlib
import datetime
import inspect
import logging
import platform
import random
import re
import socket
import subprocess
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from html import unescape
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlsplit, urlunsplit

import wreq.exceptions
from wreq import CertStore, Emulation, Method

from wafer import _psl
from wafer._bytes import as_text, is_binary
from wafer._cookies import (
    CookieCache,
    _default_cookie_path,
    akamai_visitor,
    browser_cookie_matches_host,
    browser_visitors,
    cookie_entry,
    extract_domain,
    is_akamai_cookie,
    is_edge_cookie,
    is_waf_cookie,
    registrable_domain,
)
from wafer._dart import DartIdentity
from wafer._fingerprint import (
    CHROME_NAVIGATION_ACCEPTS,
    HIGH_ENTROPY_HINTS,
    ROTATION_LADDER,
    FingerprintManager,
    build_fingerprint_envelope,
    chrome_navigation_accept,
    chrome_version_from_ua,
    chromium_navigation_order,
    embed_header_family,
    embed_header_order,
    embed_priority,
    embed_storage_access,
    emulation_family,
    emulation_is_mobile,
    emulation_major_version,
    emulation_user_agent,
    family_headers,
    firefox_navigation_order,
    presented_chrome_version,
    safari_http1_order,
    safari_https_drops,
    safari_https_hop,
    safari_https_order,
    safari_sync_xhr_order,
    wreq_emulation,
)
from wafer._ios import IOSSafariIdentity
from wafer._kasada import get_session as get_kasada_session  # noqa: F401
from wafer._opera_mini import OperaMiniIdentity
from wafer._profiles import Profile
from wafer._proxy import (
    UNKNOWN,
    EnvProxies,
    proxy_read_alike,
    wreq_resolves_for_proxy,
)
from wafer._ratelimit import RateLimiter
from wafer._reddit_app import (
    REDDIT_APP_API_HOST,
    REDDIT_APP_BACKOFF_SECONDS,
    REDDIT_APP_GQL_HOST,
    REDDIT_APP_IDENTITY,
    REDDIT_APP_OUTCOME_RATELIMIT,
    REDDIT_APP_OUTCOME_REFUSED,
    REDDIT_APP_OUTCOME_SERVED,
    REDDIT_APP_OUTCOME_TOKEN,
    REDDIT_APP_OUTCOME_TRANSPORT,
    REDDIT_APP_READ_MARGIN,
    REDDIT_APP_SESSION_IDLE_SECONDS,
    REDDIT_APP_TOKEN_URL,
    RedditAppAnalyticsSession,
    RedditAppDevice,
    RedditAppToken,
    gql_headers,
    gql_payload,
    load_state,
    mint_failed_for_now,
    parse_token_response,
    ratelimit_reset,
    read_headers,
    reddit_app_api_url,
    reddit_app_gql_url,
    reddit_gate_is_final,
    reddit_json_read,
    save_state,
    token_request,
)
from wafer._safari import SafariIdentity
from wafer._solvers import (
    REDDIT_BROWSER_OUTCOME_ESTABLISHED,
    REDDIT_BROWSER_OUTCOME_INTERRUPTED,
    REDDIT_OUTCOME_ESTABLISHED,
    REDDIT_SOLVE_ORIGIN,
    reddit_cookie_name_summary,
    reddit_has_cookie_evidence,
)
from wafer._tmd import (
    MAX_PARSE_CHARS,
    PUNISH_PATH,
    find_tmd_punish_target,
    is_tmd_host,
)
from wafer._urls import (
    ascii_host,
    is_potentially_trustworthy,
    split_userinfo,
    url_for_log,
    valid_browser_url,
)

logger = logging.getLogger("wafer")


@dataclass
class _Visitor:
    """Who a site let in during one request: the client it knows, and the
    cookies that make a later session the same visitor.

    Only the WAF's own and eBay's word that its splash was answered
    (``is_edge_cookie``): the others are between the site and the caller, a
    login among them. They are cache entries, written to ``cache_dir`` only
    once a page of the host answers, as a refused visitor's would follow
    every session that shares it."""

    host: str
    client: object
    identity: str | None
    # It has answered eBay's splash.
    answered: bool = False
    cookies: list[dict] = field(default_factory=list)

    def is_at(self, client, url: str) -> bool:
        """Whether *client* is the one the site knows, and *url* on the site.
        A rotation or another host ends the visitor."""
        return self.client is client and extract_domain(url) == self.host

    def hold(self, url: str, raw_cookies: list[str]) -> None:
        """Keep the cookies *url* has just set, in the order they came."""
        for raw in raw_cookies:
            entry = cookie_entry(raw, url, self.identity)
            if entry and is_edge_cookie(entry["name"]):
                self.cookies.append(entry)


def _names_a_browser(headers: dict[str, str] | None) -> bool:
    """Whether a caller's *headers* say which browser is asking."""
    return any(name.lower() == "user-agent" for name in (headers or {}))


_IDENTITY_PROFILES = (
    Profile.SAFARI,
    Profile.IOS_SAFARI,
    Profile.OPERA_MINI,
    Profile.DART,
)

_METHOD_MAP: dict[str, Method] = {
    "GET": Method.GET,
    "POST": Method.POST,
    "PUT": Method.PUT,
    "DELETE": Method.DELETE,
    "HEAD": Method.HEAD,
    "OPTIONS": Method.OPTIONS,
    "PATCH": Method.PATCH,
    "TRACE": Method.TRACE,
}


def _browser_attempt_key(challenge, url: str) -> tuple[str, str]:
    """What a request's one-browser-solve-per-challenge limit is keyed on."""
    return (challenge.value, (urlparse(url).hostname or "").lower())


# How a request's browser attempt ended, as ChallengeDetected.browser_outcome
# reports it (see its docstring). "passthrough" is internal: the browser's
# page was returned, so nothing is raised.
_BROWSER_OUTCOMES = ("refused", "cleared", "failed")

# Per-request kwargs wreq turns into credentials on the request (see
# _drop_redirect_credentials).
# The request kwargs a redirect hop can drop, which sending the request again
# as it was has to put back.
_REPLAYED_KWARGS = ("body", "form", "json", "multipart")
_REDIRECT_CREDENTIAL_KWARGS = (
    "auth",
    "bearer_auth",
    "basic_auth",
    "cookies",
)
# What a page load asks with by itself, or that asks for nothing else. With any
# other header of the caller's on a request (an API key, a login), the page a
# browser gets at the URL answers another one (_page_load_sends). "cookie" is
# here although the browser goes without them: a request's own cookies replace
# the jar's, so its retry goes without the clearance, and the browser's page is
# the only one it can get.
_PAGE_LOAD_HEADERS = frozenset({
    "accept", "accept-charset", "accept-encoding", "accept-language", "alt-used",
    "cache-control", "connection", "content-type", "cookie", "device-memory",
    "dnt", "downlink", "dpr", "ect", "host", "if-modified-since",
    "if-none-match", "origin", "pragma", "priority", "referer", "rtt",
    "save-data", "te", "upgrade-insecure-requests", "user-agent",
    "viewport-width", "x-client-data",
})
# Headers that carry credentials. The session's own are kept off the wreq
# client (it can only add headers per request, never remove one), so a
# redirect that leaves their host can leave them out.
_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
# Headers the session's own values go per request for: the credentials, and
# a session Referer, which a redirect hop must be able to trim or leave out.
_PER_REQUEST_SESSION_HEADERS = _CREDENTIAL_HEADERS | {"referer"}
_FETCH_SITE_RANK = {"same-origin": 0, "same-site": 1, "cross-site": 2}

# Names WebKit writes on a request itself, never the page's own: a Safari
# fetch() carrying any other name goes in an order of its own
# (BaseSession._safari_fetch_with_own_headers).
_SAFARI_OWN_NAMES = frozenset({
    "host", "accept", "accept-encoding", "accept-language", "user-agent",
    "referer", "origin", "content-type", "content-length", "priority",
    "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
    "upgrade-insecure-requests", "x-requested-with", "cookie", "connection",
})


@dataclass(frozen=True)
class _RequestProxy:
    """A request's own ``proxy=``: what wreq is given, and its URL when the
    caller passed one (a ``wreq.Proxy`` cannot be read back). wafer's own
    follow-up requests for the request leave through it too."""

    wreq: Any = field(repr=False)
    # Kept out of repr: a proxy URL can carry credentials.
    url: str | None = field(repr=False)


def _credential_kwarg_headers(kwargs: dict) -> dict[str, str]:
    """The headers wreq makes of ``auth=``, ``bearer_auth=``, ``basic_auth=``
    and ``cookies=``, for the transports that are not wreq (native TLS, Opera
    Mini), which otherwise sent the request without them."""
    headers: dict[str, str] = {}
    if kwargs.get("auth"):
        headers["Authorization"] = str(kwargs["auth"])
    if kwargs.get("bearer_auth"):
        headers["Authorization"] = f"Bearer {kwargs['bearer_auth']}"
    if kwargs.get("basic_auth"):
        user, password = kwargs["basic_auth"]
        pair = f"{user}:{'' if password is None else password}".encode()
        headers["Authorization"] = "Basic " + base64.b64encode(pair).decode("ascii")
    cookies = kwargs.get("cookies")
    if cookies:
        headers["Cookie"] = (
            cookies
            if isinstance(cookies, str)
            else "; ".join(f"{k}={v}" for k, v in cookies.items())
        )
    return headers


def _headers_over(base: dict[str, str], over) -> dict[str, str]:
    """*base* with *over* laid on it, names matched case-insensitively: a
    name in both keeps *base*'s slot and takes *over*'s spelling and value,
    and the rest of *over* follows in its order. ``update`` kept both
    spellings of a name, and both went out (native TLS)."""
    if not over:
        return dict(base)
    spelled = {name.lower(): name for name in over}
    out = {}
    for name, value in base.items():
        own = spelled.get(name.lower())
        if own is None:
            out[name] = value
        else:
            out[own] = over[own]
    for name, value in over.items():
        if name not in out:
            out[name] = value
    return out


# The options wreq writes Authorization from, in the order the transports that
# are not wreq apply them: the last one given wins (_credential_kwarg_headers).
_AUTHORIZATION_OPTIONS = ("auth", "bearer_auth", "basic_auth")


def _one_wreq_authorization(
    url: str, request_kwargs: dict, own_headers
) -> tuple[str, dict]:
    """The URL and options wreq is handed for a request, such that one
    Authorization goes, chosen as native TLS and Opera Mini choose it: the
    request's own header (*own_headers*, the caller's headers for this hop;
    an empty one keeps Authorization off the wire, as ``""`` does any
    header), else a credential option (``basic_auth=`` over ``bearer_auth=``
    over ``auth=``; an empty ``auth=`` or ``bearer_auth=`` is none), else the
    session's header, else the URL's userinfo. wreq sent every one it was
    given, in that slot, and an empty option as ``""`` or ``"Bearer "``
    (wreq 0.13.0 and 0.13.1, loopback, 2026-12-11). Only the losers are left
    out, so the one that goes keeps its slot on the wire. *request_kwargs*
    is not changed: it can be the request's own kwargs, which every later
    hop reuses."""
    own = any(name.lower() == "authorization" for name in own_headers or ())
    given = [name for name in _AUTHORIZATION_OPTIONS if request_kwargs.get(name)]
    winner = None if own else (given[-1] if given else None)
    losers = [
        name
        for name in _AUTHORIZATION_OPTIONS
        if name != winner and request_kwargs.get(name) is not None
    ]
    headers = request_kwargs.get("headers") or {}
    # Without a header of the request's own, an Authorization in the headers
    # is the session's, which an option outranks.
    session_loses = winner is not None and any(
        name.lower() == "authorization" for name in headers
    )
    if losers or session_loses:
        request_kwargs = {k: v for k, v in request_kwargs.items() if k not in losers}
        if session_loses:
            request_kwargs["headers"] = {
                k: v for k, v in headers.items() if k.lower() != "authorization"
            }
    if (
        own
        or winner is not None
        or any(name.lower() == "authorization" for name in headers)
    ):
        url = _without_userinfo(url)
    return url, request_kwargs


def _with_authorization_slot(headers, value: str | None):
    """*headers* to build a request's header set and order from: with an
    ``Authorization`` of *value* when wreq writes it itself (see
    ``BaseSession._wreq_written_authorization``), so that it is ordered and
    spelled as a header of the request's own; else *headers* as they are."""
    if value is None:
        return headers
    return {**(headers or {}), "Authorization": value}


def _without_authorization_slot(headers: dict, value: str | None) -> dict:
    """*headers* as built, without the ``Authorization`` that
    ``_with_authorization_slot`` added: wreq writes its value itself (from
    the option or the URL), as sensitive (HPACK never-indexed on HTTP/2),
    in the slot and spelling the order now gives it."""
    if value is None:
        return headers
    return {k: v for k, v in headers.items() if k.lower() != "authorization"}


def _without_userinfo(url: str) -> str:
    """*url* with nothing between its ``scheme://`` and the last ``@`` of
    its authority; anything else unchanged, byte for byte."""
    if "@" not in url:
        return url
    scheme_end = url.find("://")
    if scheme_end <= 0:
        return url
    start = scheme_end + 3
    end = len(url)
    for mark in "/?#":
        index = url.find(mark, start)
        if index != -1:
            end = min(end, index)
    at = url.rfind("@", start, end)
    return url if at == -1 else url[:start] + url[at + 1 :]


def _caller_cookie_jar(
    url: str, request_kwargs: dict, http1_only: bool = False
) -> tuple[dict, bool]:
    """*request_kwargs* with the caller's cookies handed to wreq in a jar of
    their own when they would go as more than one ``Cookie`` value (a
    ``Cookie`` header and ``cookies=``, or several ``cookies=``) or as a
    lone value of several cookies (a ``Cookie`` header, the request's or the
    session's, or a ``cookies=`` string), and whether they were. wreq wrote
    each value as its own ``Cookie`` line over HTTP/1.1 and its own field
    over HTTP/2, where
    Chrome sends one line and one field per cookie (Chrome 159, loopback,
    2026-12-11), as wreq writes a jar's. The pairs keep their order
    (native TLS sends the same line). wreq stores the response's
    ``Set-Cookie`` in the jar it used, so a caller handed True must store
    them in the session's (``_store_set_cookies``). Left as they are with
    the caller's own ``cookie_provider=`` or ``redirect=`` (wreq would
    follow with that jar), or a pair a jar cannot hold as written: no name
    or ``=``, a name given twice, a control character. A profile that
    speaks only HTTP/1.1 (*http1_only*, Dart) gets several values as one
    ``Cookie`` header instead, in that header's slot, where wreq would put
    a jar's after ``Host``, and a lone header as it is."""
    if "cookie_provider" in request_kwargs or "redirect" in request_kwargs:
        return request_kwargs, False
    headers = request_kwargs.get("headers") or {}
    values = [v for k, v in headers.items() if k.lower() == "cookie" and v]
    cookies = request_kwargs.get("cookies")
    if isinstance(cookies, str):
        values += [cookies] if cookies else []
    elif cookies:
        values += [f"{name}={value}" for name, value in cookies.items()]
    lone = len(values) == 1
    if len(values) < 2 and not (lone and not http1_only):
        return request_kwargs, False
    pairs: list[tuple[str, str]] = []
    for value in values:
        for piece in value.split(";"):
            piece = piece.strip(" \t")
            if not piece:
                continue
            name, eq, rest = piece.partition("=")
            if not eq or not name.strip(" \t") or any(n == name for n, _ in pairs):
                return request_kwargs, False
            if any(ord(c) < 0x20 and c != "\t" or ord(c) == 0x7F for c in piece):
                return request_kwargs, False
            pairs.append((name, rest))
    if lone and len(pairs) < 2:
        return request_kwargs, False
    out = {k: v for k, v in request_kwargs.items() if k != "cookies"}
    if http1_only:
        name = next((k for k in headers if k.lower() == "cookie"), "Cookie")
        out["headers"] = {
            **{k: v for k, v in headers.items() if k.lower() != "cookie"},
            name: "; ".join(f"{n}={v}" for n, v in pairs),
        }
        return out, False
    from wreq.cookie import Cookie, Jar

    jar = Jar()
    for name, value in pairs:
        jar.add(Cookie(name, value), url)
    out["headers"] = {k: v for k, v in headers.items() if k.lower() != "cookie"}
    out["cookie_provider"] = jar
    return out, True


def _store_set_cookies(jar, resp, url: str) -> None:
    """Store *resp*'s ``Set-Cookie`` in *jar*, the session's, as wreq does
    for the jar a request goes with (``_caller_cookie_jar``)."""
    try:
        raw_cookies = list(resp.headers.get_all("set-cookie"))
    except Exception:
        return
    for raw in raw_cookies:
        try:
            jar.add(as_text(raw), url)
        except Exception:
            logger.debug("Set-Cookie not stored for %s", url_for_log(url))


# The proxy schemes wreq connects through, matched in lowercase only.
_PROXY_SCHEMES = ("http", "https", "socks4", "socks4a", "socks5", "socks5h")


def _wreq_proxy_url(proxy: str) -> str:
    """A ``proxy=`` URL as wreq is handed it, its scheme in lowercase.

    ``wreq.Proxy.all`` accepts a URL with any other scheme, a known one in
    capitals included (``SOCKS5://``), and wreq then sent every request
    direct, from the address the proxy was meant to hide (wreq 0.13.0 and
    0.13.1, loopback, 2026-12-11). Such a scheme raises ValueError, and so
    does a URL wreq and urllib.parse read as different proxies
    (``proxy_read_alike``), since every other transport reads it with the
    latter; no message quotes the URL, which can carry credentials."""
    scheme, sep, rest = proxy.partition("://")
    if sep and scheme.lower() not in _PROXY_SCHEMES:
        raise ValueError(
            "proxy= must be an http://, https://, socks4://, socks4a://, "
            "socks5:// or socks5h:// URL"
        )
    if not proxy_read_alike(proxy):
        raise ValueError(
            "proxy= is not a plain scheme://[user:password@]host:port URL: "
            "wreq and the other transports would read it as different "
            "proxies (a backslash, whitespace, a control character, "
            "non-ASCII, a %-encoded host, or no // after the scheme)"
        )
    return f"{scheme.lower()}://{rest}"


# The per-request options of _WREQ_REQUEST_KWARGS each transport that is not
# wreq applies itself. It drops any other one (a source-address binding, a
# per-request proxy=, version=, redirect=, emulation=, orig_headers=,
# default_headers=, cookie_provider=, read_timeout=, the encoding flags,
# multipart=): the request would leave from the default address, over another
# HTTP version, without the upload. Native TLS and the Reddit app route step
# aside for such a request and wreq sends it; Opera Mini refuses it.
# headers= and timeout= are wafer's own (the request loops set both on every
# attempt) and every transport takes them. On the Reddit app route form= and
# the credentials send the request to the web path (_reddit_app_target), and
# json= or a byte body= is its GraphQL payload.
_NATIVE_TLS_OPTIONS = frozenset(
    {"headers", "timeout", "json", "form", "query", "body",
     "cookies", "auth", "bearer_auth", "basic_auth"}
)
_REDDIT_APP_OPTIONS = frozenset(
    {"headers", "timeout", "json", "form", "body",
     "cookies", "auth", "bearer_auth", "basic_auth"}
)
_OPERA_MINI_OPTIONS = frozenset(
    {"headers", "timeout", "query", "cookies", "auth", "bearer_auth", "basic_auth"}
)


def _option_not_applied(kwargs: dict, applied: frozenset) -> str | None:
    """The first per-request wreq option in *kwargs* that a transport which
    applies only *applied* would drop, or None."""
    for name, value in kwargs.items():
        if name in _WREQ_REQUEST_KWARGS and name not in applied and value is not None:
            return name
    return None


class _StreamedBody:
    """A caller's iterator ``body=``, handed to the transport as it is and
    noting whether one has read from it. wreq reads it as it uploads it
    (Tokio's blocking pool), so an attempt that failed before sending the
    body left it whole, and one that sent it left it spent: a retry, a
    rotation or a 307/308 hop then went out with an empty chunked body and
    the server answered as for one (wreq 0.13.1, loopback, 2026-12-11)."""

    __slots__ = ("_source", "read")

    def __init__(self, source):
        self._source = source
        self.read = False

    def __iter__(self):
        return self

    def __next__(self):
        self.read = True
        return next(self._source)


class _AsyncStreamedBody:
    """``_StreamedBody`` for an async generator. wreq starts forwarding one
    on the event loop as soon as it is handed over and closes it after the
    attempt, so it is read whenever the attempt got that far. It keeps
    ``asend``, which is how wreq tells one from a plain iterator."""

    __slots__ = ("_source", "read")

    def __init__(self, source):
        self._source = source
        self.read = False

    def __aiter__(self):
        return self

    def __anext__(self):
        self.read = True
        return self._source.__anext__()

    def asend(self, value):
        self.read = True
        return self._source.asend(value)

    def athrow(self, *args):
        return self._source.athrow(*args)

    def aclose(self):
        return self._source.aclose()


def _watch_streamed_body(kwargs: dict) -> None:
    """Wrap a stream ``body=`` (an iterator, or an async generator) so the
    request loop can tell whether a transport has read it
    (``_streamed_body_read``)."""
    body = kwargs.get("body")
    if isinstance(body, (_StreamedBody, _AsyncStreamedBody)):
        return
    if isinstance(body, Iterator):
        kwargs["body"] = _StreamedBody(body)
    elif not isinstance(body, (str, bytes, bytearray, dict, list, tuple)) and hasattr(
        body, "asend"
    ):
        kwargs["body"] = _AsyncStreamedBody(body)


def _streamed_body_read(kwargs: dict) -> bool:
    """Whether the request's stream ``body=`` was read by an attempt: sending
    the request again would send what is left of it (nothing), and the
    server would answer as for an empty upload. The request loops then end
    the request where they would have sent it again, as when its retries
    are spent (``RetryState``)."""
    body = kwargs.get("body")
    return isinstance(body, (_StreamedBody, _AsyncStreamedBody)) and body.read


# Why the request loops never send a read stream body= again. Every path
# that sends the request again checks first, so this is a last guard.
_SPENT_BODY_REASON = (
    "its streamed body= was read by an earlier attempt and cannot be sent "
    "again (pass bytes to allow that)"
)


def _reddit_app_declined_option(kwargs: dict) -> str | None:
    """The first per-request option the Reddit app route does not apply
    (see ``_REDDIT_APP_OPTIONS``), or None."""
    return _option_not_applied(kwargs, _REDDIT_APP_OPTIONS)


def _reddit_gql_payload_body(kwargs: dict) -> bool:
    """Whether a GraphQL POST's body is one the Reddit app route sends: no
    ``form=``, and a ``body=`` (if any) of text or bytes. wreq sends a dict or
    pairs ``body=`` as a form and streams an iterator; the app route's
    payload writer raised TypeError for either. Such a request goes out on
    the web path as asked, as a ``form=`` one does."""
    body = kwargs.get("body")
    return "form" not in kwargs and (
        body is None or isinstance(body, (str, bytes, bytearray, memoryview))
    )


def _check_opera_mini_options(kwargs: dict) -> None:
    """Refuse a per-request option Opera Mini's transport (urllib) would
    drop (see ``_OPERA_MINI_OPTIONS``). It has no wreq to step aside for,
    and the caller would believe the request bound, proxied or carrying a
    body it never had."""
    name = _option_not_applied(kwargs, _OPERA_MINI_OPTIONS)
    if name == "proxy":
        raise ValueError(
            "Opera Mini does not take a per-request proxy=; set the "
            "session's proxy="
        )
    if name is not None:
        raise ValueError(f"Opera Mini does not take {name}=")


def _claims_chromeos(browser_solver) -> bool:
    """Whether *browser_solver* presents its browser as Chrome OS's, which the
    Chrome identities of its sessions then share."""
    return getattr(browser_solver, "platform", None) == "chromeos"


def _is_page_content_type(content_type: str) -> bool:
    """Whether a response's Content-Type is a page a browser would show."""
    media = content_type.split(";", 1)[0].strip().lower()
    return media in ("", "text/html", "application/xhtml+xml")


def _solver_report_outcome(report: dict, reported: bool) -> str | None:
    """The outcome of a solve that returned None, from the report the solver
    filled in (``BrowserSolver.solve(report=...)``), or None when the solver
    takes no report (a custom ``browser_solver``)."""
    if not reported:
        return None
    if report.get("timed_out"):
        return "failed"
    outcome = report.get("outcome")
    if outcome in _BROWSER_OUTCOMES:
        return outcome
    if "navigated" not in report:
        return None
    # A solve that loaded the page and came back with nothing reached the
    # site's answer; one that never loaded it reached none.
    return "refused" if report["navigated"] else "failed"


def _attempt_url_key(url: str) -> str:
    """A URL as browser attempts are matched to the refusal: no fragment."""
    return url.split("#", 1)[0]


# How long session.render() lets a render run once it lands on a challenge
# whose in-place solve can outrun the session timeout (a reCAPTCHA that
# escalates to image grids: 61.6s over two rounds, up to 112s over three, on
# Google's /sorry/ page, 2026-10-06), when the caller passed no timeout of its
# own. An explicit timeout= always wins.
_RENDER_CHALLENGE_BUDGET = 150.0

# How long a page whose Turnstile recovery came to nothing is left alone (see
# BaseSession._turnstile_recovery_page).
_TURNSTILE_PAGE_RETRY_SECONDS = 600.0
# Those pages, per browser solver (see BaseSession._turnstile_page_misses):
# id(solver) -> (weak reference to it, its misses). Keyed by identity, not
# equality (a WeakKeyDictionary compares keys with __eq__, so two solvers that
# compare equal would share one memory). The entry goes when the solver does.
_TURNSTILE_MISSES_BY_SOLVER: dict[int, tuple[Any, dict[str, float]]] = {}
_TURNSTILE_MISSES_LOCK = threading.Lock()


def _turnstile_misses_for(solver) -> dict[str, float] | None:
    """The Turnstile recovery misses of *solver*, created on first use, or
    None for an object that cannot be weakly referenced."""
    key = id(solver)
    with _TURNSTILE_MISSES_LOCK:
        entry = _TURNSTILE_MISSES_BY_SOLVER.get(key)
        if entry is not None and entry[0]() is solver:
            return entry[1]

        def _forget(ref, key=key):
            # Runs when the solver is collected, possibly from a garbage
            # collection on a thread holding the lock, so it takes none. The
            # id cannot be reused before this returns; the check guards an
            # entry already replaced for a later object.
            current = _TURNSTILE_MISSES_BY_SOLVER.get(key)
            if current is not None and current[0] is ref:
                _TURNSTILE_MISSES_BY_SOLVER.pop(key, None)

        try:
            ref = weakref.ref(solver, _forget)
        except TypeError:
            return None
        misses: dict[str, float] = {}
        _TURNSTILE_MISSES_BY_SOLVER[key] = (ref, misses)
        return misses
# A host the page check will contact: plain ASCII DNS labels, nothing a URL
# parser could read two ways (see BaseSession._turnstile_page_target).
_TURNSTILE_PAGE_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
# The HTTP check of that page before a browser goes to it: its own time cap
# within the request's budget, and how much of its document is read.
_TURNSTILE_PAGE_CHECK_SECONDS = 15.0
_TURNSTILE_PAGE_CHECK_BYTES = 2_000_000


def _check_origin_param(name: str, value: str | None, *, page: bool) -> None:
    """Refuse an ``embed_origin``/``solve_origin`` that cannot be used.

    Both are session settings, so a bad one is refused when the session is
    built instead of on every request. None or ``""`` is unset. A value that
    does not parse (an unclosed ``[`` host, a port that is not a number or is
    out of range) is refused for both. ``embed_origin`` is sent as the
    ``Origin`` header as given, so one with a control character or a lone
    surrogate, which no request could carry, is refused too; an opaque origin
    such as ``"null"`` stays allowed. ``solve_origin`` is a page the browser
    loads, so it must pass the check the solver makes before every
    navigation (``valid_browser_url``: http(s), a host, no userinfo, no port
    0, no whitespace or control characters).
    """
    if not value:
        return
    hint = "an http(s) URL such as 'https://www.example.com/'"
    try:
        parsed = urlsplit(value)
        parsed.port  # noqa: B018 - raises for a malformed port
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"{name}={value!r} is not a URL ({exc}); use {hint}") from None
    if page:
        if not valid_browser_url(value):
            raise ValueError(f"{name}={value!r} is not a page URL; use {hint}")
        return
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        unsendable = True
    else:
        unsendable = any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    if unsendable:
        raise ValueError(
            f"{name}={value!r} cannot be sent as the Origin header; use {hint}"
        )


# How often a session looks whether another one is done with the browser that
# both want for one site (CookieCache.claim).
_CLAIM_POLL_SECONDS = 0.1


def _browser_solve_timeout(remaining: float) -> float:
    """Reserve part of a request deadline for cookie replay after solving.

    A browser result delivered at the exact request deadline is unusable: the
    caller still has to inject its cookies and retry the protected HTTP
    request. Keep ten percent, capped at five seconds, outside the solver.
    """

    if remaining <= 0:
        return 0.0
    replay_reserve = min(5.0, remaining * 0.1)
    return max(0.0, remaining - replay_reserve)


_MISSING = object()

# Upper bound on remembered Set-Cookie host-only bits (see _record_cookie_scope).
# Generous enough that ordinary sessions never evict.
_MAX_COOKIE_SCOPES = 16384
# Upper bound on remembered caller cookies (see _remember_caller_cookie).
_MAX_CALLER_COOKIES = 1024
# Chrome caps a cookie's lifetime at 400 days from when it is set, so a seeded
# cookie that outlives that comes back with an earlier expiry the page never
# set (see _seed_expiry_unchanged).
_CHROME_COOKIE_MAX_AGE = 400 * 86400

_TMD_PUNISH_SUFFIX = PUNISH_PATH

# Radware Bot Manager's cookie family (__uzma/__uzmb/__uzmc/__uzmd/__uzme/
# __uzmf). Its interstitial issues these on the origin host, and they are the
# clearance the replay rides on.
_RADWARE_COOKIE_PREFIX = "__uzm"


def _new_reddit_bootstrap_stats() -> dict[str, Any]:
    """Per-session counters behind reddit_bootstrap_state()."""
    return {
        "attempts": 0,
        "successes": 0,
        "last_outcome": None,
        "last_status": None,
        "last_cookie_names": (),
        "browser_attempts": 0,
        "last_browser_outcome": None,
        "last_browser_budget": None,
        "app_reads": 0,
        "app_token_mints": 0,
        "app_fallbacks": 0,
        "app_last_outcome": None,
        "app_last_status": None,
    }


def _tmd_is_punish_url(candidate: str | None) -> bool:
    """Return whether a URL is itself an issued TMD punishment document.

    wafer is normally handed the *application* URL whose response carries the
    punishment redirect; only a caller that requested a punishment URL
    directly supplies one here. Classification helpers must know which of the
    two they hold, because an application URL never carries the issued
    ``action`` and would otherwise be read as "not reCAPTCHA".
    """

    if not candidate:
        return False
    try:
        path = urlparse(candidate).path
    except (TypeError, ValueError):
        return False
    if not isinstance(path, str) or not path.startswith("/"):
        return False
    return ("/" + path.lstrip("/")).rstrip("/").endswith(_TMD_PUNISH_SUFFIX)


# The issued path and its query, bounded. It starts with a literal, so a
# search is one linear scan. The pattern it replaced put an unbounded
# optional host in front, which rescanned from every slash in a run of them:
# 2.7 s for a punish redirect followed by 20,000 slashes, on the event loop
# for an async session.
_TMD_PUNISH_IN_BODY_RE = re.compile(r"/_____tmd_____/punish\?[^\s\"'<>()\\]{0,8192}")
_TMD_URL_STOP_RE = re.compile(r"[\s\"'<>()]")
# How far back from the issued path its scheme and host may start.
_TMD_HOST_LOOKBACK = 2048
# More query fields than an issued punish URL carries; parse_qs stops there.
_TMD_MAX_QUERY_FIELDS = 64


def _tmd_url_lead(body: str, start: int) -> str:
    """The ``//host..`` or ``http(s)://host..`` running into *start*.

    Read back within the same token (no space, quote, angle bracket or
    parenthesis), at most ``_TMD_HOST_LOOKBACK`` characters. Empty when the
    URL is relative.
    """
    token_start = max(0, start - _TMD_HOST_LOOKBACK)
    for stop in _TMD_URL_STOP_RE.finditer(body, token_start, start):
        token_start = stop.end()
    token = body[token_start:start]
    slashes = token.find("//")
    if slashes < 0:
        return ""
    lead = token[:slashes].lower()
    if lead.endswith("https:"):
        slashes -= 6
    elif lead.endswith("http:"):
        slashes -= 5
    return token[slashes:]


def _tmd_resolve(url: str, base_url: str) -> str | None:
    """*url* against *base_url*; urljoin keeps an absolute http(s) URL."""
    try:
        return urljoin(base_url, url)
    except (TypeError, ValueError):
        return None


def _tmd_punish_url_from_body(body: str, base_url: str) -> str | None:
    """Extract the issued TMD punishment URL carried by a response body.

    MTop answers an API call with the punishment URL already bearing its
    ``action`` (``captcharecaptcha`` for the Google reCAPTCHA flavour). A
    page punishment can name the issued URL with no ``action`` at all (the
    slider flavour: the alibaba.com search punishment holds a relative URL in
    a config literal), and MTop issues the action later, inside the browser --
    so no ``action`` is found there and the caller keeps its conservative
    default.

    The URL the document itself loads comes first: a page can quote other
    punish URLs before it. Its value is already decoded (an attribute value
    or a JS string), so it is not unescaped again. The fallback is the first
    issued path with a query in the body's head, with the host written
    before it, which is what an MTop JSON body carries. An absolute fallback
    must be on a TMD host, as detection's own targets are; a relative one
    resolves against *base_url*. The work is bounded whatever the body.
    """

    if not body:
        return None
    target = find_tmd_punish_target(body)
    if target is not None and "?" in target:
        resolved = _tmd_resolve(target, base_url)
        if resolved is not None and _tmd_is_punish_url(resolved):
            return resolved
    match = _TMD_PUNISH_IN_BODY_RE.search(body, 0, MAX_PARSE_CHARS)
    if match is None:
        return None
    lead = _tmd_url_lead(body, match.start())
    try:
        candidate = unescape(lead + match.group())
    except ValueError:
        return None
    # An escaped quote (``&quot;``) ends the URL once it is unescaped.
    candidate = _TMD_URL_STOP_RE.split(candidate, maxsplit=1)[0]
    if lead:
        # Checked as written: urljoin reads ``////host`` as a path on the
        # page's own host, a browser as host ``host``.
        absolute = "https:" + candidate if candidate.startswith("//") else candidate
        if not is_tmd_host(absolute.split("?", 1)[0]):
            return None
    resolved = _tmd_resolve(candidate, base_url)
    if resolved is None or not _tmd_is_punish_url(resolved):
        return None
    return resolved


def _tmd_is_recaptcha_challenge(challenge_url: str) -> bool:
    """Return whether an immutable issued TMD URL selects reCAPTCHA.

    The action is matched without regard to case. Every issuance measured live
    is lowercase, but a report of this flow spelled it ``captchaRecaptcha``,
    and misreading it sends the punishment to the slider solver, which waits
    out the whole budget for a widget that never exists. Which solver runs is
    all this decides; the host and path are validated elsewhere. A repeated
    ``action`` still selects nothing.
    """

    try:
        action = parse_qs(
            urlparse(challenge_url).query,
            keep_blank_values=True,
            max_num_fields=_TMD_MAX_QUERY_FIELDS,
        ).get("action")
    except (TypeError, ValueError):
        return False
    return [value.lower() for value in action or ()] == ["captcharecaptcha"]


def _tmd_browser_attempt_count(
    remaining: float,
    challenge_url: str = "",
) -> int:
    """Return how many useful TMD browser contexts fit in *remaining*.

    Baxia punishment documents are disposable and benefit from fresh-context
    trace retries. An issued reCAPTCHA challenge can require several image
    rounds in one single-use document, so it must retain one long context.
    """

    if _tmd_is_recaptcha_challenge(challenge_url):
        return 1
    solve_budget = _tmd_browser_solve_timeout(remaining)
    return min(3, max(1, int(solve_budget // 45.0)))


def _browser_attempt_timeout(remaining: float, attempts_left: int) -> float:
    """Partition solve time fairly while preserving the HTTP replay reserve."""

    if attempts_left <= 0:
        return 0.0
    return _browser_solve_timeout(remaining) / attempts_left


def _tmd_browser_solve_timeout(remaining: float) -> float:
    """Reserve a useful native replay attempt after interactive TMD solving."""

    if remaining <= 0:
        return 0.0
    replay_reserve = min(15.0, remaining * 0.25)
    return max(0.0, remaining - replay_reserve)


def _tmd_browser_attempt_timeout(remaining: float, attempts_left: int) -> float:
    """Fairly partition TMD browser time with its larger replay reserve."""

    if attempts_left <= 0:
        return 0.0
    return _tmd_browser_solve_timeout(remaining) / attempts_left


def _callable_names_keyword(callable_obj, keyword: str) -> bool:
    """Whether a solver callable names *keyword* as a parameter of its own.

    Stricter than ``_callable_accepts_keyword``: a ``**kwargs`` wrapper (an
    ``asolve`` forwarding to a ``solve`` that predates the keyword) does not
    count, as passing it on would turn a solve into a ``TypeError``.
    """
    try:
        parameter = inspect.signature(callable_obj).parameters.get(keyword)
    except (TypeError, ValueError):
        return False
    return parameter is not None and parameter.kind in {
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    }


def _callable_accepts_keyword(callable_obj, keyword: str) -> bool:
    """Return whether a solver callable supports an optional protocol field.

    Custom browser solvers predate newer BrowserSolver-only keywords. Inspect
    their established callable contract instead of passing a new keyword and
    turning a solvable challenge into a ``TypeError``. An uninspectable
    callable gets the conservative legacy protocol.
    """

    try:
        parameters = inspect.signature(callable_obj).parameters
    except (TypeError, ValueError):
        return False
    parameter = parameters.get(keyword)
    if parameter is not None and parameter.kind in {
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    }:
        return True
    return any(
        item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values()
    )


def _render_takes_report(solver) -> bool:
    """Whether a render can say what became of the visitor it came back as.

    A wrapper that hands any keyword on counts, unlike for a solve
    (``_callable_names_keyword``): it hands on ``cookies=``, with which alone
    *report* is passed. Both entry points have to, as an ``arender`` may hand
    its keywords to a ``render`` that predates this one. What such a wrapper
    hands them to may still turn it down (``_turned_down_report``).
    """
    entries = [getattr(solver, name, None) for name in ("render", "arender")]
    return all(
        _callable_accepts_keyword(entry, "report") for entry in entries if entry
    )


def _turned_down_report(exc: TypeError, render_kwargs: dict) -> bool:
    """Whether *exc* is a render that knows no ``report=``, which then leaves
    *render_kwargs* for another call."""
    if "report" not in render_kwargs or "'report'" not in str(exc):
        return False
    del render_kwargs["report"]
    return True


def _solver_takes_cookies(solver, entry, sync_name: str) -> bool:
    """Whether calling ``entry`` with ``cookies=`` seeds the browser.

    ``BrowserSolver.asolve``/``arender`` accept ``cookies=``, but in a subclass
    that overrides ``solve``/``render`` they dispatch to the override and pass
    the cookies on only if it takes them. Probing the async entry alone would
    report cookies seeded that never reached the browser, and the session
    would then discard returned cookies as unchanged seeds.
    """

    if not _callable_accepts_keyword(entry, "cookies"):
        return False
    try:
        from wafer.browser._solver import BrowserSolver
    except Exception:
        return True
    func = getattr(entry, "__func__", None)
    name = getattr(func, "__name__", "")
    if func is None or func is not getattr(BrowserSolver, name, None):
        return True
    sync = getattr(solver, sync_name, None)
    if sync is None or getattr(sync, "__func__", None) is getattr(
        BrowserSolver, sync_name, None
    ):
        return True
    return _callable_accepts_keyword(sync, "cookies")


def _to_method(method: str) -> Method:
    """Convert a string HTTP method to wreq Method enum."""
    try:
        return _METHOD_MAP[method.upper()]
    except KeyError:
        raise ValueError(f"Unknown HTTP method: {method}") from None


def _redirect_changes_method(method: str, status: int) -> bool:
    """Whether following a *status* redirect makes a *method* request a GET
    with no body, as Fetch (and so every browser) has it: a POST on a 301 or
    302, and any method but GET and HEAD on a 303. Every other hop keeps its
    method and body: a PUT a 301 moved is still a PUT."""
    verb = method.upper()
    if status in (301, 302):
        return verb == "POST"
    return status == 303 and verb not in ("GET", "HEAD")


# Ceiling on how long a concurrent caller waits for another thread's chase.
# The holder's own work is deadline-capped, so this only matters if that
# thread dies outright.
_AIA_WAIT_SECONDS = 30.0

# Bound on the per-origin chase table. A session pointed at attacker-chosen
# URLs would otherwise accumulate one entry per certificate-error host for as
# long as it lives.
_AIA_MAX_TRACKED_HOSTS = 512

# Retries when a client build races an AIA certificate install. The generation
# only advances on a successful chase, so contention is momentary; the bound
# exists so a pathological session cannot spin here.
_MAX_CLIENT_PUBLISH_ATTEMPTS = 3


class _AiaChase:
    """One origin's chase: who owns it, whether it finished, and its verdict.

    The verdict is recorded here rather than inferred from the shared list of
    collected certificates, which cannot distinguish "the winner succeeded"
    from "some other origin's chase added something".
    """

    __slots__ = ("done", "succeeded", "note")

    def __init__(self):
        self.done = threading.Event()
        self.succeeded = False
        # Why the certificate does not fit this host, in words, when the probe
        # found out (see _cert_failure_note). Explains the error only.
        self.note: str | None = None

_CERT_VERIFY_MARKERS = (
    "certificate_verify_failed",
    "certificate verify failed",
    "unable to get local issuer",
    "self signed certificate",
    "self-signed certificate",
)


def is_certificate_verify_failure(error: BaseException) -> bool:
    """Report whether a transport error is a certificate path failure.

    wreq surfaces BoringSSL's verdict as an opaque nested error string, so
    this matches the reason text rather than an exception type. Matching
    conservatively is deliberate: a false positive costs one wasted probe
    and the original error is still raised, while a false negative leaves
    the site permanently unreachable.

    Kept here rather than in ``wafer._aia`` because it runs on every
    transport error, while ``_aia`` pulls in ``cryptography`` -- roughly a
    third of wafer's import time, and pure waste for a session that never
    meets a broken chain. This predicate is what decides whether that cost
    is paid at all.
    """

    text = str(error).lower()
    return any(marker in text for marker in _CERT_VERIFY_MARKERS)


# What wreq raises for a header it cannot put on the wire (a line break or
# NUL in a value, a space in a name), measured on wreq 0.13.0 and 0.13.1.
_UNSENDABLE_HEADER_ERRORS = ("Invalid header value", "Invalid header name")


def is_unbuildable_request(error: BaseException) -> bool:
    """Whether wreq refused to build the request at all: a host with no
    IDNA form, a scheme it does not speak, a header it cannot send. Nothing
    was sent, and no retry, rotation or backoff changes the request, so the
    error is final on its first attempt."""

    if isinstance(error, wreq.exceptions.BuilderError):
        return True
    return isinstance(error, RuntimeError) and str(error).startswith(
        _UNSENDABLE_HEADER_ERRORS
    )


def _load_system_cert_pems() -> bytes | None:
    """Read the system CA certificates as a PEM stack.

    The raw bytes are kept, not just the CertStore built from them, because
    AIA chasing needs the same material twice: to verify a fetched
    intermediate against the roots this client actually trusts, and to build
    an augmented store once it is proven.
    """
    try:
        if platform.system() == "Darwin":
            result = subprocess.run(
                [
                    "security",
                    "find-certificate",
                    "-a",
                    "-p",
                    "/System/Library/Keychains/SystemRootCertificates.keychain",
                ],
                capture_output=True,
            )
            if result.returncode == 0 and result.stdout:
                return result.stdout
        elif platform.system() == "Linux":
            for path in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
            ]:
                try:
                    with open(path, "rb") as f:
                        return f.read()
                except FileNotFoundError:
                    continue
        # Fallback: try certifi if available
        try:
            import certifi

            with open(certifi.where(), "rb") as f:
                return f.read()
        except ImportError:
            pass
        if platform.system() == "Windows":
            return _windows_root_pems()
    except Exception:
        logger.debug("Failed to load system certs", exc_info=True)
    return None


# What a Windows store marks a certificate trusted for: TLS server auth.
_SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"


def _windows_root_pems() -> bytes | None:
    """The Windows ROOT store as a PEM stack: each certificate trusted for
    server authentication, less any the Disallowed store lists.

    Without it (Windows with no certifi) wafer had no stack, so
    ``_without_distrusted_roots`` had nothing to filter: native TLS and Opera
    Mini took Python's default context, which reads this store unfiltered,
    and wreq its bundled roots, which still hold emSign ECC Root CA - G3 on
    0.13.0. Read as Python's ``load_default_certs`` reads it
    (``ssl.enum_certificates``), but the ROOT store only: the CA store holds
    intermediates, and one there would be a trust anchor the root filter
    cannot see (an intermediate under a distrusted root carries its name,
    not its key). AIA chasing completes a chain an intermediate is missing
    from. Not measured on a Windows machine; the tests use a fake store."""
    import ssl

    enum = getattr(ssl, "enum_certificates", None)
    if enum is None:
        return None
    disallowed = {
        cert for cert, encoding, _trust in enum("Disallowed") if encoding == "x509_asn"
    }
    blocks = []
    for cert, encoding, trust in enum("ROOT"):
        if encoding != "x509_asn" or cert in disallowed:
            continue
        if trust is not True and _SERVER_AUTH_OID not in trust:
            continue
        blocks.append(ssl.DER_cert_to_PEM_cert(cert).encode("ascii"))
    return b"".join(blocks) or None


def _cert_store_from_pems(pem_stack: bytes | None) -> CertStore | None:
    """Build a wreq CertStore from a PEM stack, or None if unusable."""
    if not pem_stack:
        return None
    try:
        return CertStore.from_pem_stack(pem_stack)
    except Exception:
        logger.debug("Failed to build cert store", exc_info=True)
        return None


# Roots wafer refuses even where the platform still ships them, as the exact
# DER of each one's SubjectPublicKeyInfo, so a re-issued certificate for the
# same key is caught too. Matched as bytes inside each certificate's DER, which
# needs no X.509 parser at import.
#
# emSign ECC Root CA - G3 (SPKI SHA-256 8d417db2...b8c782): intermediates under
# it had their private keys published. webpki-root-certs 1.0.10, certifi
# 2026.10.18 and NSS (2026-10-20) dropped it (RUSTSEC-2026-0383). macOS 26.6
# still ships it in SystemRootCertificates.keychain (2026-12-09), and wreq
# checks no revocation, so the revoked intermediates would still verify.
# Windows reads certifi's bundle when certifi is installed, else its ROOT store
# (_windows_root_pems), filtered here like any other. With no stack at all
# wafer passes no store and wreq uses its bundled roots, which no longer carry
# it from wreq 0.13.1 (webpki-root-certs 1.0.12 and chromium-roots 0.1.3,
# wreq-python #679).
#
# AAA Certificate Services (Sectigo, SPKI SHA-256 bd153ed7...ecbd6f3): it
# cross-certified the same compromised emSign ECDSA intermediates on
# 2025-05-14, certificates valid to 2028 that Sectigo revoked on 2026-10-19,
# which wreq does not check. Mozilla trusts this root for email only, so
# Firefox already refuses those chains; macOS 26.6 ships it for TLS, so a
# chain through one of those cross-certificates verified in wafer (loopback,
# 2026-12-10). Sectigo's current chains end at USERTrust or its R46/E46 roots,
# which stay, and a server still sending USERTrust's AAA cross-certificate
# verifies against the self-signed USERTrust root.
_DISTRUSTED_ROOT_KEYS = (
    base64.b64decode(
        "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEI6UMuC0S9SjzsbLd4gISgJ45X0lNn8kl"
        "NFl07LsGHOfAcq/ori/hQVSHFKhKsuh8guZbarXcs3XOiwbQhiO/RtWODz8E9Ncc"
        "kn72pWPC9V+OLk+hGBkCKzIKgmR9FpPR"
    ),
    base64.b64decode(
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvkCd9G7h6naHHE1FRI6+"
        "RsiDBp3BKv4YH47kAvrzq11QihYxC5oG0MVwIs1JLVRjzLZuaEYLU+rLTCTAvHJO"
        "6vEVrvRUmhIKw3qyM2Di2olV8yJY897cz++DhqKMlE+faPKYkEaEJ8d2v+PMNSyL"
        "XgdkZYLASLCokflhn3YgUKiRx2a163hiA1bwihoT6jGjHqCZ/Tj29icyWG8H9Wu4"
        "+xQrr7eqzNZjX3OM2gWZqDioyxd4NlGs6Z70eDqNzw/ZQuKYDKsvnw4B3u+fmUnx"
        "Ld+sdE0bmLVHxeUp0fmQGMdinL6DxyZ7Poolx8DdneY1aBAgnY/Y3tLDhJwNXugv"
        "yQIDAQAB"
    ),
)
_PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.DOTALL
)


def _without_distrusted_roots(pem_stack: bytes | None) -> bytes | None:
    """The PEM stack minus any root in ``_DISTRUSTED_ROOT_KEYS``.

    Returned unchanged when nothing matches. A block that does not decode is
    kept: it reached the store before, and ``CertStore`` judges it.
    """
    if not pem_stack:
        return pem_stack
    kept: list[bytes] = []
    dropped = 0
    for match in _PEM_CERT_RE.finditer(pem_stack):
        try:
            der = base64.b64decode(b"".join(match.group(1).split()), validate=True)
        except (binascii.Error, ValueError):
            kept.append(match.group(0))
            continue
        if any(key in der for key in _DISTRUSTED_ROOT_KEYS):
            dropped += 1
            continue
        kept.append(match.group(0))
    if not dropped:
        return pem_stack
    logger.debug("Left %d distrusted root(s) out of the system store", dropped)
    return b"\n".join(kept) + b"\n"


# Cache the cert store at module load time
_SYSTEM_CERT_PEMS = _without_distrusted_roots(_load_system_cert_pems())
_SYSTEM_CERT_STORE = _cert_store_from_pems(_SYSTEM_CERT_PEMS)
if _SYSTEM_CERT_STORE:
    logger.debug("Loaded system CA certificate store")
else:
    logger.debug("No system CA store found; using wreq defaults")



def _system_ssl_context():
    """An OpenSSL client context trusting the roots wreq is given.

    The native-TLS and Opera Mini transports used ssl.create_default_context,
    which reads OpenSSL's own bundle (/etc/ssl/cert.pem on macOS) and so still
    trusted the roots _without_distrusted_roots leaves out. Roots load one at
    a time: a single root OpenSSL refuses must not empty the store. Without a
    system stack (no OS bundle, certifi or Windows ROOT store was readable)
    it is the default context.
    """
    import ssl

    # Only the certificate blocks: a distro bundle's comments can carry
    # non-ASCII bytes (Fedora/RHEL), and cadata must be ASCII.
    blocks = [
        block.group(0).decode("ascii", "ignore")
        for block in _PEM_CERT_RE.finditer(_SYSTEM_CERT_PEMS or b"")
    ]
    if not blocks:
        return ssl.create_default_context()
    try:
        return ssl.create_default_context(cadata="\n".join(blocks))
    except (ssl.SSLError, ValueError, TypeError):
        pass
    context = None
    for pem in blocks:
        try:
            if context is None:
                context = ssl.create_default_context(cadata=pem)
            else:
                context.load_verify_locations(cadata=pem)
        except (ssl.SSLError, ValueError, TypeError):
            continue
    return context or ssl.create_default_context()


# Default to newest Chrome emulation profile
DEFAULT_EMULATION = Emulation.Chrome154

DEFAULT_HEADERS = {
    # The presented default Chrome's (see _fingerprint._WIRE_IDENTICAL_RELEASES):
    # 156+ names image/jxl. A session presenting an older Chrome sends that
    # version's form instead (_compute_client_headers).
    "Accept": chrome_navigation_accept(presented_chrome_version(DEFAULT_EMULATION)),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br, zstd",
    "Upgrade-Insecure-Requests": "1",
}

DEFAULT_CONNECT_TIMEOUT = datetime.timedelta(seconds=10)
DEFAULT_TIMEOUT = datetime.timedelta(seconds=30)


def _normalize_timeout(val) -> datetime.timedelta:
    if isinstance(val, datetime.timedelta):
        return val
    return datetime.timedelta(seconds=float(val))


def _content_length_over_cap(resp, cap: int) -> int | None:
    """Declared Content-Length if it exceeds ``cap``, else None.

    Lets a caller short-circuit before reading the body when the server
    declared a length over the cap. Returns the declared length (so the
    caller can put it on the error), or None when there is no usable
    Content-Length or it is within the cap. Never raises on a malformed
    value - an absent/garbage length just falls through to the streamed
    read, which enforces the cap on actual bytes.
    """
    try:
        declared = resp.content_length
    except Exception:
        return None
    if declared is not None and declared > cap:
        return declared
    return None


def _read_body_capped(resp, cap: int, *, truncate: bool = False) -> bytes:
    """Read a wreq Response body, aborting early once ``cap`` is exceeded.

    Streams chunks via ``resp.stream()`` and stops the moment the running
    total passes ``cap`` (the body is never fully buffered past the cap -
    the memory-safety win). Raises ``_CapExceeded`` carrying the bytes seen
    so far; the caller wraps it in ``ResponseTooLarge`` with the URL. With
    ``truncate``, returns the first ``cap`` bytes instead, for a caller that
    only inspects the start of the body.

    Note: ``stream()`` yields binary chunks (read-only ``memoryview`` since
    wreq 0.13, ``bytes`` before) interleaved with HTTP-trailer ``HeaderMap``
    objects; only the binary chunks count toward the size.
    """
    buf = bytearray()
    with resp.stream() as streamer:
        for chunk in streamer:
            if not is_binary(chunk):
                continue  # HTTP trailers (HeaderMap), not body bytes
            buf += chunk
            if len(buf) > cap:
                if truncate:
                    return bytes(buf[:cap])
                raise _CapExceeded(len(buf))
    return bytes(buf)


async def _aread_body_capped(resp, cap: int, *, truncate: bool = False) -> bytes:
    """Async twin of ``_read_body_capped`` - same early-abort semantics."""
    buf = bytearray()
    async with resp.stream() as streamer:
        async for chunk in streamer:
            if not is_binary(chunk):
                continue  # HTTP trailers (HeaderMap), not body bytes
            buf += chunk
            if len(buf) > cap:
                if truncate:
                    return bytes(buf[:cap])
                raise _CapExceeded(len(buf))
    return bytes(buf)


class _CapExceeded(Exception):
    """Internal: a streamed read passed the size cap. ``size`` = bytes seen.

    Caught in the request loop and re-raised as the public
    ``ResponseTooLarge`` (which needs the URL the loop has in hand).
    """

    def __init__(self, size: int):
        self.size = size
        super().__init__(size)


_BINARY_CONTENT_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/octet-stream",
    "application/wasm",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/vnd.",
)


def _is_binary_content_type(content_type: str) -> bool:
    """Check if a Content-Type indicates binary (non-text) content.

    Binary responses skip challenge detection and body-as-text decoding.
    WAF challenges always return text/html, so this is safe.
    Unknown or missing content types are treated as text (conservative).
    """
    ct = content_type.lower().split(";")[0].strip()
    if not ct:
        return False
    return any(ct.startswith(p) for p in _BINARY_CONTENT_PREFIXES)


def _is_challengeable_content_type(content_type: str) -> bool:
    """Check if a Content-Type could be a WAF challenge page.

    WAF challenges are always HTML pages. JSON/XML API responses should
    never be browser-solved - even if they contain challenge markers in
    cookies/headers (e.g. AliExpress MTop API returns x5secdata cookies
    on JSON 200 responses). Browser-solving a JSON endpoint just renders
    raw JSON and times out.

    Returns True for HTML and unknown/missing content types (conservative).
    """
    ct = content_type.lower().split(";")[0].strip()
    if not ct:
        return True  # Unknown - assume HTML (conservative)
    if ct == "application/xhtml+xml":
        return True
    # Types a browser never renders as a page of its own: data, source,
    # styles and documents served as text. Markdown is how raw docs and
    # llms.txt-style endpoints arrive, and its code samples carry raw challenge
    # markup that would otherwise be read as a challenge (issue #4's class).
    if ct in _NON_PAGE_CONTENT_TYPES or ct.endswith(("+json", "+xml")):
        return False
    return True


_NON_PAGE_CONTENT_TYPES = frozenset({
    "application/json",
    "application/xml",
    "text/xml",
    "text/plain",
    "text/csv",
    "text/markdown",
    "text/x-markdown",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "text/ecmascript",
})


def _decode_headers(header_map) -> dict[str, str]:
    """Decode wreq HeaderMap to lowercase string dict.

    wreq's HeaderMap: keys() returns unique binary keys (deduped),
    get()/[] returns only the first value, get_all() returns all
    values for a key. We use get_all() so multi-value headers
    (especially Set-Cookie) are fully captured, joined with "; ".
    """
    result: dict[str, str] = {}
    for raw_key in header_map.keys():
        k = as_text(raw_key, "ascii").lower()
        all_vals = header_map.get_all(k)
        parts = [as_text(v) for v in all_vals]
        result[k] = "; ".join(parts)
    return result


def _extract_location(header_map) -> str:
    """Extract Location header from raw HeaderMap without full decode.

    Used on redirect hops to avoid decoding every header just to
    read Location.
    """
    raw = header_map.get("location")
    if raw is None:
        return ""
    return as_text(raw)


# The unspecified addresses. A resolver that answers with one of these has
# not named a destination -- it has refused the name, which is what a DNS
# sinkhole, a blocklist, and some captive networks do.
_UNSPECIFIED_ADDRESSES = frozenset({"0.0.0.0", "::"})


def _host_mismatch_note(host: str, names: list[str]) -> str:
    """Words for a certificate that is not valid for the host asked for."""

    if names:
        shown = ", ".join(names[:5]) + (", ..." if len(names) > 5 else "")
        covers = f"it is valid for: {shown}"
    else:
        covers = "it lists no subject alternative names"
    return f"the server's certificate does not cover {host} ({covers})"


def _connection_failure_reason(
    url: str, error: Exception, note: str | None = None, *, lookup: bool = True
) -> str:
    """Explain a connect failure, naming a sinkholed DNS answer when that is it.

    ``note`` is a diagnosis the caller already holds (a certificate issued for
    another host); it is put in front of the transport's own text, which stays.

    The transport can only report what it tried, so a name that resolved to
    0.0.0.0 surfaces as a refused connection to ``[::]:443`` -- which reads
    like the host is down when the host was never looked up successfully.
    Resolving once here, on the failure path only, tells the two apart.
    *lookup* False skips it: the request's host was never the local
    resolver's to look up (a proxy resolves it, or ``resolve=`` pins it),
    and asking it would hand the name to the resolver the route keeps it
    from (``BaseSession._resolves_locally``).
    """

    reason = str(error)
    if note:
        reason = f"{note}: {reason}"
    if not lookup:
        return reason
    host = urlparse(url).hostname
    if not host:
        return reason
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return reason
    addresses = {info[4][0] for info in infos if info[4]}
    if not addresses or not addresses <= _UNSPECIFIED_ADDRESSES:
        return reason
    return (
        f"DNS resolved {host} to {', '.join(sorted(addresses))}, an "
        "unspecified address rather than a destination -- the resolver "
        "refused the name (sinkhole, blocklist, or filtered DNS). The host "
        "itself may be perfectly reachable; try another resolver, or pin the "
        "address with resolve="
    )


# Characters IDNA 2003 maps away and UTS 46 (wreq, Chrome) keeps: sharp s
# (and its capital, which lowercases to it), final sigma, and the joiners.
_IDNA_DEVIATIONS = frozenset("\u00df\u1e9e\u03c2\u200c\u200d")


def _canonical_host(host: str) -> str:
    """Normalize a hostname for resolve-map keys and lookups.

    Hostnames are case-insensitive (RFC 3986 s3.2.2) and a trailing dot
    denotes the same name, so ``Example.COM.`` and ``example.com`` are one
    host. Both the stored pin keys and every lookup (wreq URL host + native
    path) run through this so the pin can't be silently missed on a
    case/dot variant -which would fall through to real DNS and reopen the
    SSRF window the pin exists to close.

    IDN hosts are folded to the punycode form wreq puts on the wire
    (``_urls.ascii_host``, UTS 46: ``faß.de`` is ``xn--fa-hia.de``, never
    ``fass.de``), so a Unicode pin key isn't silently missed either. A host
    with no such form keeps its lowercased spelling, which never equals an
    ASCII one. This is applied to BOTH the pin key and the request URL host,
    so the two never diverge and the pin can't miss inside wafer.
    """
    h = host.strip().rstrip(".")
    try:
        return ascii_host(h)
    except (UnicodeError, ValueError):
        return h.lower()  # un-encodable: keep the lowercased form


def _browser_host(host: str) -> str:
    """*host* as a browser serializes it in a URL or origin: lowercase, an
    IDN in punycode as Chrome reports and sends it (``_urls.ascii_host``),
    and a trailing dot kept, since ``example.com.`` is another origin to a
    browser. A host with no punycode form keeps its lowercased spelling, as
    in _canonical_host.
    """
    try:
        return ascii_host(host)
    except (UnicodeError, ValueError):
        return host.lower()


def _without_trailing_dot(url: str) -> str:
    """*url*, an http(s) URL, with the trailing dot off its host
    (``https://example.com./x`` is ``https://example.com/x``); anything else
    unchanged, byte for byte.

    A fully qualified name is the same host. Chrome 159 sends it with the dot
    in SNI and ``:authority`` and checks the certificate against the name
    without it (loopback, 2026-12-11). wreq and OpenSSL check the name as
    given, which no certificate names, and wreq takes SNI, the certificate
    name and ``:authority`` all from the URL's host, so wafer cannot split
    them as Chrome does: it requests the host without the dot on every
    transport, so Host, cookies, and the Referer and Origin it writes from
    the request's URL name that host too.
    """
    if not isinstance(url, str):
        return url
    scheme_end = url.find("://")
    if scheme_end <= 0 or url[:scheme_end].strip().lower() not in ("http", "https"):
        return url
    start = scheme_end + 3
    end = len(url)
    for mark in "/?#":
        index = url.find(mark, start)
        if index != -1:
            end = min(end, index)
    userinfo, at, hostport = url[start:end].rpartition("@")
    if hostport.startswith("["):  # an IPv6 literal has no dot to drop
        return url
    host, colon, port = hostport.partition(":")
    bare = host.rstrip(".")
    if bare == host or not bare:
        return url
    return url[:start] + userinfo + at + bare + colon + port + url[end:]


# What Chrome percent-encodes in an http(s) URL's path and query besides
# controls, space and anything past ASCII (as UTF-8), measured with every
# printable ASCII character in both (Chrome 159 on loopback, 2026-12-10). An
# escape already in the URL is kept as written, a malformed one too. Firefox
# 157 leaves "|" in a path as it is and escapes the same query characters
# (loopback, 2026-12-10).
_CHROME_PATH_ESCAPES = frozenset('"<>^`{|}')
_FIREFOX_PATH_ESCAPES = frozenset('"<>^`{}')
_CHROME_QUERY_ESCAPES = frozenset("\"'<>")
_DOT_SEGMENTS = frozenset((".", "%2e"))
_DOUBLE_DOT_SEGMENTS = frozenset(("..", ".%2e", "%2e.", "%2e%2e"))


def _chrome_escape(text: str, escapes: frozenset) -> str:
    return "".join(
        "".join(f"%{byte:02X}" for byte in char.encode("utf-8", "surrogatepass"))
        if char <= " " or char >= "\x7f" or char in escapes
        else char
        for char in text
    )


def _chrome_path(path: str, escapes: frozenset = _CHROME_PATH_ESCAPES) -> str:
    """*path* with its dot segments resolved (``%2e`` counts as a dot) and
    escaped as Chrome writes it (or with another browser's *escapes*)."""
    return _chrome_escape(_without_dot_segments(path), escapes)


def _without_dot_segments(path: str) -> str:
    """*path* with its dot segments resolved, otherwise as written."""
    segments = path.split("/")[1:] if path.startswith("/") else path.split("/")
    out: list[str] = []
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        lowered = segment.lower()
        if lowered in _DOUBLE_DOT_SEGMENTS:
            if out:
                out.pop()
            if last:
                out.append("")
        elif lowered in _DOT_SEGMENTS:
            if last:
                out.append("")
        else:
            out.append(segment)
    return "/" + "/".join(out)


def _request_target(
    path: str, query: str | None, path_escapes: frozenset = _CHROME_PATH_ESCAPES
) -> str:
    """The origin-form request target a browser sends for *path* and *query*
    (None when the URL has no ``?`` at all): dot segments resolved, and what
    the browser escapes percent-encoded, anything past ASCII as UTF-8.

    wreq writes a path as it is given: ``/crème?q=é`` went out as raw UTF-8
    bytes and ``/a/../b`` unresolved, where Chrome and Firefox send
    ``/cr%C3%A8me?q=%C3%A9`` and ``/b`` (wreq 0.13, Chrome 159, Firefox 157,
    loopback, 2026-12-10).
    """
    target = _chrome_path(path or "/", path_escapes)
    if query is not None:
        target += "?" + _chrome_escape(query, _CHROME_QUERY_ESCAPES)
    return target


def _shown(url: str) -> str:
    """*url* quoted for an error's text, without the user name and password
    it may carry, however its host is spelled."""
    return repr(
        re.sub(r"^(\s*[a-z][a-z0-9+.-]*:[/\\]*)[^/?#]*@", r"\1", url, flags=re.I)
    )


def _browser_wire_url(url: str, path_escapes: frozenset = _CHROME_PATH_ESCAPES) -> str:
    """*url*, an http(s) URL, with its path and query as a browser requests
    them (``_request_target``); scheme, credentials and port as given, the
    host too but for a trailing dot (``_without_trailing_dot``), no
    fragment. Anything else is returned unchanged."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return url
    query = parts.query if "?" in url.split("#", 1)[0] else None
    return _without_trailing_dot(f"{parts.scheme}://{parts.netloc}") + (
        _request_target(parts.path, query, path_escapes)
    )


def _ascii_wire_url(url: str, path_escapes: frozenset = _CHROME_PATH_ESCAPES) -> str:
    """``_browser_wire_url`` with an IDN host in the ASCII form wreq connects
    to (``ascii_host``), for a transport that is not wreq: urllib and
    http.client refuse a path past ASCII and encode a Unicode host by IDNA
    2003, which made straße.test strasse.test. Raises UnicodeError for a host
    with no such form."""
    wire = _browser_wire_url(url, path_escapes)
    parts = urlsplit(wire)
    hostport = parts.netloc.rsplit("@", 1)[-1]
    if hostport.isascii() or hostport.startswith("["):
        return wire
    userinfo = parts.netloc[: len(parts.netloc) - len(hostport)]
    host, colon, port = hostport.partition(":")
    netloc = userinfo + ascii_host(host) + colon + port
    return urlunsplit(parts._replace(netloc=netloc))


def _chrome_url(
    url: str, path_escapes: frozenset = _CHROME_PATH_ESCAPES
) -> str | None:
    """*url*, an http(s) URL, as Chrome writes it once it navigates there
    (with Firefox's *path_escapes*, as Firefox does), which is also the
    Referer a page there gives the next request:
    the scheme and host lowercase, an IDN in punycode, no default port, dot
    segments resolved, the path and query percent-encoded as Chrome does, no
    credentials and no fragment. An empty query keeps its ``?``, as Chrome
    keeps it (``/x?`` is requested as such, and is not ``/x``). Two spellings
    of one page compare equal in this form (``/crème/?q=é`` and
    ``/cr%C3%A8me/?q=%C3%A9``, ``HTTP://`` and ``http://``, ``:80`` and
    none), and a URL Chrome reported is unchanged by it but for its fragment.
    None for another scheme, no host, or a port that does not parse.
    """
    try:
        whatwg = _whatwg_url(url)
        parts = urlsplit(whatwg)
        port = parts.port
    except (TypeError, ValueError, AttributeError):
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    host = _browser_host(parts.hostname)
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None or port == {"http": 80, "https": 443}[scheme] else (
        f"{host}:{port}"
    )
    query = parts.query if "?" in whatwg.split("#", 1)[0] else None
    return f"{scheme}://{netloc}" + _request_target(parts.path, query, path_escapes)


def _canonicalize_url_host(url: str) -> str:
    """Return ``url`` with only its hostname canonicalized (see _canonical_host).

    wreq's DnsOptions matches the resolve map against the URL's host
    *verbatim* (case- and trailing-dot-sensitive), while the pin keys are
    stored canonical. So the host in the URL handed to wreq must be
    canonicalized too, or a mixed-case/trailing-dot request host bypasses the
    pin. Scheme, userinfo, port, path, query, and fragment are preserved
    byte-for-byte; IPv6 literals (no DNS host to pin) are returned unchanged.

    Note: ``urlparse(...).hostname`` already lowercases, so the raw ``netloc``
    is split by hand to see the host's original case and detect a difference.
    """
    parsed = urlparse(url)
    netloc = parsed.netloc
    if not netloc:
        return url
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        userinfo += "@"
    else:
        userinfo, hostport = "", netloc
    if hostport.startswith("["):  # IPv6 literal: no DNS host to pin
        return url
    if ":" in hostport:
        host, portpart = hostport.rsplit(":", 1)
        portpart = f":{portpart}"
    else:
        host, portpart = hostport, ""
    canon = _canonical_host(host)
    if canon == host:
        return url
    return parsed._replace(netloc=f"{userinfo}{canon}{portpart}").geturl()


_WHATWG_STRIPPED = str.maketrans("", "", "\t\n\r")
# scheme://, then an authority with no slash, no percent-escape and no
# backslash before the path.
_PLAIN_AUTHORITY_RE = re.compile(
    r"\s*https?://(?:[^/\\?#\s@]*@)?[^/\\%?#\s@]+(?:[/?#]|\Z)", re.IGNORECASE
)


def _whatwg_url(url: str) -> str:
    """*url* as wreq (a WHATWG URL parser) reads it, for http(s) and relative URLs.

    WHATWG drops ASCII tab and newline anywhere and treats "\\" as "/" before
    the query for http(s). Python's urlparse does neither, so for
    ``http://evil\\@trusted/`` it named the host ``trusted`` while wreq
    connected to ``evil``: a redirect carried credentials to it, and a
    resolve= pin was looked up for the wrong host (2026-12-09 review). Every
    host decision is made on this form, and this form is what wreq is given.
    Other schemes are returned unchanged.
    """
    if not isinstance(url, str):
        return url
    head = url.lstrip()[:8].lower()
    scheme_end = head.find(":")
    if scheme_end > 0 and head[:scheme_end] not in ("http", "https"):
        if head[:scheme_end].isalpha():
            return url
    url = url.translate(_WHATWG_STRIPPED)
    cut = len(url)
    for mark in ("?", "#"):
        index = url.find(mark)
        if index != -1:
            cut = min(cut, index)
    return url[:cut].replace("\\", "/") + url[cut:]


def _check_request_url(url) -> None:
    """Refuse a request URL that does not parse at all (an unclosed ``[``
    host): no transport can send it, and every step that reads its host used
    to raise its own bare ValueError. A URL that parses but has a port out of
    range, or one that is not a number, raises ConnectionFailed before
    anything is sent: wreq sends ``https://h:99999/`` to h:443 (wreq 0.13.0
    and 0.13.1), where Chrome refuses the URL."""
    try:
        parts = urlsplit(url)
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"{url!r} is not a URL ({exc})") from None
    try:
        parts.port  # noqa: B018 - raises for a malformed port
    except ValueError as exc:
        from wafer._errors import ConnectionFailed

        raise ConnectionFailed(url, f"the URL's port is not usable: {exc}") from None


# What request() takes: wafer's own options, and the per-request options of
# wreq 0.13.1 (``Request`` in wreq/wreq.py), which it hands on. wreq 0.13.1+
# raises TypeError for any other name (0.13.0 dropped it silently: data= sent
# an empty body). Checking here refuses one on every route alike before
# anything is sent, the native-TLS and Opera Mini ones that never reach wreq
# and the Reddit app one that sends options of its own included; wreq's
# TypeError reached the retry loop as a network error and came out as
# ConnectionFailed.
_WAFER_REQUEST_KWARGS = frozenset(
    {"headers", "params", "timeout", "attempt_timeout", "max_response_size", "proxy"}
)
_WREQ_REQUEST_KWARGS = frozenset(
    {
        "json", "form", "query", "headers", "timeout", "read_timeout", "cookies",
        "auth", "bearer_auth", "basic_auth", "emulation", "proxy",
        "local_address", "local_addresses", "interface", "version",
        "orig_headers", "default_headers", "redirect", "cookie_provider",
        "gzip", "brotli", "deflate", "zstd", "body", "multipart",
    }
)


def _check_request_kwargs(kwargs) -> None:
    """Refuse a request keyword neither wafer nor wreq takes, ``headers=``
    that are no mapping of str to str, a credential option of a type wreq
    refuses (``_check_credential_kwargs``), a ``local_address`` that is no IP
    address and a ``max_response_size`` that is no byte count."""
    for name in kwargs:
        if name not in _WAFER_REQUEST_KWARGS and name not in _WREQ_REQUEST_KWARGS:
            hint = " (the raw body is body=)" if name == "data" else ""
            raise TypeError(
                f"request() got an unexpected keyword argument {name!r}{hint}"
            )
    _check_headers(kwargs.get("headers"))
    _check_credential_kwargs(kwargs)
    _check_local_address(kwargs.get("local_address"))
    _check_max_response_size(kwargs.get("max_response_size"))


def _check_headers(headers) -> None:
    """Raise TypeError for ``headers=`` (session or request) that is not
    None or a mapping of str to str, before anything is sent. wreq takes
    only str names and values; a list of pairs or a str raised
    AttributeError or ValueError from inside wafer, and a None value went
    out over native TLS again and again until the timeout. No name or value
    is quoted: headers carry credentials."""
    if headers is None:
        return
    if not isinstance(headers, Mapping):
        raise TypeError(
            "headers= takes a mapping of str to str (a dict), not "
            f"{type(headers).__name__}"
        )
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            bad = value if isinstance(name, str) else name
            raise TypeError(
                f"headers= names and values must be str, not {type(bad).__name__}"
            )


def _check_local_address(value) -> None:
    """Raise for a ``local_address`` wreq cannot bind to, before anything is
    sent: TypeError for a type other than str, ``ipaddress.IPv4Address`` and
    ``IPv6Address``, ValueError for a str that is no IP address. wreq reads
    any other object with str(), and its "invalid IP address syntax" was
    retried and raised as ConnectionFailed (wreq 0.13.0 and 0.13.1)."""
    if value is None:
        return
    from ipaddress import IPv4Address, IPv6Address, ip_address

    if isinstance(value, (IPv4Address, IPv6Address)):
        return
    if not isinstance(value, str):
        raise TypeError(
            "local_address= takes an IP address (str or ipaddress), not "
            f"{type(value).__name__}"
        )
    try:
        ip_address(value)
    except ValueError:
        raise ValueError("local_address= is not an IP address") from None


def _check_max_response_size(value) -> None:
    """Raise for a ``max_response_size`` that is not None or a whole number
    of bytes: TypeError for another type (a bool included), ValueError for a
    negative one. ``"5000"`` was sent and raised TypeError on the answer,
    and the native-TLS route sent the request again until the timeout."""
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            "max_response_size= takes an int (bytes) or None, not "
            f"{type(value).__name__}"
        )
    if value < 0:
        raise ValueError("max_response_size= must not be negative")


def _check_credential_kwargs(kwargs) -> None:
    """Raise TypeError for ``auth=``, ``bearer_auth=``, ``basic_auth=`` or
    ``cookies=`` of a type wreq refuses, before anything is sent: the
    transports that are not wreq (native TLS, Opera Mini) wrote them as
    headers anyway (``auth=("u", "p")`` as ``Authorization: ('u', 'p')``,
    ``basic_auth="up"`` as ``Basic dTpw``), and a ``basic_auth`` tuple of
    the wrong length reached wreq's ValueError and the retry loop. wreq
    0.13.0 and 0.13.1 take a str for the first two, a ``(user, password)``
    tuple of str (the password may be None) and a str or a dict of str to
    str for cookies (loopback, 2026-12-11)."""
    for name in ("auth", "bearer_auth"):
        value = kwargs.get(name)
        if value is not None and not isinstance(value, str):
            raise TypeError(f"{name}= takes a str, not {type(value).__name__}")
    basic = kwargs.get("basic_auth")
    if basic is not None and not (
        isinstance(basic, tuple)
        and len(basic) == 2
        and isinstance(basic[0], str)
        and (basic[1] is None or isinstance(basic[1], str))
    ):
        raise TypeError(
            "basic_auth= takes a (user, password) tuple of str (the password "
            f"may be None), not {type(basic).__name__}"
        )
    cookies = kwargs.get("cookies")
    if cookies is not None and not (
        isinstance(cookies, str)
        or (
            isinstance(cookies, dict)
            and all(
                isinstance(k, str) and isinstance(v, str) for k, v in cookies.items()
            )
        )
    ):
        raise TypeError(
            "cookies= takes a str or a dict of str to str, not "
            f"{type(cookies).__name__}"
        )


class BaseSession:
    """Shared logic for sync and async sessions. No I/O."""

    # Why the browser solver could not be put on the environment's proxy, or
    # None (see _align_browser_solver).
    _browser_route_mismatch: str | None = None
    # Whether the caller's own headers= name the browser.
    _names_its_browser = False
    # Whether the session has yet to send its first request, and that one may
    # come from the identity that earned the host's cached cookies
    # (_returns_as_safari): not where the caller said which one to be.
    _may_return_as_safari = False
    # The hosts whose cached cookies, as the client was given them, were all
    # earned by Safari (_hydrate_jar_from_cache).
    _safari_hosts: frozenset[str] = frozenset()

    def __init__(
        self,
        emulation: Emulation | None = None,
        headers: dict[str, str] | None = None,
        connect_timeout: datetime.timedelta | float | int | None = None,
        timeout: datetime.timedelta | float | int | None = None,
        attempt_timeout: datetime.timedelta | float | int | None = None,
        max_retries: int = 3,
        max_rotations: int = 2,
        cache_dir: str | None = None,
        max_failures: int | None = 3,
        rate_limit: float = 0.0,
        rate_jitter: float = 0.0,
        follow_redirects: bool = True,
        max_redirects: int = 10,
        embed_origin: str | None = None,
        embed_referers: list[str] | None = None,
        embed: str | None = None,
        proxy: str | None = None,
        browser_solver=None,
        solve_origin: str | None = None,
        rotate_every: int | None = None,
        profile: Profile | None = None,
        safari_locale: str = "us",
        fingerprint_pool: list | None = None,
        max_response_size: int | None = None,
        resolve: dict[str, list[str]] | None = None,
        reddit_app: bool = True,
    ):
        self._profile = profile
        # Optional byte cap on response bodies. None (default) = no cap,
        # behavior byte-identical to before. Enforced via Content-Length
        # short-circuit + streamed early-abort in the request loop; a
        # per-request ``max_response_size=`` overrides this session value.
        _check_max_response_size(max_response_size)
        _check_headers(headers)
        self.max_response_size = max_response_size
        self._om_identity = (
            OperaMiniIdentity() if profile is Profile.OPERA_MINI else None
        )
        self._safari_locale = safari_locale
        self._safari_identity = (
            SafariIdentity(locale=safari_locale) if profile is Profile.SAFARI else None
        )
        self._ios_safari_identity = (
            IOSSafariIdentity(locale=safari_locale)
            if profile is Profile.IOS_SAFARI
            else None
        )
        self._dart_identity = DartIdentity() if profile is Profile.DART else None

        # Resolve the browser family of the chosen TLS Emulation so a
        # non-Chrome emulation (Firefox/Edge) gets a coherent HTTP header
        # envelope instead of Chrome's DEFAULT_HEADERS. Only meaningful for
        # Emulation-based profiles (not Safari/iOS Safari/Opera Mini/Dart,
        # which carry their own identity headers).
        self._emulation_family = (
            emulation_family(emulation or DEFAULT_EMULATION)
            if profile not in _IDENTITY_PROFILES
            else None
        )

        if headers is not None:
            self.headers = headers
        elif self._ios_safari_identity is not None:
            self.headers = self._ios_safari_identity.client_headers()
        elif self._safari_identity is not None:
            self.headers = self._safari_identity.client_headers()
        elif self._dart_identity is not None:
            self.headers = self._dart_identity.client_headers()
        else:
            # Per-family navigation envelope. Firefox sends NO sec-ch-ua and
            # a Firefox-shaped Accept; Edge is Chromium (Chrome-like headers,
            # Microsoft Edge brand in sec-ch-ua). Falls back to Chrome's
            # DEFAULT_HEADERS for the Chrome family and any unrecognized one.
            env = family_headers(self._emulation_family)
            self.headers = env if env is not None else dict(DEFAULT_HEADERS)
        # Chrome-mode headers, restored by _switch_to_chrome() when rotation
        # escalates back to a Chrome fingerprint. This MUST be the real Chrome
        # navigation envelope, NOT the session's starting family envelope: a
        # Firefox/Edge-emulation session would otherwise send Firefox's Accept
        # / "...;q=0.5" Accept-Language on a Chrome TLS fingerprint -
        # incoherent. When the user passed explicit headers=, the documented
        # full-replace contract wins (we keep their set across rotation so the
        # rotated request still reflects what they asked for). Identity
        # profiles (Safari/iOS Safari/Dart) carry their own headers, so None.
        # Did the user pass explicit headers=? If so, the full-replace contract
        # means their set rides every rotated family (vs. swapping to each
        # family's navigation envelope). Tracked so _switch_to_emulation knows
        # whether _chrome_headers holds the user's set or just DEFAULT_HEADERS.
        self._user_headers = headers is not None
        if (
            self._safari_identity is not None
            or self._ios_safari_identity is not None
            or self._dart_identity is not None
        ):
            self._chrome_headers = None
        elif headers is not None:
            self._chrome_headers = dict(headers)
        else:
            self._chrome_headers = dict(DEFAULT_HEADERS)
        self.connect_timeout = (
            _normalize_timeout(connect_timeout)
            if connect_timeout is not None
            else DEFAULT_CONNECT_TIMEOUT
        )
        self.timeout = (
            _normalize_timeout(timeout) if timeout is not None else DEFAULT_TIMEOUT
        )
        # Per-attempt cap: bounds each individual wreq attempt so the
        # retry/rotation machinery can fire within the total budget.
        # None (default) = no per-attempt cap (an attempt may use the
        # whole remaining budget, matching requests/httpx-naive usage).
        self.attempt_timeout = (
            _normalize_timeout(attempt_timeout) if attempt_timeout is not None else None
        )
        self.max_retries = max_retries
        self.max_rotations = max_rotations
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.max_failures = max_failures

        if profile in _IDENTITY_PROFILES:
            # Safari/iOS Safari/Dart use TlsOptions. Opera Mini
            # bypasses wreq entirely. None need FingerprintManager.
            self._fingerprint = None
        else:
            self._fingerprint = FingerprintManager(
                emulation or DEFAULT_EMULATION,
                chromeos=_claims_chromeos(browser_solver),
            )

        # Opt-in fingerprint pool: a fixed list of Emulation identities to
        # rotate through on failure with per-identity backoff, INSTEAD of the
        # default cross-family ladder. When set, a failing identity rests
        # (its backoff multiplier grows) while the next pool member is tried,
        # and the session is NOT retired on N strikes (see _record_failure).
        # Pools are Emulation-only (no Safari/iOS Safari/Dart/Opera Mini);
        # those profiles ignore the pool. Ignored entirely when None.
        self._fingerprint_pool = (
            list(fingerprint_pool)
            if fingerprint_pool and self._fingerprint is not None
            else None
        )
        self._pool_index = 0
        # Per-identity strike count (keyed by repr, since Emulation is not
        # hashable). Drives per-identity backoff: an identity that keeps
        # failing rests longer before it is tried again (vs. a flat delay).
        self._pool_strikes: dict[str, int] = {}

        # Per-hostname rate limiter. Validate rather than let a wrong type fall
        # into the comparison below as a bare TypeError from deep inside
        # __init__: "disable this" reads as None to a caller, but the knob is
        # a float where 0.0 is off.
        if isinstance(rate_limit, bool) or not isinstance(rate_limit, (int, float)):
            raise TypeError(
                "rate_limit must be a number of seconds "
                f"(0.0 disables it), got {type(rate_limit).__name__}"
            )
        if rate_limit < 0:
            raise ValueError("rate_limit must be non-negative (0.0 disables it)")
        if rate_limit > 0:
            self._rate_limiter: RateLimiter | None = RateLimiter(
                min_interval=rate_limit,
                jitter=rate_jitter,
            )
        else:
            self._rate_limiter = None

        # Anonymous Brave spare tokens belong to this session, never a shared solver.
        self._brave_state: dict = {}

        # Session health: consecutive failure count per hostname
        self._domain_failures: dict[str, int] = {}
        self._tried_safari = profile in (
            Profile.SAFARI,
            Profile.IOS_SAFARI,
            Profile.DART,
        )

        self._names_its_browser = _names_a_browser(headers)
        self._may_return_as_safari = (
            profile is None
            and emulation is None
            and not fingerprint_pool
            and not self._names_its_browser
        )

        # Cookie cache (disk persistence)
        if cache_dir is not None and profile is not Profile.OPERA_MINI:
            self._cookie_cache: CookieCache | None = CookieCache(cache_dir)
        else:
            self._cookie_cache = None
        # wreq's public Cookie objects do not expose whether a cookie was
        # host-only (Set-Cookie omitted Domain). Keep that RFC scope bit while
        # headers are still available so get_cookie() can safely support
        # parent-domain cookies without leaking host-only cookies to siblings.
        # Keyed by the RFC cookie identity (name, normalized domain, path).
        self._cookie_scopes: dict[tuple[str, str, str], bool] = {}
        # The cookies the caller set with add_cookie(), by the same identity:
        # (host-only bit, the value added with an explicit SameSite=None or
        # None). A browser render or solve starts in a fresh context, so their
        # current jar values are seeded into it (_browser_seed_cookies): the
        # page then loads with the caller's preferences, as the session's own
        # requests do.
        self._caller_cookies: dict[
            tuple[str, str, str], tuple[bool, str | None]
        ] = {}
        # The Akamai visitor a browser was let through as on each registrable
        # domain (akamai_visitor), and when, in this session or in one it
        # shares cache_dir with, for the next to come back as
        # (_browser_seed_cookies), until one is refused
        # (_forget_akamai_visitor).
        self._akamai_visitors: dict[str, tuple[str, float]] = {}
        # Registrable domain -> when a browser last gave this jar its cookies
        # (_note_browser_solve).
        self._browser_cookies_at: dict[str, float] = {}
        # High-entropy Client Hints each origin asked for with Accept-CH.
        self._accept_ch: dict[str, frozenset[str]] = {}

        # Reddit anonymous-bootstrap diagnostics (see reddit_bootstrap_state).
        self._reddit_bootstrap_stats = _new_reddit_bootstrap_stats()
        # Reddit JSON reads through the Android app API (see _reddit_app.py).
        # The install and its token load lazily from cache_dir on first use.
        self._reddit_app_enabled = (
            bool(reddit_app) and profile is not Profile.OPERA_MINI
        )
        # The app's two network stacks: OkHttp (mint, REST) and Cronet (GraphQL).
        self._reddit_app_client = None
        self._reddit_app_gql_client = None
        self._reddit_app_device: RedditAppDevice | None = None
        self._reddit_app_token: RedditAppToken | None = None
        # The app's analytics session (x-reddit-session) and when it last
        # signed a request (monotonic()).
        self._reddit_app_analytics: RedditAppAnalyticsSession | None = None
        self._reddit_app_analytics_used = 0.0
        # monotonic() before which reads skip the app route (it failed), and
        # before which the API's rate-limit window is spent.
        self._reddit_app_backoff_until = 0.0
        self._reddit_app_ratelimit_until = 0.0
        # HTTP status of the last failed token mint (None: no answer, and
        # why there was none).
        self._reddit_app_last_mint_status: int | None = None
        self._reddit_app_last_mint_reason = ""
        # Seconds that mint's answer asked to wait, 0 when it did not say.
        self._reddit_app_mint_stated_wait = 0.0
        # monotonic() before which a Reddit gate on an anonymous JSON read on
        # the web path is final: set when a solved bootstrap's replay was
        # refused, so later reads do not bootstrap (or open a browser) again.
        self._reddit_web_json_refused_until = 0.0
        # AsyncSession: one token mint at a time (created on first use).
        self._reddit_app_mint_lock = None

        # Referer chain tracking: last page fetched or rendered per hostname
        self._last_url: dict[str, str] = {}
        # Every host a request was answered from, pages or not (host-only
        # cookie attribution); _last_url holds only pages, for the Referer.
        self._requested_hosts: dict[str, None] = {}

        # Hosts that have served a NON-EMPTY 200 this session ("200-capable").
        # An empty 200 from such a host is bell's primary "this identity is
        # hot" signal: the host clearly CAN return content, so a blank body is
        # most likely a soft block on the current fingerprint, not a real empty
        # resource. The retry loop feeds that into rotation (a fresh identity)
        # before raising EmptyResponse. A first-request empty 200 is NOT
        # treated this way (could legitimately be an empty endpoint).
        self._body_capable_domains: set[str] = set()

        _check_origin_param("embed_origin", embed_origin, page=False)
        _check_origin_param("solve_origin", solve_origin, page=True)

        # Validated before the browser solver is touched below (a shared
        # solver's proxy is aligned to this session's), so a refused session
        # leaves it as it was.
        # SSRF-safe DNS pinning: a pre-validated host->IP map. wafer connects
        # the socket to exactly these IPs while TLS SNI + cert validation still
        # key on the original hostname, closing the TOCTOU rebinding window
        # between a caller's public-IP check and wafer's connect. Passed
        # through to wreq's DnsOptions on the wreq path (see
        # _build_client_kwargs) and honored by the native-TLS path (see
        # _native_transport). Keys are canonicalized (_canonical_host: case /
        # trailing-dot / IDNA) and the request URL host is canonicalized the
        # same way before dispatch, so a case/dot/IDN variant of the host can't
        # miss the pin and fall through to real DNS. IPs are validated up front
        # so a later _rebuild_client (fingerprint rotation) can never raise on
        # a bad address. An explicitly listed host with no IPs is a caller bug
        # that would silently reopen the hole, so it raises rather than
        # falling through to real DNS.
        self._resolve: dict[str, list[str]] = {}
        if resolve:
            # A proxy resolves the target host itself, so the pin would be
            # silently ignored through one (both transports skip pinning when
            # a proxy is set). For an SSRF guard that is a fail-open: refuse
            # the unsatisfiable contract loudly instead of pretending to pin.
            if proxy:
                raise ValueError(
                    "resolve= (SSRF DNS pinning) cannot be combined with a "
                    "proxy: the proxy resolves the target host, so the pin "
                    "would be silently ignored. Pass one or the other."
                )
            from ipaddress import ip_address

            for host, addrs in resolve.items():
                norm = _canonical_host(host)
                if not norm:
                    raise ValueError("resolve host must be a non-empty string")
                # Materialize before the empty check so a single-use iterable
                # (generator) can't slip past it and store [] -which would
                # silently fall through to real DNS and reopen the hole.
                addrs = list(addrs)
                if not addrs:
                    raise ValueError(
                        f"resolve[{host!r}] has no IP addresses; a pinned "
                        "host must map to at least one IP"
                    )
                for a in addrs:
                    ip_address(a)  # validate now; raises ValueError if bad
                self._resolve[norm] = addrs

        # Embed mode: "xhr" or "iframe"
        # embed_origin without embed= defaults to "xhr"
        if embed_origin and embed is None:
            embed = "xhr"
        if embed and profile is Profile.DART:
            raise ValueError(
                "Embed mode is not supported with Profile.DART "
                "(Dart apps don't send Sec-Fetch-* headers)"
            )
        if embed and self._fingerprint is not None:
            # wafer sends an embed request's whole header set itself, which it
            # can only do for the shapes captured from real browsers. Any
            # other emulation would send its navigation headers
            # (Sec-Fetch-User, Upgrade-Insecure-Requests) beside
            # Sec-Fetch-Mode: cors, which no browser does.
            unshaped = [
                repr(e)
                for e in [self._fingerprint.current, *(self._fingerprint_pool or [])]
                if embed_header_family(e) is None
            ]
            if unshaped:
                raise ValueError(
                    "Embed mode needs desktop Chrome, Edge or Firefox emulations"
                    f" (got {', '.join(unshaped)}); use profile=Profile.SAFARI"
                    " for Safari"
                )
        self._embed = embed
        self._embed_origin = embed_origin
        self._embed_referers = embed_referers or []

        # AIA chasing state. Intermediates proven to be signed by a root in
        # the system store, the store built from them, and the hosts already
        # chased (attempted, not necessarily completed -- one try each).
        self._aia_extra_pems: list[bytes] = []
        self._aia_cert_store = None
        # Bumped whenever certificates are installed. A client build that
        # started before a bump is stale and must not be published.
        self._aia_generation = 0
        # Soonest notAfter across the installed anchors, or None when there
        # are none. Checked per request so expiry does not depend on a client
        # rebuild happening to occur.
        self._aia_expires_at: float | None = None
        # (canonical host, port) -> _AiaChase. Doubles as the "already
        # attempted" record and the gate concurrent callers wait on. Ordered so
        # the bound can evict the oldest origin instead of refusing new ones.
        self._aia_attempted: OrderedDict[tuple[str, int], _AiaChase] = OrderedDict()
        # AsyncSession runs the chase in a worker thread, so two concurrent
        # requests failing on the same host could both pass the "already
        # attempted" test before either recorded it and each run a full probe
        # and fetch. The lock makes claiming a host one step. Reentrant
        # because it guards both the chase bookkeeping and _cert_store, and a
        # future caller holding one while reaching the other would otherwise
        # deadlock rather than fail visibly.
        self._aia_lock = threading.RLock()

        # Proxy
        self._proxy = None
        if isinstance(proxy, str) and proxy:
            proxy = _wreq_proxy_url(proxy)
        self._proxy_url = proxy  # the URL, for the transports that are not wreq
        if proxy:
            from wreq import Proxy

            try:
                self._proxy = Proxy.all(proxy)
            except Exception:
                # wreq's message quotes the URL, credentials and all.
                raise ValueError("proxy= is not a valid proxy URL") from None
        # The environment's proxies, read once: every transport of the
        # session (each wreq client, rotations and the Reddit app's included,
        # native TLS, the AIA chase, Opera Mini and the browser solver, which
        # is put on its route now) leaves by this one reading for the
        # session's life. Reading it again at a rotation moved wreq onto a
        # proxy the browser and the app clients never took (2026-12-11).
        self._env_proxies = (
            EnvProxies() if proxy or self._resolve else EnvProxies.from_environ()
        )
        if self._om_identity is not None:
            # Opera Mini goes out over urllib, not wreq; it gets the same
            # proxy, environment proxies and pins (and refuses a proxy urllib
            # cannot reach).
            self._om_identity.use_transport(
                proxy, self._resolve, self._env_proxies
            )

        # Optional browser solver for JS challenges. The session closes
        # a solver only if it created the solver itself (_owns_solver);
        # a solver passed in via browser_solver= is shared and its
        # lifecycle belongs to the caller. render() on a session with no
        # solver creates one and sets _owns_solver.
        self._browser_solver = browser_solver
        self._owns_solver = False
        self._browser_route_mismatch = None
        if profile is Profile.IOS_SAFARI and (
            browser_solver is not None or solve_origin is not None
        ):
            raise ValueError(
                "Browser solving is not supported with Profile.IOS_SAFARI: "
                "wafer's solver is desktop Chromium, so replaying its cookies "
                "would break the iOS Safari identity"
            )
        if browser_solver is not None:
            # The identity check only reads the solver and may refuse the
            # session; the proxy alignment can configure a shared solver, so
            # it runs once nothing else can refuse.
            self._align_preflight_browser_identity()
            self._align_browser_solver()

        # Per-session origin page for the AUTO-SOLVE browser path. When the
        # session's request URL is a JSON/XHR API that can't be top-navigated
        # (a real browser never navigates to a raw-JSON endpoint -- it would
        # render the JSON and never run the WAF's challenge JS, so the solve
        # times out), but the WAF token IS mintable on the site's real origin
        # page, set solve_origin to that page (e.g. "https://www.example.com/").
        # The browser solver navigates there first to earn the token, then the
        # token (cookies, registrable-domain-scoped) replays back to the API
        # session. Applies to ALL challenge types. Generalizes the Imperva
        # "Error 15" embedder: when solve_origin is set, it is used as the
        # navigation target for every challenge; the Imperva-specific embedder
        # heuristic still runs as a fallback when solve_origin is None.
        self._solve_origin = solve_origin

        # Pages a Turnstile recovery (see _turnstile_recovery_page) came to
        # nothing on, by the monotonic time it did: not tried again for
        # _TURNSTILE_PAGE_RETRY_SECONDS, so a refusal that is the site's real
        # answer costs one page check per window rather than per request.
        # Every kind of miss is kept here; only a solve that passed and left
        # the request refused is also shared on the solver (see
        # _turnstile_shared_misses).
        self._turnstile_page_misses: dict[str, float] = {}

        # Cache of scraped reCAPTCHA api.js release versions (the ``v``
        # token), keyed by mode -- "std" for api.js, "ent" for
        # enterprise.js. Populated lazily on the first mint_recaptcha_v3
        # call that doesn't pass an explicit v=, so the api.js fetch
        # happens at most once per mode per session.
        self._recaptcha_v: dict[str, str] = {}

        # Native-TLS fallback (urllib/OpenSSL) for WAFs that fingerprint
        # the BoringSSL stack wreq is built on (Imperva/Incapsula). Lazily
        # created. Hostnames proven to need it are routed through it on
        # later requests too: wreq gets challenged even *with* the WAF
        # cookies, so once a domain goes native the whole flow stays there.
        self._native_tls = None
        self._native_tls_domains: set[str] = set()

        # TLS session rotation: rebuild client every N requests
        self._rotate_every = rotate_every
        self._request_count = 0

        # Cache client-level headers for fast delta in _build_headers
        self._client_headers = self._compute_client_headers()

        if self._fingerprint is None:
            logger.debug(
                "Session created with %s profile, timeout=%s",
                profile.name if profile else "custom",
                self.timeout,
            )
        elif embed_origin:
            logger.info(
                "Session created in embed mode: origin=%s, referers=%d, emulation=%s",
                embed_origin,
                len(self._embed_referers),
                self._fingerprint.current,
            )
        else:
            logger.debug(
                "Session created with emulation=%s, timeout=%s",
                self._fingerprint.current,
                self.timeout,
            )

    def _browser_egress(self):
        """The proxy the browser solver must use: the session's ``proxy=``,
        else the environment's HTTPS proxy, which wreq uses for https URLs
        (none on a ``resolve=`` session). Chrome reads one proxy for every
        host, so ``NO_PROXY`` hosts and a different ``HTTP_PROXY`` go through
        this one too: through a proxy either way, never around it. With no
        HTTPS proxy, a URL wreq still proxies (an http:// one under
        ``HTTP_PROXY`` alone) is not loaded at all (``_browser_proxy_refusal``)."""
        if self._proxy_url:
            return self._proxy_url
        if self._resolve:
            return None
        return self._env_proxies.https

    def _align_browser_solver(self) -> None:
        """Put the browser solver on the session's egress
        (``_align_browser_proxy``).

        A solver that cannot take the environment's HTTPS proxy (one behind
        an egress guard, one already launched without it, one with another
        proxy, or a proxy value wafer cannot read) does not refuse the
        session: the caller never passed that proxy, and the session works
        without the browser. Instead every browser solve and render of a URL
        wreq sends by a route the browser does not take is refused
        (``_browser_proxy_refusal``), never loaded by another one. A
        mismatch with ``proxy=``, or with a session that goes direct, is the
        caller's configuration and raises ``ValueError``."""
        egress = self._browser_egress()
        try:
            self._align_browser_proxy(egress)
        except ValueError as exc:
            if self._proxy_url or egress is None:
                raise
            self._browser_route_mismatch = str(exc)
            # INFO: a caller building a session per fetch would log this on
            # every one; each refused solve logs a WARNING with the reason.
            logger.info(
                "Browser solves and renders of URLs wreq sends through the "
                "environment's proxy will be refused: %s",
                exc,
            )

    def _browser_route(self):
        """The proxy URL the solver's pages leave through, None when they
        connect from this machine (no proxy, or an egress guard), or
        ``UNKNOWN`` when that cannot be read off the solver."""
        solver = self._browser_solver
        proxy = getattr(solver, "proxy_server", None)
        if proxy is not None:
            return proxy
        if getattr(solver, "egress_guard_proxy", None) is not None:
            return None
        return UNKNOWN

    def _browser_takes_route(self, route) -> bool:
        """Whether the browser solver leaves by *route* (a proxy URL, or None
        for a direct connection), as read by ``_browser_route``."""
        browser = self._browser_route()
        if browser is UNKNOWN or route is UNKNOWN:
            return False
        if browser is None or route is None:
            return browser is None and route is None
        matches = getattr(self._browser_solver, "proxy_matches", None)
        return matches(route) if callable(matches) else browser == route

    def _align_browser_proxy(self, proxy) -> None:
        """Require the HTTP and browser solve paths to use one egress.

        WAF cookies are commonly bound to the source IP. Allowing the wreq
        request through a proxy while Chrome connects directly (or vice versa)
        both leaks the caller's direct IP and guarantees incoherent replay.
        *proxy* is the session's egress (``_browser_egress``), the
        environment's included: Chrome reads no environment on macOS and
        Windows. With none, the solver is told so (``configure_direct``): a
        solver no session configured follows the environment's proxy (it
        takes the HTTPS one on macOS and Windows, Linux Chrome reads the
        variables), and a ``resolve=`` session takes none.
        """

        solver = self._browser_solver
        configured = getattr(solver, "proxy_server", None)
        matches = getattr(solver, "proxy_matches", None)
        source = "proxy=" if self._proxy_url else "the environment's HTTPS proxy"

        if proxy is UNKNOWN:
            raise ValueError(
                f"the environment's HTTPS proxy ({self._env_proxies.https_from}) "
                "is a value wafer cannot read, so browser solves could not be "
                "kept on it; pass proxy= explicitly"
            )
        if proxy is None:
            if configured is not None:
                raise ValueError(
                    "browser_solver uses a proxy but the session does not; "
                    "configure the same proxy= on both paths"
                )
            direct = getattr(solver, "configure_direct", None)
            if callable(direct):
                direct()
            return

        if callable(matches) and matches(proxy):
            return
        if configured == proxy:
            return
        if configured is None:
            configure = getattr(solver, "configure_proxy", None)
            if callable(configure):
                try:
                    configure(proxy)
                except ValueError as exc:
                    # Say where the proxy came from: an environment variable
                    # the caller never passed to wafer is otherwise a mystery.
                    raise ValueError(
                        f"browser_solver cannot use the session's proxy "
                        f"({source}): {exc}"
                    ) from None
                except RuntimeError:
                    # BrowserSolver takes a proxy only before it launches, and
                    # never beside an egress guard. A shared solver already
                    # running direct would solve from the address the proxy
                    # hides. Neither the proxy URL nor its credentials go in
                    # the message.
                    if getattr(solver, "egress_guard_proxy", None) is not None:
                        raise ValueError(
                            f"browser_solver has an egress guard, which cannot "
                            f"be combined with the session's proxy ({source})"
                        ) from None
                    raise ValueError(
                        f"browser_solver has already launched without the "
                        f"session's proxy ({source}) and cannot take it now; "
                        "build the solver with that proxy "
                        "(BrowserSolver(proxy=...))"
                    ) from None
                if callable(matches) and not matches(proxy):
                    raise ValueError(
                        f"browser_solver did not accept the session's proxy ({source})"
                    )
                return

        raise ValueError(
            f"the session's proxy ({source}) and browser_solver= must be the "
            "same proxy; the solver must expose configure_proxy(proxy), or an "
            "identical proxy_server, so browser solves cannot bypass it"
        )

    def _egress_for(self, url: str, request_proxy: "_RequestProxy | None" = None):
        """The proxy URL a request to *url* leaves through, None for a direct
        connection, or ``UNKNOWN``: the request's own ``proxy=``, else the
        session's, else the environment's as wreq applies it. A transport
        that is not wreq connects through this or not at all."""
        if request_proxy is not None:
            return request_proxy.url if request_proxy.url is not None else UNKNOWN
        if self._proxy_url:
            return self._proxy_url
        if self._resolve:
            # Pinned sessions never take a proxy from the environment.
            return None
        return self._env_proxies.for_url(url)

    def _resolves_locally(
        self, url: str, request_proxy: "_RequestProxy | None" = None
    ) -> bool:
        """Whether a request to *url* looks its host up through the local
        resolver: no proxy on its route (which resolves the target itself, or
        is told the name) and no ``resolve=`` pin for it."""
        if self._egress_for(url, request_proxy) is not None:
            return False
        try:
            host = urlsplit(url).hostname
        except ValueError:
            return False
        if not host:
            return False
        return not (self._resolve and _canonical_host(host) in self._resolve)

    def _unreadable_proxy_note(
        self, url: str, request_proxy: "_RequestProxy | None" = None
    ) -> str | None:
        """Why a request to *url* is not sent, or None: its scheme's
        environment proxy is a value wafer cannot read and NO_PROXY does not
        send its host direct. wreq would be sent to a proxy that refuses every
        connection (``EnvProxies.wreq_proxy_kwargs``), the same way every
        time, so the request loops refuse it before the call instead of
        retrying it with backoff."""
        if request_proxy is not None or self._proxy_url or self._resolve:
            return None
        try:
            scheme = urlsplit(url).scheme.lower()
        except ValueError:
            return None
        env = self._env_proxies
        slot = {"http": env.http, "https": env.https}
        if slot.get(scheme) is not UNKNOWN or env.for_url(url) is None:
            return None
        source = env.http_from if scheme == "http" else env.https_from
        return (
            f"the environment's proxy for {scheme}:// URLs ({source}) is a value "
            "wafer cannot read and NO_PROXY does not exempt this host, so the "
            "request was not sent"
        )

    def _request_proxy(self, kwargs: dict) -> "_RequestProxy | None":
        """Read a request's ``proxy=`` and hand wreq a ``wreq.Proxy``.

        A URL string is converted with ``Proxy.all`` (as the session's
        ``proxy=`` is) and its URL kept, so the follow-ups that are not wreq
        (the AIA chase, a browser solve) can use it too; a ``wreq.Proxy`` is
        opaque, so those are skipped for it. Anything else is refused here: a
        wrong type used to fail inside wreq, be retried as a network error,
        and surface as ``ConnectionFailed``.
        """
        proxy = kwargs.get("proxy")
        if proxy is None:
            return None
        from wreq import Proxy

        if isinstance(proxy, str):
            proxy = _wreq_proxy_url(proxy)
            try:
                request_proxy = _RequestProxy(Proxy.all(proxy), proxy)
            except Exception:
                # wreq's message quotes the URL, credentials and all.
                raise ValueError("proxy= is not a valid proxy URL") from None
        elif isinstance(proxy, Proxy):
            request_proxy = _RequestProxy(proxy, None)
        else:
            raise TypeError(
                "proxy= takes a proxy URL string or a wreq.Proxy, "
                f"not {type(proxy).__name__}"
            )
        kwargs["proxy"] = request_proxy.wreq
        return request_proxy

    def _path_escapes(self) -> frozenset:
        """What the emulated browser percent-encodes in a URL's path."""
        if self._wafer_header_kind() == "firefox":
            return _FIREFOX_PATH_ESCAPES
        return _CHROME_PATH_ESCAPES

    def _page_url(self, url: str) -> str | None:
        """*url* as the emulated browser writes a page's URL, and so its
        Referer (``_chrome_url``); None for one it could not have loaded."""
        return _chrome_url(url, self._path_escapes())

    def _pinned_url(self, url: str) -> str:
        """*url* as wreq is handed it, for the session's requests and its own
        follow-ups: the path and query as the emulated browser requests them
        (``_browser_wire_url``), and on a ``resolve=`` session the host
        canonicalized. wreq matches the pins against the URL's host
        verbatim, so a host spelled in another case, or with a trailing dot,
        would go to real DNS (see ``_canonicalize_url_host``)."""
        wire = _browser_wire_url(url, self._path_escapes())
        return _canonicalize_url_host(wire) if self._resolve else wire

    @staticmethod
    def _proxy_kwargs(request_proxy: "_RequestProxy | None") -> dict:
        """The ``proxy=`` a follow-up wreq request is sent with: the
        request's own, so wreq routes it exactly as it routed the request."""
        return {} if request_proxy is None else {"proxy": request_proxy.wreq}

    @staticmethod
    def _paced_timeout(url: str, deadline: float | None) -> dict:
        """The ``timeout=`` of a request of wafer's own, read after its
        rate-limit wait (``_paced``), which can spend the budget: what is
        left of it. Raises ``WaferTimeout`` when nothing is."""
        if deadline is None:
            return {}
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            from wafer._errors import WaferTimeout

            raise WaferTimeout(url, 0.0)
        return {"timeout": datetime.timedelta(seconds=remaining)}

    def _record_paced(self, url: str) -> None:
        """Record a request of wafer's own to *url* with the rate limiter
        once its response is in, as the request loop records its own."""
        if self._rate_limiter:
            from wafer._cookies import extract_domain

            self._rate_limiter.record(extract_domain(url) or url)

    def _browser_proxy_refusal(
        self, request_proxy: "_RequestProxy | None", targets=()
    ) -> str | None:
        """Why the browser solver cannot load *targets* (the URLs it would
        navigate) for a request with the given ``proxy=``, or None when
        nothing stands in the way. A solve from any other address shows the
        origin the address the proxy hides, and earns IP-bound clearance that
        is then replayed from another IP.

        Without a ``proxy=`` the browser has the session's egress
        (``_browser_egress``), the environment's HTTPS proxy. With none, a
        target wreq sends through a proxy anyway (an http:// URL under
        HTTP_PROXY alone) would be loaded directly, and a shared solver that
        another session has since put on a proxy would load through it what
        wreq sends directly. A solver that could not be put on the
        environment's proxy (``_align_browser_solver``) loads only targets
        wreq sends by the route it takes itself."""
        if request_proxy is None:
            if self._browser_route_mismatch is not None:
                for target in targets:
                    if target and not self._browser_takes_route(
                        self._egress_for(target)
                    ):
                        return (
                            "wreq sends this URL by a route the browser does "
                            "not take, since the browser could not be put on "
                            "the environment's proxy: "
                            f"{self._browser_route_mismatch}"
                        )
                return None
            egress = self._browser_egress()
            if egress is not None:
                # The browser must be on that proxy itself, not merely have
                # been meant to be: one that is not would load the URL from
                # another address.
                if self._browser_takes_route(egress):
                    return None
                return (
                    "the browser solver is not on the session's proxy ("
                    + ("proxy=" if self._proxy_url else "the environment's HTTPS proxy")
                    + "), so it would load the URL by another route"
                )
            for target in targets:
                if target and self._egress_for(target) is not None:
                    return (
                        "the environment's proxy for this URL is not the "
                        "browser's (Chrome takes HTTPS_PROXY or ALL_PROXY "
                        "only), and the browser would connect directly"
                    )
            if getattr(self._browser_solver, "proxy_server", None) is not None:
                return (
                    "the browser solver has a proxy (another session sharing "
                    "it set one since), and this session sends the URL "
                    "directly"
                )
            return None
        if request_proxy.url is None:
            return (
                "the request's proxy= is a wreq.Proxy, whose URL wafer cannot "
                "read; pass the proxy URL as a string"
            )
        solver = self._browser_solver
        matches = getattr(solver, "proxy_matches", None)
        if callable(matches):
            same = matches(request_proxy.url)
        else:
            same = getattr(solver, "proxy_server", None) == request_proxy.url
        if same:
            return None
        return "the request's proxy= is not the browser solver's proxy"

    def _ensure_browser_solver(self):
        """Return this session's browser solver, creating one if needed.

        Only a render calls this. A solver created here is owned by the
        session (closed on exit); one passed in via ``browser_solver=`` is
        shared and its lifecycle stays with the caller. The session's proxy
        (``proxy=`` or the environment's, see ``_browser_egress``) is applied
        to a solver we create, so the browser and the transport can never
        egress from different addresses.
        """

        if self._browser_solver is not None:
            return self._browser_solver
        if self._profile is Profile.IOS_SAFARI:
            raise ValueError(
                "Browser solving is not supported with Profile.IOS_SAFARI: "
                "wafer's solver is desktop Chromium, so replaying its cookies "
                "would break the iOS Safari identity"
            )
        from wafer.browser import BrowserSolver

        solver = BrowserSolver()
        self._browser_solver = solver
        self._owns_solver = True
        try:
            self._align_browser_solver()
        except Exception:
            self._browser_solver = None
            self._owns_solver = False
            try:
                solver.close()
            except Exception:
                logger.debug("BrowserSolver.close() failed")
            raise
        return solver

    def _identity_locked(self) -> bool:
        """Whether rotation must keep the current identity: a browser solve
        pinned it, and the cookies it earned are bound to it. A preflight's
        alignment of the first request is not such a pin, so a preflighted
        session still climbs the cross-family ladder (on www.ebay.ca from
        Linux, Chrome was refused and Firefox served; the preflight pin kept
        every rotation on Chrome)."""
        return self._fingerprint is not None and self._fingerprint.locks_rotation

    def _earning_identity(self) -> str | None:
        """The name the cookie cache keeps with a visitor's cookies: Safari
        once rotation put the session there, None for its own identity."""
        if self._safari_identity is not None and self._profile is None:
            return "safari"
        return None

    def _returns_as_safari(
        self, domain: str, extra_headers: dict[str, str] | None
    ) -> bool:
        """Whether the session's first request should come from Safari, which
        earned every cookie its client holds for *domain*.

        A site whose Akamai turned the session's own identity away knows this
        visitor as Safari. Starting over cost each session a refused request
        and the visitor its cookies. Not for a request with its own
        ``User-Agent``, which would name one browser over another's TLS.
        """
        return (
            domain in self._safari_hosts
            and not self._tried_safari
            and not self._identity_locked()
            and not _names_a_browser(extra_headers)
        )

    def _new_visitor(self, url: str, client=None) -> "_Visitor":
        """The visitor *url*'s host knows *client* (the session's) as from
        here on."""
        return _Visitor(
            extract_domain(url) or "", client or self._client, self._earning_identity()
        )

    def _visitor_was_answered(
        self, visitor: "_Visitor | None", client, url: str, status: int
    ) -> bool:
        """Whether an answer from *url* that is no challenge shows *visitor*
        was let in, and it has cookies to keep: the site's page, or its word
        that there is none. Another refusal, a rate limit or a server error
        says nothing."""
        return (
            visitor is not None
            and bool(visitor.cookies)
            and self._cookie_cache is not None
            and visitor.is_at(client, url)
            and (status < 400 or status in (404, 410))
        )

    def _keep_visitor(self, visitor: "_Visitor") -> None:
        """Write *visitor*'s cookies to the cache for a later session."""
        try:
            self._cookie_cache.save(visitor.host, visitor.cookies)
            logger.debug(
                "Kept %d cookies of this visitor for %s",
                len(visitor.cookies),
                visitor.host,
            )
        except Exception:
            logger.debug("Failed to cache a visitor's cookies")

    def _ebay_splash_at(
        self, url: str, status: int, headers: dict[str, str], in_hand: bool
    ) -> str | None:
        """Where the eBay splash that answered *url* is. There, when the
        answer is the page itself (*in_hand*), whatever its Location says;
        else where the 307 a caller that does not follow redirects got points,
        on the same origin only: another is the caller's to vet, as the
        redirect itself would be."""
        if in_hand:
            return url
        if not 300 <= status < 400:
            return None
        try:
            page = self._resolve_redirect_url(url, headers.get("location", ""))
        except ValueError:
            return None
        return page if self._url_origin(page) == self._url_origin(url) else None

    def _ebay_splash_return(self, url: str) -> str | None:
        """Where eBay's splash at *url* goes back to (``ebay_splash_return_url``),
        as wreq reads it. The redirect that named the splash chose its ``ru=``
        too: one whose host two parsers read differently sent the request to a
        host the caller never asked for, past its ``resolve=`` pins."""
        from wafer._challenge import ebay_splash_return_url

        page = ebay_splash_return_url(url)
        if page is None:
            return None
        try:
            page = self._wire_url(page)
        except ValueError:
            return None
        if "@" in urlsplit(page).netloc:
            return None
        return page if self._url_origin(page) == self._url_origin(url) else None

    def _rotation_keeps_cookies(
        self, rotation_index: int, *, turned_away: bool = False
    ) -> bool:
        """Whether a rotation keeps the domain's cookies.

        A solve's pin keeps them: they are bound to the identity it keeps. A
        preflight's pin keeps them on rotation 1, a fresh TLS session on the
        same identity, which is the browser's that a shared ``cache_dir``'s
        cookies may have been earned under; from rotation 2 the identity
        changes and they go, as for any other session. So they do on rotation
        1 when Akamai turned that identity away (``_advance_rotation``).
        """
        fp = self._fingerprint
        if fp is None or not fp.pinned:
            return False
        return fp.locks_rotation or (rotation_index <= 1 and not turned_away)

    def _align_preflight_browser_identity(self) -> None:
        """Pin transport identity to an already-preflighted Chrome instance.

        A protected request can itself issue a challenge and bind that
        challenge to UA/client hints.  Waiting until a later browser solve to
        discover Chrome's version means the *first* request advertises wreq's
        stale default instead.  BrowserSolver preflight records its real
        headed identity, and this no-I/O accessor lets the initial wreq client
        use the same UA and client hints from the start.

        Browser challenge cookies are bound to the complete UA/client-hint
        envelope. An explicit caller UA is valid only when it is exactly the
        already-preflighted browser UA; otherwise reject the mixed transport
        rather than replay browser state through a contradictory client.
        """

        identity = getattr(self._browser_solver, "browser_identity", None)
        explicit_ua = next(
            (
                value
                for key, value in self.headers.items()
                if key.lower() == "user-agent"
            ),
            None,
        )
        if self._fingerprint is None:
            return
        if not isinstance(identity, tuple) or len(identity) != 2:
            if explicit_ua is not None:
                raise ValueError(
                    "browser_solver with an explicit User-Agent requires "
                    "a completed matching browser preflight"
                )
            return
        user_agent, browser_version = identity
        if not isinstance(user_agent, str) or not isinstance(browser_version, str):
            return
        if explicit_ua is not None and explicit_ua != user_agent:
            raise ValueError(
                "explicit User-Agent must exactly match the preflighted "
                "browser_solver identity"
            )
        major_version = chrome_version_from_ua(user_agent)
        if major_version is None:
            logger.warning(
                "Ignoring preflight browser identity with no Chrome UA version"
            )
            return
        if emulation_family(self._fingerprint.current) != "chrome":
            # The preflighted browser is Chrome. A session started on another
            # family (emulation=Firefox152, Edge148) keeps the identity its
            # caller chose; pinning it to Chrome sent Chrome TLS, UA and hints
            # under Firefox's Accept-Language. A solve aligns it later if one
            # is needed.
            return

        # With no caller UA the pin only aligns the first request: nothing is
        # bound to it, so rotation may leave it. A caller who set the
        # browser's exact UA asserted that identity, and rotating would send
        # it over another family's TLS, so that pin locks like a solve's.
        self._fingerprint.pin_to_browser(
            user_agent, major_version, browser_version,
            preflight=explicit_ua is None,
        )
        logger.info(
            "Pre-aligned transport identity to preflight Chrome %s",
            major_version,
        )

    def _validate_browser_request_identity(
        self, extra_headers: dict[str, str] | None
    ) -> None:
        """Reject a per-request UA that would split browser replay identity."""

        if self._browser_solver is None or not extra_headers:
            return
        request_ua = next(
            (
                value
                for key, value in extra_headers.items()
                if key.lower() == "user-agent"
            ),
            None,
        )
        if request_ua is None:
            return
        identity = getattr(self._browser_solver, "browser_identity", None)
        if (
            not isinstance(identity, tuple)
            or len(identity) != 2
            or request_ua != identity[0]
        ):
            raise ValueError(
                "per-request User-Agent must exactly match the preflighted "
                "browser_solver identity"
            )

    @property
    def emulation(self) -> Emulation | None:
        """Current Emulation profile (delegates to FingerprintManager)."""
        if self._fingerprint is None:
            return None
        return self._fingerprint.current

    def _serving_user_agent(self) -> str | None:
        """The User-Agent actually serving requests for this session.

        Identity profiles (Safari/iOS Safari/Dart/Opera Mini) carry their own
        UA in self.headers; Emulation-based sessions get the UA from wreq,
        which we reconstruct from the current Emulation.
        """
        if self._om_identity is not None:
            # Opera Mini's own transport sends its set; the session's
            # headers= never reaches it.
            return self._om_identity.user_agent
        # A caller's headers= User-Agent (or "", which leaves none) wins. One
        # that names none keeps the identity's (_under_callers_headers), and
        # an Emulation session gets the profile's from wreq.
        for k, v in self.headers.items():
            if k.lower() == "user-agent":
                return v or None
        if self._ios_safari_identity is not None:
            return self._ios_safari_identity.user_agent
        if self._safari_identity is not None:
            return self._safari_identity.user_agent
        if self._dart_identity is not None:
            return self._dart_identity.user_agent
        if self._fingerprint is not None:
            # A browser solve pins the solving browser's exact UA (see
            # FingerprintManager.pin_to_browser); it's what's on the wire.
            if self._fingerprint.ua_override:
                return self._fingerprint.ua_override
            return emulation_user_agent(self._fingerprint.current)
        return None

    def fingerprint_envelope(self) -> dict:
        """Return the coherent client identity this session serves with.

        A snapshot of the User-Agent + Client Hint identity that wafer puts
        on the wire, consistent with the headers actually sent. Useful for
        feeding the same identity to other tooling (e.g. signing a JS
        challenge) or diagnosing a 403.

        Always returns a dict with these keys:

        - ``user_agent``: ``str | None``
        - ``family``: ``"chrome" | "edge" | "firefox" | "opera" |
          "safari" | "dart" | "opera_mini" | None``
        - ``emulation``: ``repr()`` of the Emulation, or the Profile name
          for Safari/iOS Safari/Dart/Opera Mini (e.g.
          ``"Profile.Chrome154"``, ``"ios_safari"``)
        - ``sec_ch_ua`` / ``sec_ch_ua_mobile`` / ``sec_ch_ua_platform``:
          the low-entropy Client Hints. ``None`` for Firefox/Safari (no
          client hints) and for Opera (wreq's Emulation emits accurate
          Opera hints itself; wafer doesn't re-derive them)
        - ``full_version_list``: ``Sec-CH-UA-Full-Version-List`` (or None)
        - ``platform_version``: ``Sec-CH-UA-Platform-Version`` (or None)
        - ``user_agent_data``: the ``navigator.userAgentData`` shape Chromium
          exposes (``None`` for Firefox/Safari)
        - ``is_mobile``: ``True`` for a mobile wreq Emulation identity
          (iOS/iPad Safari, Android Firefox) or ``Profile.IOS_SAFARI``;
          ``False`` otherwise. Mobile identities still send no ``sec-ch-ua``
          (no mobile Chromium profile exists in wreq), so this is the only
          mobility signal.

        For non-Emulation profiles (Safari/iOS Safari/Dart/Opera Mini) only the
        ``user_agent``, ``family``, and ``emulation`` fields are populated;
        the Client-Hint fields are ``None`` (those identities send none).
        """
        ua = self._serving_user_agent()
        if self._fingerprint is not None:
            # Pass any browser-solve override so the snapshot matches the wire
            # (a solve pins the browser's real version, newer than the TLS
            # profile) rather than the Emulation's default client hints.
            env = build_fingerprint_envelope(
                self._fingerprint.current,
                ua,
                ch_major_version=self._fingerprint.ch_version_override,
                ch_full_version=self._fingerprint.ch_full_version_override,
                ch_user_agent=self._fingerprint.ua_override,
            )
            return env
        # Non-Emulation identity profile (Safari / iOS Safari / Dart /
        # Opera Mini). Most are their own "family"; both Safari variants use
        # the "safari" family. A default Chrome session that ROTATED to Safari
        # has _safari_identity set but _profile is None -- still report
        # "safari" for it.
        if self._safari_identity is not None or self._ios_safari_identity is not None:
            family = "safari"
        elif self._profile is not None:
            family = self._profile.value
        else:
            family = None
        return {
            "user_agent": ua,
            "family": family,
            "emulation": self._serving_emulation_repr(),
            "sec_ch_ua": None,
            "sec_ch_ua_mobile": None,
            "sec_ch_ua_platform": None,
            "full_version_list": None,
            "platform_version": None,
            "user_agent_data": None,
            "is_mobile": self._ios_safari_identity is not None,
        }

    def _serving_emulation_repr(self) -> str | None:
        """The repr()/profile string of the identity serving requests.

        Stamped on every WaferResponse as ``resp.emulation`` so callers can
        diagnose which fingerprint served a 403/regression. For Emulation
        sessions it's ``repr(Emulation.XxxNNN)``; for Safari/iOS
        Safari/Dart/Opera Mini it's the profile name. A default Chrome
        session that ROTATED onto the ladder's Safari rung has
        _safari_identity set but _profile None -- still report "safari".
        """
        if self._fingerprint is not None:
            return repr(self._fingerprint.current)
        if self._ios_safari_identity is not None:
            return Profile.IOS_SAFARI.value
        if self._safari_identity is not None:
            return Profile.SAFARI.value
        if self._profile is not None:
            return self._profile.value
        return None

    def _drop_jar_cookie(
        self, name: str, url: str, domain: str | None, path: str | None
    ) -> None:
        """Remove ``name`` from the jar where a browser cookie will land.

        wreq's ``Jar.remove`` matches one exact scope (the URL's host and the
        cookie's path), so this clears the browser cookie's own scope (its
        domain, or the request host when host-only) and a host-only copy on
        the request host. Never raises.
        """
        jar = getattr(getattr(self, "_client", None), "cookie_jar", None)
        if jar is None or not name:
            return
        parsed = urlparse(url)
        scheme = parsed.scheme or "https"
        hosts = {(parsed.hostname or "").lower()}
        if domain:
            hosts.add(domain.lstrip(".").lower())
        for host in hosts:
            if not host:
                continue
            try:
                jar.remove(name, f"{scheme}://{host}{path or '/'}")
            except Exception:
                logger.debug("Failed to drop cookie %s before injection", name)

    def _browser_passthrough_response(self, result):
        """The WaferResponse for the document a browser result captured.

        Its ``history`` is the redirects the browser followed; the request
        loop puts its own hops before them."""
        from wafer._response import HistoryEntry, WaferResponse

        response = WaferResponse(
            status_code=result.response.status,
            headers=result.response.headers,
            url=result.response.url,
            history=[
                HistoryEntry(int(status), str(hop_url))
                for status, hop_url in (
                    getattr(result.response, "history", None) or ()
                )
            ],
            content=result.response.body,
            was_retried=True,
            emulation=self._serving_emulation_repr(),
            # Individual Set-Cookie values from the captured response
            # (the flat headers dict joins multi-value headers with
            # "; ", which is lossy for Set-Cookie). Mirrors native-TLS.
            raw_set_cookie=getattr(result.response, "set_cookie", None) or None,
        )
        page_url = getattr(result.response, "_page_url", None)
        if isinstance(page_url, str) and page_url:
            response._page_url = page_url
        response._another_page = getattr(result.response, "_another_page", None)
        return response

    @staticmethod
    def _cap_browser_body(result, max_size: int | None) -> None:
        """Enforce the response-size cap on a browser body.

        It never went through the wreq capped-read path.
        """
        body = result.response.body
        if max_size is not None and len(body) > max_size:
            from wafer._errors import ResponseTooLarge

            raise ResponseTooLarge(result.response.url, len(body), max_size)

    @staticmethod
    def _validated_browser_cookies(
        pending: list,
        status: int,
        challenge,
        host: str | None = None,
    ) -> list:
        """Settle the cookies a browser solve deferred, once its retry answered.

        A solve that hands back no document is only proven by the retry it
        enables. Writing its cookies to ``cache_dir`` before that persisted a
        rejected sensor's cookies as clearance whenever the solve reported
        success and the WAF disagreed, and every session sharing the cache then
        replayed them until they expired. *pending* holds ``(cache_domain,
        entries, registrable_domain)``; only entries for *host*'s registrable
        domain are settled, since another host's answer (after a cross-host
        redirect) says nothing about them. Returns the ``(cache_domain,
        entries)`` to persist when the answer got through, drops them when it
        is still challenged or denied (a bare 403), and keeps them pending when
        it says neither (a 429, 5xx or other 4xx); ``_flush_browser_cookies``
        writes those when the call ends. A site gate the session answers inline
        (``INLINE_CHALLENGES``) means the retry got past the WAF the browser
        solved, so it counts as through.
        """
        from wafer._challenge import INLINE_CHALLENGES

        if not pending:
            return []
        reg = registrable_domain(host) if host else None
        mine = [entry for entry in pending if reg is None or entry[2] == reg]
        if not mine:
            return []
        if challenge not in INLINE_CHALLENGES and (
            challenge is not None or status == 403
        ):
            logger.info(
                "Browser solve did not clear the retry (%s); not caching "
                "its cookies",
                challenge.value if challenge is not None else status,
            )
            settled = []
        elif challenge is None and status >= 400:
            return []
        else:
            settled = [(entry[0], entry[1]) for entry in mine]
        pending[:] = [entry for entry in pending if entry not in mine]
        return settled

    def _flush_browser_cookies(self, pending: list) -> None:
        """Write the deferred browser cookies no answer rejected.

        Called however the request ends (a timeout right after the solve, an
        exhausted retry, a cancellation), so a clearance nothing disproved is
        kept as it was before solves were deferred. Synchronous: it runs in a
        ``finally`` that may be unwinding a cancelled task.
        """
        if not pending or self._cookie_cache is None:
            pending.clear()
            return
        for cache_domain, entries, *_ in pending:
            try:
                self._cookie_cache.save(cache_domain, entries)
            except Exception:
                logger.debug("Failed to persist browser cookies")
        pending.clear()

    def _compute_client_headers(self) -> dict[str, str]:
        """Compute client-level headers snapshot.

        Cached as self._client_headers to avoid regenerating sec-ch-ua
        strings on every _build_headers call. Must be refreshed after
        fingerprint rotation (_build_client_kwargs does this).

        Embed mode adjustments happen here (not in _build_headers) because
        a per-request header cannot remove a client-level one (it can only
        replace or add), and older wreq builds duplicated a header set at
        both levels on the HTTP/2 wire.
        """
        headers = dict(self.headers)
        identity = (
            self._safari_identity or self._ios_safari_identity or self._dart_identity
        )
        if identity is not None and self._user_headers:
            headers = self._under_callers_headers(identity.client_headers(), headers)
        if self._fingerprint is not None:
            # After a browser solve, replay the solving browser's exact UA so
            # UA-bound WAF cookies (cf_clearance, ...) validate. wreq derives
            # the UA from the Emulation unless a User-Agent header is set, so
            # inject it here. A user-supplied UA (in self.headers) still wins.
            ua_override = self._fingerprint.ua_override
            if not any(k.lower() == "user-agent" for k in headers):
                # Otherwise send wafer's own UA for desktop Chrome/Edge/Firefox:
                # several wreq profiles carry broken UA literals (Edge134-141
                # have no Edg/ token, Edge146/147 leak the full build,
                # Firefox139 says rv:136 on Linux/Windows), and this keeps the
                # wire equal to what fingerprint_envelope() reports.
                ua = ua_override or self._desktop_emulation_ua()
                if ua:
                    headers["User-Agent"] = ua
            # Low-entropy only; the high-entropy hints go per request to the
            # origins that asked for them (_build_headers).
            hints = self._fingerprint.sec_ch_ua_headers(high_entropy=False)
            # wafer's hints replace the caller's whatever their capitalisation:
            # "Sec-CH-UA" beside "sec-ch-ua" would send both.
            ours = {name.lower() for name in hints}
            headers = {k: v for k, v in headers.items() if k.lower() not in ours}
            headers.update(hints)
            # Chrome's navigation Accept depends on its version (156+ names
            # image/jxl): match the version on the wire, a rotated profile's
            # or a solving browser's. Only wafer's own envelope is touched; a
            # caller's headers= Accept is theirs, whatever its value.
            if (
                not self._user_headers
                and emulation_family(self._fingerprint.current) == "chrome"
            ):
                for key in list(headers):
                    if (
                        key.lower() == "accept"
                        and headers[key] in CHROME_NAVIGATION_ACCEPTS
                    ):
                        headers[key] = chrome_navigation_accept(
                            self._fingerprint.presented_version
                        )

        if self._embed:
            # Strip Sec-Fetch-* from client level. _build_headers sets
            # the correct values per-request (they vary by URL for
            # Sec-Fetch-Site). Leaving them at client level would create
            # HTTP/2 duplicates, especially after Safari fallback (which
            # sets Sec-Fetch-Dest: document, Sec-Fetch-Mode: navigate).
            for key in list(headers):
                if key.startswith("Sec-Fetch-"):
                    del headers[key]

        if self._embed in ("xhr", "xhr-jquery"):
            # XHR/fetch never sends navigation-only headers. Strip from
            # client level since wreq can't remove them per-request.
            headers.pop("Cache-Control", None)
            headers.pop("Upgrade-Insecure-Requests", None)
            # Replace navigation Accept with XHR Accept at client level
            # (setting it per-request would duplicate with the old value).
            # Plain xhr emulates fetch() (Accept: */*); xhr-jquery emulates a
            # legacy jQuery $.ajax / XMLHttpRequest call, which sends the
            # jQuery Accept and the X-Requested-With marker (both at client
            # level to avoid HTTP/2 header duplication).
            if self._embed == "xhr-jquery":
                headers["Accept"] = "application/json, text/javascript, */*; q=0.01"
                headers["X-Requested-With"] = "XMLHttpRequest"
            else:
                headers["Accept"] = "*/*"

        kind = self._embed_header_kind()
        if kind is not None:
            # wreq's own header set is off in this mode (_build_client_kwargs),
            # so everything it used to fill in comes from here. Session headers
            # win, and one set to "" is left off (see _wire_client_headers).
            self._fill_family_defaults(headers, kind, self._embed)

        return headers

    @staticmethod
    def _under_callers_headers(
        own: dict[str, str], callers: dict[str, str]
    ) -> dict[str, str]:
        """A Safari or Dart identity's client headers when the caller's
        ``headers=`` replaced its set: theirs, plus the identity's User-Agent
        and Accept-Encoding where they set none.

        Nothing of wreq's sits beneath these identities, so their set alone
        went without a User-Agent (a Chrome or Edge session keeps its
        emulation's) and with wreq's own ``Accept-Encoding:
        zstd,gzip,deflate,br``, which neither Safari nor Dart sends. The names
        the identity sends go in its order, the caller's others after them in
        theirs.
        """
        present = {k.lower() for k in callers}
        missing = [
            k
            for k in own
            if k.lower() in ("user-agent", "accept-encoding")
            and k.lower() not in present
        ]
        if not missing:
            return callers
        by_name = {k.lower(): k for k in callers}
        out = {}
        for name in own:
            if name in missing:
                out[name] = own[name]
            elif name.lower() in by_name:
                key = by_name[name.lower()]
                out[key] = callers[key]
        for key, value in callers.items():
            out.setdefault(key, value)
        return out

    def _add_connection(
        self, url: str, headers: dict[str, str], kind: str, request_proxy=None
    ) -> None:
        """Add the "Connection: keep-alive" Chrome, Firefox and Safari send on
        every HTTP/1.1 request (in the slot their order gives it,
        _fingerprint), which wreq never sends, to a request for an http:// URL
        (always HTTP/1.1). Through an HTTP proxy (the absolute form) Chrome
        and Edge send "Proxy-Connection: keep-alive" in that slot instead;
        Firefox keeps Connection (Chrome 159, Firefox 157, loopback,
        2026-12-10); Apple's network stack, which Safari's requests go
        through, sends both, Proxy-Connection after Host (CFNetwork
        3860.700.1 through URLSession, macOS 26.6.2, 2026-12-11; Safari itself
        was not driven through a proxy).

        To an https URL it goes too, from Chrome, Edge, Firefox and the macOS
        Safari identity (*kind* "chromium", "firefox" or "safari"), as
        Connection inside a CONNECT tunnel: an https server that answers
        only HTTP/1.1 gets it in the browser's slot (``_https_connection``).
        HTTP/2 drops it with a swap-remove before the ``orig_headers`` sort
        (docs/ref-wreq.md), which these requests' orders undo: they list
        every name the request carries. Not from the iOS identity, whose
        https order was never measured. A Connection or Proxy-Connection the
        caller or session set, "" too, is kept. *kind*: the request's shape
        (``_whole_set``). *request_proxy*: the request's own ``proxy=``."""
        if any(k.lower() in ("connection", "proxy-connection") for k in headers):
            return
        try:
            scheme = urlsplit(url).scheme.lower()
        except ValueError:
            return
        if scheme == "https":
            if kind in ("chromium", "firefox", "safari"):
                headers["Connection"] = "keep-alive"
            return
        if scheme != "http":
            return
        proxied = False
        if kind in ("chromium", "safari", "ios_safari"):
            egress = self._egress_for(url, request_proxy)
            try:
                proxied = isinstance(egress, str) and urlsplit(
                    egress
                ).scheme.lower() in ("http", "https")
            except ValueError:
                pass
        if proxied:
            headers["Proxy-Connection"] = "keep-alive"
            if kind == "chromium":
                return
        headers["Connection"] = "keep-alive"

    def _https_connection(
        self, url: str, headers: dict[str, str], kind: str, extra
    ) -> None:
        """``_add_connection`` for a Chrome, Edge or Firefox request to an
        https URL on wreq's client-level set, whose *headers* are only the
        per-request delta: none when the session's headers or the caller's
        (*extra*) name a Connection or Proxy-Connection, "" included."""
        names = {k.lower() for k in (*self._client_headers, *(extra or {}))}
        if names.isdisjoint(("connection", "proxy-connection")):
            self._add_connection(url, headers, kind)

    def _fill_family_defaults(
        self, headers: dict[str, str], kind: str, shape: str | None
    ) -> None:
        """Add to *headers* what wreq's own header set supplies and they lack,
        for a request that goes with that set off (embed mode, plain http,
        wafer's own script requests).

        *kind* is ``_wafer_header_kind()``; *shape* is the request's: None for
        a navigation, else an embed mode. A name present under any casing is
        kept, so a session header set to "" still keeps it off. Fetch Metadata
        is the request's own and is not filled.
        """
        present = {k.lower() for k in headers}
        current = self._fingerprint.current
        if "user-agent" not in present:
            headers["User-Agent"] = emulation_user_agent(current)
        fallback = family_headers(emulation_family(current)) or {}
        if emulation_family(current) == "chrome" and "Accept" in fallback:
            fallback["Accept"] = chrome_navigation_accept(
                self._fingerprint.presented_version
            )
        for name in ("Accept", "Accept-Language", "Accept-Encoding"):
            if name.lower() not in present and name in fallback:
                headers[name] = fallback[name]
        if shape in (None, "iframe") and "upgrade-insecure-requests" not in present:
            headers["Upgrade-Insecure-Requests"] = "1"
        priority = "u=0, i" if shape is None else embed_priority(kind, shape)
        if priority is not None and "priority" not in present:
            headers["Priority"] = priority
        if kind == "firefox" and "te" not in present:
            headers["TE"] = "trailers"

    def _desktop_emulation_ua(self) -> str | None:
        """wafer's UA for a desktop Chrome/Edge/Firefox emulation, else None."""
        current = self._fingerprint.current
        if emulation_is_mobile(current):
            return None
        return emulation_user_agent(current)

    def _add_gate_cookies(self, cookies, url: str) -> list[dict]:
        """Add a cookie gate's cookies to the jar; return cache entries for
        the ones with a lifetime (a session cookie is not persisted, as in
        the browser)."""
        now = time.time()
        entries = []
        for gate_cookie in cookies:
            self._record_cookie_scope(gate_cookie.cookie, url)
            self._client.cookie_jar.add(gate_cookie.cookie, url)
            if gate_cookie.max_age:
                entries.append(
                    {
                        "name": gate_cookie.name,
                        "raw": gate_cookie.cookie,
                        "url": url,
                        "expires": now + gate_cookie.max_age,
                        "last_used": now,
                    }
                )
        return entries

    def _wire_client_headers(self) -> dict[str, str]:
        """The client-level headers to hand wreq.

        A session header set to "" stays in ``_client_headers`` as a marker
        (``_build_headers`` reads it to skip that auto-header) but must not
        reach wreq, which would send it with an empty value. Leaving it out
        removes it from the wire, except for a header wreq's own navigation
        set supplies outside embed mode, which then keeps the profile's value
        (``_envelope_under_callers``).
        """
        wire = {
            k: v
            for k, v in self._client_headers.items()
            if v != "" and k.lower() not in _PER_REQUEST_SESSION_HEADERS
        }
        for name, value in self._envelope_under_callers().items():
            if not any(k.lower() == name.lower() for k in wire):
                wire[name] = value
        return wire

    def _envelope_under_callers(self) -> dict[str, str]:
        """wafer's navigation envelope for a Chrome, Edge, Firefox or wreq
        Safari Emulation session whose caller's ``headers=`` replaced it, else
        {}: the values a name the caller left out (or set to "") goes with.

        wreq's own set fills those names in outside embed mode, and its
        values are not the browser's for every profile: Firefox 152's
        ``Accept-Language: en-US,en;q=0.9`` (Firefox sends ``q=0.5``), and an
        ``Accept`` without ``image/jxl`` for a Chrome presented as 156 or
        later (measured 2026-12-11, wreq 0.13.0, plain http).
        """
        if (
            not self._user_headers
            or self._fingerprint is None
            or self._embed
            or self._safari_header_kind() is not None
        ):
            return {}
        family = emulation_family(self._fingerprint.current)
        envelope = family_headers(family) or {}
        if family == "chrome" and "Accept" in envelope:
            envelope["Accept"] = chrome_navigation_accept(
                self._fingerprint.presented_version
            )
        return envelope

    def _sub_request_headers(
        self, headers: dict[str, str] | None, drop_credentials: bool
    ) -> dict[str, str]:
        """*headers* for a request wafer itself makes on the caller's behalf
        (an inline challenge answer, a homepage visit): with the session's own
        credentials while the request chain still holds them, without any
        once a redirect has left their origin."""
        out = {
            k: v
            for k, v in (headers or {}).items()
            if not (drop_credentials and k.lower() in _CREDENTIAL_HEADERS)
        }
        if not drop_credentials:
            for name, value in self._session_per_request_headers(False).items():
                if name.lower() in _CREDENTIAL_HEADERS and not any(
                    k.lower() == name.lower() for k in out
                ):
                    out[name] = value
        return out

    def _session_per_request_headers(self, drop_credentials: bool) -> dict[str, str]:
        """The session's own credentials (unless a redirect left their origin)
        and Referer, which go per request (see _wire_client_headers)."""
        return {
            k: v
            for k, v in self._client_headers.items()
            if v != ""
            and k.lower() in _PER_REQUEST_SESSION_HEADERS
            and not (drop_credentials and k.lower() in _CREDENTIAL_HEADERS)
        }

    @staticmethod
    def _set_default(headers: dict[str, str], name: str, value: str) -> None:
        """Set ``name`` unless present under any casing (a "" suppresses)."""
        if not any(k.lower() == name.lower() for k in headers):
            headers[name] = value

    def _is_chromium_navigation(self) -> bool:
        """A desktop Chrome/Edge emulation making top-level navigations."""
        if self._embed or self._fingerprint is None:
            return False
        if (
            self._dart_identity is not None
            or self._ios_safari_identity is not None
            or self._safari_identity is not None
        ):
            return False
        current = self._fingerprint.current
        return not emulation_is_mobile(current) and emulation_family(current) in (
            "chrome",
            "edge",
        )

    @staticmethod
    def _hint_origin(url: str) -> str | None:
        """Origin key for Accept-CH, or None outside a secure context, where
        Chrome ignores Accept-CH (and sends no client hints at all)."""
        try:
            parsed = urlparse(url)
            explicit_port = parsed.port
        except ValueError:
            return None
        if not is_potentially_trustworthy(url):
            return None
        host = (parsed.hostname or "").lower().rstrip(".")
        port = explicit_port or (443 if parsed.scheme == "https" else 80)
        return f"{parsed.scheme}://{host}:{port}"

    @staticmethod
    def _header_tokens(headers, name: str) -> frozenset[str] | None:
        """Lower-cased comma-separated tokens of a response header, or None."""
        try:
            values = list(headers.get_all(name))
        except Exception:
            return None
        if not values:
            return None
        text = ",".join(as_text(v, "latin-1") for v in values)
        return frozenset(t.strip().lower() for t in text.split(",") if t.strip())

    def _record_accept_ch(self, url: str, headers) -> None:
        """Remember which high-entropy hints a navigation response asks for.

        A response with Accept-CH replaces the origin's set; one without it
        leaves the set alone.
        """
        if not self._is_chromium_navigation():
            return
        origin = self._hint_origin(url)
        tokens = self._header_tokens(headers, "accept-ch")
        if origin is None or tokens is None:
            return
        self._accept_ch[origin] = tokens & HIGH_ENTROPY_HINTS

    def _critical_ch_missing(self, url: str, headers, sent: dict[str, str]) -> bool:
        """Whether Critical-CH names a requested hint this request lacked,
        which makes Chrome retry the request once with it."""
        if not self._is_chromium_navigation():
            return False
        origin = self._hint_origin(url)
        critical = self._header_tokens(headers, "critical-ch")
        if origin is None or critical is None:
            return False
        wanted = critical & self._accept_ch.get(origin, frozenset())
        return bool(wanted - {k.lower() for k in sent})

    def _embed_header_kind(self) -> str | None:
        """The verified embed request shape wafer supplies itself, or None.

        Only for embed sessions served by a wreq Emulation that has a captured
        shape (desktop Chrome, Edge, Firefox; see ``_EMBED_HEADER_ORDER``).
        wafer's Safari, iOS Safari and Dart identities already send only
        wafer's headers, and any other Emulation keeps wreq's own.
        """
        return self._wafer_header_kind() if self._embed else None

    def _wafer_header_kind(self) -> str | None:
        """"chromium" or "firefox" when wafer can send this session's whole
        header set itself, with wreq's own set off, else None.

        Desktop Chrome, Edge and Firefox emulations, whose request shapes
        wafer has captured. wafer's Safari, iOS Safari, Dart and Opera Mini
        identities send only wafer's headers already, and any other Emulation
        (Opera, wreq's Safari, mobile, OkHttp) keeps wreq's set, whose UA and
        hints wafer cannot rebuild.
        """
        if self._fingerprint is None:
            return None
        if (
            self._dart_identity is not None
            or self._ios_safari_identity is not None
            or self._safari_identity is not None
        ):
            return None
        return embed_header_family(self._fingerprint.current)

    def _safari_header_kind(self) -> str | None:
        """"safari" (macOS) or "ios_safari" for wafer's own Safari identities
        (a profile or the rotation ladder's Safari rung), embed mode
        included, else None.

        Over https the iOS identity's set is its client-level headers and the
        macOS one's a whole set per request (``_safari_https_headers``); an
        http:// URL gets Safari's HTTP/1.1 shape (``_safari_http1_headers``).
        """
        if self._safari_identity is not None:
            return "safari"
        if self._ios_safari_identity is not None:
            return "ios_safari"
        return None

    def _compute_sec_fetch_site(self, url: str) -> str:
        """Compute Sec-Fetch-Site based on embed_origin vs request URL.

        Returns "same-origin", "same-site", or "cross-site" per the spec.

        Same-site uses ``_psl`` (a curated PSL-lite subset of multi-label
        public suffixes), so two unrelated ``.co.uk`` / ``.com.au`` /
        ``.github.io`` domains are correctly classified cross-site. The
        subset is intentionally incomplete; an unlisted multi-label TLD
        degrades to the TLD+1 heuristic. Override per-request if needed:
        ``headers={"Sec-Fetch-Site": "cross-site"}``.
        """
        if not self._embed_origin:
            return "cross-site"
        return self._sec_fetch_relation(self._embed_origin, url)

    @staticmethod
    def _sec_fetch_relation(initiator: str, url: str) -> str:
        """``same-origin``, ``same-site`` or ``cross-site`` for a request to
        ``url`` made from a page at ``initiator``.

        An initiator that does not parse (an unclosed ``[`` host, a port that
        is not a number or is out of range, as a caller's ``Referer`` can
        carry) names no page, which Fetch treats as an opaque origin: never
        same-origin or same-site with anything, so ``cross-site``. That is
        what an initiator that parses to no host (``"not a url"``) already
        got.
        """
        try:
            origin = urlparse(initiator)
            origin_port = origin.port
        except ValueError:
            logger.warning(
                "Referer %.200r is not a URL; sending Sec-Fetch-Site: cross-site",
                initiator,
            )
            return "cross-site"
        try:
            request = urlparse(url)
            request_port = request.port
        except ValueError:
            # The request URL itself is not one wreq can send; it fails there
            # with ConnectionFailed, as it does with no Referer at all.
            return "cross-site"
        # As a browser reads both: an IDN named in Unicode is its punycode.
        origin_host = _browser_host(origin.hostname or "")
        request_host = _browser_host(request.hostname or "")

        # Same origin: same scheme + host + port
        origin_port = origin_port or (443 if origin.scheme == "https" else 80)
        request_port = request_port or (443 if request.scheme == "https" else 80)
        if (
            origin.scheme == request.scheme
            and origin_host == request_host
            and origin_port == request_port
        ):
            return "same-origin"

        # Same site: same scheme + same registrable domain (PSL-lite aware,
        # so two unrelated hosts under a public suffix like .co.uk are
        # cross-site, not same-site).
        if origin.scheme == request.scheme and _psl.same_site(
            origin_host, request_host
        ):
            return "same-site"

        return "cross-site"

    def _build_headers(
        self,
        url: str,
        extra: dict[str, str] | None = None,
        method: str = "GET",
        drop_credentials: bool = False,
        chain_fetch_site: str | None = None,
        *,
        chain_origin: tuple[str, bool] | None = None,
        revalidate: bool = False,
    ) -> dict[str, str]:
        """Build per-request headers as a delta over client-level headers.

        Returns only headers that differ from what's already set on the
        wreq Client (via _build_client_kwargs). This avoids sending
        duplicate headers in HTTP/2 frames, which strict WAFs like
        Cloudflare detect as non-browser behavior.

        Order: session defaults → sec-ch-ua → auto Host → referer/embed →
        per-request overrides. An auto-header (Referer, embed Origin, ...)
        can be suppressed by setting it to empty string in session headers
        or per-request overrides; empty-string values are stripped at the
        end. A per-request "" cannot remove a header already at client level
        (wreq only adds); a session-level "" keeps it off the client too.
        """
        self._validate_browser_request_identity(extra)

        # Opera Mini / Dart: identity headers are already at client level
        # (set in _build_client_kwargs). Only return per-request
        # overrides -- returning the full identity here would duplicate
        # every header at both client and request level.
        if self._profile in (Profile.OPERA_MINI, Profile.DART):
            out = self._session_per_request_headers(drop_credentials)
            out.update(extra or {})
            return {k: v for k, v in out.items() if v != ""}

        merged = self._merged_headers(
            url, extra, method, drop_credentials, chain_fetch_site,
            chain_origin=chain_origin, revalidate=revalidate,
        )

        # Return only the delta: headers not already at client level, or with
        # a different value (e.g. user per-request override). The client-level
        # comparison is also case-insensitive, so an override that differs
        # only in casing is not re-sent alongside the client's own copy.
        # Strip empty-string values (suppression mechanism).
        # Compared against what is on the wreq client: the session's
        # credentials are not (see _wire_client_headers), so they always go
        # per request, where a redirect can leave them out.
        folded_client = {
            k.lower(): (k, v) for k, v in self._wire_client_headers().items()
        }
        delta = {}
        for k, v in merged.items():
            if v == "":
                continue
            canonical, existing = folded_client.get(k.lower(), (k, _MISSING))
            if existing is _MISSING or existing != v:
                # Emit under the CLIENT's spelling when the header already
                # exists there, so each name is one field whatever wreq's merge
                # does. (0.12.3 replaces in any case; older builds sent a
                # differently-cased copy as a second HTTP/2 field.)
                delta[canonical] = v
        return delta

    def _request_headers(
        self,
        url: str,
        extra: dict[str, str] | None = None,
        method: str = "GET",
        drop_credentials: bool = False,
        chain_fetch_site: str | None = None,
        *,
        redirected: bool = False,
        revalidate: bool = False,
        callers: bool = False,
        chain_origin: tuple[str, bool] | None = None,
        request_proxy=None,
        chain: tuple[str, ...] = (),
    ) -> tuple[dict[str, str], dict]:
        """Headers for one request to *url*, and the wreq options they need.

        A browser decides per request URL, and again on every redirect hop,
        whether it is a secure context (``is_potentially_trustworthy``): only
        there does it send Fetch Metadata (``Sec-Fetch-*``) and UA Client
        Hints, and offer br and zstd. wreq's navigation set and wafer's
        low-entropy hints sit at the client level, where a per-request header
        cannot remove them, so a URL outside one gets the whole set with
        wreq's set off: ``Accept-Encoding: gzip, deflate``, Firefox's
        ``Priority`` but no ``TE``, in the browser's measured order. So does
        any http:// URL (loopback too), since HTTP/1.1 carries Host first,
        ``Connection: keep-alive`` and neither Chrome's Priority nor
        Firefox's TE (``_whole_set``). Only for the shapes wafer can rebuild
        (``_wafer_header_kind``) and wafer's Safari identities on http://
        (``_safari_http1_headers``); any other identity is unchanged.

        *redirected*: this request is a hop of a redirect chain, where a
        Chrome/Edge navigation sends its hints after ``Sec-Fetch-Dest`` (only
        the order changes, so the usual delta goes with it), and a Safari
        one to plain http in its typed order. *revalidate*: the chain began
        with a navigation POST (PUT, ...), whose ``Cache-Control:
        max-age=0`` Chrome keeps on a hop that a 301/302/303 made a GET
        (Chrome 159, loopback, 2026-12-10). *callers*: *extra* is the
        caller's own per-request ``headers=``, so a Fetch Metadata header,
        client hint or Accept-Encoding in it is sent as given, as one in the
        session's ``headers=`` always is. The returned options belong to this
        request alone: never store them in the loop's kwargs, which every
        later hop and retry reuses. *chain_origin*: see ``_redirect_origin``.
        *request_proxy*: the request's own ``proxy=`` (``_add_connection``).
        *chain*: the URLs of this request's redirect chain before *url*, which
        decide a Safari hop's order over https (``_safari_https_headers``).
        """
        kind = self._wafer_header_kind()
        # A Firefox form POST a 307/308 sent on puts Referer before Origin.
        firefox_hop = chain_origin is not None and kind == "firefox" and not self._embed
        try:
            http1 = urlsplit(url).scheme.lower() == "http"
        except ValueError:
            http1 = False
        safari = self._safari_header_kind() if kind is None else None
        if safari is not None and http1:
            return self._safari_http1_headers(
                url, extra, method, drop_credentials, chain_fetch_site,
                kind=safari, redirected=redirected, callers=callers,
                chain_origin=chain_origin, request_proxy=request_proxy,
            )
        if safari == "safari":
            return self._safari_https_headers(
                url, extra, method, drop_credentials, chain_fetch_site,
                callers=callers, chain_origin=chain_origin, chain=chain,
                request_proxy=request_proxy,
            )
        # An http:// URL is HTTP/1.1, whose shape wreq's own set cannot give
        # (_whole_set), so it goes as a whole set even to loopback.
        if kind is None or (is_potentially_trustworthy(url) and not http1):
            headers = self._build_headers(
                url, extra, method, drop_credentials, chain_fetch_site,
                chain_origin=chain_origin, revalidate=revalidate,
            )
            if (
                (self._fingerprint is None and self._om_identity is None)
                or self._embed_header_kind() is not None
            ) and not any(
                k.lower() == "accept-encoding"
                for k in (*self._wire_client_headers(), *headers)
            ):
                # The caller's "" left the profile's off a client with no wreq
                # set beneath it (iOS Safari over https, Dart, embed mode),
                # where wreq writes its own instead.
                value = self._profile_accept_encoding(url, None)
                if value:
                    headers["Accept-Encoding"] = value
            if kind is not None and not http1:
                self._https_connection(url, headers, kind, extra)
            order = None
            if redirected and self._is_chromium_navigation():
                order = chromium_navigation_order(hints_after_fetch=True)
            elif firefox_hop:
                order = firefox_navigation_order(redirected_post=True)
            base = order if order is not None else self._client_order()
            if base is None:
                return headers, {}
            client = self._safari_tail(
                self._with_unlisted(base, self._wire_client_headers())
            )
            full = self._safari_tail(self._with_unlisted(client, headers))
            if order is None and len(full) == len(client):
                # The client's own order already places every header.
                return headers, {}
            return headers, {"orig_headers": full}

        self._validate_browser_request_identity(extra)
        merged = self._merged_headers(
            url, extra, method, drop_credentials, chain_fetch_site,
            chain_origin=chain_origin, revalidate=revalidate,
        )
        self._fill_family_defaults(merged, kind, self._embed)
        if not self._embed and is_potentially_trustworthy(url):
            # Loopback http: the navigation Fetch Metadata wreq's own set
            # would have added (_fill_family_defaults leaves it out). One the
            # Referer or the redirect chain set, or the caller's, stands.
            for name, value in (
                ("Sec-Fetch-Site", "none"),
                ("Sec-Fetch-Mode", "navigate"),
                ("Sec-Fetch-User", "?1"),
                ("Sec-Fetch-Dest", "document"),
            ):
                self._set_default(merged, name, value)
        if self._embed:
            order = embed_header_order(
                kind,
                self._embed,
                hints=is_potentially_trustworthy(url),
                body=method.upper() not in ("GET", "HEAD")
                or any(k.lower() == "content-type" and v for k, v in merged.items()),
            )
        elif kind == "chromium":
            order = chromium_navigation_order(hints_after_fetch=redirected)
        else:
            order = firefox_navigation_order(redirected_post=firefox_hop)
        return self._whole_set(
            url, merged, kind, order, self._callers_names(extra if callers else None),
            request_proxy,
        )

    def _safari_http1_headers(
        self,
        url: str,
        extra: dict[str, str] | None,
        method: str,
        drop_credentials: bool,
        chain_fetch_site: str | None,
        *,
        kind: str,
        redirected: bool,
        callers: bool,
        chain_origin: tuple[str, bool] | None,
        request_proxy=None,
    ) -> tuple[dict[str, str], dict]:
        """(headers, wreq options) for a request from a Safari identity to an
        http:// URL, which goes over HTTP/1.1, as a whole set.

        What Safari 26.6.2 (macOS) and 26.5 (iOS) send there, and the WebKit
        26.6.2 Safari runs on where Safari was not measured
        (``_fingerprint.safari_http1_order``): ``Accept-Encoding: gzip,
        deflate`` (loopback too), Fetch Metadata only to loopback, a secure
        context, ``Upgrade-Insecure-Requests: 1`` on every navigation (a
        frame's too), ``Priority: u=0, i`` on a navigation and ``u=3, i`` on a
        fetch() or XHR (embed mode), Host first, the caller's own headers
        after Safari's, then Cookie and ``Connection: keep-alive``. A form
        POST also names its page in ``Origin`` (``_add_navigation_origin``).
        *kind*: ``_safari_header_kind()``; the rest as for
        ``_request_headers``.
        """
        self._validate_browser_request_identity(extra)
        merged = self._merged_headers(
            url, extra, method, drop_credentials, chain_fetch_site,
            chain_origin=chain_origin,
        )
        keep = self._callers_names(extra if callers else None)
        request = self._safari_request(
            merged, body=method.upper() not in ("GET", "HEAD"),
            redirected=redirected, chain_origin=chain_origin,
        )
        navigation = not request.startswith("fetch")
        if navigation:
            self._set_default(merged, "Upgrade-Insecure-Requests", "1")
        self._replace_unless(
            merged, "Priority", "u=0, i" if navigation else "u=3, i", keep
        )
        self._replace_unless(merged, "Accept-Encoding", "gzip, deflate", keep)
        order = safari_http1_order(
            kind, request, secure=is_potentially_trustworthy(url)
        )
        return self._whole_set(
            url, merged, kind, self._before_cookie(order, merged), keep,
            request_proxy,
        )

    def _safari_https_headers(
        self,
        url: str,
        extra: dict[str, str] | None,
        method: str,
        drop_credentials: bool,
        chain_fetch_site: str | None,
        *,
        callers: bool,
        chain_origin: tuple[str, bool] | None,
        chain: tuple[str, ...],
        request_proxy=None,
    ) -> tuple[dict[str, str], dict]:
        """(headers, wreq options) for a request from the macOS Safari
        identity over https, as a whole set in WebKit 26.6.2's order for its
        kind (``_fingerprint.safari_https_order``): ``Priority: u=0, i`` on a
        navigation or frame and ``u=3, i`` on a fetch() or XHR (embed mode),
        ``Upgrade-Insecure-Requests: 1`` on a navigation whose redirect chain
        went through plain http (WebKit adds it there and keeps it), what
        WebKit leaves off a fetch()/XHR redirect hop left off
        (``_fingerprint.safari_https_drops``), the caller's own headers before
        Cookie, and ``Connection: keep-alive`` last, which HTTP/1.1 carries
        and HTTP/2 drops. *chain*: see ``_request_headers``; the rest as
        there.

        The iOS identity keeps its client-level set over https: WebKit's
        orders there were measured on macOS only.
        """
        self._validate_browser_request_identity(extra)
        merged = self._merged_headers(
            url, extra, method, drop_credentials, chain_fetch_site,
            chain_origin=chain_origin,
        )
        keep = self._callers_names(extra if callers else None)
        body = method.upper() not in ("GET", "HEAD")
        mode = next(
            (v for k, v in merged.items() if k.lower() == "sec-fetch-mode" and v),
            "navigate",
        ).lower()
        fetch = self._embed in ("xhr", "xhr-jquery") or mode != "navigate"
        request = self._safari_https_request(
            merged, url, body=body, chain=chain, fetch=fetch
        )
        if chain and self._embed:
            self._safari_embed_hop(merged, url, chain, keep)
        if not fetch and request.startswith("upgraded"):
            self._set_default(merged, "Upgrade-Insecure-Requests", "1")
        self._replace_unless(merged, "Priority", "u=3, i" if fetch else "u=0, i", keep)
        for name in safari_https_drops(request):
            if name not in keep:
                for key in [k for k in merged if k.lower() == name]:
                    del merged[key]
        self._set_default(merged, "Connection", "keep-alive")
        referer = any(k.lower() == "referer" and v for k, v in merged.items())
        order = [*safari_https_order(request, referer=referer), "Connection"]
        if request.startswith("fetch"):
            order = self._safari_fetch_with_own_headers(
                order, merged, request, referer, first=not chain
            )
        order = self._before_cookie(order, merged)
        return self._whole_set(url, merged, "safari", order, keep, request_proxy)

    @staticmethod
    def _safari_fetch_with_own_headers(
        order: list[str],
        merged: dict[str, str],
        request: str,
        referer: bool,
        *,
        first: bool,
    ) -> list[str]:
        """*order* for a Safari fetch() of kind *request* that carries names
        of its own (a caller's header): WebKit puts them in the slot its
        jQuery-style XHR gives X-Requested-With, and on a first request sends
        the rest in that XHR's order too. Measured for X-Custom on a GET, a
        POST and a redirect hop, and for X-Other, which went after
        Sec-Fetch-Mode instead: the slot depends on the name (WebKit 26.6.2,
        WKWebView, 2026-12-11), so a name not measured goes in X-Custom's."""
        listed = {name.lower() for name in order} | _SAFARI_OWN_NAMES
        own = [
            k for k, v in merged.items() if v != "" and k.lower() not in listed
        ]
        if not own:
            return order
        xhr = safari_https_order("xhr" + request[len("fetch"):], referer=referer)
        names = [name.lower() for name in xhr]
        if "x-requested-with" not in names:
            return order
        if first:
            at = names.index("x-requested-with")
            return [*xhr[:at], *own, *xhr[at + 1:-1], "Cookie", *order[-1:]]
        before = names[names.index("x-requested-with") - 1]
        lowered = [name.lower() for name in order]
        if before not in lowered:
            return order
        at = lowered.index(before) + 1
        return [*order[:at], *own, *order[at:]]

    def _safari_https_request(
        self,
        merged: dict[str, str],
        url: str,
        *,
        body: bool,
        chain: tuple[str, ...],
        fetch: bool,
    ) -> str:
        """The kind of an https request from the macOS Safari identity
        (``_fingerprint._SAFARI_HTTPS_ORDERS``). *fetch*: an embed fetch() or
        XHR (jQuery's, with X-Requested-With), or a request the caller marked
        with its own non-navigation ``Sec-Fetch-Mode``; else a navigation or
        a frame. *chain*: the URLs of its redirect chain before *url*.

        A first request goes by its Sec-Fetch-Site (a fetch()) and body. A
        redirect hop goes by how Sec-Fetch-Site moved: the relation of the
        page (the Referer's, a fetch()'s or frame's ``embed_origin``) to each
        URL of the chain, the worst so far for a navigation or frame (as
        ``_chain_fetch_site``), the URL's own for a fetch(). WebKit 26.6.2,
        fresh WKWebView per chain, 2026-12-11 (docs/ref-sec-fetch.md).
        """
        def value(name: str) -> str:
            return next(
                (v for k, v in merged.items() if k.lower() == name and v), ""
            ).lower()

        kind = ("xhr" if value("x-requested-with") else "fetch") if fetch else ""
        if body and fetch:
            kind += "-post"
        if not chain:
            if fetch:
                same = value("sec-fetch-site") == "same-origin"
                return kind if same else kind + "-cross"
            return "post" if body else "navigate"
        urls = (*chain, url)
        if fetch:
            prev, now = (
                self._safari_page_relation(merged, u) == "same-origin"
                for u in urls[-2:]
            )
            if prev and now:
                if body and kind == "fetch-post":
                    return safari_https_hop(["within"] * len(chain))
                return kind + "-hop"
            if prev or now:
                return kind + ("-hop-out" if prev else "-hop-back")
            return kind + "-hop-cors"
        sites = self._safari_chain_sites(merged, urls)
        events = [
            "into"
            if _FETCH_SITE_RANK.get(b, 2) > _FETCH_SITE_RANK.get(a, 2)
            else "across"
            if self._url_origin(x) != self._url_origin(y)
            else "within"
            for (a, b), (x, y) in zip(zip(sites, sites[1:]), zip(urls, urls[1:]))
        ]
        upgraded = any(u.lower().startswith("http:") for u in chain)
        if body:
            return "upgraded-hop" if upgraded else safari_https_hop(events)
        if self._embed == "iframe":
            if sites[0] == "same-origin":
                return "redirect"
            page = self._url_origin(self._embed_origin or "")
            return "frame-home" if self._url_origin(url) == page else "redirect-into"
        kind = "upgraded" if upgraded else "redirect"
        return kind + "-into" if events[-1] == "into" else kind

    def _safari_page_relation(self, merged: dict[str, str], url: str) -> str:
        """The relation of the page a Safari request comes from to *url*: its
        ``embed_origin`` in embed mode, else its Referer's origin; ``none``
        for a request no page made."""
        if self._embed:
            return self._compute_sec_fetch_site(url)
        referer = next(
            (v for k, v in merged.items() if k.lower() == "referer" and v), None
        )
        return self._sec_fetch_relation(referer, url) if referer else "none"

    def _safari_chain_sites(
        self, merged: dict[str, str], urls: tuple[str, ...]
    ) -> list[str]:
        """Sec-Fetch-Site of each request of a navigation's or frame's redirect
        chain to *urls*: the worst relation of its page to the URLs so far."""
        sites: list[str] = []
        for url in urls:
            site = self._safari_page_relation(merged, url)
            if sites and _FETCH_SITE_RANK.get(sites[-1], 2) > _FETCH_SITE_RANK.get(
                site, 2
            ):
                site = sites[-1]
            sites.append(site)
        return sites

    def _safari_embed_hop(
        self,
        merged: dict[str, str],
        url: str,
        chain: tuple[str, ...],
        keep: set[str],
    ) -> None:
        """What a redirect hop of a Safari embed request carries that its
        first request did not (WebKit 26.6.2, WKWebView, 2026-12-11).

        A frame's Sec-Fetch-Site is the chain's worst, as a navigation's (a
        frame on another origin sent back to the page's is ``cross-site``).
        A fetch()/XHR that has been at another origin is CORS on every hop:
        it carries ``Origin``, ``null`` once a hop left an origin other than
        the page's (Fetch's tainted origin, the page's otherwise). Names the
        caller set stay theirs.
        """
        urls = (*chain, url)
        if self._embed == "iframe":
            if "sec-fetch-site" not in keep:
                key = next((k for k in merged if k.lower() == "sec-fetch-site"), None)
                merged[key or "Sec-Fetch-Site"] = self._safari_chain_sites(
                    merged, urls
                )[-1]
            return
        if (
            not self._embed_origin
            or "origin" in keep
            or all(self._safari_page_relation(merged, u) == "same-origin" for u in urls)
        ):
            return
        page = self._url_origin(self._embed_origin or "")
        tainted = any(
            self._url_origin(a) != self._url_origin(b) and self._url_origin(a) != page
            for a, b in zip(urls, urls[1:])
        )
        for key in [k for k in merged if k.lower() == "origin"]:
            del merged[key]
        merged["Origin"] = "null" if tainted else page

    def _safari_request(
        self,
        merged: dict[str, str],
        *,
        body: bool,
        redirected: bool,
        chain_origin: tuple[str, bool] | None,
    ) -> str:
        """The kind of request (``_fingerprint.safari_http1_order``) a Safari
        session makes with *merged*: an embed fetch()/XHR or frame, a fetch()
        the caller marked with its own non-navigation ``Sec-Fetch-Mode``, or
        a navigation. A 307/308 hop that has left its origin (its Origin is
        tainted, ``_redirect_origin``) is a cross-origin one."""
        mode = next(
            (v for k, v in merged.items() if k.lower() == "sec-fetch-mode"),
            "navigate",
        ).lower()
        if self._embed in ("xhr", "xhr-jquery") or mode not in ("navigate", ""):
            if body:
                return "fetch-post"
            site = next(
                (v for k, v in merged.items() if k.lower() == "sec-fetch-site"), ""
            )
            return "fetch" if site.lower() == "same-origin" else "fetch-cross"
        if self._embed == "iframe":
            return "post" if body else "iframe"
        if body:
            if not redirected:
                return "post"
            return "hop-cross" if chain_origin and chain_origin[1] else "hop"
        if redirected:
            return "redirect"
        page = any(k.lower() == "referer" and v for k, v in merged.items())
        return "page" if page else "typed"

    @staticmethod
    def _replace_unless(
        headers: dict[str, str], name: str, value: str, keep: set[str]
    ) -> None:
        """Set *name* to *value*, replacing it under any casing, unless it is
        the caller's own (*keep*, lowercase names)."""
        if name.lower() in keep:
            return
        for key in [k for k in headers if k.lower() == name.lower()]:
            del headers[key]
        headers[name] = value

    @staticmethod
    def _before_cookie(order: list[str], headers: dict[str, str]) -> list[str]:
        """*order* with the names in *headers* it lacks (the caller's own and
        any wafer adds) placed before its Cookie, which Safari's network stack
        writes after every header on the request, as it does Connection."""
        listed = {name.lower() for name in order}
        extra = [k for k, v in headers.items() if v != "" and k.lower() not in listed]
        at = next(
            (i for i, name in enumerate(order) if name.lower() == "cookie"),
            len(order),
        )
        return order[:at] + extra + order[at:]

    def _callers_names(self, extra: dict[str, str] | None = None) -> set[str]:
        """Lowercase names the caller set: in *extra* (its per-request
        ``headers=``) and in the session's ``headers=``."""
        names = {k.lower() for k in extra or {}}
        names |= {k.lower() for k in self._callers_session_headers()}
        return names

    def _callers_session_headers(self) -> dict[str, str]:
        """The caller's own session ``headers=``, or {} when it passed none.

        A session the rotation ladder moved to Safari holds Safari's envelope
        with the caller's set over it in ``self.headers``
        (``_switch_to_safari``); only the caller's set is theirs.
        """
        if not self._user_headers:
            return {}
        if self._safari_identity is not None and self._chrome_headers is not None:
            return self._chrome_headers
        return self.headers

    def _merged_headers(
        self,
        url: str,
        extra: dict[str, str] | None,
        method: str,
        drop_credentials: bool,
        chain_fetch_site: str | None,
        *,
        chain_origin: tuple[str, bool] | None = None,
        revalidate: bool = False,
    ) -> dict[str, str]:
        """Every header a request to *url* means to send, the client-level
        ones included ("" marks a suppressed one); see ``_build_headers`` and
        ``_request_headers`` (*revalidate*)."""
        # The cached client-level headers (refreshed on rotation/rebuild).
        merged = dict(self._client_headers)
        if drop_credentials:
            # A redirect left the host the session's credentials are for.
            for name in [k for k in merged if k.lower() in _CREDENTIAL_HEADERS]:
                del merged[name]
        auto_referer: str | None = None
        # The page the automatic Referer names, before the policy trims it.
        auto_page: str | None = None

        parsed = urlparse(url)
        domain = parsed.hostname or ""

        if self._embed in ("xhr", "xhr-jquery"):
            # XHR/fetch impersonation. Accept, X-Requested-With (jQuery only),
            # and navigation headers are already fixed at client level by
            # _compute_client_headers. The Sec-Fetch-* / Origin / Referer
            # behavior is identical for fetch() and jQuery XHR -- both are CORS
            # requests issued from the embed_origin page.
            merged["Sec-Fetch-Site"] = self._compute_sec_fetch_site(url)
            # Fetch spec: a same-origin GET/HEAD carries no Origin (captured:
            # Chrome 153 same-origin fetch() GET has none, POST has one).
            if merged["Sec-Fetch-Site"] != "same-origin" or method.upper() not in (
                "GET",
                "HEAD",
            ):
                merged["Origin"] = self._embed_origin or ""
            merged["Sec-Fetch-Mode"] = "cors"
            merged["Sec-Fetch-Dest"] = "empty"
            # The jar's cookies ride every embed request, which is a fetch()
            # with credentials "include" (or an XHR with withCredentials).
            # Chrome and Firefox both report storage access on such a
            # cross-site request, with or without a cookie present, and never
            # same-site. Cookies without it are a pairing no browser sends
            # (measured 2026-10-05, Chrome 154 and Firefox 153).
            kind = self._embed_header_kind()
            if kind is not None and merged["Sec-Fetch-Site"] == "cross-site":
                merged["Sec-Fetch-Storage-Access"] = embed_storage_access(kind)
            if self._embed_referers:
                merged["Referer"] = self._embed_referer(url)
            logger.debug(
                "Embed mode (%s): Origin=%s, Sec-Fetch-Site=%s, Referer=%s",
                self._embed,
                self._embed_origin,
                merged["Sec-Fetch-Site"],
                url_for_log(merged["Referer"]) if merged.get("Referer") else "(none)",
            )
        elif self._embed == "iframe":
            # Iframe navigation impersonation
            merged["Sec-Fetch-Site"] = self._compute_sec_fetch_site(url)
            merged["Sec-Fetch-Mode"] = "navigate"
            merged["Sec-Fetch-Dest"] = "iframe"
            # Both browsers report the frame's cookie access on a cross-site
            # iframe load (and only there). Only for the captured shapes.
            kind = self._embed_header_kind()
            if kind is not None and merged["Sec-Fetch-Site"] == "cross-site":
                merged["Sec-Fetch-Storage-Access"] = embed_storage_access(kind)
            # POST/PUT/PATCH/DELETE navigations send Origin (Fetch spec);
            # GET/HEAD navigations do not.
            if method.upper() not in ("GET", "HEAD"):
                merged["Origin"] = self._embed_origin or ""
                # Chrome also revalidates a form-POST navigation.
                if kind == "chromium":
                    self._set_default(merged, "Cache-Control", "max-age=0")
            if self._embed_referers:
                merged["Referer"] = self._embed_referer(url)
            logger.debug(
                "Embed mode (iframe): Sec-Fetch-Site=%s, Referer=%s",
                merged["Sec-Fetch-Site"],
                url_for_log(merged["Referer"]) if merged.get("Referer") else "(none)",
            )
        else:
            # Normal referer chain: the last page on this hostname. A hostname
            # is not an origin, so it goes through the browser default policy
            # as any Referer does: nothing from https to http, the origin
            # alone to another port. Keyed by the canonical host, so
            # Example.com., example.com and an IDN's Unicode and punycode
            # forms find the same page.
            key = _canonical_host(domain) if domain else ""
            if key in self._last_url and not any(
                k.lower() == "referer" for k in merged
            ):
                auto_page = self._last_url[key]
                trimmed = self._redirect_referer(auto_page, url)
                if trimmed:
                    merged["Referer"] = auto_referer = trimmed
            if self._is_chromium_navigation():
                # High-entropy hints only to an origin that asked for them
                # with Accept-CH, as Chrome does.
                requested = self._accept_ch.get(self._hint_origin(url) or "")
                if requested:
                    for name, value in self._fingerprint.sec_ch_ua_headers().items():
                        if name in requested:
                            merged[name] = value
                # A form-POST navigation revalidates, and so does every hop of
                # its redirect chain; a plain one does not.
                if revalidate or method.upper() not in ("GET", "HEAD"):
                    self._set_default(merged, "Cache-Control", "max-age=0")

        # Kasada: CT+CD headers require x-kpsdk-h HMAC to be valid.
        # Without H, sending CT+CD causes server rejection (worse
        # than cookies alone). Cookie-only auth works for most
        # deployments; passthrough handles the rest. CT/ST are
        # still captured and cached for future H generation.
        # kasada = get_kasada_session(domain)
        # if kasada and kasada.st:
        #     merged["x-kpsdk-ct"] = kasada.ct
        #     merged["x-kpsdk-cd"] = generate_cd(kasada.st)

        # Per-request overrides (last to win). Replace case-insensitively:
        # HTTP header names are case-insensitive, so a caller passing
        # ``accept`` against a merged ``Accept`` must REPLACE it. Letting both
        # survive puts two Accept fields on the HTTP/2 wire, which strict WAFs
        # read as non-browser behaviour.
        if extra:
            for key, value in extra.items():
                folded = key.lower()
                for existing in [k for k in merged if k.lower() == folded]:
                    if existing != key:
                        del merged[existing]
                merged[key] = value

        if auto_referer is not None:
            # Logged after the overrides, so the line says what is sent: a
            # caller's Referer (or "" to suppress) replaces the automatic one.
            sent = next(
                (v for k, v in merged.items() if k.lower() == "referer"), ""
            )
            if sent == auto_referer:
                logger.debug("Auto-Referer: %s", url_for_log(auto_referer))
            else:
                logger.debug(
                    "Referer: %s (caller's; auto would have been %s)",
                    url_for_log(sent) if sent else "(suppressed)",
                    url_for_log(auto_referer),
                )

        if not self._embed:
            self._align_sec_fetch_site(merged, url, extra, chain_fetch_site)
            if method.upper() not in ("GET", "HEAD"):
                self._add_navigation_origin(
                    merged, url, extra, auto_page, chain_origin
                )
        return merged

    def _add_navigation_origin(
        self,
        merged: dict[str, str],
        url: str,
        extra: dict[str, str] | None,
        auto_page: str | None,
        chain_origin: tuple[str, bool] | None,
    ) -> None:
        """Give a navigation POST (PUT, ...) the Origin Chrome and Firefox send.

        Its value is the origin of the page the request comes from: the
        caller's Referer, else the session's, else the automatic one, taken
        before the Referer policy trims it. ``"null"`` when that page is https
        and *url* is not, or names no origin, and on a redirect hop as the
        browser's rule has it (``_redirect_origin``). A request no page made
        (no Referer at all, or one set to "") gets none: a browser cannot send
        it (docs/ref-sec-fetch.md). An Origin the caller or the session set is
        theirs, "" included. Desktop Chrome, Edge and Firefox, and wafer's
        Safari identities (Safari 26.6.2 and iOS 26.5 on plain http,
        2026-12-10; WebKit 26.6.2 over https, HTTP/2 and HTTP/1.1,
        2026-12-11).
        """
        if any(k.lower() == "origin" for k in merged):
            return
        kind = self._wafer_header_kind() or self._safari_header_kind()
        if kind is None:
            return
        if chain_origin is not None:
            merged["Origin"] = self._origin_on_hop(chain_origin, url, kind)
            return
        page = next(
            (v for k, v in (extra or {}).items() if k.lower() == "referer"), None
        )
        if page is None:
            page = next(
                (
                    v
                    for k, v in self._client_headers.items()
                    if k.lower() == "referer"
                ),
                None,
            )
        if page is None:
            page = auto_page
        if page:
            merged["Origin"] = self._navigation_origin(page, url)

    @staticmethod
    def _url_origin(url: str) -> str:
        """The origin of *url* as a browser serializes it, or ``"null"`` for
        one with none (not http(s), no host, a port that does not parse)."""
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return "null"
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not parts.hostname:
            return "null"
        host = _browser_host(parts.hostname)
        if ":" in host:
            host = f"[{host}]"
        if port is None or port == (443 if scheme == "https" else 80):
            return f"{scheme}://{host}"
        return f"{scheme}://{host}:{port}"

    @classmethod
    def _navigation_origin(cls, page: str, url: str) -> str:
        """Origin of a navigation POST from *page* to *url*: the page's
        origin, or ``"null"`` from https down to http (Fetch, default
        referrer policy; Chrome 159 measured)."""
        origin = cls._url_origin(page)
        if origin.startswith("https:") and not url.lower().startswith("https:"):
            return "null"
        return origin

    def _redirect_origin(
        self,
        chain: tuple[str, bool] | None,
        sent: dict[str, str],
        method: str,
        status: int,
        current_url: str,
        new_url: str,
    ) -> tuple[str, bool] | None:
        """What a redirect hop carries forward of a navigation's Origin:
        ``(first request's Origin, tainted)``, or None when the hop sends none
        (it becomes a GET, or the chain started with no Origin).

        Chrome sets Origin to ``"null"`` on any hop that changes origin, and
        it stays so. Firefox follows Fetch's tainted-origin rule: only a hop
        that leaves an origin other than the page's taints it (a POST from
        page A to A that redirects to B keeps ``A``). Both measured 2026-12-10
        on a 307 from http://plain.test to https://capture.test (Chrome 159,
        Firefox 157). WebKit 26.6.2 (the engine of wafer's Safari identities)
        takes Chrome's rule: ``null`` after a 307 that left the origin, from
        plain http to another LAN host, from http to https and between two
        https origins (WKWebView, 2026-12-11). *sent* is the headers the hop's
        request went with.
        """
        if method.upper() in ("GET", "HEAD") or _redirect_changes_method(
            method, status
        ):
            return None
        if chain is None:
            first = next(
                (v for k, v in sent.items() if k.lower() == "origin"), None
            )
            if not first:
                return None
            chain = (first, False)
        first, tainted = chain
        cross = self._url_origin(current_url) != self._url_origin(new_url)
        if (
            self._wafer_header_kind() == "chromium"
            or self._safari_header_kind() is not None
        ):
            tainted = tainted or cross
        else:
            tainted = tainted or (cross and first != self._url_origin(current_url))
        return first, tainted

    @staticmethod
    def _origin_on_hop(chain: tuple[str, bool], url: str, kind: str) -> str:
        """The Origin a redirect hop to *url* sends (see ``_redirect_origin``)."""
        first, tainted = chain
        if tainted:
            return "null"
        if (
            kind != "chromium"
            and first.startswith("https:")
            and not url.lower().startswith("https:")
        ):
            return "null"
        return first

    def _reddit_leg_headers(
        self, url: str, page_url: str | None = None
    ) -> tuple[dict[str, str], dict]:
        """Headers (and extra wreq kwargs) for a Reddit bootstrap leg.

        Without ``page_url``: the verification page, fetched like a typed URL.
        With it: the form submission, which the page's script sends. Chrome
        sends that as a same-origin navigation from the page with no user
        activation, so no Sec-Fetch-User (captured, Chrome 153), and removing
        a header wreq's emulation adds takes the full set with its defaults
        off. Other profiles get the same Referer and Sec-Fetch-Site.
        """
        if page_url is None:
            return self._request_headers(url, {"Referer": ""})
        # The page as the browser writes it (the shell a caller named with
        # credentials, a default port or a fragment is not sent that way).
        page_url = self._page_url(page_url) or page_url
        if not self._is_chromium_navigation():
            return self._request_headers(url, {"Referer": page_url})
        headers = dict(self._client_headers)
        requested = self._accept_ch.get(self._hint_origin(url) or "")
        if requested:
            for name, value in self._fingerprint.sec_ch_ua_headers().items():
                if name in requested:
                    headers[name] = value
        headers.update(
            {
                "Sec-Fetch-Site": self._sec_fetch_relation(page_url, url),
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Dest": "document",
                "Referer": page_url,
                "Priority": "u=0, i",
            }
        )
        self._fill_family_defaults(headers, "chromium", None)
        return self._whole_set(
            url, headers, "chromium", chromium_navigation_order(),
            self._callers_names(),
        )

    def _page_xhr_headers(
        self, url: str, page_url: str, extra: dict[str, str], request_proxy=None
    ) -> tuple[dict[str, str], dict]:
        """Headers (and extra wreq kwargs) for an XHR a page's script sends to
        its own origin (Akamai's interstitial verify POST).

        A navigation client carries navigation-only headers
        (Upgrade-Insecure-Requests, Sec-Fetch-User, Priority: u=0, i) that a
        per-request header cannot remove, so the full set goes with wreq's
        defaults off, as for a Reddit bootstrap leg, in the browser's XHR
        shape. *extra* (Content-Type and the like) is added.
        """
        # The page as the browser holds it: no credentials, host case,
        # default port or fragment of the URL it was asked for as.
        fetch = {
            "Accept": "*/*",
            "Origin": self._url_origin(page_url),
            "Referer": self._page_url(page_url) or "",
            "Sec-Fetch-Site": self._sec_fetch_relation(page_url, url),
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty",
            **extra,
        }
        safari = self._safari_header_kind()
        if safari is not None:
            # WebKit's synchronous XMLHttpRequest, any session mode: no Fetch
            # Metadata even in a secure context, "Priority: u=5, i", and its
            # own order; over plain http gzip and deflate alone, Host first
            # and Connection last. Measured 2026-12-11 from WebKit 26.6.2 (the
            # engine Safari 26.6.2 runs on, in a WKWebView on macOS 26.6.2)
            # over HTTP/2, HTTP/1.1 with TLS, loopback and a LAN address;
            # iOS's was not measured. wafer sent the navigation's Priority
            # with Sec-Fetch-Dest/Site/Mode.
            headers = {
                k: v
                for k, v in self._client_headers.items()
                if not k.lower().startswith("sec-fetch-")
                and k.lower()
                not in (
                    "upgrade-insecure-requests", "cache-control",
                    "x-requested-with", "priority",
                )
            }
            headers.update(
                {
                    k: v
                    for k, v in fetch.items()
                    if not k.lower().startswith("sec-fetch-")
                }
            )
            headers["Priority"] = "u=5, i"
            keep = self._callers_names()
            try:
                http1 = urlsplit(url).scheme.lower() == "http"
            except ValueError:
                http1 = False
            if http1:
                self._replace_unless(headers, "Accept-Encoding", "gzip, deflate", keep)
                order = safari_http1_order(
                    safari, "sync-xhr", secure=is_potentially_trustworthy(url)
                )
            else:
                order = safari_sync_xhr_order()
            return self._whole_set(
                url, headers, safari, self._before_cookie(order, headers), keep,
                request_proxy,
            )
        if self._wafer_header_kind() == "firefox":
            # Firefox's XMLHttpRequest, any session mode: no Priority, TE over
            # HTTP/2, in its XHR order (the xhr-jquery shape less
            # X-Requested-With). Measured 2026-12-10 from Firefox 157 running
            # the interstitial's own synchronous call; wafer sent a navigation
            # (Upgrade-Insecure-Requests, Priority: u=0, i) with the Referer,
            # Origin and the body's headers after TE.
            headers = {
                k: v
                for k, v in self._client_headers.items()
                if k.lower()
                not in (
                    "upgrade-insecure-requests", "sec-fetch-user",
                    "cache-control", "x-requested-with", "priority",
                )
            }
            headers.update(fetch)
            self._fill_family_defaults(headers, "firefox", "xhr-jquery")
            return self._whole_set(
                url, headers, "firefox", embed_header_order("firefox", "xhr-jquery"),
                self._callers_names(), request_proxy,
            )
        # Any desktop Chrome/Edge session, embed modes included: an iframe
        # session's client headers are an iframe navigation's, and its order.
        if not self._is_chromium_navigation() and not (
            self._embed and self._embed_header_kind() == "chromium"
        ):
            return self._request_headers(url, fetch, request_proxy=request_proxy)
        headers = {
            k: v
            for k, v in self._client_headers.items()
            if k.lower()
            not in (
                "upgrade-insecure-requests", "sec-fetch-user", "cache-control",
                "x-requested-with",
            )
        }
        requested = self._accept_ch.get(self._hint_origin(url) or "")
        if requested:
            for name, value in self._fingerprint.sec_ch_ua_headers().items():
                if name in requested:
                    headers[name] = value
        headers.update(fetch)
        headers["Priority"] = "u=1, i"
        self._fill_family_defaults(headers, "chromium", "xhr")
        # Chrome's captured fetch()/XHR order (docs/ref-sec-fetch.md); the
        # script sets only Content-Type, as a fetch() with a JSON body does.
        return self._whole_set(
            url, headers, "chromium", embed_header_order("chromium", "xhr"),
            self._callers_names(), request_proxy,
        )

    def _whole_set(
        self,
        url: str,
        headers: dict[str, str],
        kind: str,
        order: list[str],
        keep: set[str],
        request_proxy=None,
    ) -> tuple[dict[str, str], dict]:
        """(headers, wreq options) for a request that sends *headers* as its
        whole set, wreq's own set off, in *order*.

        Outside a secure context (``is_potentially_trustworthy``) the headers
        a browser sends only inside one come off: Fetch Metadata and client
        hints, and Accept-Encoding offers gzip and deflate alone. An http://
        URL, loopback included, always goes over HTTP/1.1, which carries
        neither Firefox's TE nor Chrome's Priority (both browsers send them
        only over HTTP/2 and 3; Firefox's and Safari's Priority go either
        way) and does carry "Connection: keep-alive" (``_add_connection``,
        which *request_proxy* goes to; through an HTTP proxy Chrome's
        Proxy-Connection takes Connection's slot, and Safari's goes after
        Host with Connection kept). *kind*: "chromium", "firefox",
        "safari" or "ios_safari". Names in *keep* (lowercase, the caller's
        own) are sent as given. A "" value marks a suppressed header and is
        left off, but for Accept-Encoding, which keeps the profile's
        (``_profile_accept_encoding``).
        """
        self._add_connection(url, headers, kind, request_proxy)
        if any(k.lower() == "proxy-connection" for k in headers):
            if kind in ("safari", "ios_safari"):
                order = [n for n in order if n.lower() != "proxy-connection"]
                at = 1 if order and order[0].lower() == "host" else 0
                order = [*order[:at], "Proxy-Connection", *order[at:]]
            else:
                order = [
                    "Proxy-Connection" if name.lower() == "connection" else name
                    for name in order
                ]
        trustworthy = is_potentially_trustworthy(url)
        try:
            http1 = urlsplit(url).scheme.lower() == "http"
        except ValueError:
            http1 = False
        out = {}
        for name, value in headers.items():
            lower = name.lower()
            dropped = (
                not trustworthy and lower.startswith(("sec-fetch-", "sec-ch-ua"))
            ) or (
                http1
                and (lower == "te" or (lower == "priority" and kind == "chromium"))
            )
            if value != "" and (lower in keep or not dropped):
                out[name] = value
        if not trustworthy and "accept-encoding" not in keep:
            for name in [k for k in out if k.lower() == "accept-encoding"]:
                del out[name]
            out["Accept-Encoding"] = "gzip, deflate"
        if not any(k.lower() == "accept-encoding" for k in out):
            # A "" cannot leave it off: wreq writes its own
            # "zstd,gzip,deflate,br", which no browser sends, into a request
            # that has none (and decompresses by it), so the profile's goes.
            value = self._profile_accept_encoding(url, kind)
            if value:
                out["Accept-Encoding"] = value
        return out, {
            "default_headers": False,
            "orig_headers": self._with_unlisted(order, out),
        }

    def _profile_accept_encoding(self, url: str, kind: str | None) -> str | None:
        """The Accept-Encoding this session's profile sends to *url*: gzip
        and deflate alone outside a secure context (and from Safari to any
        http:// URL), else the identity's or the browser family's; Dart's
        everywhere. *kind*:
        the request's shape (``_whole_set``), None for a request on wreq's
        client-level set."""
        if self._dart_identity is not None:
            return self._dart_identity.client_headers().get("Accept-Encoding")
        try:
            http1 = urlsplit(url).scheme.lower() == "http"
        except ValueError:
            http1 = False
        safari = kind in ("safari", "ios_safari") or self._safari_header_kind()
        if not is_potentially_trustworthy(url) or (safari and http1):
            return "gzip, deflate"
        identity = self._safari_identity or self._ios_safari_identity
        if identity is not None:
            return identity.client_headers().get("Accept-Encoding")
        if self._fingerprint is None:
            return None
        envelope = family_headers(emulation_family(self._fingerprint.current))
        return (envelope or {}).get("Accept-Encoding")

    def _client_order(self) -> list[str] | None:
        """The header order wafer gives this session's wreq client, before
        the session's own headers (``_with_unlisted``), or None when it
        leaves the order to wreq's emulation."""
        kind = self._embed_header_kind()
        if kind is not None:
            return embed_header_order(kind, self._embed)
        if self._is_chromium_navigation():
            # Chrome's navigation order, which places requested high-entropy
            # hints inside the sec-ch-ua block.
            return chromium_navigation_order()
        if self._wafer_header_kind() == "firefox":
            # Firefox's: wreq's own order covers only its defaults and put
            # Referer, Cookie and a form's headers after TE.
            return firefox_navigation_order()
        if self._safari_header_kind() is not None:
            # Safari's own headers in their order, which is HTTP/2's; over
            # HTTP/1.1 (an https server that answers only that) WebKit sends
            # the same with Host first and its names as written, where wreq
            # alone put a lowercase host last (WebKit 26.6.2, 2026-12-11).
            # Host never reaches HTTP/2.
            return ["Host"]
        return None

    def _safari_tail(self, order: list[str]) -> list[str]:
        """For a Safari identity over https, *order* with the headers wreq
        adds itself (a body's Content-Type, Cookie, Content-Length) last, in
        the order wreq left them when wafer gave it none: an order that does
        not list them gets them shuffled by its swap-remove. Unchanged for
        any other session."""
        if self._safari_header_kind() is None:
            return order
        tail = ("Content-Type", "Cookie", "Content-Length")
        lowered = {name.lower() for name in tail}
        return [n for n in order if n.lower() not in lowered] + list(tail)

    @staticmethod
    def _with_unlisted(order: list[str], *header_sets) -> list[str]:
        """*order* with every name in *header_sets* that it lacks appended, in
        the order given and spelled as given.

        wreq sorts a request by its order with a swap-remove per listed name,
        then sends the unlisted rest in whatever order that left: a caller's
        X-Custom, X-Other, Authorization went out reversed, or scrambled
        (wreq 0.13, loopback and HTTP/2, 2026-12-10). Listed, they go in the
        caller's order after the browser's own headers, where a request with
        no order sent them.
        """
        listed = {name.lower() for name in order}
        out = list(order)
        for headers in header_sets:
            for name in headers:
                if name.lower() not in listed:
                    listed.add(name.lower())
                    out.append(name)
        return out

    def _script_navigation_headers(
        self, url: str, page_url: str, extra: dict[str, str] | None = None
    ) -> tuple[dict[str, str], dict]:
        """Build a JS-initiated document navigation without user activation."""
        # These describe the new navigation, not the caller's initial request.
        # In particular, a homepage form's explicit Referer must not replace
        # the challenge shell as the script handoff's Referer.
        navigation_headers = {
            "referer", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
            "sec-fetch-user",
        }
        extra = {
            key: value for key, value in (extra or {}).items()
            if key.lower() not in navigation_headers
        }
        page_url = self._page_url(page_url) or page_url
        if not self._is_chromium_navigation():
            return self._request_headers(
                url, {**extra, "Referer": page_url}, callers=True
            )
        headers, options = self._reddit_leg_headers(url, page_url)
        # default_headers=False also removes wreq's client headers. Merge the
        # normal request delta into the complete navigation set so per-request
        # overrides still apply to the SearchGuard handoff.
        for name, value in self._build_headers(url, extra).items():
            if name.lower() in navigation_headers:
                continue
            old = next((key for key in headers if key.lower() == name.lower()), None)
            if old is not None:
                del headers[old]
            headers[name] = value
        return headers, options

    def _align_sec_fetch_site(
        self,
        merged: dict[str, str],
        url: str,
        extra: dict[str, str] | None,
        chain_fetch_site: str | None = None,
    ) -> None:
        """Make a navigation's Sec-Fetch-Site agree with its Referer.

        A browser sends ``Sec-Fetch-Site: none`` only for a navigation no page
        started (typed URL, bookmark), and such a navigation has no Referer.
        One that carries a Referer came from that page, so the site relation
        follows it (a link click: ``same-origin`` for wafer's own referer
        chain). A Sec-Fetch-Site the caller set, per request or on the
        session, is left alone.
        """
        if extra and any(k.lower() == "sec-fetch-site" for k in extra):
            return
        if any(
            k.lower() == "sec-fetch-site" for k in self._callers_session_headers()
        ):
            return
        if chain_fetch_site is not None:
            # A redirect hop: the relation of the chain's initiator page to
            # every URL in the chain (Fetch), whatever Referer the hop carries
            # after trimming, which may be none.
            if self._navigation_sends_sec_fetch(merged):
                key = next((k for k in merged if k.lower() == "sec-fetch-site"), None)
                merged[key or "Sec-Fetch-Site"] = chain_fetch_site
            return
        referer = next(
            (v for k, v in merged.items() if k.lower() == "referer" and v), None
        )
        if referer is None or not self._navigation_sends_sec_fetch(merged):
            return
        key = next((k for k in merged if k.lower() == "sec-fetch-site"), None)
        merged[key or "Sec-Fetch-Site"] = self._sec_fetch_relation(referer, url)

    def _navigation_sends_sec_fetch(self, merged: dict[str, str]) -> bool:
        """Whether this session's navigations carry Sec-Fetch-* at all."""
        if any(k.lower() == "sec-fetch-site" for k in merged):
            return True  # set at client level (the Safari identities)
        if self._fingerprint is None:
            return False
        current = self._fingerprint.current
        family = emulation_family(current)
        if family in ("chrome", "edge", "opera", "firefox"):
            return True
        # Safari sends Fetch Metadata from 16.4.
        return family == "safari" and (
            (emulation_major_version(current) or 0) >= 17
            or repr(current).endswith("16_5")
        )

    @staticmethod
    def _shows_a_page(status: int, empty: bool = False) -> bool:
        """Whether a response with *status* leaves a page on screen: not a
        redirect (follow_redirects=False) or an empty 204/205. A 304 shows
        the cached page. An HTTP error (4xx/5xx) whose body is *empty* shows
        Chrome's own error page (chrome-error://chromewebdata/), which has
        no link to follow; a body of even one space is the site's page
        (loopback, Chrome 159, 2026-12-10)."""
        if status in (204, 205):
            return False
        if status >= 400 and empty:
            return False
        return status == 304 or not 300 <= status < 400

    def _record_page(
        self, url: str, status: int, content_type: str, *, empty: bool = False
    ) -> None:
        """Record *url* as the next Referer if its response shows a page
        (*empty*: its body has no bytes). A 304 carries no content type of
        its own, so it counts only when one says HTML: a revalidated API read
        is no page. Its host is a requested one either way."""
        self._record_requested_host(url)
        if not self._shows_a_page(status, empty):
            return
        if status == 304 and not _is_page_content_type(content_type or "x/none"):
            return
        self._record_url(url, content_type)

    def _record_response_url(self, url: str, response) -> None:
        """``_record_url`` for a response wafer returns (a browser's page, a
        native-TLS read), if it is a page: at the address a browser's page
        shows, which its script can have changed from the URL its bytes
        answered (``resp.url``), else at its final URL."""
        self._record_page(
            getattr(response, "_page_url", None)
            or getattr(response, "url", None)
            or url,
            response.status_code,
            (response.headers or {}).get("content-type", ""),
            empty=not response.content,
        )

    def _record_requested_host(self, url: str) -> str | None:
        """Note *url*'s host among those a request was answered from (host-only
        cookie attribution); return it, or None when it names none."""
        try:
            domain = urlsplit(url).hostname
        except ValueError:
            return None
        if domain:
            self._requested_hosts[domain] = None
        return domain

    def _record_url(self, url: str, content_type: str | None = None) -> None:
        """Record a page as the Referer of the session's next request to its host.

        Only a document a browser shows becomes a Referer: a navigation's is
        the page the user is on, and a fetch's is the page that issued it,
        never an earlier fetch. So a response that is not HTML (JSON, a
        GraphQL answer, a paged API read) is not recorded; before this, its
        URL, query string and any API key in it went out as the next page's
        Referer (fetchaller's live grocery logs, 2026-12-09). ``content_type``
        None means the caller knows the URL is a page (a rendered document, a
        homepage visited on purpose); an empty one is taken as a page too.
        """
        domain = self._record_requested_host(url)
        if not domain:
            return
        if content_type is not None and not _is_page_content_type(content_type):
            return
        # Keyed by the canonical host (_merged_headers looks it up the same
        # way): a page Chrome rendered reports an IDN in punycode, and a later
        # get() may name it in Unicode, or as Example.com. for example.com.
        # The value is the URL as a browser's Referer carries it: punycode,
        # lowercase, no credentials or fragment, the path and query
        # percent-encoded (wafer sent a Unicode host and path as raw UTF-8
        # bytes, and a space as one).
        page = self._page_url(url)
        if page is not None:
            self._last_url[_canonical_host(domain)] = page

    def _record_failure(self, domain: str) -> bool:
        """Record a 403/429 failure for a hostname.

        Returns True if the session should be retired (threshold hit).

        When a ``fingerprint_pool`` is in use the session is never retired.
        Rotation failures accrue per-identity backoff in
        ``_advance_rotation``; a full identity reset would defeat that model.
        """
        count = self._domain_failures.get(domain, 0) + 1
        self._domain_failures[domain] = count
        if (
            self.max_failures is not None
            and count >= self.max_failures
            and self._fingerprint_pool is None
        ):
            logger.warning(
                # Whether anything is retired depends on the rotation budget
                # left; _retire_session logs it when it happens.
                "Session health: %d consecutive failures for %s "
                "(threshold=%d)",
                count,
                domain,
                self.max_failures,
            )
            return True
        return False

    def _record_success(self, domain: str) -> None:
        """Record a successful response for a hostname, resetting failures."""
        if domain in self._domain_failures:
            del self._domain_failures[domain]

    def _switch_to_safari(self) -> None:
        """Switch from Chrome to Safari identity for rotation fallback.

        Safari supplies a different TLS/H2 fingerprint from Chromium-family
        profiles.
        Only called for default Chrome sessions (not Safari or Opera Mini).
        """
        self._safari_identity = SafariIdentity(locale=self._safari_locale)
        self._fingerprint = None
        self._tried_safari = True
        # Safari's envelope, with a caller's own headers= over it (their set
        # rides every rotated family; _callers_session_headers tells them
        # apart). No wreq set fills in under Safari, so theirs alone would
        # leave no User-Agent.
        self.headers = self._safari_identity.client_headers()
        for name, value in self._callers_session_headers().items():
            for key in [k for k in self.headers if k.lower() == name.lower()]:
                del self.headers[key]
            self.headers[name] = value
        logger.info("Rotation fallback: switched to Safari profile")

    def _switch_to_chrome(self) -> None:
        """Switch back from Safari to Chrome with a rotated version.

        Called during rotation escalation when Safari didn't help either.
        Restores Chrome TLS identity with a different version than default.
        """
        self._safari_identity = None
        self._fingerprint = FingerprintManager(
            DEFAULT_EMULATION, chromeos=_claims_chromeos(self._browser_solver)
        )
        self._fingerprint.rotate()
        self.headers = (
            dict(self._chrome_headers)
            if self._chrome_headers
            else dict(DEFAULT_HEADERS)
        )
        logger.info(
            "Rotation: switched to Chrome %s",
            self._fingerprint.current,
        )

    def _switch_to_emulation(self, emulation: Emulation) -> None:
        """Switch the session to a specific Emulation, swapping the header
        envelope to that browser family's.

        Coherence is the whole point of cross-family rotation: a Firefox TLS
        fingerprint with Chrome's Accept / sec-ch-ua is self-defeating, so the
        navigation header envelope (family_headers: Firefox's Accept and
        ``Accept-Language: ...;q=0.5``, no sec-ch-ua; Edge's Chromium Accept;
        etc.) is swapped to match the new family. The family-specific
        sec-ch-ua client hints follow automatically because
        ``_compute_client_headers`` calls ``FingerprintManager.sec_ch_ua_headers``
        on the now-current Emulation. Pins nothing and clears any Safari
        identity. The caller rebuilds the wreq client afterwards.

        When the user supplied explicit ``headers=`` we keep their full set
        (documented full-replace contract: ``_chrome_headers`` holds that set),
        so their headers ride every rotated family.
        """
        self._safari_identity = None
        self._fingerprint = FingerprintManager(
            emulation, chromeos=_claims_chromeos(self._browser_solver)
        )
        family = emulation_family(emulation)
        if self._chrome_headers is not None and self._user_headers:
            # User passed explicit headers= -- honor the full-replace contract.
            self.headers = dict(self._chrome_headers)
        else:
            env = family_headers(family)
            self.headers = env if env is not None else dict(DEFAULT_HEADERS)
        logger.info(
            "Rotation: switched to %s (family=%s)",
            emulation,
            family,
        )

    def _advance_rotation(
        self, rotation_index: int, *, turned_away: bool = False, let_in: bool = False
    ) -> None:
        """Advance the session's identity for rotation step ``rotation_index``.

        ``rotation_index`` is ``state.rotation_retries`` AFTER ``use_rotation()``
        (so the first rotation is 1). Mutates the session's identity in place;
        the caller rebuilds the wreq client. A no-op for a pinned fingerprint
        (the caller guards that) and for ``profile=`` identity sessions
        (Safari/iOS Safari/Dart/Opera Mini), which keep their coherent identity.

        Two modes:

        * **Pool mode** (``fingerprint_pool`` set): step to the next pool
          member, cycling. A failing identity rests while the others are
          tried; no Safari/family ladder, no retirement.
        * **Default cross-family ladder**: rotation 1 is a fresh TLS session on
          the *same* family (handled by the caller; this is a no-op here).
          Rotations 2+ walk ``ROTATION_LADDER`` -- Firefox, then Safari, then
          Edge -- each swapping the matching header envelope. A rung that is
          the session's CURRENT family (e.g. a Firefox-start session at the
          Firefox rung), or the Safari rung once Safari was already tried, is
          skipped to the NEXT rung so the cross-family order is preserved.
          Beyond the ladder it cycles versions within the current Emulation
          family.

        *turned_away*: Akamai refused the identity itself
        (``akamai_turned_away``), so the ladder goes to Safari at once. A fresh
        session of the identity just refused was refused again, as was Firefox:
        www.ebay.com turned away every browser that said Linux (1 of about 40
        requests got in, Chrome 155 to 159 and Firefox 152) and served Safari,
        which says macOS on any host, from the same machines in the same
        minutes, 6 of 6 (2026-12-12; after some 25 new visitors in an hour it
        refused Safari as well for a while). homedepot.com and Shoppers Drug
        Mart's API had refused Linux and served macOS the same way.

        *let_in*: the site had taken this visitor's answer before turning it
        away, so it is the visitor that was refused, not Safari, which is
        tried again as a new one (www.ebay.com near its threshold, the same
        day). A Safari refused outright leaves the rest of the ladder its turn.
        """
        if self._fingerprint_pool is not None:
            # The identity we're leaving just failed: charge it a strike so it
            # rests longer the next time the cycle reaches it (_rotation_delay
            # reads the incoming identity's strike count).
            if self._fingerprint is not None:
                cur_repr = repr(self._fingerprint.current)
                self._pool_strikes[cur_repr] = self._pool_strikes.get(cur_repr, 0) + 1
            self._pool_index += 1
            em = self._fingerprint_pool[self._pool_index % len(self._fingerprint_pool)]
            self._switch_to_emulation(em)
            return

        # The cross-family ladder (Firefox/Safari/Edge rungs + version cycling)
        # is for Emulation-based (Chrome-family-capable) sessions only. A
        # profile=Dart/Safari/iOS-Safari/Opera-Mini session carries its coherent
        # TLS+headers identity; swapping in a family envelope (or re-rolling
        # Safari's version) would produce an incoherent fingerprint (e.g. Dart
        # TLS + Safari headers). Key off self._profile, NOT _fingerprint: a
        # default (Chrome-start) session that the ladder has ALREADY rotated
        # onto Safari also has _fingerprint=None, but it must keep climbing the
        # ladder (Safari -> Edge -> Chrome cycling), so it must NOT be bounced
        # out here. For profile= sessions rotation only refreshes the TLS
        # session / cookies (the caller's _rebuild_client); identity stays put.
        if self._profile in _IDENTITY_PROFILES:
            return

        if turned_away and not self._tried_safari:
            self._switch_to_safari()
            return
        if turned_away and let_in and self._safari_identity is not None:
            return

        # Default cross-family ladder. rotation_index 1 == fresh-session retry
        # on the starting family (no identity change here).
        if rotation_index <= 1:
            return
        # The family this session is CURRENTLY serving with. When the ladder has
        # already put us on Safari, _fingerprint is None -- treat that as the
        # "safari" family so the same-family skip below is computed correctly.
        cur_family = (
            "safari"
            if self._safari_identity is not None
            else emulation_family(self._fingerprint.current)
            if self._fingerprint is not None
            else None
        )
        # Map rotation 2 -> ladder[0], rotation 3 -> ladder[1], etc. When a
        # rung would repeat this session's current family -- the "safari" rung after
        # Safari was already tried, or an Emulation rung that IS the session's
        # current family (e.g. a Firefox-START session reaching the Firefox
        # rung) -- advance to the NEXT ladder rung rather than dropping straight
        # into Chrome-version cycling. This keeps the cross-family order intact
        # for non-Chrome starts (Firefox-start: Safari -> Edge before cycling).
        # The common Chrome start is unaffected: rung 0 (Firefox) already
        # differs from "chrome", so the first rung is used with no scan.
        for rung in range(rotation_index - 2, len(ROTATION_LADDER)):
            target = ROTATION_LADDER[rung]
            if target == "safari":
                # Safari is a custom-TLS identity, not an Emulation. Restore
                # the OLD guard semantics: only swap to Safari from a session
                # that hasn't already tried it (profile= Safari/iOS
                # Safari/Dart sessions already returned above).
                if not self._tried_safari:
                    self._switch_to_safari()
                    return
                # Already tried Safari this session: skip to the next rung.
                continue
            if target is not None:
                # Skip a family rung that IS the session's current family
                # rather than repeating it; try the next rung.
                if emulation_family(target) != cur_family:
                    self._switch_to_emulation(target)
                    return
                continue
            # target is None: the trailing "cycle versions" sentinel -- stop
            # scanning and fall into version cycling below.
            break
        # Beyond the ladder (or a fully-skipped scan): fall back to
        # cycling Chrome versions (FingerprintManager.rotate only knows the
        # Chrome profile set). If still on Safari, restore Chrome first; if on
        # a non-Chrome Emulation (Firefox/Edge), rotate() lands on Chrome and
        # then cycles Chrome versions on later rotations.
        if self._safari_identity is not None:
            self._switch_to_chrome()
        elif self._fingerprint is not None:
            self._fingerprint.rotate()
            # rotate() may have crossed back into the Chrome family from a
            # Firefox/Edge rung; resync the header envelope to match.
            self._sync_headers_to_fingerprint()

    def _sync_headers_to_fingerprint(self) -> None:
        """Make the header envelope match the current fingerprint's family.

        Every move of the TLS identity to another family has to bring the
        family's navigation headers with it (see _switch_to_emulation): a
        retirement's reset, or a solve's pin, returning from the ladder's
        Firefox rung to Chrome used to keep Firefox's Accept and
        ``Accept-Language: ...;q=0.5`` under Chrome's TLS, UA and client
        hints. A caller's own ``headers=`` set stays (full-replace contract),
        and the profile identities (Safari, iOS Safari, Dart, Opera Mini) keep
        theirs.
        """
        if self._fingerprint is None or self._profile in _IDENTITY_PROFILES:
            return
        self.headers = (
            dict(self._chrome_headers)
            if self._user_headers and self._chrome_headers is not None
            else (
                family_headers(emulation_family(self._fingerprint.current))
                or dict(DEFAULT_HEADERS)
            )
        )

    def _rotation_delay(self) -> float:
        """Delay before a rotation retry: rate limiter interval + 1s.

        Ensures rotation retries never fire faster than the user's
        configured rate limit, with an extra 1s penalty on top.

        In ``fingerprint_pool`` mode the penalty grows with the INCOMING
        identity's strike count (per-identity backoff): a pool member that has
        failed before rests proportionally longer before it is retried, capped
        at +15s so a hot identity never starves the others.
        """
        base = self._rate_limiter.min_interval if self._rate_limiter else 0.0
        penalty = 1.0
        if self._fingerprint_pool is not None and self._fingerprint is not None:
            strikes = self._pool_strikes.get(repr(self._fingerprint.current), 0)
            if strikes:
                penalty = min(1.0 * (2**strikes), 15.0)
        return base + penalty

    @staticmethod
    def _enforce_final_cap(content: bytes, url: str, cap: int | None) -> None:
        """A Reddit gate is read past the caller's cap as challenge overhead;
        handed back to the caller, it must fit the cap like any response."""
        if cap is not None and len(content) > cap:
            from wafer._errors import ResponseTooLarge

            raise ResponseTooLarge(url, len(content), cap)

    @staticmethod
    def _clamp_delay(delay: float, deadline: float | None) -> float:
        """Clamp a retry/rotation sleep so it never overshoots the deadline.

        Every retry, rotation, backoff, and Retry-After sleep is routed
        through here so a single hostile response (e.g. ``429 Retry-After:
        3600``) or a slow rate-limit interval can never hold a caller past
        its total ``timeout=`` budget. Returns 0.0 once the deadline is
        reached, letting the loop-top deadline check raise ``WaferTimeout``.
        """
        if deadline is not None:
            delay = min(delay, max(0.0, deadline - time.monotonic()))
        return delay

    def _clear_cached_cookies(self, domain: str) -> None:
        """Clear cached cookies for an identity rotation.

        Most sites use one cache file per request host. Reddit is different:
        a JSON gate may originate on ``api``/``old`` while its verification
        cookies are earned on ``www`` and stored in the canonical
        ``reddit.com`` namespace. Clear every Reddit namespace together so a
        rebuilt client never rehydrates cookies earned by the old fingerprint.

        Not those of a visitor that a browser was let through as when this
        session is another one, or has left it (``_leave_akamai_visitor``):
        they are for the other sessions on ``cache_dir``.
        """
        if self._cookie_cache is None:
            return
        normalized = (domain or "").rstrip(".").lower()
        domains = {domain}
        if normalized == "reddit.com" or normalized.endswith(".reddit.com"):
            domains.add("reddit.com")
            try:
                for cached in self._cookie_cache.list_domains():
                    host = cached.rstrip(".").lower()
                    if host == "reddit.com" or host.endswith(".reddit.com"):
                        domains.add(cached)
            except Exception:
                logger.debug(
                    "Failed to enumerate Reddit cookie cache",
                    exc_info=True,
                )
        def of_another(saved: list[dict]) -> bool:
            return any(
                self._akamai_visitors.get(site, ("", 0.0))[0] != visitor
                for site, (visitor, _) in browser_visitors(saved).items()
            )

        for cached in domains:
            self._cookie_cache.clear(cached, keep=of_another)

    @staticmethod
    def _apply_params(url: str, params: dict[str, str] | None) -> str:
        """Append query parameters to a URL.

        wreq doesn't support a params= kwarg, so wafer handles it by
        building the query string into the URL before passing to wreq.
        """
        if not params:
            return url
        sep = "&" if "?" in url else "?"
        return url + sep + urlencode(params)

    @staticmethod
    def _url_with_query(url: str, query) -> str:
        """*url* with wreq's ``query=`` applied (it replaces the URL's own
        query), written as wreq writes it (``wafer._body``); an empty one
        leaves the URL's own, as wreq does."""
        if query is None:
            return url
        from wafer._body import encode_params

        text = encode_params(query)
        if not text:
            return url
        return urlsplit(url)._replace(query=text).geturl()

    @staticmethod
    def _is_cross_origin(old_url: str, new_url: str) -> bool:
        """True if redirect crosses origin (different host)."""
        old_host = urlparse(old_url).hostname or ""
        new_host = urlparse(new_url).hostname or ""
        return old_host != new_host

    def _wire_url(self, url: str) -> str:
        """The request URL as wreq reads it (see ``_whatwg_url``), its host
        without a trailing dot (``_without_trailing_dot``).

        On a resolve= session a URL whose host reads differently to Python's
        urlparse is refused: a caller's SSRF check that vetted the urlparse
        host would otherwise send the request somewhere else, past its pin.
        """
        wire = _whatwg_url(url)
        if not self._resolve:
            return _without_trailing_dot(wire)
        # A host IDNA 2003 and UTS 46 spell differently (faß is fass to the
        # first, xn--fa-hia to wreq and Chrome): a caller's SSRF check built
        # on the older codec pins one host while the request resolves the
        # other, past its pin. Refused here, like a URL two parsers read
        # differently below.
        try:
            raw_host = urlparse(url).hostname or ""
        except ValueError:
            raw_host = ""
        if _IDNA_DEVIATIONS.intersection(raw_host):
            raise ValueError(
                f"{_shown(url)} names a host IDNA 2003 and UTS 46 spell differently "
                "(it holds \u00df, \u03c2 or a joiner); refused on a resolve= "
                "session"
            )
        if wire != url:
            try:
                before, after = urlparse(url).hostname, urlparse(wire).hostname
            except ValueError:
                before, after = None, ""
            if before != after:
                raise ValueError(
                    f"{_shown(url)} names host {after!r} to an HTTP client but "
                    f"{before!r} to urllib.parse; refused on a resolve= session"
                )
        # Forms the two parsers also read differently: a missing or extra
        # slash after the scheme (http:host, http:///host) and a
        # percent-encoded host, which a browser decodes and urlparse does not.
        if not _PLAIN_AUTHORITY_RE.match(wire):
            raise ValueError(
                f"{_shown(url)} has no plain scheme://host form; refused on a "
                "resolve= session"
            )
        return _without_trailing_dot(wire)

    @staticmethod
    def _redirect_referer(original: str, new_url: str) -> str:
        """The Referer a request to *new_url* sends from the page *original*.

        A browser applies the default policy (strict-origin-when-cross-origin)
        to every request: the full URL to the same origin, the origin alone to
        another, nothing from https down to http. It keeps a request's
        referrer across its redirects and trims it again on each hop; wafer
        used to send the redirecting URL instead, which no browser does. The
        automatic Referer goes through it too. "" means none.
        """
        if not original:
            return ""
        ref, new = urlparse(original), urlparse(new_url)
        if ref.scheme.lower() not in ("http", "https") or not ref.hostname:
            # Not a URL a browser could have set (a caller's own string): it
            # goes as given, as on the first request.
            return original
        if ref.scheme.lower() == "https" and new.scheme.lower() == "http":
            return ""

        def origin(parts) -> tuple[str, str, int | None]:
            scheme = parts.scheme.lower()
            try:
                port = parts.port
            except ValueError:
                port = None
            default = 443 if scheme == "https" else 80 if scheme == "http" else None
            # An IDN in Unicode is the same origin as its punycode, and the
            # origin a browser sends names the punycode.
            return scheme, _browser_host(parts.hostname or ""), port or default

        if origin(ref) == origin(new):
            return original
        # The origin as a browser serializes it: lowercase, no userinfo, no
        # default port.
        scheme, host, port = origin(ref)
        default = 443 if scheme == "https" else 80 if scheme == "http" else None
        if ":" in host:
            host = f"[{host}]"
        return f"{scheme}://{host}/" if port in (None, default) else f"{scheme}://{host}:{port}/"

    def _embed_referer(self, url: str) -> str:
        """The Referer an embed-mode request to *url* sends: one of
        ``embed_referers`` at random, as the page's browser sends its URL
        under the default policy (``_redirect_referer``): in full to the
        page's own origin, the origin alone to another, none ("") from https
        to http. Chrome and Firefox trim it so; wafer sent the whole URL to
        every origin."""
        return self._redirect_referer(random.choice(self._embed_referers), url)

    @staticmethod
    def _sent_referer(request_headers: dict[str, str]) -> str:
        """The Referer a request went out with (always per request)."""
        for name, value in request_headers.items():
            if name.lower() == "referer":
                return value
        return ""

    def _chain_fetch_site(
        self, initiator: str, urls: tuple[str, ...], current: str | None
    ) -> str:
        """Sec-Fetch-Site for a redirect hop: the worst relation between the
        chain's initiator page and any URL the chain has visited, the first
        request's included. *urls*: the hop's (from, to) URLs.

        Chrome's rule, and WebKit 26.6.2's in a fresh view (WKWebView,
        2026-12-11): a page on A that navigates to B, which redirects back to
        A, sends ``cross-site`` there. A WebKit view that had earlier shown a
        page on B sent ``same-origin`` on that hop instead, on its existing
        connection to A (docs/ref-sec-fetch.md, "WebKit over https").
        """
        worst = current
        for url in urls:
            relation = self._sec_fetch_relation(initiator, url)
            rank = _FETCH_SITE_RANK.get(relation, 2)
            if worst is None or rank > _FETCH_SITE_RANK.get(worst, 2):
                worst = relation
        return worst or "cross-site"

    @staticmethod
    def _redirect_drops_credentials(old_url: str, new_url: str) -> bool:
        """True when credentials the caller gave must not follow a redirect.

        They stay with the origin they were given to: not another host, not
        another port (a different service on a shared host), not another
        scheme than http(s), and never from https to anything else, where they
        would cross the network in cleartext (``ws://`` on port 443 kept them).
        An http to https upgrade on the default ports keeps them, as requests
        does.
        """
        old, new = urlparse(old_url), urlparse(new_url)
        if (old.hostname or "") != (new.hostname or ""):
            return True
        old_scheme, new_scheme = old.scheme.lower(), new.scheme.lower()
        if new_scheme not in ("http", "https"):
            return True
        if old_scheme == "https" and new_scheme != "https":
            return True
        try:
            old_port, new_port = old.port, new.port
        except ValueError:
            return True
        defaults = {"http": 80, "https": 443}
        old_port = old_port or defaults.get(old_scheme)
        new_port = new_port or defaults.get(new_scheme)
        if old_port == new_port:
            return False
        # The one port change that stays: http upgraded to https on the
        # default ports, as requests allows.
        return not (
            old_scheme == "http"
            and new_scheme == "https"
            and old_port == 80
            and new_port == 443
        )

    @classmethod
    def _drop_redirect_credentials(cls, kwargs: dict) -> None:
        """Remove the per-request credential kwargs before a redirect hop.

        wreq applies ``auth=``, ``bearer_auth=``, ``basic_auth=`` and
        ``cookies=`` to every request they are passed to, and wafer follows
        redirects itself with the same kwargs, so without this they reached
        the redirect's target (2026-12-09, a local two-server test).
        """
        dropped = [name for name in _REDIRECT_CREDENTIAL_KWARGS if name in kwargs]
        for name in dropped:
            del kwargs[name]
        if dropped:
            logger.debug("Redirect: dropped %s", ", ".join(dropped))

    @staticmethod
    def _strip_sensitive_headers(
        extra_headers: dict[str, str] | None,
        drop_credentials: bool,
        method_changed: bool,
    ) -> dict[str, str] | None:
        """Strip headers that should not survive a redirect hop.

        Per the Fetch spec and consistent with requests/httpx/curl:
        - Authorization and a caller's own Cookie are stripped when the hop
          leaves the host or drops from https to http
          (see ``_redirect_drops_credentials``)
        - Content-Type is stripped when method changes (POST → GET)
        """
        if extra_headers is None:
            return None
        drop = set()
        if drop_credentials:
            drop.update(_CREDENTIAL_HEADERS)
        if method_changed:
            drop.update(("content-type", "content-length"))
        if not drop:
            return extra_headers
        filtered = {k: v for k, v in extra_headers.items() if k.lower() not in drop}
        if len(filtered) != len(extra_headers):
            logger.debug(
                "Redirect: stripped headers %s",
                drop & {k.lower() for k in extra_headers},
            )
        return filtered or None

    @staticmethod
    def _resolve_redirect_url(base_url: str, location: str) -> str:
        """Resolve a Location header value to an absolute URL.

        Handles:
        - Absolute URLs (https://...)
        - Protocol-relative URLs (//host/path)
        - Relative URLs (/path, path)

        Raises ValueError for a Location that is not a URL (an unclosed "["
        host, a port that is not a number or is out of range), which Fetch
        treats as a network error.
        """
        location = _whatwg_url(location.strip())
        if location.startswith("//"):
            # Protocol-relative: inherit scheme from base URL
            scheme = urlparse(base_url).scheme or "https"
            location = f"{scheme}:{location}"
        target = urlsplit(location)
        if target.scheme or target.netloc or target.path[:1] in ("", "/"):
            resolved = urljoin(base_url, location)
        else:
            # A path beside the base's, as a browser takes it: the base's own
            # dot segments go first ("next" on /a/b/.. is /a/next), and an
            # empty segment stays ("//a/b" gives "//a/next"), where urljoin
            # gets both wrong.
            base = urlsplit(base_url)
            beside = _without_dot_segments(base.path or "/").rpartition("/")[0]
            cut = re.search(r"[?#]|\Z", location).start()
            path = _without_dot_segments(f"{beside}/{location[:cut]}")
            resolved = f"{base.scheme}://{base.netloc}{path}{location[cut:]}"
        # Ensure path is not empty (some servers omit it)
        parsed = urlparse(resolved)
        parsed.port  # noqa: B018 - raises for a malformed port
        if not parsed.path:
            resolved = parsed._replace(path="/").geturl()
        # A host the request names without its trailing dot, as every other.
        return _without_trailing_dot(resolved)

    @classmethod
    def bulk(cls, **kwargs):
        """Constructor with defaults tuned for high-volume bulk scraping.

        Returns responses instead of raising on 429/challenge/empty when
        rotation/retry is opted out. Disables health retirement.
        """
        defaults = {
            "max_retries": 1,
            "max_rotations": 0,
            "max_failures": None,
        }
        defaults.update(kwargs)
        return cls(**defaults)

    def _expire_aia_anchors_if_due(self) -> bool:
        """Drop anchors past their notAfter, returning whether any went.

        Called before a request rather than only from a client rebuild. A
        session that never rotates builds its client once, and the verifier
        does not check a trust anchor's own validity, so without this an
        expired intermediate would stay effective for as long as the session
        lives. Costs one timestamp comparison when nothing has expired.
        """

        expires_at = self._aia_expires_at
        if expires_at is None or time.time() < expires_at:
            return False
        with self._aia_lock:
            before = len(self._aia_extra_pems)
        # _cert_store performs the prune and the invalidation under the lock.
        self._cert_store()
        with self._aia_lock:
            dropped = len(self._aia_extra_pems) != before
        if dropped:
            logger.debug("AIA anchors expired; rebuilding without them")
            # A trust-store change, not a new identity: keep the jar.
            self._rebuild_client(keep_cookies=True)
        return dropped

    def _publish_under_generation(self, build):
        """Build something from the trust store and publish it if still current.

        Returns the object to publish. Ordinary rebuilds -- rotation,
        retirement, the lazy native transport -- do not hold ``_aia_lock``, so
        a build that read the store before a chase installed a certificate
        would otherwise be assigned over the object that has it, and the
        request would fail on a chain wafer had already completed.

        Every consumer of the trust store must go through here. This existed
        as five near-identical copies, and the copy that was missed was the
        native-TLS transport -- which then carried exactly that bug.
        """

        for _ in range(_MAX_CLIENT_PUBLISH_ATTEMPTS - 1):
            with self._aia_lock:
                generation = self._aia_generation
            candidate = build()
            with self._aia_lock:
                if self._aia_generation == generation:
                    return candidate
        # Certificates kept landing mid-build. Build the last one holding the
        # lock so nothing can change underneath it: returning an unchecked
        # candidate here would publish trust state already known to be stale,
        # which is the whole failure this helper exists to prevent.
        with self._aia_lock:
            return build()

    def _cert_store(self):
        """Return the trust store this session's client should verify against.

        Normally the shared system store. A session that has completed a
        server's chain by AIA chasing gets its own store with the proven
        intermediates added -- built once and cached, since _build_client_kwargs
        runs on every fingerprint rotation.
        """

        if not self._aia_extra_pems:
            return _SYSTEM_CERT_STORE
        from wafer._aia import drop_expired_pems, merge_pem_stacks

        # Everything here runs under the lock. This method both reads and
        # *writes* the shared certificate list, and it is reached from
        # _build_client_kwargs on every rotation and retirement rebuild --
        # none of which hold the lock otherwise. Unlocked, a rebuild that
        # snapshotted the list before a chase installed a certificate would
        # write the snapshot back, erasing the certificate that chase had
        # just proven and overwriting its cache invalidation with a stale
        # store. The origin is already recorded as attempted, so the host
        # would stay unreachable for the rest of the session.
        with self._aia_lock:
            # A trust anchor's own validity period is not enforced by the
            # verifier, so an intermediate that expires mid-session would go
            # on being trusted after the PKI stopped vouching for it. Checked
            # on every call rather than only when the cache is cold: after
            # the first build the cache is only invalidated by a new chase,
            # so a cache-gated check would never fire for the long sessions
            # this is meant to protect.
            live = drop_expired_pems(self._aia_extra_pems)
            if len(live) != len(self._aia_extra_pems):
                logger.debug(
                    "Dropping %d expired AIA intermediate(s) from the store",
                    len(self._aia_extra_pems) - len(live),
                )
                self._aia_extra_pems[:] = live
                self._aia_cert_store = None
                # Bump the generation and drop the native transport as well.
                # Without this an already-built wreq client and an existing
                # Imperva transport both keep honouring the withdrawn anchor,
                # and nothing left would invalidate them.
                self._aia_generation += 1
                self._native_tls = None
                # Forget every settled verdict too. A succeeded origin whose
                # anchor was just withdrawn is back to failing, and leaving it
                # settled means the chase never runs again -- so the server
                # renewing its intermediate could never repair the session.
                self._aia_attempted = OrderedDict(
                    (key, chase)
                    for key, chase in self._aia_attempted.items()
                    if not chase.done.is_set()
                )
            from wafer._aia import earliest_expiry as _earliest

            self._aia_expires_at = _earliest(live) if live else None
            if not live:
                return _SYSTEM_CERT_STORE
            if self._aia_cert_store is None:
                self._aia_cert_store = _cert_store_from_pems(
                    merge_pem_stacks(_SYSTEM_CERT_PEMS or b"", live)
                )
            return self._aia_cert_store or _SYSTEM_CERT_STORE

    def _complete_chain_via_aia(
        self,
        url: str,
        timeout: float | None = None,
        request_proxy: "_RequestProxy | None" = None,
    ) -> bool:
        """Try once to complete a host's certificate chain, returning success.

        Every connection the chase makes leaves the way the request did
        (``_egress_for``: its own ``proxy=``, the session's, or the
        environment's). One whose route cannot be followed (a ``wreq.Proxy``,
        a socks or https proxy) skips the chase without claiming the origin,
        so a later request on a route it can follow still chases it.

        Returns True only when new, verified intermediates were added, which
        is the caller's signal to rebuild the client and retry. One attempt
        per host per session: a chain that could not be completed from
        trusted material will not complete on a second try either, and
        retrying would turn every genuinely bad certificate into repeated
        probe traffic against the host.

        Concurrent callers for the same host do not race and do not give up.
        The first claims the host and does the work; the rest wait for it and
        then answer from its result. Letting them return False immediately
        would fail requests that a chase already in flight was about to fix,
        which is precisely what a caller issuing parallel requests to one
        broken-chain host would hit.
        """

        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            return False
        # Keyed by host AND port: two services on one name can present
        # different chains, so a chase against :8443 must not suppress the
        # one :443 still needs.
        try:
            key = (_canonical_host(host), parsed.port or 443)
        except ValueError:
            return False
        # Imported before the claim: this is the first touch of wafer._aia and
        # so of cryptography, and a failure here after claiming would leave an
        # origin whose event is never set, making every later request to it
        # wait the full timeout and then fail.
        from wafer._aia import ChaseInconclusive, proxy_supports_chasing

        # Decided before the claim: skipping is no verdict on the chain.
        if not proxy_supports_chasing(self._egress_for(url, request_proxy)):
            logger.debug(
                "Skipping AIA chase for %s: cannot follow this request's "
                "proxy without leaking around it",
                host,
            )
            return False

        with self._aia_lock:
            state = self._aia_attempted.get(key)
            # Ownership is decided here, inside the lock, rather than from
            # thread identity: async runs these in a pool, so the same thread
            # can legitimately return for an origin it already finished.
            owner = state is None
            # Whether this origin's chase had already finished before this
            # caller arrived, as opposed to being in flight right now.
            settled = not owner and state.done.is_set()
            if owner:
                if len(self._aia_attempted) >= _AIA_MAX_TRACKED_HOSTS:
                    # A caller fetching attacker-chosen URLs would otherwise
                    # grow this map without bound. Evict the oldest *finished*
                    # entry: evicting one still in flight would hand its origin
                    # a second owner, which is the duplicate-probe race this
                    # table exists to prevent, and the first owner could then
                    # delete the second's verdict.
                    for victim, chase in self._aia_attempted.items():
                        if chase.done.is_set():
                            del self._aia_attempted[victim]
                            break
                    else:
                        logger.debug(
                            "AIA origin table full of in-flight chases; "
                            "not chasing %s",
                            host,
                        )
                        return False
                state = _AiaChase()
                self._aia_attempted[key] = state
            else:
                self._aia_attempted.move_to_end(key)
        if settled:
            # This origin was chased already and whatever it found is
            # installed. Reporting success again would tell the caller to
            # retry a request that just failed with the certificates already
            # in place -- and since nothing changes between those attempts,
            # it would retry without limit. Failing here instead lets the
            # request end with the certificate error that is actually true.
            return False
        if not owner:
            # Waiting on a chase in flight. Capped independently of the
            # request deadline: async runs this in a pool thread, so a long
            # wait parks a worker that every other to_thread call in the
            # process -- cookie-cache writes, native TLS, browser render --
            # then queues behind.
            wait_for = _AIA_WAIT_SECONDS
            if timeout is not None:
                wait_for = min(wait_for, timeout)
            state.done.wait(wait_for)
            # Read the winner's own verdict. Inferring it from the length of
            # the shared PEM list would be wrong twice over: the winner may
            # finish before this thread samples the length, and a chase for
            # an unrelated host adding a certificate would read as success.
            return state.succeeded
        # Every exit from here must release the waiters, or a concurrent
        # request for this host blocks for the full wait.
        try:
            state.succeeded = self._run_aia_chase(
                url, host, timeout, state, request_proxy
            )
            return state.succeeded
        except ChaseInconclusive as exc:
            # The chain was never examined, so there is no verdict to record.
            # Forget the origin: a chase starved of budget behind a slow
            # challenge, or one whose probe met a momentary DNS or CA hiccup,
            # would otherwise be remembered as "unfixable" and leave the host
            # unreachable for the life of the session.
            logger.debug("AIA chase for %s was inconclusive: %s", host, exc)
            with self._aia_lock:
                # Only if this caller still owns the entry: an eviction may
                # have replaced it with a different chase's state.
                if self._aia_attempted.get(key) is state:
                    del self._aia_attempted[key]
            return False
        finally:
            state.done.set()

    def _cert_failure_note(self, url: str) -> str | None:
        """Why this origin's certificate does not fit, if the chase found out.

        Only ever read after a certificate verification failure, to say more
        in the ``ConnectionFailed`` reason. ``None`` when no chase ran, it was
        inconclusive, or the certificate does cover the host.
        """

        parsed = urlparse(url)
        if not parsed.hostname:
            return None
        try:
            key = (_canonical_host(parsed.hostname), parsed.port or 443)
        except ValueError:
            return None
        with self._aia_lock:
            state = self._aia_attempted.get(key)
            return state.note if state is not None else None

    def _run_aia_chase(
        self,
        url: str,
        host: str,
        timeout: float | None,
        state: "_AiaChase | None" = None,
        request_proxy: "_RequestProxy | None" = None,
    ) -> bool:
        """Do the chase for a host this caller has claimed."""

        if not _SYSTEM_CERT_PEMS:
            # Without a known trust store there is nothing to verify a
            # fetched intermediate against, and unverified is not usable.
            return False
        from wafer._aia import ChaseInconclusive, resolve_missing_intermediates

        diagnosis: dict = {}
        try:
            pems = resolve_missing_intermediates(
                url,
                _SYSTEM_CERT_PEMS,
                timeout=timeout,
                diagnosis=diagnosis,
                # The probe, each issuer fetch and the confirmation leave the
                # way wreq would send a request to that URL.
                proxy_for=lambda target: self._egress_for(target, request_proxy),
                # The probe honors this session's DNS pin, so a pinned host is
                # reached at exactly the pre-validated address. The issuer
                # fetch goes to a host the pin never covered, and is guarded
                # instead by the same public-address rule the pin enforces
                # (see _is_fetchable_url) on the URL and on every redirect.
                resolve=self._resolve,
            )
        except ChaseInconclusive:
            raise
        except Exception:
            logger.debug("AIA chase raised for %s", host, exc_info=True)
            return False
        if state is not None and diagnosis.get("host_mismatch") is not None:
            state.note = _host_mismatch_note(host, diagnosis["host_mismatch"])
        if not pems:
            return False
        with self._aia_lock:
            known = set(self._aia_extra_pems)
            added = [pem for pem in pems if pem not in known]
            if not added:
                return False
            self._aia_extra_pems.extend(added)
            self._aia_cert_store = None
            self._aia_generation += 1
            from wafer._aia import earliest_expiry as _earliest

            self._aia_expires_at = _earliest(self._aia_extra_pems)
            # The native-TLS transport builds its SSL context once at
            # construction, so drop it and let it be rebuilt with the new
            # intermediates. Keeping the old one would leave the Imperva
            # fallback failing on a chain the wreq path can now complete.
            self._native_tls = None
        # Rebuilt outside the lock on purpose: building a client is not cheap,
        # and holding _aia_lock across it would stall every concurrent caller.
        # The store it reads is already current, so the worst case is a client
        # published a moment before another origin's certificate lands, which
        # the next rebuild picks up.
        # Only the trust store changed, so the jar is kept. A fresh one dropped
        # every in-memory cookie (add_cookie() pins, logins, app tokens) the
        # first time any host needed its chain completed, and only what
        # cache_dir held came back.
        self._rebuild_client(keep_cookies=True)
        return True

    def _wreq_proxy_kwargs(self) -> dict:
        """Where every wreq client of this session sends its requests, always
        stated outright: given neither ``proxies`` nor ``no_proxy``, wreq
        0.13.1+ reads the environment and then the OS proxy settings
        (macOS System Configuration, the Windows registry) for any scheme the
        environment leaves unset, which no other transport follows.

        The session's ``proxy=`` for everything; on a ``resolve=`` session
        nothing, since a proxy resolves the target itself and the pins would
        be bypassed (2026-12-09: a pinned session sent CONNECT for the pinned
        host to an HTTPS_PROXY); else the environment as ``_env_proxies``
        read it (``EnvProxies.wreq_proxy_kwargs``)."""
        if self._proxy is not None:
            return {"proxies": [self._proxy]}
        if self._resolve:
            return {"no_proxy": True}
        return self._env_proxies.wreq_proxy_kwargs()

    def _build_client_kwargs(self) -> dict:
        """Build kwargs for wreq Client construction.

        Not called for Opera Mini (which bypasses wreq entirely).
        Safari and iOS Safari use TlsOptions + Http2Options (no Emulation).
        Chrome uses Emulation (no TlsOptions).

        Also refreshes the cached _client_headers snapshot so that
        _build_headers picks up any fingerprint changes.
        """
        # Refresh cached client headers (fingerprint may have rotated)
        self._client_headers = self._compute_client_headers()

        if self._dart_identity is not None:
            # Dart: custom TLS, no Emulation. HTTP/1.1 is forced by
            # omitting ALPN in TlsOptions (not http1_only, which
            # injects an ALPN extension that breaks the fingerprint).
            kwargs = {
                "tls_options": self._dart_identity.tls_options(),
                "headers": self._wire_client_headers(),
                "connect_timeout": self.connect_timeout,
                "timeout": self.timeout,
                "cookie_store": True,
            }
        elif self._ios_safari_identity is not None:
            # iOS Safari: custom mobile TLS + H2, no Emulation.
            kwargs = {
                "tls_options": self._ios_safari_identity.tls_options(),
                "http2_options": self._ios_safari_identity.http2_options(),
                "headers": self._wire_client_headers(),
                "orig_headers": self._safari_tail(
                    self._with_unlisted(
                        self._client_order(), self._wire_client_headers()
                    )
                ),
                "connect_timeout": self.connect_timeout,
                "timeout": self.timeout,
                "cookie_store": True,
            }
        elif self._safari_identity is not None:
            # Safari: custom TLS + H2, no Emulation.
            # Use _client_headers (not self.headers) so embed mode
            # stripping of Sec-Fetch-* is reflected at client level,
            # matching what _build_headers uses for delta computation.
            kwargs = {
                "tls_options": self._safari_identity.tls_options(),
                "http2_options": self._safari_identity.http2_options(),
                "headers": self._wire_client_headers(),
                "orig_headers": self._safari_tail(
                    self._with_unlisted(
                        self._client_order(), self._wire_client_headers()
                    )
                ),
                "connect_timeout": self.connect_timeout,
                "timeout": self.timeout,
                "cookie_store": True,
            }
        else:
            # Chrome: Emulation + sec-ch-ua headers
            # (reuse cached _client_headers instead of regenerating)
            kind = self._embed_header_kind()
            kwargs = {
                # Built on the host platform; in embed mode without wreq's
                # navigation header set (see _compute_client_headers).
                "emulation": wreq_emulation(
                    self._fingerprint.current,
                    default_headers=kind is None,
                ),
                "headers": self._wire_client_headers(),
                "connect_timeout": self.connect_timeout,
                "timeout": self.timeout,
                "cookie_store": True,
            }
            order = self._client_order()
            if order is not None:
                kwargs["orig_headers"] = self._with_unlisted(
                    order, self._wire_client_headers()
                )
        store = self._cert_store()
        if store is not None:
            kwargs["tls_verify"] = store
        # The session's route, the environment as read at construction
        # (see __init__), never read again here.
        kwargs.update(self._wreq_proxy_kwargs())
        # SSRF DNS pinning, and the resolver of a local-DNS SOCKS route.
        # Applies to all three fingerprint branches (Dart / Safari / Chrome)
        # and, because this runs on every _rebuild_client(), survives
        # fingerprint rotation/retirement for free. dns_options is orthogonal
        # to emulation/TLS options, so the anti-detection fingerprint is
        # untouched.
        kwargs.update(self._wreq_dns_kwargs())
        return kwargs

    def _wreq_dns_kwargs(self) -> dict:
        """How every wreq client of this session resolves names: the OS
        resolver (wreq 0.13.1's default, passed explicitly so 0.13.0 does the
        same), with the ``resolve=`` pins.

        A client whose route is a SOCKS proxy that wreq resolves the target
        for (``socks4://``, ``socks5://``; ``socks4a://`` and ``socks5h://``
        send the name) instead gets wreq's own resolver, asking for IPv4
        first. wreq asks the proxy for the first address only, which the OS
        resolver can make IPv6 (``::1`` for localhost, AAAA first on a
        dual-stack host): SOCKS4 cannot carry it and failed before sending
        anything, and SOCKS5 was not retried on IPv4 when the proxy refused
        it (wreq 0.13.1 on loopback, 2026-12-11; 0.13.0 resolved with wreq's
        own resolver everywhere and asked for 127.0.0.1). Such a client
        resolves the hosts it connects to directly (NO_PROXY ones) with it
        too. Pinned sessions take no proxy, so the pins never meet it.
        """
        routes = (
            [self._proxy_url]
            if self._proxy_url
            else [] if self._resolve
            else [self._env_proxies.http, self._env_proxies.https]
        )
        socks_dns = any(wreq_resolves_for_proxy(route) for route in routes)
        from ipaddress import ip_address

        from wreq import DnsOptions, LookupIpStrategy

        # The OS resolver is named outright: it is 0.13.1's default, and
        # wreq 0.13.0 (still supported) used its own resolver for any client
        # given options, so without it the two versions resolved differently.
        opts = (
            DnsOptions(
                system_dns=False,
                lookup_ip_strategy=LookupIpStrategy.IPV4_THEN_IPV6,
            )
            if socks_dns
            else DnsOptions(system_dns=True)
        )
        for host, addrs in self._resolve.items():
            opts.add_resolve(host, [ip_address(a) for a in addrs])
        return {"dns_options": opts}

    @contextlib.contextmanager
    def _embed_suspended(self):
        """Temporarily turn off embed mode for the wrapped requests.

        ``mint_recaptcha_v3`` issues cross-origin requests to ``google.com``;
        those must NOT carry the session's embed-mode header transforms. In
        ``embed="xhr-jquery"`` the client-level ``X-Requested-With`` and the
        jQuery ``Accept`` would leak to Google, and ``embed="xhr"`` sets a
        client-level ``Accept: */*`` that the reload's per-request ``Accept``
        would duplicate on the HTTP/2 wire. Those headers live at the wreq
        *client* level (``_compute_client_headers``), so a per-request delta
        cannot remove them - the client must be rebuilt without embed.

        This saves the embed config, clears it, rebuilds the client on the
        same jar (fingerprint and cookies stay put), yields, then restores
        the embed config and rebuilds again. Not concurrency-safe within a
        single session - same as the rotation path, which also mutates the
        client - so don't share one session across threads mid-mint.
        """
        if not self._embed:
            # No embed mode: nothing to suspend, no client churn.
            yield
            return
        saved_embed = self._embed
        saved_origin = self._embed_origin
        saved_referers = self._embed_referers
        self._embed = None
        self._embed_origin = None
        self._embed_referers = []
        self._rebuild_client(keep_cookies=True)
        try:
            yield
        finally:
            self._embed = saved_embed
            self._embed_origin = saved_origin
            self._embed_referers = saved_referers
            self._rebuild_client(keep_cookies=True)

    # ------------------------------------------------------------------
    # Native-TLS fallback (urllib / system OpenSSL)
    # ------------------------------------------------------------------

    def _native_tls_usable(self, url: str) -> bool:
        """Whether the native-TLS path can carry a request to *url*.

        The iOS Safari profile is a fixed mobile transport identity. Falling
        back to system OpenSSL while retaining its iPhone UA would be
        incoherent, so that profile always stays on its captured TLS stack.

        http.client can only CONNECT-tunnel an ``http://`` proxy. When the
        request's route (``_egress_for``: the session's ``proxy=`` or the
        environment's, as wreq applies it to *url*) is a socks or https proxy,
        or one wafer cannot read, the native transport would have to either
        leak the real IP or fail every attempt, so we skip it entirely and
        let the (proxy-aware) wreq path handle the challenge instead.
        """
        from wafer._proxy import is_http_proxy

        if self._profile is Profile.IOS_SAFARI:
            return False
        egress = self._egress_for(url)
        return egress is None or is_http_proxy(egress)

    @staticmethod
    def _native_tls_takes(kwargs: dict) -> bool:
        """Whether the native-TLS transport can send a request with these
        options. urllib applies only ``_NATIVE_TLS_OPTIONS``: with a
        per-request ``proxy=`` or a source-address binding the request left
        from the default address, a ``multipart=`` upload (wreq's own
        object) went out empty, and ``version=``, ``redirect=``,
        ``emulation=`` and the rest were dropped. Nor a stream ``body=``,
        whose length it needs (the request failed and was retried until
        ConnectionFailed). wreq carries such a request instead."""
        return (
            not isinstance(kwargs.get("body"), (_StreamedBody, _AsyncStreamedBody))
            and _option_not_applied(kwargs, _NATIVE_TLS_OPTIONS) is None
        )

    def _imperva_embedder(self, challenge, url, extra_headers, kwargs, body=None):
        """Origin page to browser-solve an Imperva API-host challenge, or None.

        Imperva serves a top-level navigation to an API host its interactive
        "Error 15" block; the real flow loads the site's origin page (earning
        the registrable-domain reese84/incap cookies) and calls the API via
        same-site XHR. Returns that embedder origin for Imperva when a browser
        solver is present, else None - callers pass it unconditionally.

        ``body`` is the challenge response we received. When it is the reese
        sensor interstitial the target is navigable, so no embedder is derived
        and the browser solves on the challenged URL itself.
        """
        from wafer._challenge import ChallengeType

        if challenge != ChallengeType.IMPERVA or self._browser_solver is None:
            return None
        from wafer.browser._imperva import imperva_embedder

        merged: dict = {}
        if extra_headers:
            merged.update(extra_headers)
        hdrs = kwargs.get("headers")
        if hdrs:
            merged.update(hdrs)
        return imperva_embedder(url, merged, body)

    def _solve_embedder(
        self, challenge, url, extra_headers, kwargs, body=None,
        method="GET", content_type="", api_refusal=False,
    ):
        """Origin page a browser solve should navigate instead of *url*, or None.

        Imperva's API hosts (see ``_imperva_embedder``), Kasada's signed
        APIs (see ``_kasada_embedder``) and an API call Akamai's edge refused
        (*api_refusal*, see ``is_akamai_api_refusal``, or its "Access Denied"
        page in answer to an ``_is_api_call``) all have to be reached from a
        page on the site. Akamai's other pages run on *url*, whose document
        the solve can then return. A request Discourse's hosting refused for
        want of its clearance (*api_refusal*, see
        ``is_discourse_clearance_refusal``) is cleared on the caller's page
        when that page is on *url*'s origin; every other challenge is solved
        on *url* itself.
        """
        embedder = self._imperva_embedder(
            challenge, url, extra_headers, kwargs, body
        )
        # A signed Kasada call is the caller's request remade in the page, so
        # one whose body cannot be remade (see _browser_replay) is not made
        # there: the usual solve leaves the retry to wreq, which still has it.
        if embedder is None and kwargs.get("multipart") is None:
            embedder = self._kasada_embedder(
                challenge, url, extra_headers, method, content_type
            )
        # Akamai's refusal of an API call is cleared on the page the call
        # comes from, and the call itself is then retried over wreq with the
        # cookies the page earned; the API URL is not a page a browser can
        # load. Nothing is remade in the page, so any body qualifies.
        from wafer._challenge import ChallengeType, is_akamai_access_denied_page

        if (
            embedder is None
            and challenge == ChallengeType.AKAMAI
            and self._browser_solver is not None
        ):
            if api_refusal:
                embedder = self._caller_page(extra_headers)
            elif is_akamai_access_denied_page(body or "") and self._is_api_call(
                method, extra_headers, kwargs
            ):
                embedder = self._caller_page(extra_headers, on_site_of=url)
        # Discourse's clearance is a __Host- cookie, sent only to the host
        # that set it: a caller's page on another host would earn one the
        # resent request never carries, so such a page is passed over for the
        # next, and with none on *url*'s origin the browser loads *url*
        # itself, where the gate's interstitial earns it as well.
        if (
            embedder is None
            and api_refusal
            and challenge == ChallengeType.DISCOURSE
            and self._browser_solver is not None
        ):
            embedder = self._caller_page(extra_headers, on_origin_of=url)
        return embedder

    def _is_api_call(self, method, extra_headers, kwargs) -> bool:
        """Whether the caller asks for an API's answer, not a page: an XHR
        embed session, or a request no page navigation makes (its own
        non-navigation ``Sec-Fetch-Mode``, a JSON body, an ``Accept`` naming
        JSON and not HTML, ``X-Requested-With``, an ``Origin`` on a GET or
        HEAD, or a method other than those and POST)."""
        method = str(method).upper()
        if (
            self._embed in ("xhr", "xhr-jquery")
            or kwargs.get("json") is not None
            or method not in ("GET", "HEAD", "POST")
        ):
            return True
        headers = {
            str(k).lower(): str(v).lower()
            for k, v in self._caller_headers(extra_headers).items()
        }
        # "" suppresses a header, so it says nothing.
        if headers.get("sec-fetch-mode") not in (None, "", "navigate"):
            return True
        accept = headers.get("accept", "")
        if "json" in accept and "text/html" not in accept:
            return True
        if "json" in headers.get("content-type", "") or headers.get("x-requested-with"):
            return True
        return method != "POST" and bool(headers.get("origin"))

    def _caller_page(
        self,
        extra_headers,
        on_origin_of: str | None = None,
        on_site_of: str | None = None,
    ):
        """The page the caller says a request comes from, or None: its
        ``Referer``, else its ``Origin``, else the session's ``embed_origin``.
        With *on_origin_of*, only a page on that URL's origin counts: one on
        another is passed over for the next. With *on_site_of*, only one that
        passes ``_turnstile_page_target`` for that URL: on its site, where the
        cookies it earns reach the URL, with its scheme and port, and pinned
        when ``resolve=`` is set.
        """
        headers = {
            str(k).lower(): str(v)
            for k, v in self._caller_headers(extra_headers).items()
        }
        for candidate in (
            headers.get("referer"),
            headers.get("origin"),
            self._embed_origin,
        ):
            if not candidate:
                continue
            # A value that names no page the browser would load (it does not
            # parse, has no host, or carries whitespace, userinfo or port 0,
            # which the solver refuses before navigating) is passed over for
            # the next candidate.
            if not valid_browser_url(candidate):
                continue
            if on_site_of is not None:
                page = self._turnstile_page_target(candidate, on_site_of)
                if page is None:
                    continue
                return page
            if on_origin_of is not None and self._url_origin(
                candidate
            ) != self._url_origin(on_origin_of):
                continue
            parsed = urlsplit(candidate)
            # A bare origin gets the root path; its query, if any, stays the
            # query (appending "/" to the string would put it in the query).
            return urlunsplit(parsed._replace(path=parsed.path or "/"))
        return None

    def _turnstile_recovery_page(self, url, extra_headers):
        """The page a refusal of *url* may be cleared on, or None.

        A zone can refuse requests until they carry state the site's own pages
        establish: a Cloudflare zone whose own pages run Turnstile can refuse
        ``/api/*`` until the ``session`` cookie those pages get, by posting
        the widget's token to the site, exists (2026-11-24). The edge answers
        with its block page; with a clearance minted on another of the site's
        subdomains it lets the request through and the origin answers 403
        itself. A browser sent to the refused URL gets the refusal and nothing
        to solve, so the solve runs on the page the request comes from: the
        session's ``solve_origin``, else the caller's ``Referer``, ``Origin``
        or ``embed_origin`` (see ``_caller_page``). Only a page on the refused
        URL's site, scheme and port qualifies (and, with ``resolve=`` set,
        only a pinned host: see ``_turnstile_page_target``), as only that
        site's cookies reach the retry; never the refused URL itself; and not
        a page whose recovery came to nothing within
        ``_TURNSTILE_PAGE_RETRY_SECONDS``.
        """
        if self._browser_solver is None:
            return None
        # The raw candidates, in _caller_page's order, each validated as the
        # caller wrote it: parsing first would strip tabs and newlines (and
        # can raise) before the check could see them.
        if self._solve_origin:
            candidates = [self._solve_origin]
        else:
            headers = {
                str(k).lower(): v
                for k, v in self._caller_headers(extra_headers).items()
            }
            candidates = [
                headers.get("referer"),
                headers.get("origin"),
                self._embed_origin,
            ]
        # In _caller_page's order, but the first HTTP(S) candidate decides:
        # one that fails the checks is not passed over for the next, as the
        # page check is a request the caller did not make. (_caller_page
        # skips a candidate that names no usable page.)
        raw = next(
            (
                c
                for c in candidates
                if isinstance(c, str)
                and c.strip().lower().startswith(("http://", "https://"))
            ),
            None,
        )
        page = self._turnstile_page_target(raw, url) if raw else None
        if page is None:
            return None
        # Never the refused URL itself, however it is spelled.
        if page == (self._turnstile_page_target(url, url) or url.split("#", 1)[0]):
            return None
        now = time.monotonic()
        shared = self._turnstile_shared_misses or {}
        for missed in (self._turnstile_page_misses.get(page), shared.get(page)):
            if missed is not None and now - missed < _TURNSTILE_PAGE_RETRY_SECONDS:
                return None
        return page

    def _turnstile_page_target(self, target: str, url: str) -> str | None:
        """The URL wafer may send its own request to, for *target* (the
        recovery page, a redirect from it, or the page an Akamai denial is
        cleared on, see ``_caller_page``) on behalf of a request to *url*, or
        None.

        The page check and the browser solve are requests the caller did not
        make, to a host the caller's ``Referer``/``Origin`` named, so they stay
        inside the caller's own guards: the refused URL's site, scheme and
        port, and, with ``resolve=`` set, only a host it pins. An unpinned
        host would go to system DNS, which ``resolve=`` exists to keep wafer
        away from (a same-site name resolving to an internal address).

        What is checked is what is sent: the URL is rebuilt from the parts
        that passed, and anything a WHATWG parser (wreq's, Chrome's) could read
        differently from ``urlsplit`` is refused outright. A backslash is the
        sharp case: ``http://127.0.0.1:8080\\@www.example.org/`` is
        www.example.org to ``urlsplit`` and 127.0.0.1:8080 to a browser. So
        are userinfo, whitespace and control characters, non-ASCII, and a host
        outside ``[a-z0-9.-]`` (IPv6 literals included).
        """
        if (
            not isinstance(target, str)
            or not target
            or not target.isascii()
            or "\\" in target
            or any(ch <= " " or ch == "\x7f" for ch in target)
        ):
            return None
        try:
            parts, url_parts = urlsplit(target), urlsplit(url)
            port, url_port = parts.port, url_parts.port
            _ = parts.hostname, url_parts.hostname
        except (TypeError, ValueError):
            return None
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https") or "@" in parts.netloc:
            return None
        host = (parts.hostname or "").lower().rstrip(".")
        if not host or _TURNSTILE_PAGE_HOST_RE.fullmatch(host) is None:
            return None
        if scheme != (url_parts.scheme or "").lower():
            return None
        default = 443 if scheme == "https" else 80
        effective = default if port is None else port
        url_effective = default if url_port is None else url_port
        if effective != url_effective:
            return None
        url_host = (url_parts.hostname or "").lower().rstrip(".")
        if registrable_domain(host) != registrable_domain(url_host):
            return None
        if self._resolve and _canonical_host(host) not in self._resolve:
            return None
        netloc = host if effective == default else f"{host}:{effective}"
        return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))

    def _turnstile_page_redirects(self) -> int:
        """How many redirects the page check follows: none when the session
        follows none (the caller checks every hop itself), else up to three
        within ``max_redirects``.
        """
        if not self.follow_redirects:
            return 0
        return max(0, min(3, self.max_redirects))

    @property
    def _turnstile_shared_misses(self) -> dict[str, float] | None:
        """Pages where a Turnstile recovery's solve passed and the request was
        still refused, kept on the browser solver: every session sharing the
        solver skips them, so a caller that builds a session per fetch around
        one solver (fetchaller) pays once per window too. Sessions that share
        a solver share its proxy (``_align_browser_proxy``), so the miss means
        the same for each. None without a solver, or for one that cannot be
        weakly referenced.

        Only that kind is shared. A page that showed no Turnstile, or a solve
        that failed or timed out, stays with the session: in fetchaller's
        Linux image a solve can time out under host CPU load, and a shared
        timeout would have every fetch skip the right page for the rest of
        the window after the load dropped (Avery, 2026-11-25).
        """
        solver = self._browser_solver
        if solver is None:
            return None
        return _turnstile_misses_for(solver)

    @staticmethod
    def _new_browser_attempt(log: list) -> dict:
        """A record for one browser attempt of a request, kept in its *log*
        (see ``_browser_outcome``); ``_try_browser_solve`` fills it in."""
        attempt: dict = {}
        log.append(attempt)
        return attempt

    @staticmethod
    def _browser_outcome(log: list, url: str) -> str | None:
        """How the request's latest browser attempt for *url* ended, as
        ``ChallengeDetected.browser_outcome`` reports it. An attempt that ran
        on another page (``solve_origin``, an embedder, the caller's page) and
        was not answered at *url* as well (``at_url``) is ``"other_page"``
        unless it reached no verdict at all (``"failed"``).
        """
        attempt = BaseSession._latest_browser_attempt(log, url)
        result = attempt.get("result")
        if result == "failed":
            return "failed"
        if not (attempt.get("on_url", True) or attempt.get("at_url")):
            return "other_page"
        return result if result in _BROWSER_OUTCOMES else None

    @staticmethod
    def _latest_browser_attempt(log: list, url: str) -> dict:
        """The request's latest browser attempt for *url*, {} with none."""
        key = _attempt_url_key(url)
        return next((a for a in reversed(log) if a.get("url") == key), {})

    def _challenge_outcome(
        self, response, url: str, log: list, *, blocked: bool = False
    ):
        """The end of a request that could not get past the challenge in
        *response*: returned under ``max_rotations=0``, else raised as
        ``ChallengeDetected`` (``RequestBlocked`` when *blocked*). Either way
        the response carries how the request's browser attempt at *url*
        ended (``_browser_outcome``), the same value the error has.

        Call it after ``_render_after_cleared``, so a render's verdict counts.
        """
        from wafer._errors import ChallengeDetected, RequestBlocked

        response.browser_outcome = self._browser_outcome(log, url)
        self._warn_of_a_refused_solve(response, url, log)
        if self.max_rotations == 0:
            return response
        raise (RequestBlocked if blocked else ChallengeDetected)(
            response.challenge_type,
            url,
            response.status_code,
            response=response,
            browser_outcome=response.browser_outcome,
        )

    def _note_browser_solve(
        self, url: str, attempt: dict | None, report: dict, cookies: list
    ) -> None:
        """Record in *attempt* when a browser solve of *url* worked, how old
        the browser cookies its *cookies* replace in the jar are, and what the
        solver's *report* says of the challenge."""
        site = registrable_domain(extract_domain(url) or "")
        now = time.monotonic()
        earlier = self._browser_cookies_at.get(site)
        if cookies:
            self._browser_cookies_at[site] = now
        if attempt is not None:
            attempt["solved_at"] = now
            attempt["unchallenged"] = report.get("unchallenged") is True
            if cookies and earlier is not None:
                attempt["replaced_age"] = now - earlier

    @staticmethod
    def _warn_of_a_refused_solve(response, url: str, log: list) -> None:
        """Say that a browser solve worked and the site challenged the retry
        all the same. A solve that failed has logged its own warning; this one
        left nothing above INFO, and under ``max_rotations=0`` no error
        either (www.digikey.com, 2026-12-24). A browser that met no challenge
        passed none: the site then challenges this client and not Chrome. A
        solve for the site a redirect came from says nothing of this one."""

        def site(address: str) -> str:
            return registrable_domain(extract_domain(address) or "")

        solves = [
            a
            for a in log
            if not a.get("render_fallback") and site(a.get("url", "")) == site(url)
        ]
        if not solves or "solved_at" not in solves[-1]:
            return
        solve = solves[-1]
        replaced = solve.get("replaced_age")
        logger.warning(
            "Challenged again at %s %.1fs after a browser solve%s%s "
            "(challenge_type=%s status=%s browser_outcome=%s)",
            url_for_log(url),
            time.monotonic() - solve["solved_at"],
            " that met no challenge" if solve.get("unchallenged") else "",
            ""
            if replaced is None
            else f", which replaced browser cookies {replaced:.0f}s old",
            response.challenge_type,
            response.status_code,
            response.browser_outcome,
        )

    def _render_after_cleared_allowed(
        self, log: list, challenge, url: str, method, kwargs: dict
    ) -> bool:
        """Whether a challenge that survived its browser solve may be read by
        loading *url* in the browser instead (``_render_after_cleared``).

        Only when the browser got past the challenge at this very URL
        (``"cleared"``) and the HTTP retry with what it earned was refused: a
        solve can hand back only cookies (the page under 1 KB, a redirect to
        another site or one the request would not follow, a slow load), and
        a render reads the page a browser shows there. Only for a plain GET,
        which a navigation reproduces (``_page_load_sends``), once per
        request, and not for Reddit or Brave, whose browser paths are their
        own, nor for a request solved on another page (``solve_origin``: an
        API's, which a page load rarely asks for). Nor in a request that
        has had a browser attempt at eBay's captcha, whichever challenge is
        at hand now: render() solves whatever challenge its page lands on,
        so a browser sent back to the captcha would solve it a second time,
        in a request that makes one solve of it.
        """
        from wafer._challenge import ChallengeType

        if self._browser_solver is None or any(
            a.get("render_fallback")
            or a.get("challenge") is ChallengeType.EBAY_CAPTCHA
            for a in log
        ):
            return False
        if challenge in (ChallengeType.REDDIT, ChallengeType.BRAVE):
            return False
        if str(method).upper() != "GET" or kwargs.get("multipart") is not None:
            return False
        body, _ = self._extract_native_body(kwargs)
        if body:
            return False
        attempt = self._latest_browser_attempt(log, url)
        return (
            attempt.get("result") == "cleared"
            and attempt.get("on_url", True)
            and attempt.get("page_load", True)
        )

    def _render_landing_allowed(
        self,
        url: str,
        landed: str | None,
        hops: int = 0,
        followed: int = 0,
        another_page: bool | None = None,
    ) -> bool:
        """Whether ``_render_after_cleared`` may return the page the browser
        ended on, *landed*, for a request to *url* that has followed
        *followed* redirects: one on the same origin (scheme, host, effective
        port), as a solve's own passthrough is. The browser's own *hops* (the
        server redirects it followed) count as the request's: under
        ``follow_redirects=False`` only *url* itself reached without one, and
        never more than ``max_redirects`` in all. A page's script can put
        *url* back in its address after a redirect (www.bjs.com's
        ``?recToken=``, 2026-12-10), so the address alone does not show it.
        Never a page the render marked *another_page*, not the request's
        answer by the solve's own rules (``BrowserSolver``'s
        ``_render_redirects``): one the browser went to by itself at another
        path, one a challenge's own redirect led to, or no document. A
        render that marks nothing (None, a custom solver's) is judged by the
        rules above alone.
        Both URLs are compared as Chrome writes them (``_chrome_url``):
        *landed* is Chrome's, and the caller's ``/crème/``, ``HTTP://``,
        ``:80`` or Unicode host named the very page Chrome reports in its own
        form.
        """
        if not landed or another_page:
            return False
        if hops and (
            not self.follow_redirects or followed + hops > self.max_redirects
        ):
            return False
        wanted, shown = _chrome_url(url), _chrome_url(landed)
        if wanted is None or shown is None:
            return False
        if not self.follow_redirects:
            return shown == wanted
        a, b = urlsplit(wanted), urlsplit(shown)
        return (a.scheme, a.netloc) == (b.scheme, b.netloc)

    def _note_turnstile_miss(self, page: str, *, solved: bool = False) -> None:
        """Record that a Turnstile recovery on *page* did not clear the
        refusal. *solved*: its solve passed and the retry was still refused,
        the one kind shared on the solver (``_turnstile_shared_misses``).
        Entries past the window are dropped here, as a solver's memory can
        outlive many sessions.
        """
        now = time.monotonic()
        stores = [self._turnstile_page_misses]
        shared = self._turnstile_shared_misses if solved else None
        if shared is not None:
            stores.append(shared)
        with _TURNSTILE_MISSES_LOCK:
            for misses in stores:
                for stale in [
                    p for p, at in misses.items()
                    if now - at >= _TURNSTILE_PAGE_RETRY_SECONDS
                ]:
                    misses.pop(stale, None)
                misses[page] = now

    def _kasada_embedder(self, challenge, url, extra_headers, method, content_type):
        """The page a Kasada-signed API call is made from, or None.

        A Kasada API answers an unsigned call with a bare 403/429 (not the
        HTML interstitial a page navigation gets), and only the site's own
        SDK can sign the retry, from a page on the site. That page is the one
        the caller says the call comes from: its ``Referer``, else its
        ``Origin``, else the session's ``embed_origin``. A navigation (a GET
        answered with HTML) keeps the usual solve on *url*.
        """
        from wafer._challenge import ChallengeType

        if challenge != ChallengeType.KASADA or self._browser_solver is None:
            return None
        html = (content_type or "").lower().split(";")[0].strip() in (
            "", "text/html", "application/xhtml+xml",
        )
        if str(method).upper() == "GET" and html:
            return None
        return self._caller_page(extra_headers)

    def _brave_browser_replay(self, replay: dict | None) -> dict:
        """Private browser exchange context: per-session state and pacing."""
        from wafer._brave import BRAVE_COOKIES, BRAVE_ORIGIN

        cookies = []
        for name in BRAVE_COOKIES:
            value = self.get_cookie(name, BRAVE_ORIGIN + "/search")
            if value is not None:
                cookies.append({
                    "name": name, "value": value, "url": BRAVE_ORIGIN,
                    "secure": True, "sameSite": "Strict",
                })
        return {
            **(replay or {}),
            "_brave": {
                "state": self._brave_state,
                "limiter": self._rate_limiter,
                "cookies": cookies,
            },
        }

    def _caller_headers(
        self, extra_headers=None, drop_credentials: bool = False
    ) -> dict[str, str]:
        """The headers the caller set for a request: its session ``headers=``
        (when it passed any) under its per-request ones, matched by name
        without regard to case. wafer's own defaults are not included, nor
        the session's credentials once a redirect has left their host."""
        merged: dict[str, tuple[str, str]] = {}
        for name, value in self._callers_session_headers().items():
            if drop_credentials and str(name).lower() in _CREDENTIAL_HEADERS:
                continue
            merged[str(name).lower()] = (str(name), str(value))
        for name, value in (extra_headers or {}).items():
            merged[str(name).lower()] = (str(name), str(value))
        return dict(merged.values())

    @staticmethod
    def _page_load_sends(headers: dict[str, str]) -> bool:
        """Whether a request with the caller's *headers* asks for what a
        browser that opens its URL does. The page the browser gets is no
        answer to one with an API key or a login: that API's 401, or the page
        of a visitor who is not logged in."""
        return all(
            not value
            or name.lower() in _PAGE_LOAD_HEADERS
            or name.lower().startswith("sec-")
            for name, value in headers.items()
        )

    def _browser_replay(
        self,
        method,
        kwargs,
        headers=None,
        redirects_followed: int = 0,
        drop_credentials: bool = False,
    ) -> dict:
        """Replay descriptor (method/body/content-type) for an in-page XHR.

        Lets an embedder solve re-issue the *original* request - GET or POST
        with its form/json/body - as a fetch from the origin page, so the
        caller gets the real response directly. ``headers`` are the caller's
        per-request headers, sent with its session ``headers=`` (see
        ``_caller_headers``) and the ``Authorization`` of its ``auth=``,
        ``bearer_auth=`` or ``basic_auth=``: a Kasada API reads its parameters
        from them (costco.com's ``client_id``, ``locale``), so its signed
        replay sends them; the Imperva replay does not. ``body_b64`` is the
        exact body bytes, which the signed replay sends; ``body`` is its text
        for the Imperva replay.

        ``body_unavailable`` marks a request whose body cannot be remade: a
        ``multipart=`` body is wreq's own object, which cannot be read back,
        so an in-page replay would send the request without its upload and
        could hand back the API's answer to an empty one; a stream ``body=``
        (an iterator) was used up sending it. ``redirects_left`` is what the
        request may still follow after *redirects_followed*. ``page_load``
        says a browser opening the URL makes the same request
        (``_page_load_sends``), which a GET with a body is not either.
        """
        import base64

        body, content_type = self._extract_native_body(kwargs)
        callers = self._caller_headers(
            {**_credential_kwarg_headers(kwargs), **(headers or {})},
            drop_credentials,
        )
        with_body = bool(body) or kwargs.get("multipart") is not None
        streamed = body is not None and not isinstance(body, bytes)
        if streamed:
            body = None
        return {
            "method": (method if isinstance(method, str) else "GET").upper(),
            "body": body.decode("utf-8", errors="replace") if body else None,
            "body_b64": base64.b64encode(body).decode("ascii") if body else None,
            "content_type": content_type,
            "body_unavailable": kwargs.get("multipart") is not None or streamed,
            "headers": callers,
            "page_load": self._page_load_sends(callers)
            and not (with_body and str(method).upper() == "GET"),
            "follow_redirects": bool(self.follow_redirects),
            "max_redirects": self.max_redirects,
            "redirects_left": max(0, self.max_redirects - redirects_followed),
        }

    def _native_transport(self):
        """Lazily create the per-session native-TLS transport.

        Published under the same generation check the wreq client uses. This
        transport builds its SSL context once from a snapshot of the fetched
        intermediates, so a build that started before a chase installed one
        would otherwise assign itself over that chase's invalidation and go
        on missing the certificate, with nothing left to invalidate it again.
        """

        if self._native_tls is not None:
            return self._native_tls
        from wafer._native_tls import NativeTLSTransport

        self._native_tls = self._publish_under_generation(
            lambda: NativeTLSTransport(
                follow_redirects=self.follow_redirects,
                # Each hop leaves the way wreq would send it, environment
                # proxies and NO_PROXY included.
                proxy_for=self._egress_for,
                max_redirects=self.max_redirects,
                resolve=self._resolve,
                extra_ca_pems=list(self._aia_extra_pems),
            )
        )
        return self._native_tls

    def _native_user_agent(self, extra_headers: dict[str, str] | None) -> str:
        """Pick a User-Agent for the native path.

        Prefer a caller-supplied UA, then the session identity's UA
        (Safari/iOS Safari/Dart set one in self.headers), then the UA of the
        browser the session presents (desktop Chrome, Edge or Firefox: the one
        its cookies were earned under), then a host Chrome UA. An Edge or
        Firefox session used to send a Chrome UA here. A mobile profile gets
        its family's desktop UA and wreq's Safari and Opera profiles a Chrome
        UA: ``emulation_user_agent`` does not build theirs.
        """
        if extra_headers:
            for k, v in extra_headers.items():
                if k.lower() == "user-agent" and v:
                    return v
        for k, v in self.headers.items():
            if k.lower() == "user-agent" and v:
                return v
        from wafer._fingerprint import _CHROME_BUILDS_DEFAULT_MAJOR, host_user_agent

        if self._fingerprint is not None and self._fingerprint.ua_override:
            return self._fingerprint.ua_override
        if self._fingerprint is not None:
            presented = emulation_user_agent(self._fingerprint.current)
            if presented:
                return presented
        major = (
            presented_chrome_version(DEFAULT_EMULATION)
            or _CHROME_BUILDS_DEFAULT_MAJOR
        )
        return host_user_agent(major)

    def _wreq_written_authorization(
        self, url: str, hop_headers, kwargs: dict, drop_credentials: bool
    ) -> str | None:
        """The Authorization wreq writes itself on this hop, from a credential
        option or the URL's userinfo (``_one_wreq_authorization`` picks
        which), or None when the request's or the session's header goes, or
        none. wreq wrote such a one as ``authorization`` on HTTP/1.1 and past
        the order wafer gave it (after Connection for Safari and iOS Safari),
        where a header of the request's own goes as ``Authorization`` in the
        profile's slot (wreq 0.13.0 and 0.13.1, loopback, 2026-12-11)."""
        if any(k.lower() == "authorization" for k in hop_headers or ()):
            return None
        value = _credential_kwarg_headers(kwargs).get("Authorization")
        if value is not None:
            return value
        if any(
            k.lower() == "authorization"
            for k in self._session_per_request_headers(drop_credentials)
        ):
            return None
        return split_userinfo(url)[1]

    def _native_caller_cookie(
        self, extra_headers, kwargs: dict, drop_credentials: bool
    ) -> str:
        """The caller's cookies, which the native path sends instead of the
        jar's, as wreq does: the request's ``Cookie`` header, else the
        session's (a request's "" keeps it off and leaves the jar's), and
        ``cookies=`` after either. Until 2026-12-11 this path dropped the
        request's header and sent the rest after the jar's cookies, where
        wreq sends no jar cookie beside any of them (0.13.0 and 0.13.1,
        loopback)."""
        own = [v for k, v in (extra_headers or {}).items() if k.lower() == "cookie"]
        session = own[-1] if own else None
        if not own:
            session = next(
                (
                    v
                    for k, v in self._session_per_request_headers(
                        drop_credentials
                    ).items()
                    if k.lower() == "cookie"
                ),
                None,
            )
        return "; ".join(
            c for c in (session, _credential_kwarg_headers(kwargs).get("Cookie")) if c
        )

    def _native_prepare(
        self,
        extra_headers: dict[str, str] | None,
        kwargs: dict,
        drop_credentials: bool = False,
    ) -> tuple[dict[str, str], bytes | None]:
        """Build the sanitized header set and request body for the native path.

        Strips browser-fingerprint headers (Sec-Fetch-*, Sec-Ch-Ua) so the
        request reads as a generic OpenSSL client, and mirrors wreq's
        ``form=``/``json=``/``body=`` kwargs into a raw body + Content-Type.
        """
        from wafer._native_tls import sanitize_headers

        # Minimal "API client" shape: UA + Accept, plus whatever the caller
        # passed (Origin/Referer). sanitize_headers then drops anything
        # browser-typical (Sec-Fetch-*, Accept-Language/Encoding) that would
        # make Imperva challenge an OpenSSL client under rate pressure.
        headers = {
            "User-Agent": self._native_user_agent(extra_headers),
            "Accept": "*/*",
        }
        if any(k.lower() == "user-agent" and v == "" for k, v in self.headers.items()):
            # The session's "" keeps this path's own off too, as on wreq's.
            headers["User-Agent"] = ""
        credentials = {
            "Authorization": v
            for k, v in self._session_per_request_headers(drop_credentials).items()
            if k.lower() == "authorization"
        }
        credentials.update(_credential_kwarg_headers(kwargs))
        if "Authorization" in credentials:
            headers["Authorization"] = credentials["Authorization"]
        # A "" stays as a marker: it keeps this path's own value and a URL's
        # credentials out, and the transport never writes it (_send).
        headers = sanitize_headers(_headers_over(headers, extra_headers))

        body, content_type = self._extract_native_body(kwargs)
        if content_type:
            # A "" Content-Type leaves the body's own, as wreq writes it.
            headers = {
                k: v
                for k, v in headers.items()
                if not (k.lower() == "content-type" and v == "")
            }
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = content_type
        return headers, body

    @staticmethod
    def _extract_native_body(kwargs: dict) -> tuple[object, str | None]:
        """The body and Content-Type wreq sends for a request's form=, json=
        and body=, byte for byte (``wafer._body``; a stream body= as given):
        the native transport and a browser replay send this where wreq sent
        the request itself."""
        from wafer._body import request_body

        return request_body(kwargs)

    def _native_make_response(
        self,
        status: int,
        headers: dict[str, str],
        body_bytes: bytes,
        final_url: str,
        start_time: float,
        state=None,
        raw_set_cookie: list[str] | None = None,
    ):
        """Build a WaferResponse from a native-TLS result, tagging any challenge."""
        from wafer._challenge import detect_challenge
        from wafer._response import WaferResponse

        content_type = headers.get("content-type", "")
        challenge_type = None
        if not _is_binary_content_type(content_type) and _is_challengeable_content_type(
            content_type
        ):
            text = body_bytes.decode("utf-8", errors="replace")
            detected = detect_challenge(status, headers, text, url=final_url)
            challenge_type = detected.value if detected else None
        return WaferResponse(
            status_code=status,
            content=body_bytes,
            # text deliberately not pre-set: .text decodes lazily from
            # content with charset detection (header param / meta tag).
            text=None,
            headers=headers,
            url=final_url,
            elapsed=time.monotonic() - start_time,
            # The native path is only ever reached as a fallback (after an
            # Imperva challenge, or for an already-pinned host), so the caller
            # never got this from a clean first attempt -> was_retried=True even
            # though the wreq retry/rotation counters stay 0.
            was_retried=True,
            retries=state.normal_retries if state else 0,
            rotations=state.rotation_retries if state else 0,
            inline_solves=state.inline_solves if state else 0,
            challenge_type=challenge_type,
            emulation=self._serving_emulation_repr(),
            raw_set_cookie=raw_set_cookie,
        )

    @staticmethod
    def _cookie_applies_to_host(cookie_domain: str | None, host: str) -> bool:
        """True if a stored cookie's Domain covers ``host`` (domain-match).

        Approximates RFC 6265 5.1.3 domain-matching plus the 5.3 public-suffix
        rejection, but the public-suffix check is backed by ``_psl`` - a
        CURATED SUBSET of the Mozilla PSL, NOT the full list and NOT full RFC
        6265 5.3. It rejects a public-suffix ``Domain`` that IS listed (e.g.
        ``Domain=co.uk`` never applies to a sibling like ``victim.co.uk``),
        but an UNLISTED multi-label public suffix degrades to the bare-TLD
        (TLD+1) check and FAILS OPEN: a cookie on an unlisted suffix can
        over-match siblings. Expand ``_psl._MULTI_LABEL_SUFFIXES`` to close a
        specific gap. ``localhost`` is exempt (a ``Domain=localhost`` cookie
        legitimately applies to ``localhost``).
        """
        domain = (cookie_domain or "").lstrip(".").lower()
        if not domain or not host:
            return False
        # Normalize the host's FQDN trailing dot (``www.example.com.``) just
        # as the cookie Domain's leading dot was stripped above, so a
        # ``Domain=example.com`` cookie still matches an absolute-form host.
        host = host.lower().rstrip(".")
        # A Domain equal to a public suffix (``co.uk``, ``github.io``, or a
        # bare TLD like ``com``) is not a registrable domain - treating it
        # as one would let it over-match every sibling. Ignore it. The
        # reserved name ``localhost`` is exempt (RFC 6265 5.3): a
        # ``Domain=localhost`` cookie legitimately applies to ``localhost``.
        if domain != "localhost" and domain == _psl.public_suffix(domain):
            return False
        return host == domain or host.endswith("." + domain)

    @staticmethod
    def _cookie_path_matches(cookie_path: str | None, request_path: str) -> bool:
        """Return RFC 6265 path-match for a stored cookie and request path."""

        path = cookie_path or "/"
        request_path = request_path if request_path.startswith("/") else "/"
        if request_path == path:
            return True
        if not request_path.startswith(path):
            return False
        return path.endswith("/") or request_path[len(path) :].startswith("/")

    @staticmethod
    def _cookie_scope_key(
        raw_set_cookie: str,
        url: str,
        *,
        domain: str | None = None,
        path: str | None = None,
        host_only: bool | None = None,
    ) -> tuple[tuple[str, str, str], bool] | None:
        """The ``(name, domain, path)`` identity and host-only bit of a cookie.

        Read from a Set-Cookie value as RFC 6265 stores it: no Domain means
        the request host and host-only, a missing or relative Path means the
        URL's default path. ``domain``/``path``/``host_only`` override what the
        header says (a browser cookie arrives with them already resolved).
        None for a value with no cookie name.
        """

        if not isinstance(raw_set_cookie, str):
            return None
        first, *parts = raw_set_cookie.split(";")
        name, separator, _value = first.strip().partition("=")
        if not separator or not name:
            return None
        attributes: dict[str, str] = {}
        for part in parts:
            key, has_value, value = part.strip().partition("=")
            attributes[key.lower()] = value.strip() if has_value else ""

        parsed = urlparse(url)
        request_host = (parsed.hostname or "").lower().rstrip(".")
        raw_domain = domain
        if raw_domain is None:
            raw_domain = attributes.get("domain")
        normalized_domain = (raw_domain or request_host).lstrip(".").lower()
        normalized_domain = normalized_domain.rstrip(".")
        if not normalized_domain:
            return None

        raw_path = path if path is not None else attributes.get("path")
        normalized_path = raw_path or ""
        if not normalized_path.startswith("/"):
            normalized_path = _default_cookie_path(url)

        if host_only is None:
            host_only = domain is None and "domain" not in attributes
        return (name, normalized_domain, normalized_path), bool(host_only)

    def _record_cookie_scope(
        self,
        raw_set_cookie: str,
        url: str,
        *,
        domain: str | None = None,
        path: str | None = None,
        host_only: bool | None = None,
    ) -> None:
        """Remember the host-only bit that wreq omits from Cookie objects."""

        scope = self._cookie_scope_key(
            raw_set_cookie, url, domain=domain, path=path, host_only=host_only
        )
        if scope is None:
            return
        key, host_only = scope
        # Refresh recency: re-assigning an existing dict key keeps its original
        # insertion position, so without the pop a cookie that is rewritten on
        # every response would still age out ahead of one-shot entries.
        self._cookie_scopes.pop(key, None)
        self._cookie_scopes[key] = host_only
        # A session that walks many hosts would otherwise grow this map for
        # its whole lifetime. Evict oldest-first; a dropped entry only costs
        # get_cookie() its parent-domain lookup for that cookie.
        while len(self._cookie_scopes) > _MAX_COOKIE_SCOPES:
            self._cookie_scopes.pop(next(iter(self._cookie_scopes)), None)

    def _remember_caller_cookie(self, raw_set_cookie: str, url: str) -> None:
        """Mark a cookie set with ``add_cookie()`` as the caller's own.

        Only the identity is kept: what a browser context is seeded with is
        the jar's value when it starts, so a later Set-Cookie on the same
        name, domain and path is carried as the session's own requests would
        carry it. The one attribute recorded is an explicit ``SameSite=None``,
        which wreq's Cookie cannot report (it has only Lax and Strict flags).
        Bounded like ``_cookie_scopes``; an evicted entry is simply no longer
        seeded.
        """

        scope = self._cookie_scope_key(raw_set_cookie, url)
        if scope is None:
            return
        key, host_only = scope
        first, *parts = raw_set_cookie.split(";")
        same_site_none = None
        for part in parts:
            attribute, _sep, attribute_value = part.strip().partition("=")
            if attribute.strip().lower() == "samesite":
                same_site_none = (
                    first.strip().partition("=")[2].strip()
                    if attribute_value.strip().lower() == "none"
                    else None
                )
        self._caller_cookies.pop(key, None)
        self._caller_cookies[key] = (host_only, same_site_none)
        while len(self._caller_cookies) > _MAX_CALLER_COOKIES:
            self._caller_cookies.pop(next(iter(self._caller_cookies)), None)

    def _adopt_akamai_visitor(
        self, cookies: list[dict], url: str, *, let_through_at: float
    ) -> None:
        """Go on as the Akamai visitor a browser solve of *url* came back as.

        Akamai's cookies name one visitor together, and the solve's *cookies*
        replace the jar's only name by name, so what *url* would still be sent
        of another visitor's leaves the jar first. The next browser comes back
        as this one too if it was let through (*let_through_at* is not 0).
        """
        for cookie in cookies:
            if cookie.get("name") == "_abck":
                site = registrable_domain(cookie["domain"].lstrip(".").lower())
                self._akamai_visitors.pop(site, None)
                if let_through_at:
                    self._akamai_visitors[site] = (
                        akamai_visitor(str(cookie.get("value"))),
                        let_through_at,
                    )
                break
        else:
            return
        host = extract_domain(url) or ""
        try:
            held = self._client.cookie_jar.get_all()
        except Exception:
            logger.debug("Cookie jar read failed", exc_info=True)
            return
        for cookie in held:
            # The jar names a Domain cookie's domain only, and without its dot.
            domain = (cookie.domain or "").lstrip(".")
            if is_akamai_cookie(cookie.name or "") and (
                not domain or browser_cookie_matches_host("." + domain, host)
            ):
                self._drop_jar_cookie(cookie.name, url, domain, cookie.path)

    def _forget_akamai_visitor(self, seeded: list[dict]) -> None:
        """Let no browser come back as the visitor in *seeded* again, one that
        did having got no page: kept, it was refused in every later render and
        every session on the same ``cache_dir``."""
        for cookie in seeded:
            if cookie["name"] != "_abck":
                continue
            site = registrable_domain(cookie["domain"].lstrip("."))
            visitor = akamai_visitor(cookie["value"])
            if self._akamai_visitors.get(site, ("", 0.0))[0] == visitor:
                self._akamai_visitors.pop(site, None)
            if self._cookie_cache is not None:
                try:
                    self._cookie_cache.forget_browser_visitor(site, visitor)
                except Exception:
                    logger.debug("Failed to forget a cached visitor", exc_info=True)

    def _leave_akamai_visitor(self, url: str) -> None:
        """Go on at *url* as somebody new: the visitor this session came as is
        asked for a proof that no browser gave here. ``cache_dir`` keeps it for
        the other sessions, and this one no longer loads it (``_has_left``)."""
        site = registrable_domain(extract_domain(url) or "")
        _, let_through_at = self._akamai_visitors.get(site, ("", 0.0))
        self._akamai_visitors[site] = ("", let_through_at)

    def _has_left(self, cookies: list[dict]) -> bool:
        """Whether saved *cookies* are those of a visitor this session has left
        (``_leave_akamai_visitor``), and not a later pass."""
        return any(
            let_through_at <= self._akamai_visitors[site][1]
            for site, (_, let_through_at) in browser_visitors(cookies).items()
            if self._akamai_visitors.get(site, (None, 0.0))[0] == ""
        )

    def _drop_left_visitor(self, url: str) -> None:
        """Take the visitor this session has left out of ``cache_dir`` too, as
        the site answered *url* to somebody new: with that one, every new
        session would be asked for its proof first."""
        site = registrable_domain(extract_domain(url) or "")
        if self._akamai_visitors.get(site, (None, 0.0))[0] != "":
            return
        if self._cookie_cache is not None:
            try:
                for domain in self._cookie_cache.list_domains():
                    if registrable_domain(domain) == site:
                        self._cookie_cache.clear(
                            domain, keep=lambda saved: not self._has_left(saved)
                        )
            except Exception:
                logger.debug("Failed to drop a cached visitor", exc_info=True)
        self._akamai_visitors.pop(site, None)

    def _shares_akamai_pass(self, challenge, url: str) -> bool:
        """Whether a browser solve of *challenge* earns a pass that every session
        on this ``cache_dir`` can use: Akamai's, or DataDome's behind Akamai."""
        from wafer._challenge import ChallengeType

        if self._cookie_cache is None or self._client is None:
            return False
        if challenge is not ChallengeType.DATADOME:
            return challenge in (ChallengeType.AKAMAI, ChallengeType.AKAMAI_DENIED)
        site = registrable_domain(extract_domain(url) or "")
        try:
            return any(
                cookie.name == "_abck"
                and registrable_domain((cookie.domain or "").lstrip(".")) == site
                for cookie in self._client.cookie_jar.get_all()
            )
        except Exception:
            logger.debug("Cookie jar read failed", exc_info=True)
            return False

    def _later_pass(self, challenge, url: str) -> list[dict]:
        """The cookies ``cache_dir`` holds of a visitor that Akamai has let a
        browser of another session through as since this one got its own, for a
        session that meets *challenge* to go on with (``_take_over_pass``). Two
        sessions would be two visitors otherwise, each to be judged, and each
        with a browser visit of its own."""
        if not self._shares_akamai_pass(challenge, url):
            return []
        site = registrable_domain(extract_domain(url) or "")
        visitor, own = self._akamai_visitors.get(site, ("", 0.0))
        if not visitor and self._browser_solver is not None:
            # Left in an earlier request, for want of a browser then.
            own = 0.0
        try:
            return self._cookie_cache.later_pass(site, own)
        except Exception:
            logger.debug("Failed to look for a later pass", exc_info=True)
            return []

    def _pass_is_no_use_twice(self, saved: list[dict], since: float) -> bool:
        """Whether a request sent at *since* that goes on with the *saved* pass
        takes no other after it: a browser earned this one in the meantime, so
        a site that refuses it over HTTP refuses the next one too. An older one
        may just have run out."""
        return any(at >= since for _, at in browser_visitors(saved).values())

    def _take_over_pass(self, saved: list[dict], url: str) -> None:
        """Go on as the visitor whose *saved* cookies these are, as a new
        session on the same ``cache_dir`` would: one that rotation had taken to
        another browser family leaves it."""
        logger.info(
            "Going on as the visitor another session was let through as (%s)",
            url_for_log(url),
        )
        on_safari = self._earning_identity() is not None
        if on_safari:
            self._switch_to_chrome()
        if self._fingerprint is not None and (
            on_safari
            or emulation_family(self._fingerprint.current) != self._emulation_family
        ):
            self._fingerprint.reset()
            self._align_preflight_browser_identity()
            self._sync_headers_to_fingerprint()
            self._rebuild_client(keep_cookies=True)
        for site, (visitor, let_through_at) in browser_visitors(saved).items():
            self._adopt_akamai_visitor(
                [{"name": "_abck", "domain": site, "value": visitor}],
                url,
                let_through_at=let_through_at,
            )
        for entry in saved:
            try:
                self._drop_jar_cookie(
                    entry["name"], url, entry.get("domain"), entry.get("path")
                )
                self._record_cookie_scope(entry["raw"], entry["url"])
                self._client.cookie_jar.add(entry["raw"], entry["url"])
            except Exception as exc:
                logger.debug(
                    "Failed to take over cookie %s (%s)",
                    entry.get("name", "?"),
                    type(exc).__name__,
                )

    def _is_asked_for_proof(self, challenge, body: str | None, url: str) -> bool:
        """Whether *body* is Akamai's check page, sent to the visitor it had let
        a browser through as. It lets that visitor go on once a browser has run
        the page as it."""
        from wafer._challenge import ChallengeType, is_akamai_check_page

        return (
            challenge is ChallengeType.AKAMAI
            and is_akamai_check_page(body)
            and any(c["name"] == "_abck" for c in self._browser_seed_cookies(url))
        )

    def _proof_ends_the_request(
        self,
        log: list,
        challenge,
        url: str,
        method,
        kwargs: dict,
        deadline: float,
        start_time: float,
    ) -> bool:
        """Whether a request stops at the check page that still asks for its
        visitor's proof (``_is_asked_for_proof``) after its browser's turn: the
        browser had what time there was, or it got past the page and can read
        it too (``_render_after_cleared``). Otherwise it goes on as somebody new
        (``_leave_akamai_visitor``), whom some sites let in over HTTP;
        homedepot.com and shoppersdrugmart.ca do not (docs/ref-akamai.md)."""
        return deadline - time.monotonic() < 0.2 * (
            deadline - start_time
        ) or self._render_after_cleared_allowed(log, challenge, url, method, kwargs)

    def _browser_seed_cookies(self, *urls: str | None, challenge=None) -> list[dict]:
        """The caller's cookies to seed a browser context navigating ``urls``.

        Every render and solve runs in a fresh context, so without this the
        browser never saw a cookie the caller set with ``add_cookie()``: the
        page loaded with the site's defaults for the IP (an AliExpress
        currency pin came back priced in the egress country's currency), and
        the site's default then replaced the caller's value in the jar.

        Seeds only caller cookies, at their current jar value and scope, on
        the registrable domain of a URL the browser will navigate. Nothing the
        session earned itself is seeded, so a solve's context is as fresh as
        before for every other cookie. WAF clearance and sensor cookies are
        never seeded, even the caller's (``is_waf_cookie``). Returns
        Playwright ``add_cookies`` entries; Domain cookies carry a leading
        dot, host-only cookies their exact host. Never raises.

        The exception is a visitor Akamai let through in a browser before,
        while the jar's cookies are still that visitor's: a browser without
        them is a new one, which Akamai judges again and may refuse
        (mouser.com). One that comes back as it (*challenge* None: a render, a
        prime, a solve of the check page that asks for that visitor's proof)
        gets them, and DataDome's where that stands behind Akamai. Any other
        solve gets Akamai's alone, and only for a *challenge* of DataDome's:
        the one it is for has just turned down the cookies that go with it.
        """

        from wafer._challenge import ChallengeType

        caller_cookies = self._caller_cookies
        visitors = (
            self._akamai_visitors
            if challenge in (None, ChallengeType.DATADOME)
            else {}
        )
        if not caller_cookies and not visitors:
            return []
        registrables = set()
        for target in urls:
            if not target:
                continue
            try:
                host = (urlparse(target).hostname or "").lower().rstrip(".")
            except ValueError:
                continue
            if host:
                registrables.add(registrable_domain(host))
        if not registrables:
            return []
        jar = getattr(getattr(self, "_client", None), "cookie_jar", None)
        if jar is None:
            return []
        try:
            cookies = jar.get_all()
        except Exception:
            logger.debug("Cookie jar read failed for browser seeding", exc_info=True)
            return []
        akamai_sites = set()
        for cookie in cookies if visitors else ():
            site = registrable_domain((cookie.domain or "").lstrip(".").lower())
            if (
                cookie.name == "_abck"
                and site in visitors
                and visitors[site][0]
                and visitors[site][0] == akamai_visitor(cookie.value or "")
            ):
                akamai_sites.add(site)
        host_only_hosts: dict[tuple[str, str], list[str]] = {}
        for (name, domain, path), (host_only, _none) in caller_cookies.items():
            if host_only:
                host_only_hosts.setdefault((name, path), []).append(domain)

        now = time.time()
        seeds: list[dict] = []
        # Host-only owners already given to a jar entry. Two hosts can hold
        # the same name, path and value; each entry takes a different one.
        claimed: set[tuple[str, str, str]] = set()
        for cookie in cookies:
            try:
                name = cookie.name or ""
                value = cookie.value
                path = cookie.path or "/"
                stored = (cookie.domain or "").lstrip(".").lower().rstrip(".")
                of_visitor = registrable_domain(stored) in akamai_sites and (
                    is_akamai_cookie(name)
                    or (challenge is None and name == "datadome")
                )
                if of_visitor:
                    domain, browser_domain = stored, "." + stored
                    record = (False, None)
                elif stored:
                    # A Domain cookie: wreq reports the attribute's domain.
                    record = caller_cookies.get((name, stored, path))
                    if record is None or record[0]:
                        continue
                    domain, browser_domain = stored, "." + stored
                else:
                    # Host-only: wreq reports no domain, so find the host the
                    # caller set it on.
                    domain = ""
                    for host in host_only_hosts.get((name, path), ()):
                        if (name, path, host) in claimed:
                            continue
                        if self._jar_host_only_copy(jar, cookie, host):
                            domain = host
                            claimed.add((name, path, host))
                            break
                    if not domain:
                        continue
                    record = caller_cookies[(name, domain, path)]
                    browser_domain = domain
                if not isinstance(value, str) or registrable_domain(
                    domain
                ) not in registrables:
                    continue
                if is_waf_cookie(name, domain) and not of_visitor:
                    logger.debug(
                        "Not seeding WAF cookie %s into the browser", name
                    )
                    continue
                expires = None
                max_age = getattr(cookie, "max_age", None)
                cookie_expires = getattr(cookie, "expires", None)
                if max_age is not None:
                    expires = now + max_age.total_seconds()
                elif cookie_expires is not None:
                    expires = cookie_expires.timestamp()
                if expires is not None and expires <= now:
                    continue
                seed = {
                    "name": name,
                    "value": value,
                    "domain": browser_domain,
                    "path": path,
                    "secure": bool(getattr(cookie, "secure", False)),
                    "httpOnly": bool(getattr(cookie, "http_only", False)),
                }
                if expires is not None:
                    seed["expires"] = float(expires)
                if getattr(cookie, "same_site_strict", False):
                    seed["sameSite"] = "Strict"
                elif getattr(cookie, "same_site_lax", False):
                    seed["sameSite"] = "Lax"
                elif record[1] is not None and record[1] == value:
                    # Still the value the caller added with SameSite=None.
                    seed["sameSite"] = "None"
                seeds.append(seed)
            except Exception:
                logger.debug("Skipping unreadable jar cookie for seeding")
        return seeds

    @staticmethod
    def _jar_host_only_copy(jar, cookie, host: str) -> bool:
        """Whether ``cookie`` is the host-only cookie the jar holds on ``host``.

        ``_jar_host_only_owner`` with every attribute wreq reports compared
        too, so same-valued cookies on sibling hosts that differ in Secure,
        HttpOnly, SameSite or lifetime are not swapped.
        """
        netloc = f"[{host}]" if ":" in host else host
        try:
            match = jar.get(cookie.name, f"https://{netloc}{cookie.path or '/'}")
        except Exception:
            return False
        if match is None or match.domain is not None:
            return False
        attributes = (
            "value",
            "secure",
            "http_only",
            "same_site_lax",
            "same_site_strict",
            "expires",
            "max_age",
        )
        return all(
            getattr(match, attribute, None) == getattr(cookie, attribute, None)
            for attribute in attributes
        )

    @staticmethod
    def _seed_expiry_unchanged(sent, got, now: float) -> bool:
        """Whether a returned cookie's expiry is the one it was seeded with.

        A session cookie comes back as ``-1``. A persistent one comes back
        with the same instant, or at Chrome's 400-day cap when it was seeded
        with a later one (a day's slack covers the time the solve took).
        """
        got = float(got) if isinstance(got, (int, float)) and got > 0 else None
        if sent is None:
            return got is None
        if got is None:
            return False
        if abs(got - sent) <= 2:
            return True
        return got < sent and got >= now + _CHROME_COOKIE_MAX_AGE - 86400

    @classmethod
    def _without_seeded_cookies(cls, cookies, seeded: list[dict]) -> list:
        """Browser cookies minus the seeded ones it handed back unchanged.

        A seeded cookie is already in the jar. Coming back exactly as it went
        in, it was not earned: it proves no solve (a Reddit bootstrap, a
        ``browser_prime``), and adopting it would only write the caller's
        cookie to ``cache_dir`` as solver state. One the page reissued with
        any difference (its value, Secure, HttpOnly, SameSite or lifetime) is
        the site's answer and is kept, so it replaces the jar's copy as a
        transport Set-Cookie would. Chrome reports an unspecified SameSite as
        Lax.

        Akamai's come back whole when anything was earned: they name one
        visitor together, and another solve of the session's can have put its
        own in the jar meanwhile.
        """

        cookies = list(cookies or [])
        if not seeded:
            return cookies
        sent = {(c["name"], c["domain"].lower(), c["path"]): c for c in seeded}
        now = time.time()

        def unchanged(cookie) -> bool:
            if not isinstance(cookie, dict):
                return False
            seed = sent.get(
                (
                    cookie.get("name"),
                    str(cookie.get("domain") or "").lower(),
                    cookie.get("path") or "/",
                )
            )
            return (
                seed is not None
                and cookie.get("value") == seed["value"]
                and bool(cookie.get("secure")) == seed["secure"]
                and bool(cookie.get("httpOnly")) == seed["httpOnly"]
                and (cookie.get("sameSite") or "Lax") == seed.get("sameSite", "Lax")
                and cls._seed_expiry_unchanged(
                    seed.get("expires"), cookie.get("expires"), now
                )
            )

        if all(unchanged(cookie) for cookie in cookies):
            return []
        return [
            cookie
            for cookie in cookies
            if not unchanged(cookie) or is_akamai_cookie(str(cookie.get("name")))
        ]

    @staticmethod
    def _radware_fingerprint(entries: list[dict]) -> str:
        """Identity of a Radware clearance, from entries already in hand.

        Sorted, so jar ordering cannot fake a change, and reduced to
        name=value, so a reissue that only refreshes Max-Age is not mistaken
        for fresh clearance.
        """

        return "|".join(
            sorted(
                f"{entry['name']}={entry['raw'].partition('=')[2].partition(';')[0]}"
                for entry in entries
            )
        )

    def _radware_clearance_fingerprint(self, url: str) -> str:
        """Identity of the Radware clearance currently held for ``url``.

        Compared across inline attempts so a replay is only claimed when the
        interstitial actually handed over something NEW. A deployment whose
        clearance does not work re-serves the block with the same cookies;
        without this, each pass would see cookies present, call it solved, and
        spend the whole inline budget on replays that cannot differ.

        Callers that already hold the entries should use ``_radware_fingerprint``
        directly rather than paying for a second jar read.
        """

        return self._radware_fingerprint(self._radware_clearance_cookies(url))

    def _radware_clearance_cookies(self, url: str) -> list[dict]:
        """Radware ``__uzm*`` cookies the jar now holds for ``url``'s host.

        The Radware interstitial issues its own clearance: the 302 that fronts
        the captcha page sets the ``__uzm*`` family on the ORIGIN host before
        redirecting to validate.perfdrive.com. Those cookies are the entire
        solve - replaying the request with them present returns real content.

        Reading them back out of the jar is what keeps the inline solve honest.
        An interstitial that handed over nothing leaves this empty, and the
        caller declines to claim a solve rather than replaying a request that
        cannot have changed.

        Returns cache-ready entries in whatever order the jar yields them.
        """

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return []
        request_path = parsed.path or "/"
        secure_ok = parsed.scheme == "https"
        jar = self._client.cookie_jar
        try:
            cookies = jar.get_all()
        except Exception:
            logger.debug(
                "Failed to read cookie jar for %s", url_for_log(url), exc_info=True
            )
            return []

        now = time.time()
        entries: list[dict] = []
        for cookie in cookies:
            name = cookie.name or ""
            if not name.startswith(_RADWARE_COOKIE_PREFIX):
                continue
            # Only cookies the replay would actually SEND count as clearance.
            # A __uzm* scoped to another path, or a Secure one on a plain-http
            # request, is never transmitted, so crediting it would claim a
            # clearance the origin will not see and spend an attempt proving it.
            if not self._cookie_path_matches(cookie.path, request_path):
                continue
            if getattr(cookie, "secure", False) and not secure_ok:
                continue
            # A Domain cookie is reported with its leading dot stripped, so the
            # subdomain match is the rule for it. A host-only cookie has no
            # domain at all (wreq >= 0.12.2) and counts only on the host that
            # set it.
            domain = (cookie.domain or "").lower().rstrip(".")
            if not domain:
                if not self._jar_host_only_owner(jar, cookie, host):
                    continue
            elif not (host == domain or host.endswith("." + domain)):
                continue
            attributes = f"; Path={cookie.path or '/'}"
            if getattr(cookie, "secure", False):
                attributes += "; Secure"
            # Carry the real lifetime through. CookieCache.load() drops
            # entries whose ``expires`` is 0 as session cookies, so a durable
            # clearance recorded without one would be written to disk and
            # never read back - persistence that silently does nothing.
            # Max-Age wins over Expires, per RFC 6265.
            expires = 0.0
            max_age = getattr(cookie, "max_age", None)
            cookie_expires = getattr(cookie, "expires", None)
            if max_age is not None:
                expires = now + max_age.total_seconds()
            elif cookie_expires is not None:
                expires = cookie_expires.timestamp()
            if expires > now:
                attributes += f"; Max-Age={int(expires - now)}"
            entries.append(
                {
                    "name": name,
                    "raw": f"{name}={cookie.value}{attributes}",
                    "url": url,
                    "expires": expires,
                    "last_used": now,
                }
            )
        return entries

    def _record_response_cookie_scopes(self, url: str, resp) -> list[str]:
        """Record Set-Cookie scope metadata and return the raw header values."""

        try:
            raw_cookies = list(resp.headers.get_all("set-cookie"))
        except Exception:
            logger.debug(
                "Failed to inspect cookie scope for %s",
                url_for_log(url),
                exc_info=True,
            )
            return []
        normalized = []
        for raw in raw_cookies:
            raw = as_text(raw)
            normalized.append(raw)
            self._record_cookie_scope(raw, url)
        return normalized

    @staticmethod
    def _jar_host_only_owner(jar, cookie, host: str) -> bool:
        """Whether a host-only cookie from a wreq jar belongs to ``host``.

        Since wreq 0.12.2, ``Jar.get_all()`` reports a host-only cookie with
        ``domain=None`` (earlier versions filled in the host that set it), so
        the host is recovered from the jar itself. ``Jar.get`` looks up the
        URL's exact host (no parent-domain matching) and exact path, and
        comparing values keeps same-named cookies from sibling hosts apart.

        One case stays hidden: a ``Domain=<host>`` cookie with the same name
        and path lives under the same host, and ``Jar.get`` returns whichever
        of the two was created first. When that is the Domain cookie, the
        host-only one is not credited here; the Domain cookie still is, and
        it is also the one the jar sends first, so ``get_cookie`` returns the
        value a server reads.
        """
        netloc = f"[{host}]" if ":" in host else host
        try:
            match = jar.get(cookie.name, f"https://{netloc}{cookie.path or '/'}")
        except Exception:
            return False
        return (
            match is not None
            and match.domain is None
            and match.value == cookie.value
        )

    def _scoped_cookie_value(
        self,
        cookies,
        name: str,
        host: str,
        request_path: str,
        secure_ok: bool,
        *,
        native: bool,
        jar=None,
    ) -> str | None:
        """Select the longest-path cookie that is valid for the target URL.

        ``jar`` is the wreq jar ``cookies`` came from; it resolves host-only
        cookies, which that jar reports without a domain.
        """

        candidates: list[tuple[int, bool, int, str]] = []
        for cookie in cookies:
            if cookie.name != name or (not secure_ok and cookie.secure):
                continue
            domain = (cookie.domain or "").lstrip(".").lower().rstrip(".")
            path = cookie.path or "/"
            if not self._cookie_path_matches(path, request_path):
                continue

            if native:
                host_only = not bool(getattr(cookie, "domain_specified", False))
            elif not domain:
                # Host-only in a wreq jar: it applies only on the host that
                # set it, which the jar knows and get_all() no longer says.
                if jar is None or not self._jar_host_only_owner(jar, cookie, host):
                    continue
                domain, host_only = host, True
            else:
                host_only = self._cookie_scopes.get((cookie.name, domain, path))
                # Unknown scope is safe on the exact host, but must never be
                # promoted to a sibling/child host as a Domain cookie.
                if host_only is None and host != domain:
                    # Logged because the caller just gets None: without this a
                    # parent-domain cookie that was never observed via
                    # Set-Cookie (or whose scope aged out) is indistinguishable
                    # from one that does not exist.
                    logger.debug(
                        "Cookie %r on %s skipped: no recorded scope for domain "
                        "%s path %s, cannot prove it is not host-only",
                        name,
                        host,
                        domain,
                        path,
                    )
                    continue

            if host_only:
                applies = host == domain
            else:
                applies = self._cookie_applies_to_host(domain, host)
            if applies:
                candidates.append(
                    (len(path), host == domain, len(domain), cookie.value)
                )

        if not candidates:
            return None
        return max(candidates, key=lambda item: item[:3])[3]

    def get_cookie(self, name: str, url: str) -> str | None:
        """Read a cookie value from the session's cookie jar(s).

        Looks up ``name`` scoped to ``url``'s host and path: the longest
        matching path wins, then an exact-host cookie over a parent-domain
        one (``Domain=.example.com`` matching ``www.example.com``). Reads
        whichever jars the session actually uses -- the wreq jar, the
        native-TLS (Imperva bypass) jar, and the Opera Mini jar. Cookies
        with the ``Secure`` flag are only returned for ``https://`` URLs
        (RFC 6265 5.4). Returns
        the cookie value, or None if not found. Never raises.

        Parent-domain matching uses ``_cookie_applies_to_host``, which is
        backed by a CURATED-SUBSET PSL (not the full Mozilla PSL / not full
        RFC 6265 5.3): a cookie on an UNLISTED multi-label public suffix
        degrades to the TLD+1 check and can fail open (over-match a sibling
        host) on this read-only path. Expand ``_psl._MULTI_LABEL_SUFFIXES``
        to close a specific gap.
        """
        parsed_url = urlparse(url)
        host = (parsed_url.hostname or "").lower().rstrip(".")
        request_path = parsed_url.path or "/"
        # Secure cookies must not be exposed to non-https origins
        # (wreq's Jar.get does not enforce this itself).
        secure_ok = parsed_url.scheme == "https"
        client = getattr(self, "_client", None)
        if client is not None:
            jar = getattr(client, "cookie_jar", None)
            if jar is not None:
                try:
                    # wreq's Jar.get() only matches an exact stored path, and
                    # alternate jar implementations may parent-match without
                    # retaining the host-only bit. Resolve from all entries
                    # using the scope metadata captured from Set-Cookie.
                    value = self._scoped_cookie_value(
                        jar.get_all(),
                        name,
                        host,
                        request_path,
                        secure_ok,
                        native=False,
                        jar=jar,
                    )
                    if value is not None:
                        return value
                except Exception:
                    logger.debug("Cookie jar read failed for %r", name, exc_info=True)
        # Native-TLS jar (Imperva OpenSSL bypass): http.cookiejar.CookieJar
        if self._native_tls is not None:
            value = self._scoped_cookie_value(
                self._native_tls._jar,
                name,
                host,
                request_path,
                secure_ok,
                native=True,
            )
            if value is not None:
                return value
        # Opera Mini urllib jar: http.cookiejar.CookieJar
        if self._om_identity is not None:
            value = self._scoped_cookie_value(
                self._om_identity._cookie_jar,
                name,
                host,
                request_path,
                secure_ok,
                native=True,
            )
            if value is not None:
                return value
        return None

    def _document_cookie(self, url: str) -> str:
        """Cookies visible to page JavaScript at ``url`` (excluding HttpOnly)."""
        client = getattr(self, "_client", None)
        jar = getattr(client, "cookie_jar", None) if client is not None else None
        if jar is None:
            return ""
        try:
            cookies = jar.get_all()
        except Exception:
            return ""
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        request_path = parsed.path or "/"
        secure_ok = parsed.scheme == "https"
        readable = [
            cookie for cookie in cookies
            if cookie.name and not getattr(cookie, "http_only", False)
        ]
        visible = []
        for name in dict.fromkeys(cookie.name for cookie in readable):
            value = self._scoped_cookie_value(
                readable, name, host, request_path, secure_ok,
                native=False, jar=jar,
            )
            if value is not None:
                visible.append(f"{name}={value}")
        return "; ".join(visible)

    def cookie_scope_summary(self, url: str) -> list[dict[str, object]]:
        """Return bounded, value-free wreq cookie scope diagnostics.

        This is deliberately an inspection API: it never exposes cookie
        values and is intended for opt-in protected-flow diagnostics.
        """
        client = getattr(self, "_client", None)
        jar = getattr(client, "cookie_jar", None) if client is not None else None
        if jar is None:
            return []
        try:
            cookies = jar.get_all()
        except Exception:
            return []
        # A host-only cookie comes back from the jar without a domain; report
        # the host that set it, found among this URL's host, the hosts whose
        # host-only Set-Cookie was recorded, and the hosts requested.
        hosts = [(urlparse(url).hostname or "").lower().rstrip(".")]
        for h in [d for (_, d, _), only in self._cookie_scopes.items() if only]:
            if h not in hosts:
                hosts.append(h)
        hosts += [h for h in self._requested_hosts if h not in hosts]
        summary = []
        for cookie in cookies[:32]:
            try:
                domain = cookie.domain or next(
                    (
                        h
                        for h in hosts
                        if h and self._jar_host_only_owner(jar, cookie, h)
                    ),
                    "",
                )
                summary.append(
                    {
                        "name": str(cookie.name),
                        "domain": str(domain),
                        "path": str(cookie.path),
                        "secure": bool(cookie.secure),
                    }
                )
            except Exception:
                continue
        return summary

    def _reddit_stats(self) -> dict[str, Any]:
        stats = getattr(self, "_reddit_bootstrap_stats", None)
        if stats is None:
            stats = _new_reddit_bootstrap_stats()
            self._reddit_bootstrap_stats = stats
        return stats

    def _record_reddit_bootstrap_attempt(self) -> None:
        """Count one inline bootstrap that reached the network."""
        stats = self._reddit_stats()
        stats["attempts"] = stats["attempts"] + 1

    def _record_reddit_bootstrap_outcome(
        self,
        outcome: str,
        *,
        status: int | None = None,
        cookie_names=(),
    ) -> None:
        """Record which inline bootstrap branch ended the attempt."""
        stats = self._reddit_stats()
        stats["last_outcome"] = outcome
        stats["last_status"] = status
        stats["last_cookie_names"] = reddit_cookie_name_summary(cookie_names)
        if outcome == REDDIT_OUTCOME_ESTABLISHED:
            stats["successes"] = stats["successes"] + 1

    def _record_reddit_browser_attempt(self, budget: float | None = None) -> None:
        """Count a browser recovery before the solver is invoked.

        Counting on return instead would lose the attempt entirely when the
        solver raises, leaving ``browser_attempts`` and
        ``last_browser_outcome`` describing some earlier recovery. The
        provisional outcome recorded here is what survives that raise; every
        normal return path overwrites it.
        """
        stats = self._reddit_stats()
        stats["browser_attempts"] = stats["browser_attempts"] + 1
        stats["last_browser_outcome"] = REDDIT_BROWSER_OUTCOME_INTERRUPTED
        stats["last_browser_budget"] = budget

    def _record_reddit_browser_outcome(
        self,
        outcome: str,
        *,
        budget: float | None = None,
    ) -> None:
        """Record how the browser fallback ended, separately from the inline
        branch. The attempt itself is counted by
        ``_record_reddit_browser_attempt`` before the solver runs.
        """
        stats = self._reddit_stats()
        stats["last_browser_outcome"] = outcome
        stats["last_browser_budget"] = budget
        if outcome == REDDIT_BROWSER_OUTCOME_ESTABLISHED:
            stats["successes"] = stats["successes"] + 1

    # -- Reddit app route (no I/O; the sessions send the requests) --------

    def _reddit_app_target(self, method, url: str, extra_headers, kwargs) -> str | None:
        """The app-API URL to send ``url`` to, or None to use the web path.

        A plain GET of a Reddit JSON read qualifies, and so does a GraphQL
        POST to the app's GraphQL host with a ``json=`` payload or a text or
        bytes ``body=``. A request that speaks for an account goes out as
        asked: an ``Authorization`` or ``Cookie`` header (per request or on
        the session), or a logged-in ``reddit_session`` cookie in the jar.
        With ``resolve=`` pins, the token host and the request's app host
        must be pinned: the route must not connect anywhere real DNS chose.
        """
        if not self._reddit_app_enabled:
            return None
        if _reddit_app_declined_option(kwargs) is not None:
            # The app route's clients apply none of these (a per-request
            # proxy=, a binding, version=, ...); the web path through wreq
            # does.
            return None
        verb = method.upper() if isinstance(method, str) else method
        if verb in ("POST", Method.POST):
            api_url = reddit_app_gql_url(url)
            if api_url is None or not _reddit_gql_payload_body(kwargs):
                return None
            api_host = REDDIT_APP_GQL_HOST
        elif verb in ("GET", Method.GET):
            if any(key in kwargs for key in ("body", "form", "json")):
                return None
            api_url = reddit_app_api_url(url)
            api_host = REDDIT_APP_API_HOST
        else:
            return None
        if api_url is None:
            return None
        # A hold after a refused token sends reads to the web path. GraphQL has
        # none, and it refuses anonymous JSON, so any other request still goes
        # to the app route, which does not re-mint while held.
        if (
            api_host != REDDIT_APP_GQL_HOST
            and time.monotonic() < self._reddit_app_backoff_until
            and not mint_failed_for_now(self._reddit_app_last_mint_status)
        ):
            return None
        if self._resolve and not all(
            _canonical_host(host) in self._resolve
            for host in (api_host, urlparse(REDDIT_APP_TOKEN_URL).hostname)
        ):
            return None
        if self._reddit_speaks_for_account(extra_headers, kwargs):
            return None
        return api_url

    def _reddit_speaks_for_account(self, extra_headers, kwargs=None) -> bool:
        """Whether a Reddit request carries an account: an ``Authorization`` or
        ``Cookie`` header (per request or on the session), the options wreq
        makes them of (``auth=``, ``bearer_auth=``, ``basic_auth=``,
        ``cookies=``), or a logged-in ``reddit_session`` cookie in the jar."""
        account_headers = ("authorization", "cookie")
        if extra_headers and any(
            str(k).lower() in account_headers for k in extra_headers
        ):
            return True
        credentials = ("auth", "bearer_auth", "basic_auth", "cookies")
        if kwargs and any(kwargs.get(name) for name in credentials):
            return True
        if any(
            str(k).lower() in account_headers and v
            for k, v in self._callers_session_headers().items()
        ):
            return True
        return "reddit_session" in self._reddit_jar_cookie_names()

    def _reddit_web_gate_is_final(self, url: str, extra_headers, kwargs=None) -> bool:
        """Whether Reddit's 403 gate on ``url`` ends a web-path request: a
        request whose gate is always final (reddit_gate_is_final), or an
        anonymous JSON read while a refused one is remembered."""
        if reddit_gate_is_final(url):
            return True
        return (
            time.monotonic() < self._reddit_web_json_refused_until
            and reddit_json_read(url)
            and not self._reddit_speaks_for_account(extra_headers, kwargs)
        )

    def _reddit_web_session_stands(self, url: str) -> bool:
        """Whether a full page at Reddit's root, where a cold session gets the
        verification, means the bootstrap for ``url`` has nothing left to do:
        an anonymous JSON read on a session that holds the anonymous cookies
        (docs/ref-reddit.md, "A session that is already set up")."""
        return reddit_json_read(url) and reddit_has_cookie_evidence(
            self._reddit_jar_cookie_names()
        )

    def _reddit_note_web_json_refused(
        self, url: str, extra_headers, kwargs=None
    ) -> None:
        """A solved bootstrap's replay of an anonymous JSON read was refused:
        later ones are refused without a bootstrap for a while."""
        if not reddit_json_read(url) or self._reddit_speaks_for_account(
            extra_headers, kwargs
        ):
            return
        self._reddit_web_json_refused_until = (
            time.monotonic() + REDDIT_APP_BACKOFF_SECONDS
        )
        logger.info(
            "Reddit refuses anonymous JSON on the web path; such reads end"
            " without a bootstrap for %.0fs",
            REDDIT_APP_BACKOFF_SECONDS,
        )

    def _reddit_app_cache_dir(self):
        cache = getattr(self, "_cookie_cache", None)
        return None if cache is None else cache._cache_dir

    def _reddit_app_install(self) -> RedditAppDevice:
        """This session's app install, loaded or created on first use."""
        if self._reddit_app_device is None:
            state = load_state(self._reddit_app_cache_dir())
            if state is None:
                self._reddit_app_device = RedditAppDevice.new()
                save_state(self._reddit_app_cache_dir(), self._reddit_app_device, None)
            else:
                self._reddit_app_device, self._reddit_app_token = state
        return self._reddit_app_device

    def _reddit_app_fresh_token(self) -> RedditAppToken | None:
        """A usable token without minting: ours, or one another session with
        the same cache minted since."""
        self._reddit_app_install()
        token = self._reddit_app_token
        if token is not None and token.fresh():
            return token
        state = load_state(self._reddit_app_cache_dir())
        if state is not None:
            device, stored = state
            if device.device_id == self._reddit_app_device.device_id and stored:
                self._reddit_app_token = stored
                return stored
        self._reddit_app_token = None
        return None

    def _reddit_app_accept_token(
        self, status: int, headers: dict[str, str], body: bytes
    ) -> RedditAppToken | None:
        """Adopt the token a mint returned, or None if it is not a grant."""
        token = parse_token_response(status, headers, body)
        stats = self._reddit_stats()
        stats["app_last_status"] = status
        self._reddit_app_mint_stated_wait = self._reddit_app_stated_wait(headers)
        if token is None:
            return None
        stats["app_token_mints"] = stats["app_token_mints"] + 1
        self._reddit_app_token = token
        device = self._reddit_app_install()
        if token.loid and token.loid != device.loid:
            # The install keeps its logged-out id for later mints.
            self._reddit_app_device = device = replace(device, loid=token.loid)
        save_state(self._reddit_app_cache_dir(), device, token)
        return token

    def _reddit_app_drop_token(self) -> None:
        """Forget a token the API refused, here and on disk."""
        self._reddit_app_token = None
        save_state(self._reddit_app_cache_dir(), self._reddit_app_install(), None)

    def _reddit_app_session(self) -> RedditAppAnalyticsSession:
        """The analytics session the next request signs: this session's, or
        a new one after an idle spell, as the app starts one when it comes
        back to the foreground."""
        now = time.monotonic()
        if (
            self._reddit_app_analytics is None
            or now - self._reddit_app_analytics_used > REDDIT_APP_SESSION_IDLE_SECONDS
        ):
            self._reddit_app_analytics = RedditAppAnalyticsSession.new()
        self._reddit_app_analytics_used = now
        return self._reddit_app_analytics

    def _reddit_app_read_headers(self, token: RedditAppToken) -> dict[str, str]:
        return read_headers(
            self._reddit_app_install(), token, self._reddit_app_session()
        )

    def _reddit_app_gql_headers(
        self, token: RedditAppToken, payload: bytes, attempt: int
    ) -> dict[str, str]:
        return gql_headers(
            self._reddit_app_install(),
            token,
            self._reddit_app_session(),
            payload,
            attempt,
        )

    def _reddit_app_token_request(self) -> tuple[dict[str, str], bytes]:
        return token_request(self._reddit_app_install(), self._reddit_app_session())

    @staticmethod
    def _reddit_app_gql_payload(api_url: str, kwargs: dict) -> bytes | None:
        """The bytes a GraphQL POST sends on the app route, or None for a
        read."""
        if reddit_app_gql_url(api_url) is None:
            return None
        return gql_payload(kwargs)

    def _reddit_app_note_ratelimit(self, headers: dict[str, str]) -> None:
        reset = ratelimit_reset(headers)
        if reset is not None:
            self._reddit_app_ratelimit_until = time.monotonic() + reset

    def _reddit_app_ratelimit_wait(self) -> float:
        return max(0.0, self._reddit_app_ratelimit_until - time.monotonic())

    def _reddit_app_fall_back(
        self,
        outcome: str,
        *,
        status: int | None = None,
        backoff: float = REDDIT_APP_BACKOFF_SECONDS,
    ) -> None:
        """Leave the app route for this request, and for ``backoff`` seconds
        for later ones (0 for this one only). A read goes on to the web path
        unless the mint failed for now (``_reddit_app_mint_failed_for_now``)."""
        stats = self._reddit_stats()
        stats["app_last_outcome"] = outcome
        stats["app_last_status"] = status
        if outcome == REDDIT_APP_OUTCOME_TOKEN:
            self._reddit_app_last_mint_status = status
        if not self._reddit_app_mint_failed_for_now():
            stats["app_fallbacks"] = stats["app_fallbacks"] + 1
        if backoff > 0:
            self._reddit_app_backoff_until = time.monotonic() + backoff
            logger.info(
                "Reddit app route unavailable (%s) for %.0fs", outcome, backoff
            )
        else:
            logger.debug("Reddit app route declined this read (%s)", outcome)

    def _reddit_app_served(self, status: int) -> None:
        stats = self._reddit_stats()
        stats["app_reads"] = stats["app_reads"] + 1
        stats["app_last_outcome"] = REDDIT_APP_OUTCOME_SERVED
        stats["app_last_status"] = status

    def _reddit_app_client_kwargs(self, stack: str = "okhttp") -> dict:
        """kwargs for one of the app route's own wreq clients, as the app's
        two network stacks: ``"okhttp"`` (token mint and REST reads: OkHttp
        on Android's TLS) or ``"cronet"`` (GraphQL: Chromium 143's stack).
        No browser headers, no cookie jar, and the session's proxy, trust
        store, pins and timeouts."""
        from wafer._reddit_app import (
            cronet_emulation,
            okhttp_http2_options,
            okhttp_tls_options,
        )

        if stack == "cronet":
            kwargs = {"emulation": cronet_emulation()}
        else:
            kwargs = {
                "tls_options": okhttp_tls_options(),
                "http2_options": okhttp_http2_options(),
            }
        kwargs.update(
            connect_timeout=self.connect_timeout,
            timeout=self.timeout,
            cookie_store=False,
        )
        store = self._cert_store()
        if store is not None:
            kwargs["tls_verify"] = store
        kwargs.update(self._wreq_proxy_kwargs())
        kwargs.update(self._wreq_dns_kwargs())
        return kwargs

    @staticmethod
    def _reddit_app_retry_delay(
        status: int, headers: dict[str, str], retries: int
    ) -> float:
        """Wait before retrying a 429 (the API's own reset) or a 5xx."""
        from wafer._retry import calculate_backoff

        if status != 429:
            return calculate_backoff(retries)
        return max(1.0, BaseSession._reddit_app_stated_wait(headers))

    @staticmethod
    def _reddit_app_stated_wait(headers: dict[str, str]) -> float:
        """Seconds a 429 asks to wait, 0 when it does not say."""
        from wafer._retry import parse_retry_after

        lower = {k.lower(): v for k, v in headers.items()}
        waits = [parse_retry_after(lower.get("retry-after", "")) or 0.0]
        try:
            waits.append(float(lower.get("x-ratelimit-reset", "")))
        except ValueError:
            pass
        return max(waits)

    @staticmethod
    def _reddit_app_attempt_limit(
        deadline: float, attempt_secs: float | None, timeout_secs: float, url: str
    ) -> float:
        from wafer._errors import WaferTimeout

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WaferTimeout(url, timeout_secs)
        return remaining if attempt_secs is None else min(attempt_secs, remaining)

    def _reddit_app_response(self, *, status: int, **answer):
        self._reddit_app_served(status)
        return self._reddit_app_answer(status=status, **answer)

    @staticmethod
    def _reddit_app_answer(
        *,
        status: int,
        content: bytes,
        headers: dict[str, str],
        url: str,
        history: list,
        start_time: float,
        retries: int,
        challenge_type: str | None = None,
    ):
        from wafer._response import WaferResponse

        return WaferResponse(
            status_code=status,
            content=content,
            headers=headers,
            url=url,
            history=history,
            elapsed=time.monotonic() - start_time,
            was_retried=retries > 0,
            retries=retries,
            challenge_type=challenge_type,
            emulation=REDDIT_APP_IDENTITY,
        )

    def _reddit_app_transport_delay(
        self, retries: int, deadline: float, gql_payload: bytes | None
    ) -> float | None:
        """Wait before sending a read that got no answer again, None when it
        ends there: no retries or time left, or a GraphQL POST."""
        from wafer._retry import calculate_backoff

        if gql_payload is not None or retries >= self.max_retries:
            return None
        delay = calculate_backoff(retries)
        if time.monotonic() + delay >= deadline - REDDIT_APP_READ_MARGIN:
            return None
        return delay

    def _reddit_app_mint_given_up(
        self,
        url: str,
        status: int | None,
        error: Exception | None,
        reason: str,
        retries: int,
    ) -> tuple[None, int | None]:
        """What a mint that failed for now returns, for the caller to hold the
        route. A request that got no answer and ran out of its own time before
        its retries raises here instead: that says nothing to the others, which
        ask for themselves."""
        if status is None and retries < self.max_retries:
            stats = self._reddit_stats()
            stats["app_last_outcome"] = REDDIT_APP_OUTCOME_TOKEN
            stats["app_last_status"] = None
            raise self._reddit_app_mint_error(url, None, reason) from error
        self._reddit_app_last_mint_reason = reason
        return None, status

    def _reddit_app_unreachable(
        self, url: str, reason: str, status: int | None = None
    ) -> Exception:
        """The error for a request for *url* that the app API never answered.
        Other reads keep the route: the web path refuses anonymous JSON."""
        from wafer._errors import ConnectionFailed

        stats = self._reddit_stats()
        stats["app_last_outcome"] = REDDIT_APP_OUTCOME_TRANSPORT
        stats["app_last_status"] = status
        return ConnectionFailed(url, reason)

    def _reddit_app_rate_limited(self, url: str, response=None) -> Exception:
        """The error for a request the app API's spent window cannot serve in
        time. *response* is its 429, None when nothing was sent."""
        from wafer._errors import RateLimited

        stats = self._reddit_stats()
        stats["app_last_outcome"] = REDDIT_APP_OUTCOME_RATELIMIT
        stats["app_last_status"] = None if response is None else response.status_code
        wait = self._reddit_app_ratelimit_wait()
        if response is not None:
            wait = max(wait, self._reddit_app_stated_wait(response.headers))
        logger.debug("Reddit app budget spent (reset in %.0fs)", wait)
        return RateLimited(url, wait or None, response)

    def _reddit_app_mint_failed_for_now(self) -> bool:
        """Whether the last app request ended for want of a token that Reddit
        did not refuse: no answer, a 429 or a 5xx."""
        stats = self._reddit_stats()
        return stats["app_last_outcome"] == REDDIT_APP_OUTCOME_TOKEN and (
            mint_failed_for_now(stats["app_last_status"])
        )

    def _reddit_app_unserved(self, url: str) -> Exception:
        """The error for a request the app route could not send for want of a
        token: any GraphQL request, and a read whose mint failed for now."""
        return self._reddit_app_mint_error(
            url,
            self._reddit_stats()["app_last_status"],
            self._reddit_app_last_mint_reason,
        )

    def _reddit_app_mint_error(
        self, url: str, status: int | None, reason: str
    ) -> Exception:
        """The error a mint that ended with *status* calls for (None: no
        answer, for *reason*)."""
        from wafer._errors import ConnectionFailed, RateLimited, TokenMintFailed

        if status is None:
            return ConnectionFailed(url, reason)
        if status == 429:
            held = self._reddit_app_backoff_until - time.monotonic()
            return RateLimited(url, max(0.0, held))
        return TokenMintFailed(
            f"Reddit did not grant the app token (HTTP {status}); {url} needs it",
            stage="reddit_app",
            status_code=status,
        )

    def _reddit_app_gql_unroutable(
        self, method, url: str, extra_headers, kwargs
    ) -> Exception | None:
        """The error for an anonymous GraphQL POST the app route will not
        take: on the web identity, without the app's token, it could only be
        refused. The route declines one with a per-request option it does
        not apply (``_REDDIT_APP_OPTIONS``), or when ``resolve=`` leaves a
        host it needs unpinned. None for anything else (an account request,
        a form body or ``reddit_app=False`` goes out as asked)."""
        from wafer._errors import ConnectionFailed

        verb = method.upper() if isinstance(method, str) else method
        if (
            not self._reddit_app_enabled
            or verb not in ("POST", Method.POST)
            or reddit_app_gql_url(url) is None
            or not _reddit_gql_payload_body(kwargs)
            or self._reddit_speaks_for_account(extra_headers, kwargs)
        ):
            return None
        declined = _reddit_app_declined_option(kwargs)
        if declined is not None:
            return ConnectionFailed(
                url,
                f"an anonymous Reddit GraphQL request can only be sent by the"
                f" app route, which does not apply a per-request {declined}=",
            )
        return ConnectionFailed(
            url,
            "resolve= must pin www.reddit.com and gql-fed.reddit.com for a"
            " Reddit GraphQL request, which only the app route can send",
        )

    def _reddit_app_refused(
        self,
        *,
        status: int,
        content: bytes,
        headers: dict[str, str],
        url: str,
        history: list,
        start_time: float,
        retries: int,
    ):
        """The edge's gate on a request whose gate is final (see
        reddit_gate_is_final): returned with ``max_rotations=0``, raised as
        RequestBlocked otherwise. The route stays on for every other read."""
        from wafer._challenge import ChallengeType

        stats = self._reddit_stats()
        stats["app_last_outcome"] = REDDIT_APP_OUTCOME_REFUSED
        stats["app_last_status"] = status
        logger.debug("Reddit refused this read to logged-out clients (HTTP %d)", status)
        blocked = self._reddit_app_answer(
            status=status,
            content=content,
            headers=headers,
            url=url,
            history=history,
            start_time=start_time,
            retries=retries,
            challenge_type=ChallengeType.REDDIT.value,
        )
        # The app route never runs a browser: there is no attempt to report.
        return self._challenge_outcome(blocked, url, [], blocked=True)

    def _reddit_jar_cookie_names(self) -> frozenset[str]:
        """Cookie names currently in the wreq jar for the reddit.com space."""
        client = getattr(self, "_client", None)
        jar = getattr(client, "cookie_jar", None) if client is not None else None
        if jar is None:
            return frozenset()
        try:
            cookies = jar.get_all()
        except Exception:
            return frozenset()
        # Host-only cookies carry no domain, so check them against the Reddit
        # hosts this session could have been given them by.
        reddit_hosts = {urlparse(REDDIT_SOLVE_ORIGIN).hostname or ""} | {
            h
            for h in self._requested_hosts
            if h == "reddit.com" or h.endswith(".reddit.com")
        }
        names = set()
        for cookie in cookies:
            try:
                domain = (cookie.domain or "").strip(".").lower()
                name = str(cookie.name)
            except Exception:
                continue
            if domain:
                if domain == "reddit.com" or domain.endswith(".reddit.com"):
                    names.add(name)
            elif any(
                self._jar_host_only_owner(jar, cookie, h) for h in reddit_hosts
            ):
                names.add(name)
        return frozenset(names)

    def reddit_bootstrap_state(self) -> dict[str, object]:
        """Return value-free diagnostics for the Reddit anonymous bootstrap.

        Cookie names are reported; cookie values, verification tokens, and the
        solved submission query never are.

        Keys:
            attempts: inline bootstraps that reached the network this session.
            successes: bootstraps (inline or browser) that established the
                anonymous cookie set.
            last_outcome: label of the branch that ended the last inline
                bootstrap -- ``"established"``, ``"verification_status"``,
                ``"verification_too_large"``, ``"verification_encoding"``,
                ``"verification_structure"``, ``"submission_status"``,
                ``"cookie_evidence"``, ``"transport"``,
                ``"client_rotated"`` (abandoned mid-leg by a concurrent
                rotation and retried) -- or ``None`` when no bootstrap has run.
            last_status: HTTP status behind a ``*_status`` outcome, else the
                status of the leg the outcome came from, else ``None``.
            last_cookie_names: Set-Cookie names observed on that leg.
            browser_attempts: browser-fallback solves started this session.
            last_browser_outcome: ``"established"``, ``"failed"``,
                ``"no_time_budget"``, ``"unavailable"``, ``"interrupted"``
                (the solver raised, so the recovery has no result), or
                ``None``.
            last_browser_budget: seconds the last browser fallback was given,
                or ``None`` when the request carried no deadline (the solver's
                own ``solve_timeout`` applied) or no fallback has run. A small
                number here is why a browser solve failed.
            cookie_names: reddit.com cookie names in the client jar right now,
                including a warm ``cache_dir`` hydrated at construction.
            has_cookie_evidence: whether ``cookie_names`` proves anonymous
                setup (``loid`` plus ``token_v2`` or ``csv``). This is the
                hydration-aware answer to "is this session set up for Reddit".
            app_reads: JSON reads the Android app route served.
            app_token_mints: anonymous app tokens minted this session.
            app_fallbacks: reads the app route handed to the web path.
            app_last_outcome: how the last app-route request ended --
                ``"served"``, ``"refused"`` (Reddit's gate: a block),
                ``"ratelimit"`` (the API's window would not reset within the
                deadline: ``RateLimited``, or the 429 returned under
                ``max_rotations=0``), ``"transport"`` (no answer:
                ``ConnectionFailed``), ``"token"`` (no token could be minted:
                the error its cause calls for, or the web path when Reddit
                refused it), ``"unauthorized"`` (a fresh token got 401: an
                endpoint that needs an account) or ``"redirect"`` (to
                something the app route does not read), both of which send a
                read through the web path -- or ``None``.
            app_last_status: HTTP status behind ``app_last_outcome``.
        """
        stats = self._reddit_stats()
        jar_names = self._reddit_jar_cookie_names()
        return {
            "attempts": stats["attempts"],
            "successes": stats["successes"],
            "last_outcome": stats["last_outcome"],
            "last_status": stats["last_status"],
            "last_cookie_names": list(stats["last_cookie_names"]),
            "browser_attempts": stats["browser_attempts"],
            "last_browser_outcome": stats["last_browser_outcome"],
            "last_browser_budget": stats["last_browser_budget"],
            "cookie_names": list(reddit_cookie_name_summary(jar_names)),
            "has_cookie_evidence": reddit_has_cookie_evidence(jar_names),
            "app_reads": stats["app_reads"],
            "app_token_mints": stats["app_token_mints"],
            "app_fallbacks": stats["app_fallbacks"],
            "app_last_outcome": stats["app_last_outcome"],
            "app_last_status": stats["app_last_status"],
        }
