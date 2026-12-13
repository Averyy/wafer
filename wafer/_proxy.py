"""Which proxy a request leaves through, decided the way wreq decides it.

Every transport wafer runs (wreq, the native-TLS fallback, the AIA chase,
Opera Mini's urllib, the browser) has to leave by one route, or it shows the
origin the address the proxy hides. urllib's own reading differs (it ignores
ALL_PROXY, prefers lowercase names, has no CIDR entries, and on macOS reads
the system settings), so nothing here defers to it.

``EnvProxies`` reads HTTP_PROXY / HTTPS_PROXY / ALL_PROXY and NO_PROXY by the
rules wreq applies to them (measured on wreq 0.13 over loopback;
``tests/test_proxy_env.py`` holds it to them against a real wreq client).
wreq is never left to read them itself: given no proxies, wreq 0.13.1+ also
reads the OS proxy settings (macOS System Configuration, the Windows
registry), which nothing else here follows. ``wreq_proxy_kwargs`` hands it
this reading instead. A value wafer cannot place is ``UNKNOWN``, and a
request whose route is ``UNKNOWN`` is not sent rather than sent directly.
"""

import base64
import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import unquote, unquote_to_bytes, urlsplit
from urllib.request import ProxyHandler, _parse_proxy


class _Unknown:
    """A route wafer cannot name. Truthy, so a check for "is there a proxy"
    never reads it as a direct connection."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()

# Where wreq is sent for a scheme whose environment proxy wafer cannot read.
_REFUSING_PROXY = "http://127.0.0.1:0"

# Schemes wreq takes from the environment. http and https match in any case;
# the socks schemes only in lowercase (SOCKS5:// was ignored, measured).
_HTTPISH = ("http", "https")
_SOCKS = ("socks4", "socks4a", "socks5", "socks5h")
# A socks proxy with no port is 1080 (parse_env_uri in wreq's
# src/proxy/matcher.rs, measured).
_DEFAULT_PORTS = {"http": 80, "https": 443, **dict.fromkeys(_SOCKS, 1080)}
# A port Rust's u16 parser reads.
_RUST_PORT = re.compile(r"\+?[0-9]+")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")
_HOST = re.compile(r"[a-z0-9._~-]+")
# The WHATWG URL parser wreq uses reads a host whose last label is a number
# as an IPv4 address in some other spelling (127.1, 0x7f.1).
_NUMERIC_LABEL = re.compile(r"(?:\d+|0x[0-9a-f]*)")
# scheme://[userinfo@]host[:port], then the path, query or fragment: the
# form wreq's WHATWG parser and urllib.parse read as the same proxy.
_PLAIN_PROXY_RE = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^/\\?#]*@)?[^/\\?#@%]+(?:/|\Z)"
)


def proxy_read_alike(url: str) -> bool:
    """Whether wreq (a WHATWG parser) and urllib.parse, which the transports
    that are not wreq read a proxy URL with (native TLS, the AIA chase,
    Opera Mini, the browser's launch options), read *url* as one proxy.

    Not when it holds a backslash, which WHATWG reads as "/":
    ``http://127.0.0.1:A\\@127.0.0.1:B`` is port A to wreq and B to
    urllib, so wreq dialed one proxy and the rest the other (loopback,
    2026-12-11); whitespace or a control character, which WHATWG drops; a
    "%" in the host, which WHATWG decodes; non-ASCII; a "?" or "#" right
    after the host, which urllib.request reads on past (it took
    ``http://p.test:8080?x=@west.test:81`` for west.test:81, and sent it the
    password); or no "//" after the scheme (``http:127.0.0.1:8080`` is a proxy
    to wreq and none to urllib).
    """
    if not url.isascii() or any(ch <= " " or ch == "\x7f" for ch in url):
        return False
    return _PLAIN_PROXY_RE.match(url) is not None


def _proxy_url(value: str):
    """The proxy one variable's *value* names: a normalized URL, None when
    wreq ignores the value (so the next variable applies), or UNKNOWN."""
    if "://" in value:
        # wreq's URI parser ends the authority at "/", "?" or "#" and drops
        # a fragment unread: spaces, non-ASCII or controls after the "#" do
        # not stop it using the proxy (wreq 0.13.1, loopback, 2026-12-11).
        scheme, rest = value.split("://", 1)
        value = f"{scheme}://{rest.partition('#')[0]}"
    if value == "" or any(ch.isspace() for ch in value):
        return None
    if not value.isascii() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return UNKNOWN
    if "://" in value:
        scheme, rest = value.split("://", 1)
    else:
        # A bare [user[:password]@]host[:port] is an http proxy. wreq ignores
        # one with a path, query or fragment and goes direct (measured); the
        # value names a proxy all the same, so it is not sent around it.
        if any(ch in value for ch in "/?#"):
            return UNKNOWN
        scheme, rest = "http", value
    if scheme.lower() in _HTTPISH:
        scheme = scheme.lower()
    elif scheme not in _SOCKS:
        # An unknown scheme, or a socks one in capitals, is ignored.
        return None if _SCHEME.fullmatch(scheme) else UNKNOWN
    if not proxy_read_alike(f"{scheme}://{rest}"):
        # wreq would be handed one proxy and the other transports another.
        return UNKNOWN
    if scheme in _SOCKS:
        port_text = _port_text(rest.partition("/")[0].partition("?")[0])
        if port_text is not None and not (
            _RUST_PORT.fullmatch(port_text) and int(port_text) <= 0xFFFF
        ):
            # wreq appends ":1080" to a socks authority whose port it cannot
            # read, which then does not parse: the value is ignored
            # (socks5h://host: and socks5h://host:99999, measured).
            return None
    try:
        parts = urlsplit(f"{scheme}://{rest}")
        port = parts.port
    except ValueError:
        # wreq takes an http(s) proxy with an out-of-range or unreadable
        # port as one that goes nowhere (measured).
        return UNKNOWN
    if not parts.netloc:
        return None
    host = parts.hostname
    if not host:
        return UNKNOWN
    if port is None:
        port = _DEFAULT_PORTS.get(scheme)
    if not port:
        return UNKNOWN
    try:
        if ipaddress.ip_address(host).version == 6:
            host = f"[{host}]"
    except ValueError:
        if not _HOST.fullmatch(host):
            return UNKNOWN
    # An empty userinfo is kept: wreq sends "Basic Og==" (":") for
    # http://@host, measured.
    userinfo = parts.netloc.rpartition("@")[0] + "@" if "@" in parts.netloc else ""
    return f"{scheme}://{userinfo}{host}:{port}"


def _port_text(authority: str) -> str | None:
    """The port as written in *authority* ("" for "host:"), or None when it
    names none."""
    hostport = authority.rpartition("@")[2]
    if hostport.startswith("["):
        after = hostport.partition("]")[2]
        return after[1:] if after.startswith(":") else None
    return hostport.partition(":")[2] if ":" in hostport else None


def _first_set(environ: Mapping[str, str], *names: str) -> tuple[str, str | None]:
    """The first of *names* that is set, empty or not, and its value: a set
    but empty HTTP_PROXY hides http_proxy. A value that is not valid Unicode
    (bytes that are not UTF-8, which Python holds as lone surrogates) is
    passed over for the next name, as wreq's ``std::env::var`` passes it
    over. ``("", None)`` when none is."""
    for name in names:
        value = environ.get(name)
        if value is None:
            continue
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            continue
        return name, value
    return "", None


# What Rust's str::trim removes: Unicode White_Space. Python's str.strip()
# also removes \x1c-\x1f, which wreq keeps, so "name.test\x1f" was a bypass to
# wafer and a dead entry to wreq.
_RUST_WHITESPACE = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
    "\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)
# The most digits wreq's network parser (the ipnet crate) reads in a prefix:
# "127.0.0.0/08" and "::/000" are networks to it, "/008" and "/0000" are not
# (wreq 0.13.0 and 0.13.1, loopback, 2026-12-11).
_PREFIX_DIGITS = {4: 2, 6: 3}


def _no_proxy_network(part: str):
    """*part* as the address or network wreq reads it, or None when wreq
    takes it for a name. Python reads more than wreq: a zone id (``::1%lo0``)
    and a prefix with extra leading zeros (``/032``), which wreq takes for
    names that match no IP host. wreq proxied a request such an entry sent
    direct here (loopback, 2026-12-11)."""
    address, slash, prefix = part.partition("/")
    if "%" in address:
        return None
    try:
        version = ipaddress.ip_address(address).version
    except ValueError:
        return None
    if slash and not (
        prefix.isascii()
        and prefix.isdigit()
        and len(prefix) <= _PREFIX_DIGITS[version]
    ):
        return None
    try:
        return ipaddress.ip_network(part, strict=False)
    except ValueError:
        return None


def _no_proxy_entries(value: str | None):
    """NO_PROXY as (networks, names), read as wreq reads it, or None when an
    entry is not ASCII (wafer cannot match it the way wreq does)."""
    networks: list = []
    names: list[str] = []
    for part in (value or "").split(","):
        part = part.strip(_RUST_WHITESPACE)
        if not part:
            continue
        if not part.isascii():
            return None
        network = _no_proxy_network(part)
        if network is not None:
            networks.append(network)
        else:
            names.append(part.lower())
    return tuple(networks), tuple(names)


def _name_matches(host: str, entry: str) -> bool:
    """One NO_PROXY name against a host, as wreq matches it: the name itself
    and its subdomains ('a.test' and '.a.test' alike), never a longer name
    ending in it; '*' is every name. 'host:port' and '*.x' never match."""
    if entry == host or (entry.startswith(".") and entry[1:] == host):
        return True
    if host.endswith(entry):
        return entry.startswith(".") or (
            len(host) > len(entry) and host[-len(entry) - 1] == "."
        )
    return entry == "*"


@dataclass(frozen=True)
class EnvProxies:
    """The environment's proxies, read once, as a wreq client built from the
    same environment would use them."""

    # Kept out of repr: a proxy URL can carry credentials.
    http: object = field(default=None, repr=False)
    https: object = field(default=None, repr=False)
    # (networks, names), or None when NO_PROXY could not be read.
    no_proxy: object = field(default=((), ()))
    # NO_PROXY as given, for wreq to match itself (wreq_proxy_kwargs).
    no_proxy_value: str = ""
    # The variable each slot was read from ("" for none), for messages.
    http_from: str = ""
    https_from: str = ""

    @classmethod
    def from_environ(cls, environ: Mapping[str, str] | None = None) -> "EnvProxies":
        environ = os.environ if environ is None else environ
        if "REQUEST_METHOD" in environ:
            # CGI: the request's own headers arrive as HTTP_* variables, so
            # wreq reads no proxy variable at all (set but empty included).
            return cls()

        def read(*names):
            name, value = _first_set(environ, *names)
            return (None, "") if value is None else (_proxy_url(value), name)

        fallback = read("ALL_PROXY", "all_proxy")
        http = read("HTTP_PROXY", "http_proxy")
        https = read("HTTPS_PROXY", "https_proxy")
        if http[0] is None:
            http = fallback
        if https[0] is None:
            https = fallback
        no_proxy = _first_set(environ, "NO_PROXY", "no_proxy")[1]
        return cls(
            http=http[0],
            https=https[0],
            no_proxy=_no_proxy_entries(no_proxy),
            no_proxy_value=no_proxy or "",
            http_from=http[1] if http[0] is not None else "",
            https_from=https[1] if https[0] is not None else "",
        )

    def wreq_proxy_kwargs(self) -> dict:
        """The wreq client options that send every request where ``for_url``
        says: ``proxies`` with one ``Proxy`` per scheme that has one, carrying
        NO_PROXY as its exclusion list, or ``no_proxy=True`` when neither
        has. A slot wafer cannot read gets a proxy that refuses every
        connection, so wreq never sends it directly.

        Either option stops wreq reading the environment and the OS proxy
        settings itself. A ``Proxy.http``/``Proxy.https`` with
        ``exclusion=`` is matched by the same code as wreq's environment
        proxies, and sent the same ``Proxy-Authorization`` (wreq 0.13.1,
        loopback, 2026-12-11).
        """
        from wreq import Proxy

        proxies = []
        for factory, slot in ((Proxy.http, self.http), (Proxy.https, self.https)):
            if slot is None:
                continue
            proxy = None
            if slot is not UNKNOWN:
                try:
                    proxy = factory(slot, exclusion=self.no_proxy_value)
                except Exception:
                    # Not seen: wreq took every form tried (http, socks4/5/5h,
                    # userinfo, IPv6). A failure is no reason to go direct.
                    proxy = None
            # Port 0 cannot be connected to: the request fails, as the other
            # transports fail one whose route is UNKNOWN. A NO_PROXY host
            # still goes direct, as for_url sends it.
            proxies.append(
                proxy
                if proxy is not None
                else factory(_REFUSING_PROXY, exclusion=self.no_proxy_value)
            )
        return {"proxies": proxies} if proxies else {"no_proxy": True}

    def for_url(self, url: str):
        """The proxy URL a request to *url* uses, None for a direct
        connection, or UNKNOWN."""
        try:
            parts = urlsplit(url)
            host = parts.hostname
        except ValueError:
            return UNKNOWN
        slot = {"http": self.http, "https": self.https}.get(parts.scheme.lower())
        if slot is None or not host:
            return slot
        bypassed = self._bypassed(host)
        if bypassed is None:
            return UNKNOWN
        return None if bypassed else slot

    def _bypassed(self, host: str) -> bool | None:
        if self.no_proxy is None:
            return None
        networks, names = self.no_proxy
        if not networks and not names:
            return False
        host = host.lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None:
            # An IP host matches address and CIDR entries only ('*' too is
            # a name, measured).
            return any(
                address.version == net.version and address in net for net in networks
            )
        last_label = host.rstrip(".").rsplit(".", 1)[-1]
        if not host.isascii() or _NUMERIC_LABEL.fullmatch(last_label):
            # An IDN or an IPv4 address in another spelling: wreq matches the
            # form its URL parser makes of it, which this does not reproduce.
            return None
        return any(_name_matches(host, entry) for entry in names)


def wreq_resolves_for_proxy(proxy) -> bool:
    """Whether wreq resolves the target itself for *proxy* (a URL string):
    ``socks4://`` and ``socks5://``, for which it asks the proxy for one
    address; ``socks4a://`` and ``socks5h://`` send the name, http(s) the
    URL (``connect_via_proxy`` in wreq's src/conn/connector.rs)."""
    if not isinstance(proxy, str) or "://" not in proxy:
        return False
    return proxy.split("://", 1)[0].lower() in ("socks4", "socks5")


def proxy_authorization(proxy: str) -> str | None:
    """The ``Basic`` credentials wreq sends *proxy*, or None.

    Any userinfo counts, even an empty one: wreq 0.13 sent ``user:`` for
    ``http://user@...``, ``:pw`` for ``http://:pw@...`` and ``:`` for
    ``http://@...``, each part percent-decoded to its bytes (loopback,
    2026-12-10). urllib's own handler sends nothing unless both parts are
    non-empty, so a username-only proxy answered 407.
    """
    try:
        user, password = _parse_proxy(proxy)[1:3]
    except ValueError:
        return None
    if user is None:
        return None
    pair = unquote_to_bytes(user) + b":" + unquote_to_bytes(password or "")
    return "Basic " + base64.b64encode(pair).decode("ascii")


def is_http_proxy(proxy) -> bool:
    """Whether *proxy* is a plain http:// proxy, the only kind http.client
    and urllib can reach (CONNECT for https, absolute form for http)."""
    if not isinstance(proxy, str):
        return False
    try:
        parts = urlsplit(proxy)
    except ValueError:
        return False
    return parts.scheme.lower() == "http" and bool(parts.hostname)


class SessionProxyHandler(ProxyHandler):
    """The given proxy for every request.

    urllib's own handler skips its proxy for any host NO_PROXY or the macOS
    proxy exceptions (*.local, 169.254/16) list, and those requests left from
    the real address. wreq's Proxy.all ignores both; so does this.

    The proxy's credentials belong to this hop alone. urllib's handler adds
    them as an ordinary header, which a redirect copies to the next hop: an
    http to https upgrade then sent the HTTP proxy's credentials to the HTTPS
    proxy, or with none to the site itself (loopback, 2026-12-10). Each hop
    through a proxy gets them again here, and urllib moves them into the
    CONNECT when it tunnels.
    """

    def proxy_open(self, req, proxy, type):
        orig_type = req.type
        proxy_type, _user, _password, hostport = _parse_proxy(proxy)
        if proxy_type is None:
            proxy_type = orig_type
        credentials = proxy_authorization(proxy)
        if credentials:
            req.add_unredirected_header("Proxy-authorization", credentials)
        req.set_proxy(unquote(hostport), proxy_type)
        if orig_type == proxy_type or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)


class EnvProxyHandler(SessionProxyHandler):
    """The environment's proxies for urllib, by wreq's rules (``EnvProxies``).

    Replaces urllib's own environment handler. A request whose proxy is not
    a plain http:// one urllib can reach, or is UNKNOWN, fails with
    ``ConnectionFailed``: sent directly, it would leave from the address the
    proxy hides.
    """

    def __init__(self, env: EnvProxies):
        super().__init__({})
        self._env = env

    def http_open(self, req):
        return self._route(req)

    def https_open(self, req):
        return self._route(req)

    def _route(self, req):
        proxy = self._env.for_url(req.full_url)
        if proxy is None:
            return None
        if not is_http_proxy(proxy):
            from wafer._errors import ConnectionFailed

            raise ConnectionFailed(
                req.full_url,
                "the environment's proxy for this URL "
                + (
                    "could not be read"
                    if proxy is UNKNOWN
                    else "is not an http:// proxy, the only kind urllib can reach"
                ),
            )
        return self.proxy_open(req, proxy, req.type)
