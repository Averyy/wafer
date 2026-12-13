"""wafer reads environment proxies exactly as wreq does, and wreq goes there.

``EnvProxies`` reads HTTP_PROXY / HTTPS_PROXY / ALL_PROXY and NO_PROXY by
wreq's rules, and every transport (wreq, native TLS, AIA, Opera Mini, the
browser) follows it. Each row sends one request with a bare wreq client on
loopback, which reads the environment itself, and checks that ``EnvProxies``
names the server wreq used; then the same request through a session, whose
wreq is handed that reading (``EnvProxies.wreq_proxy_kwargs``). A wreq
upgrade that changes the rules fails here first.

A bare wreq 0.13.1+ client also reads the OS proxy settings for a scheme the
environment leaves unset, so on a machine that has some the bare-client half
of a row is skipped; the session half never depends on them.
"""

import asyncio
import datetime
import os
import socket
import sys
import threading
import urllib.request
from ipaddress import ip_address
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import pytest
import wreq.blocking
from wreq import DnsOptions

from wafer import AsyncSession, ConnectionFailed, SyncSession
from wafer._proxy import UNKNOWN, EnvProxies, proxy_authorization

_HOSTS = ("a.test", "b.a.test", "xa.test")


@pytest.fixture(scope="module")
def servers():
    """Three raw loopback listeners: two proxies and the origin. Each records
    (its tag, the Proxy-Authorization sent) for every connection and answers
    an HTTP request."""
    seen: list[str] = []
    ports = {}
    socks = []

    def listen(tag):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(16)
        socks.append(s)

        def loop():
            while True:
                try:
                    conn, _ = s.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(2)
                    try:
                        first = conn.recv(4096)
                    except OSError:
                        continue
                    auth = None
                    for line in first.split(b"\r\n")[1:]:
                        name, _, value = line.partition(b":")
                        if name.strip().lower() == b"proxy-authorization":
                            auth = value.strip().decode()
                    seen.append((tag, auth))
                    if first[:3] == b"GET":
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                            b"Connection: close\r\n\r\n"
                        )

        threading.Thread(target=loop, daemon=True).start()
        ports[tag] = s.getsockname()[1]

    for tag in ("PROXY", "PROXY2", "ORIGIN"):
        listen(tag)
    yield ports, seen
    for s in socks:
        s.close()


def _clear_proxy_env(monkeypatch):
    for name in list(os.environ):
        if "proxy" in name.lower() or name == "REQUEST_METHOD":
            monkeypatch.delenv(name)


def _os_proxies() -> bool:
    """Whether this machine has OS proxy settings a bare wreq client reads."""
    reader = {
        "darwin": getattr(urllib.request, "getproxies_macosx_sysconf", None),
        "win32": getattr(urllib.request, "getproxies_registry", None),
    }.get(sys.platform)
    if reader is None:
        return False
    try:
        found = reader()
    except Exception:
        return True  # unreadable: do not trust a bare client here
    return bool(found.get("http") or found.get("https"))


def _pinned_dns():
    opts = DnsOptions()
    for host in _HOSTS:
        opts.add_resolve(host, [ip_address("127.0.0.1")])
    return opts


# (env, url): "{P}"/"{P2}"/"{O}" are the ports of PROXY, PROXY2 and ORIGIN.
_ROWS = {
    "ALL is the fallback": ({"ALL_PROXY": "http://127.0.0.1:{P}"}, "http://a.test:{O}/"),
    "HTTP over ALL": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "ALL_PROXY": "http://127.0.0.1:{P2}"},
        "http://a.test:{O}/",
    ),
    "HTTPS_PROXY is not for http": ({"HTTPS_PROXY": "http://127.0.0.1:{P}"}, "http://a.test:{O}/"),
    "HTTPS over ALL for https": (
        {"HTTPS_PROXY": "http://127.0.0.1:{P}", "ALL_PROXY": "http://127.0.0.1:{P2}"},
        "https://a.test:{O}/",
    ),
    "lowercase alone": ({"http_proxy": "http://127.0.0.1:{P}"}, "http://a.test:{O}/"),
    "uppercase over lowercase": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "http_proxy": "http://127.0.0.1:{P2}"},
        "http://a.test:{O}/",
    ),
    "empty uppercase hides lowercase": (
        {"HTTP_PROXY": "", "http_proxy": "http://127.0.0.1:{P2}"},
        "http://a.test:{O}/",
    ),
    "empty value falls back to ALL": (
        {"HTTP_PROXY": "", "ALL_PROXY": "http://127.0.0.1:{P}"},
        "http://a.test:{O}/",
    ),
    "invalid value falls back to ALL": (
        {"HTTP_PROXY": "not a url", "ALL_PROXY": "http://127.0.0.1:{P}"},
        "http://a.test:{O}/",
    ),
    "unknown scheme falls back to ALL": (
        {"HTTP_PROXY": "ftp://127.0.0.1:{P2}", "ALL_PROXY": "http://127.0.0.1:{P}"},
        "http://a.test:{O}/",
    ),
    "no scheme is http": ({"HTTP_PROXY": "127.0.0.1:{P}"}, "http://a.test:{O}/"),
    "CGI ignores them all": (
        {"REQUEST_METHOD": "GET", "HTTP_PROXY": "http://127.0.0.1:{P}",
         "ALL_PROXY": "http://127.0.0.1:{P2}"},
        "http://a.test:{O}/",
    ),
    "CGI even when empty": (
        {"REQUEST_METHOD": "", "HTTP_PROXY": "http://127.0.0.1:{P}"},
        "http://a.test:{O}/",
    ),
    "loopback is not implicit": ({"HTTP_PROXY": "http://127.0.0.1:{P}"}, "http://127.0.0.1:{O}/"),
    "NO_PROXY exact": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "a.test"},
        "http://a.test:{O}/",
    ),
    "NO_PROXY subdomain": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "a.test"},
        "http://b.a.test:{O}/",
    ),
    "NO_PROXY is not a suffix match": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "a.test"},
        "http://xa.test:{O}/",
    ),
    "NO_PROXY leading dot covers the name itself": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": ".a.test"},
        "http://a.test:{O}/",
    ),
    "NO_PROXY bare suffix": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "test"},
        "http://a.test:{O}/",
    ),
    "NO_PROXY list, spaces and case": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "foo.test, A.TEST"},
        "http://a.test:{O}/",
    ),
    "NO_PROXY star": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "*"},
        "http://a.test:{O}/",
    ),
    "NO_PROXY star is not for IP hosts": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "*"},
        "http://127.0.0.1:{O}/",
    ),
    "NO_PROXY *.x never matches": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "*.a.test"},
        "http://b.a.test:{O}/",
    ),
    "NO_PROXY CIDR": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "127.0.0.5/8"},
        "http://127.0.0.1:{O}/",
    ),
    "NO_PROXY IP": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "127.0.0.1"},
        "http://127.0.0.1:{O}/",
    ),
    "NO_PROXY name is not for IP hosts": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "localhost"},
        "http://127.0.0.1:{O}/",
    ),
    # Entries Python reads and wreq does not, which sent wafer's other
    # transports direct while wreq used the proxy: str.strip() removes
    # \x1c-\x1f (Rust's trim keeps them), and ip_network takes a prefix
    # with extra leading zeros and an IPv6 zone id.
    "NO_PROXY keeps an information separator": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "a.test\x1f"},
        "http://a.test:{O}/",
    ),
    "NO_PROXY prefix wreq cannot read": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "127.0.0.1/032"},
        "http://127.0.0.1:{O}/",
    ),
    "NO_PROXY zone id": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "::1%lo0"},
        "http://[::1]:{O}/",
    ),
    "NO_PROXY host:port never matches": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "a.test:{O}"},
        "http://a.test:{O}/",
    ),
    "lowercase no_proxy alone": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "no_proxy": "a.test"},
        "http://a.test:{O}/",
    ),
    "NO_PROXY over no_proxy": (
        {
            "HTTP_PROXY": "http://127.0.0.1:{P}",
            "NO_PROXY": "zzz.test",
            "no_proxy": "a.test",
        },
        "http://a.test:{O}/",
    ),
    "empty NO_PROXY hides no_proxy": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "", "no_proxy": "a.test"},
        "http://a.test:{O}/",
    ),
    # Bytes that are not UTF-8: wreq passes the name over (std::env::var).
    "NO_PROXY that is not UTF-8 is passed over": (
        {"HTTP_PROXY": "http://127.0.0.1:{P}", "NO_PROXY": "\udcffa.test",
         "no_proxy": "a.test"},
        "http://a.test:{O}/",
    ),
    "no scheme with credentials": (
        {"HTTP_PROXY": "us%40er:p%3Aw@127.0.0.1:{P}"},
        "http://a.test:{O}/",
    ),
    "an empty userinfo is still credentials": (
        {"HTTP_PROXY": "http://@127.0.0.1:{P}"},
        "http://a.test:{O}/",
    ),
    "a socks proxy with an empty port is ignored": (
        {"HTTP_PROXY": "socks5h://127.0.0.1:", "ALL_PROXY": "http://127.0.0.1:{P}"},
        "http://a.test:{O}/",
    ),
    # Whatever follows the "#" is never read: wafer called a space in it no
    # proxy (direct) and non-ASCII one it cannot read.
    "a fragment is dropped unread": (
        {"HTTP_PROXY": "http://u:pw@127.0.0.1:{P}/#é x"},
        "http://a.test:{O}/",
    ),
}


@pytest.mark.parametrize("row", list(_ROWS))
def test_env_proxy_resolution_matches_wreq(servers, monkeypatch, row):
    ports, seen = servers
    env, url = _ROWS[row]
    fill = {"P": ports["PROXY"], "P2": ports["PROXY2"], "O": ports["ORIGIN"]}
    _clear_proxy_env(monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value.format(**fill))
    url = url.format(**fill)

    expected = EnvProxies.from_environ().for_url(url)
    assert expected is not UNKNOWN
    # Where it goes, and the credentials every other transport would send.
    tags = {port: tag for tag, port in ports.items()}
    want = (
        [("ORIGIN", None)]
        if expected is None
        else [(tags[urlsplit(expected).port], proxy_authorization(expected))]
    )

    if not _os_proxies():
        client = wreq.blocking.Client(dns_options=_pinned_dns())
        seen.clear()
        try:
            client.get(url, timeout=datetime.timedelta(seconds=3))
        except Exception:
            pass  # an https request to a plain listener fails after reaching it
        assert seen == want, "a bare wreq client"

    # A session hands wreq EnvProxies' reading; the test hosts are pinned the
    # way resolve= would, without resolve= (which turns proxies off).
    build = SyncSession._build_client_kwargs
    monkeypatch.setattr(
        SyncSession,
        "_build_client_kwargs",
        lambda self: {**build(self), "dns_options": _pinned_dns()},
    )
    session = SyncSession(max_retries=0, max_rotations=0)
    seen.clear()
    try:
        session.get(url, timeout=3)
    except Exception:
        pass
    assert seen == want, "a session"


def test_a_socks_proxy_without_a_port_is_1080(monkeypatch):
    seen: list[bytes] = []
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(("127.0.0.1", 1080))
    except OSError:
        listener.close()
        pytest.skip("127.0.0.1:1080 is taken")
    listener.listen(4)

    def accept():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    seen.append(conn.recv(16)[:1])
                except OSError:
                    pass

    threading.Thread(target=accept, daemon=True).start()
    _clear_proxy_env(monkeypatch)
    monkeypatch.setenv("ALL_PROXY", "socks5h://127.0.0.1")
    url = "http://127.0.0.1:9/"
    try:
        assert EnvProxies.from_environ().for_url(url) == "socks5h://127.0.0.1:1080"
        if not _os_proxies():
            with pytest.raises(Exception):
                wreq.blocking.Client().get(url, timeout=datetime.timedelta(seconds=3))
            assert seen == [b"\x05"], "a bare wreq client"
        seen.clear()
        with pytest.raises(ConnectionFailed):
            SyncSession(max_retries=0, max_rotations=0).get(url, timeout=3)
        assert seen == [b"\x05"], "a session"  # a SOCKS5 greeting
    finally:
        listener.close()


@pytest.fixture
def socks_relay(origin):
    """A minimal SOCKS4/SOCKS5 proxy on 127.0.0.1 that relays to the origin.
    It records the address each CONNECT asks for and refuses an IPv6 one,
    as a proxy without IPv6 does. Yields its port, the asks and the origin's
    port."""
    import struct

    origin_port, _hits = origin
    asked: list[str] = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)

    def relay(conn):
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = conn.recv(65536)
            if not chunk:
                return
            head += chunk
        with socket.create_connection(("127.0.0.1", origin_port)) as upstream:
            upstream.sendall(head)
            while chunk := upstream.recv(65536):  # the origin closes
                conn.sendall(chunk)

    def handle(conn):
        with conn:
            conn.settimeout(3)
            first = conn.recv(512)
            if first[:1] == b"\x04":  # SOCKS4: VN CD PORT IPv4 USERID NUL
                asked.append(socket.inet_ntoa(first[4:8]))
                conn.sendall(b"\x00\x5a" + b"\x00" * 6)
                relay(conn)
                return
            conn.sendall(b"\x05\x00")  # SOCKS5, no authentication
            request = conn.recv(512)
            if request[3] == 4:
                asked.append(socket.inet_ntop(socket.AF_INET6, request[4:20]))
                conn.sendall(b"\x05\x04\x00\x01" + b"\x00" * 6)  # unreachable
                return
            asked.append(socket.inet_ntoa(request[4:8]))
            conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 4 + struct.pack(">H", 0))
            relay(conn)

    def accept():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield listener.getsockname()[1], asked, origin_port
    finally:
        listener.close()


@pytest.mark.parametrize("route", ["proxy=", "ALL_PROXY"])
@pytest.mark.parametrize("scheme", ["socks4", "socks5"])
def test_a_local_dns_socks_proxy_is_asked_for_ipv4(
    socks_relay, monkeypatch, scheme, route
):
    # wreq resolves the target itself for these and asks the proxy for the
    # first address. The OS resolver (wreq 0.13.1's default) puts ::1 first
    # for localhost, and AAAA first for a dual-stack host with global IPv6:
    # SOCKS4 cannot carry it and failed before sending anything, and SOCKS5
    # was refused with no IPv4 retry.
    port, asked, origin_port = socks_relay
    _clear_proxy_env(monkeypatch)
    proxy = f"{scheme}://127.0.0.1:{port}"
    if route == "ALL_PROXY":
        monkeypatch.setenv("ALL_PROXY", proxy)
        session = SyncSession(max_retries=0, max_rotations=0)
    else:
        session = SyncSession(proxy=proxy, max_retries=0, max_rotations=0)
    resp = session.get(f"http://localhost:{origin_port}/socks", timeout=5)
    assert resp.status_code == 200
    assert asked == ["127.0.0.1"]


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"HTTPS_PROXY": "http://127.0.0.1:9"},
        {"HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": "a.test"},
        {"ALL_PROXY": "socks5://127.0.0.1:9"},
    ],
)
def test_wreq_is_never_left_to_pick_a_proxy(monkeypatch, env):
    # Given neither, wreq 0.13.1+ reads the OS proxy settings (macOS System
    # Configuration, the Windows registry) for any scheme the environment
    # leaves unset; no other transport, and not the browser, follows them.
    _clear_proxy_env(monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    session = SyncSession()
    for kwargs in (
        session._build_client_kwargs(),
        session._reddit_app_client_kwargs("okhttp"),
        session._reddit_app_client_kwargs("cronet"),
    ):
        assert kwargs.get("no_proxy") is True or kwargs.get("proxies")


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_a_session_keeps_the_route_it_was_built_with(servers, monkeypatch, kind):
    # A proxy put in the environment after the session was built (a worker
    # setting HTTP_PROXY per job) moved wreq alone, at its next rotation: the
    # browser solver and the Reddit app's clients kept the route the session
    # was built with, so one session left from two addresses (2026-12-11).
    import contextlib

    ports, seen = servers
    _clear_proxy_env(monkeypatch)
    url = f"http://127.0.0.1:{ports['ORIGIN']}/"
    # rotate_every=1: every request goes on a rebuilt client.
    opts = dict(max_retries=0, max_rotations=0, rotate_every=1, timeout=5)
    proxy = f"http://127.0.0.1:{ports['PROXY']}"

    if kind == "sync":
        session = SyncSession(**opts)
        monkeypatch.setenv("HTTP_PROXY", proxy)
        del seen[:]
        with contextlib.suppress(Exception):
            session.get(url)
    else:

        async def run():
            session = AsyncSession(**opts)
            monkeypatch.setenv("HTTP_PROXY", proxy)
            del seen[:]
            with contextlib.suppress(Exception):
                await session.get(url)

        asyncio.run(run())
    assert [tag for tag, _ in seen] == ["ORIGIN"]


@pytest.mark.parametrize("between", ["\\@", "?x=@"], ids=["backslash", "query"])
@pytest.mark.parametrize("where", ["session", "request", "environment"])
def test_a_proxy_two_parsers_read_apart_is_refused(
    servers, monkeypatch, where, between
):
    # wreq (a WHATWG parser) reads this as PROXY; urllib.parse, which native
    # TLS, the AIA chase, Opera Mini and the browser's launch options read a
    # proxy with, as PROXY2: one session dialed both (2026-12-11).
    ports, seen = servers
    _clear_proxy_env(monkeypatch)
    proxy = f"http://127.0.0.1:{ports['PROXY']}{between}127.0.0.1:{ports['PROXY2']}"
    url = f"http://a.test:{ports['ORIGIN']}/"
    seen.clear()
    if where == "session":
        with pytest.raises(ValueError):
            SyncSession(proxy=proxy)
    elif where == "request":
        with pytest.raises(ValueError):
            SyncSession(max_retries=0).get(url, proxy=proxy, timeout=3)
    else:
        monkeypatch.setenv("HTTP_PROXY", proxy)
        with pytest.raises(ConnectionFailed):
            SyncSession(max_retries=0, max_rotations=0).get(url, timeout=3)
    assert seen == []


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize(
    "no_proxy,sent", [("other.test", False), ("127.0.0.1", True)]
)
def test_a_scheme_whose_proxy_cannot_be_read_is_not_sent_directly(
    origin, monkeypatch, kind, no_proxy, sent
):
    # A bare wreq ignores this value and connects directly; wafer's other
    # transports refuse a route they cannot place, and so does its wreq, at
    # once (it fails the same way every time), unless NO_PROXY sends the
    # host direct.
    port, hits = origin
    _clear_proxy_env(monkeypatch)
    monkeypatch.setenv("HTTP_PROXY", "http://prøxy.test:8080")
    monkeypatch.setenv("NO_PROXY", no_proxy)
    url = f"http://127.0.0.1:{port}/direct"
    assert (EnvProxies.from_environ().for_url(url) is None) is sent

    def get():
        if kind == "sync":
            return SyncSession(max_rotations=0).get(url, timeout=3)

        async def run():
            async with AsyncSession(max_rotations=0) as session:
                return await session.get(url, timeout=3)

        return asyncio.run(run())

    with patch("time.sleep") as sleep, patch(
        "asyncio.sleep", new_callable=AsyncMock
    ) as async_sleep:
        if sent:
            assert get().status_code == 200
            assert hits == ["/direct"]
            return
        with pytest.raises(ConnectionFailed, match="cannot read"):
            get()
    assert hits == []
    sleep.assert_not_called()  # no retry backoff
    async_sleep.assert_not_called()


@pytest.mark.parametrize(
    "env,url",
    [
        # wreq takes it as a proxy and fails to connect.
        ({"HTTP_PROXY": "http://127.0.0.1:99999"}, "http://a.test/"),
        # wreq matches NO_PROXY against its URL parser's form of these hosts
        # (punycode, a dotted-quad IPv4), which wafer does not reproduce.
        ({"HTTPS_PROXY": "http://127.0.0.1:9", "NO_PROXY": "foo.test"},
         "https://bücher.example/"),
        ({"HTTPS_PROXY": "http://127.0.0.1:9", "NO_PROXY": "foo.test"},
         "https://2130706433/"),
    ],
)
def test_a_route_wafer_cannot_place_is_unknown(monkeypatch, env, url):
    # wafer's own transports must not guess where it goes.
    _clear_proxy_env(monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert EnvProxies.from_environ().for_url(url) is UNKNOWN


@pytest.fixture
def origin():
    """A loopback origin; yields its port and the paths that reached it."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    hits: list[str] = []

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_address[1], hits
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize(
    "env,host",
    [
        ({"ALL_PROXY": "socks5://127.0.0.1:1"}, "127.0.0.1"),  # urllib has no SOCKS
        ({"ALL_PROXY": "http://127.0.0.1:99999"}, "127.0.0.1"),  # unreadable
        ({"ALL_PROXY": "http://127.0.0.1:9", "NO_PROXY": "foo.test"}, "127.1"),
    ],
)
def test_opera_mini_never_goes_around_a_proxy_it_cannot_use(
    origin, monkeypatch, env, host
):
    from wafer import ConnectionFailed, SyncSession
    from wafer._profiles import Profile

    port, hits = origin
    _clear_proxy_env(monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(ConnectionFailed):
        SyncSession(profile=Profile.OPERA_MINI, max_retries=0).get(
            f"http://{host}:{port}/direct"
        )
    assert hits == []


def test_native_tls_never_goes_around_an_unreadable_proxy(origin, monkeypatch):
    from unittest.mock import patch

    from wafer import ConnectionFailed, SyncSession

    port, hits = origin
    _clear_proxy_env(monkeypatch)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:99999")
    session = SyncSession(max_retries=0)
    # A host proven to need OpenSSL goes straight to the native transport.
    session._native_tls_domains.add("127.0.0.1")
    with patch("time.sleep"), pytest.raises(ConnectionFailed):
        session.get(f"http://127.0.0.1:{port}/direct")
    assert hits == []
