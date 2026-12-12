"""wafer's Safari identities against Safari's own captures: Profile.SAFARI's
ClientHello (wafer/_safari.py) and both identities' plain-http requests."""

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from wafer import Profile, SyncSession
from wafer._errors import WaferError

# Safari 26.6.2 on an M4 MacBook (macOS 26.6.2), as the pingly.us.kg echo saw
# a cold connection over the public internet, 2026-12-10.
_SAFARI_JA4_R = (
    "t13d2014h2_000a,002f,0035,009c,009d,1301,1302,1303,c008,c009,c00a,c012,"
    "c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,"
    "001b,0023,002b,002d,0033,ff01_0904,0905,0906,0403,0804,0401,0503,0805,"
    "0501,0806,0601"
)
# Its next connection, which resumed: pre_shared_key (0029) added.
_SAFARI_RESUMED_JA4_R = (
    "t13d2015h2_000a,002f,0035,009c,009d,1301,1302,1303,c008,c009,c00a,c012,"
    "c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,"
    "001b,0023,0029,002b,002d,0033,ff01_0904,0905,0906,0403,0804,0401,0503,"
    "0805,0501,0806,0601"
)
_SAFARI_CIPHERS = [
    "1301", "1302", "1303", "c02c", "c02b", "cca9", "c030", "c02f", "cca8",
    "c00a", "c009", "c014", "c013", "009d", "009c", "0035", "002f", "c008",
    "c012", "000a",
]


def _grease(value: int) -> bool:
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def _u16s(data: bytes) -> list[int]:
    return [int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2)]


def _read_hello(conn: socket.socket) -> bytes:
    """The ClientHello handshake message, from as many records as it takes."""
    buf, message = b"", b""
    conn.settimeout(5)
    while True:
        while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], "big"):
            chunk = conn.recv(65536)
            if not chunk:
                return b""
            buf += chunk
        length = int.from_bytes(buf[3:5], "big")
        message += buf[5 : 5 + length]
        buf = buf[5 + length :]
        if len(message) >= 4 and len(message) >= 4 + int.from_bytes(
            message[1:4], "big"
        ):
            return message


def _parse(message: bytes) -> dict:
    body = message[4:]
    pos = 2 + 32
    pos += 1 + body[pos]
    size = int.from_bytes(body[pos : pos + 2], "big")
    ciphers = _u16s(body[pos + 2 : pos + 2 + size])
    pos += 2 + size
    pos += 1 + body[pos]
    end = pos + 2 + int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    extensions = []
    while pos < end:
        kind = int.from_bytes(body[pos : pos + 2], "big")
        size = int.from_bytes(body[pos + 2 : pos + 4], "big")
        extensions.append((kind, body[pos + 4 : pos + 4 + size]))
        pos += 4 + size
    return {"ciphers": ciphers, "extensions": extensions}


def _ja4_r(hello: dict) -> str:
    ciphers = [c for c in hello["ciphers"] if not _grease(c)]
    types = [t for t, _ in hello["extensions"] if not _grease(t)]
    data = dict(hello["extensions"])
    sigalgs = [s for s in _u16s(data[0x000D][2:]) if not _grease(s)]
    alpn = data[0x0010][3 : 3 + data[0x0010][2]].decode()
    return "_".join(
        [
            f"t13{'d' if 0 in types else 'i'}{len(ciphers):02d}{len(types):02d}"
            f"{alpn[0]}{alpn[-1]}",
            ",".join(sorted(f"{c:04x}" for c in ciphers)),
            ",".join(sorted(f"{t:04x}" for t in types if t not in (0, 0x10))),
            ",".join(f"{s:04x}" for s in sigalgs),
        ]
    )


def _safari_hellos(count: int) -> list[dict]:
    """ClientHellos of *count* fresh Profile.SAFARI sessions; the server
    closes each connection once it has read the hello."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(count)
    hellos: list[dict] = []

    def serve():
        for _ in range(count):
            conn, _ = srv.accept()
            with conn:
                message = _read_hello(conn)
            if message:
                hellos.append(_parse(message))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    url = f"https://safari.test:{srv.getsockname()[1]}/"
    try:
        for _ in range(count):
            with SyncSession(
                profile=Profile.SAFARI,
                resolve={"safari.test": ["127.0.0.1"]},
                max_retries=0,
            ) as session:
                with pytest.raises(WaferError):
                    session.get(url)
        thread.join(10)
    finally:
        srv.close()
    return hellos


def test_the_safari_profile_sends_safari_26_6_2s_client_hello():
    # Until 2026-12-10 wafer sent Safari 26.2/26.3's shape
    # (t13d1414h2_ecfee8bf6ab3_bc9a4605e104: 14 ciphers, no ML-DSA) in one
    # fixed extension order.
    hellos = _safari_hellos(3)
    assert len(hellos) == 3
    for hello in hellos:
        assert _ja4_r(hello) == _SAFARI_JA4_R
        ciphers = hello["ciphers"]
        assert _grease(ciphers[0])
        assert [f"{c:04x}" for c in ciphers[1:]] == _SAFARI_CIPHERS
        types = [t for t, _ in hello["extensions"]]
        assert _grease(types[0]) and _grease(types[-1])
        assert not any(_grease(t) for t in types[1:-1])
        data = dict(hello["extensions"])
        assert _u16s(data[0x000A][2:])[1:] == [0x11EC, 0x001D, 0x0017, 0x0018]
    # A new extension order on every connection, as Safari draws one.
    orders = {tuple(t for t, _ in hello["extensions"][1:-1]) for hello in hellos}
    assert len(orders) == 3


def _trusted_tls(tmp_path, monkeypatch):
    """A server TLS context (ALPN http/1.1) whose certificate names 127.0.0.1
    and tls.test, from a CA that wafer trusts for the test."""
    import ssl

    import wreq

    import wafer._base as wafer_base
    from tests.test_headers import TestCallersOwnHeaderOrder

    first, ca, _ = TestCallersOwnHeaderOrder._tls_server(tmp_path)
    first.close()
    monkeypatch.setattr(
        wafer_base, "_SYSTEM_CERT_STORE", wreq.CertStore.from_pem_stack(ca)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")
    context.set_alpn_protocols(["http/1.1"])
    return context


def test_a_new_connection_to_the_same_server_resumes_as_safari_does(
    tmp_path, monkeypatch
):
    # Safari 26.6.2 resumes a TLS 1.3 session on its next connection to a
    # server and adds pre_shared_key after the closing GREASE
    # (t13d2015h2_a09f3c656075_de2ff5557b0e, pingly.us.kg, 2026-12-10). Until
    # 2026-12-11 wafer kept no session, so every connection went out cold.
    context = _trusted_tls(tmp_path, monkeypatch)
    srv = socket.create_server(("127.0.0.1", 0))
    hellos: list[dict] = []

    def serve():
        for _ in range(2):
            raw, _ = srv.accept()
            raw.settimeout(5)
            data = b""
            while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
                data = raw.recv(65536, socket.MSG_PEEK)
            hellos.append(_parse(data[5 : 5 + int.from_bytes(data[3:5], "big")]))
            # One response per connection, so the next request opens another.
            with context.wrap_socket(raw, server_side=True) as conn:
                while b"\r\n\r\n" not in conn.recv(65536):
                    pass
                conn.sendall(
                    b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
                )

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            resolve={"tls.test": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            for path in ("/a", "/b"):
                session.get(f"https://tls.test:{srv.getsockname()[1]}{path}")
        thread.join(10)
    finally:
        srv.close()
    cold, resumed = hellos
    assert _ja4_r(cold) == _SAFARI_JA4_R
    assert _ja4_r(resumed) == _SAFARI_RESUMED_JA4_R
    types = [t for t, _ in resumed["extensions"]]
    assert types[-1] == 0x0029 and _grease(types[-2]) and _grease(types[0])


# Safari's requests to a plain http:// address that is not loopback: Safari
# 26.6.2 on macOS 26.6.2 (two runs) and the iOS Simulator's Safari 26.5, on a
# LAN address, 2026-12-10. /a typed, /b and /r a script navigation from the
# previous page, /r answered 302 to /c, /p a form POST from /c.
_GET = [
    "Host", "User-Agent", "Upgrade-Insecure-Requests", "Accept", "Referer",
    "Accept-Language", "Priority", "Accept-Encoding", "Cookie", "Connection",
]
_MAC_FROM_A_PAGE = [
    "Host", "User-Agent", "Accept", "Upgrade-Insecure-Requests", "Referer",
    "Accept-Language", "Priority", "Accept-Encoding", "Cookie", "Connection",
]
_POST = [
    "Host", "Accept", "Origin", "Content-Type", "Upgrade-Insecure-Requests",
    "User-Agent", "Referer", "Content-Length", "Accept-Language", "Priority",
    "Accept-Encoding", "Cookie", "Connection",
]
_MAC_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/26.6.2 Safari/605.1.15"
)


def _plain_server(redirects=None):
    """A recording HTTP/1.1 server: (server, [(method, path, [(name, value)])]).
    /a sets a cookie, /r answers 302 to /c, and *redirects* maps more paths
    to (status, location)."""
    seen = []
    redirects = {"/r": (302, "/c"), **(redirects or {})}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.command, self.path, list(self.headers.items())))
            if self.path in redirects:
                status, location = redirects[self.path]
                self.send_response(status)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b"<!doctype html><title>page</title>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            if self.path == "/a":
                self.send_header("Set-Cookie", "sid=abc; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


@pytest.mark.parametrize(
    ("profile", "from_a_page"),
    [(Profile.SAFARI, _MAC_FROM_A_PAGE), (Profile.IOS_SAFARI, _GET)],
    ids=["macos", "ios"],
)
def test_plain_http_goes_as_safari_sends_it(profile, from_a_page):
    # Until 2026-12-10 both identities sent their https set here: Fetch
    # Metadata, br and zstd, no Upgrade-Insecure-Requests, a lowercase host
    # last, no Connection, and no Origin on the form POST.
    srv, seen = _plain_server()
    base = f"http://plain.example:{srv.server_address[1]}"
    try:
        with SyncSession(
            profile=profile,
            safari_locale="ca",
            resolve={"plain.example": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            ua = session.fingerprint_envelope()["user_agent"]
            for path in ("/a", "/b", "/r"):
                session.get(base + path)
            session.post(base + "/p", form={"q": "x"})
    finally:
        srv.shutdown()
        srv.server_close()
    expected = [
        ("GET", "/a", [n for n in _GET if n not in ("Referer", "Cookie")], None),
        ("GET", "/b", from_a_page, "/a"),
        ("GET", "/r", from_a_page, "/b"),
        ("GET", "/c", _GET, "/b"),
        ("POST", "/p", _POST, "/c"),
    ]
    assert [(method, path) for method, path, _ in seen] == [
        (method, path) for method, path, _, _ in expected
    ]
    for (_, _, headers), (_, _, names, referer) in zip(seen, expected):
        assert headers == _with_values(names, base, ua, referer)
    if profile is Profile.SAFARI:
        assert ua == _MAC_UA


def _with_values(names, base, ua, referer=None, **values):
    """(name, value) pairs for *names*, with Safari's plain-http values."""
    default = {
        "Host": base.split("://", 1)[1],
        "User-Agent": ua,
        "Upgrade-Insecure-Requests": "1",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-CA,en-US;q=0.9,en;q=0.8",
        "Priority": "u=0, i",
        "Accept-Encoding": "gzip, deflate",
        "Cookie": "sid=abc",
        "Connection": "keep-alive",
        "Origin": base,
        "Content-Type": "application/x-www-form-urlencoded",
        "Content-Length": "3",
        "Referer": base + (referer or ""),
        **values,
    }
    return [(name, default[name]) for name in names]


@pytest.fixture
def no_env_proxy(monkeypatch):
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(var, raising=False)
        monkeypatch.delenv(var.lower(), raising=False)


def _https_server(tmp_path, monkeypatch):
    """An HTTPS (HTTP/1.1 only) recorder on 127.0.0.1 that wafer trusts:
    (its base URL, the heads it saw as lists of lines, the server)."""
    import wreq

    import wafer._base as wafer_base
    from tests.test_headers import TestCallersOwnHeaderOrder

    server, ca, heads = TestCallersOwnHeaderOrder._tls_server(tmp_path)
    monkeypatch.setattr(
        wafer_base, "_SYSTEM_CERT_STORE", wreq.CertStore.from_pem_stack(ca)
    )
    return f"https://127.0.0.1:{server.getsockname()[1]}", heads, server


# WebKit 26.6.2 on macOS 26.6.2, driven in a WKWebView (the system WebKit
# Safari 26.6.2 runs on, not Safari itself), 2026-12-11. Its typed load,
# navigation from a page, 302 target and form POST to a LAN address matched
# Safari's captures above header for header; the rest was measured that way.
_MAC_HOP = [
    "Host", "Accept", "Content-Type", "Origin", "Priority",
    "Upgrade-Insecure-Requests", "Accept-Language", "Referer", "Content-Length",
    "User-Agent", "Accept-Encoding", "Cookie", "Connection",
]


def test_form_posts_and_their_307_hops_carry_origin(
    tmp_path, monkeypatch, no_env_proxy
):
    # Until 2026-12-11 a 307 hop went in the form POST's order, a hop from
    # http to https carried no Origin (WebKit: "null", as on any hop that
    # leaves the origin), and neither did a form POST over https.
    secure, heads, tls = _https_server(tmp_path, monkeypatch)
    srv, seen = _plain_server({"/r7": (307, "/c7"), "/r7s": (307, secure + "/c7s")})
    base = f"http://plain.example:{srv.server_address[1]}"
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            safari_locale="ca",
            resolve={"plain.example": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            ua = session.fingerprint_envelope()["user_agent"]
            session.get(base + "/a")
            session.post(base + "/r7", form={"q": "x"})
            session.post(base + "/r7s", form={"q": "x"})
            session.post(
                secure + "/p", form={"q": "x"}, headers={"Referer": secure + "/form"}
            )
    finally:
        srv.shutdown()
        srv.server_close()
        tls.close()
    assert [(method, path) for method, path, _ in seen] == [
        ("GET", "/a"), ("POST", "/r7"), ("POST", "/c7"), ("POST", "/r7s"),
    ]
    assert seen[1][2] == _with_values(_POST, base, ua, "/a")
    assert seen[2][2] == _with_values(_MAC_HOP, base, ua, "/a")
    assert ("Origin", base) in seen[3][2]
    origins = {
        head[0]: [line for line in head if line.lower().startswith("origin:")]
        for head in heads
    }
    assert origins == {
        "POST /c7s HTTP/1.1": ["Origin: null"],
        "POST /p HTTP/1.1": [f"Origin: {secure}"],
    }
    # The 307 hop from http into https, in the order WebKit gives a POST hop
    # after plain http (Upgrade-Insecure-Requests kept).
    [hop] = [head for head in heads if head[0] == "POST /c7s HTTP/1.1"]
    assert [line.split(":", 1)[0] for line in hop[1:]] == [
        "Host", "Content-Type", "Accept", "Sec-Fetch-Site", "Priority",
        "Accept-Language", "Sec-Fetch-Mode", "Origin", "User-Agent", "Referer",
        "Upgrade-Insecure-Requests", "Content-Length", "Sec-Fetch-Dest",
        "Accept-Encoding", "Connection",
    ]


@pytest.mark.parametrize("profile", [Profile.SAFARI, Profile.IOS_SAFARI])
def test_https_over_http1_goes_title_case_with_host_first(
    profile, tmp_path, monkeypatch, no_env_proxy
):
    # Until 2026-12-11 an https server that answered only HTTP/1.1 got wreq's
    # shape: lowercase names, host last, no Connection. WebKit sends its
    # HTTP/2 order there with Host first and Connection last (the iOS
    # identity's https set, whose order was never measured, has none).
    secure, heads, tls = _https_server(tmp_path, monkeypatch)
    try:
        with SyncSession(profile=profile, safari_locale="ca", max_retries=0) as session:
            ua = session.fingerprint_envelope()["user_agent"]
            session.get(secure + "/a")
    finally:
        tls.close()
    assert heads[0] == [
        "GET /a HTTP/1.1",
        f"Host: {secure.removeprefix('https://')}",
        "Sec-Fetch-Dest: document",
        f"User-Agent: {ua}",
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Sec-Fetch-Site: none",
        "Sec-Fetch-Mode: navigate",
        "Accept-Language: en-CA,en-US;q=0.9,en;q=0.8",
        "Priority: u=0, i",
        "Accept-Encoding: gzip, deflate, br, zstd",
        *(["Connection: keep-alive"] if profile is Profile.SAFARI else []),
    ]


def test_embed_requests_to_plain_http_go_as_webkit_sends_them():
    # Until 2026-12-11 they kept the https set: Fetch Metadata, br and zstd,
    # the navigation's Priority, lowercase names, host last, no Connection.
    srv, seen = _plain_server()
    base = f"http://plain.example:{srv.server_address[1]}"
    page = "http://page.example"
    kwargs = dict(
        profile=Profile.SAFARI,
        safari_locale="ca",
        embed_origin=page,
        resolve={"plain.example": ["127.0.0.1"]},
        max_retries=0,
    )
    try:
        with SyncSession(embed="xhr", **kwargs) as session:
            ua = session.fingerprint_envelope()["user_agent"]
            session.get(base + "/f")
            session.post(base + "/f", json={"a": 1})
        with SyncSession(embed="iframe", **kwargs) as session:
            session.get(base + "/i")
    finally:
        srv.shutdown()
        srv.server_close()
    fetch = {"Accept": "*/*", "Priority": "u=3, i", "Origin": page}
    assert [headers for _, _, headers in seen] == [
        _with_values(
            [
                "Host", "User-Agent", "Accept", "Origin", "Accept-Language",
                "Priority", "Accept-Encoding", "Connection",
            ],
            base, ua, **fetch,
        ),
        _with_values(
            [
                "Host", "User-Agent", "Accept", "Content-Type", "Origin",
                "Content-Length", "Accept-Language", "Priority", "Accept-Encoding",
                "Connection",
            ],
            base, ua, **fetch,
            **{"Content-Type": "application/json", "Content-Length": "7"},
        ),
        _with_values(
            [
                "Host", "User-Agent", "Accept", "Upgrade-Insecure-Requests",
                "Accept-Language", "Priority", "Accept-Encoding", "Connection",
            ],
            base, ua,
        ),
    ]


def test_loopback_http_goes_as_webkit_sends_it():
    # WebKit treats loopback as a secure context (Fetch Metadata) but offers
    # gzip and deflate alone over plain http and sends
    # Upgrade-Insecure-Requests to any http:// URL. Until 2026-12-11 wafer
    # sent its https set there: br and zstd, no Upgrade-Insecure-Requests.
    srv, seen = _plain_server()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with SyncSession(
            profile=Profile.SAFARI, safari_locale="ca", max_retries=0
        ) as session:
            ua = session.fingerprint_envelope()["user_agent"]
            for path in ("/a", "/b", "/r"):
                session.get(base + path)
            session.post(base + "/p", form={"q": "x"})
    finally:
        srv.shutdown()
        srv.server_close()
    fetch = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
    page = [
        "Host", "Accept", "Sec-Fetch-Site", "Upgrade-Insecure-Requests",
        "Sec-Fetch-Mode", "User-Agent", "Referer", "Sec-Fetch-Dest",
        "Accept-Language", "Priority", "Accept-Encoding", "Cookie", "Connection",
    ]
    expected = [
        (
            [
                "Host", "Sec-Fetch-Dest", "User-Agent", "Upgrade-Insecure-Requests",
                "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Accept-Language",
                "Priority", "Accept-Encoding", "Connection",
            ],
            None, "none",
        ),
        (page, "/a", "same-origin"),
        (page, "/b", "same-origin"),
        (
            [
                "Host", "Accept", "Sec-Fetch-Site", "Priority",
                "Upgrade-Insecure-Requests", "Sec-Fetch-Mode", "User-Agent",
                "Accept-Language", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
                "Cookie", "Connection",
            ],
            "/b", "same-origin",
        ),
        (
            [
                "Host", "Accept", "Content-Type", "Origin", "Sec-Fetch-Site",
                "Upgrade-Insecure-Requests", "Sec-Fetch-Mode", "User-Agent",
                "Referer", "Sec-Fetch-Dest", "Content-Length", "Accept-Language",
                "Priority", "Accept-Encoding", "Cookie", "Connection",
            ],
            "/c", "same-origin",
        ),
    ]
    assert [path for _, path, _ in seen] == ["/a", "/b", "/r", "/c", "/p"]
    for (_, _, headers), (names, referer, site) in zip(seen, expected):
        assert headers == _with_values(
            names, base, ua, referer, **fetch, **{"Sec-Fetch-Site": site}
        )


@pytest.mark.parametrize("profile", [Profile.SAFARI, Profile.IOS_SAFARI])
def test_through_an_http_proxy_proxy_connection_follows_host(profile):
    # Apple's network stack (CFNetwork 3860.700.1, macOS 26.6.2, through
    # URLSession) adds "Proxy-Connection: keep-alive" after Host and keeps
    # "Connection: keep-alive" last. Until 2026-12-11 wafer sent Connection
    # alone.
    from tests.test_headers import TestThroughAnHttpProxy

    server, heads = TestThroughAnHttpProxy._proxy()
    try:
        with SyncSession(
            profile=profile,
            proxy=f"http://127.0.0.1:{server.getsockname()[1]}",
            max_retries=0,
        ) as session:
            session.get("http://plain.test/a")
    finally:
        server.close()
    [head] = heads
    assert head[0] == "GET http://plain.test/a HTTP/1.1"
    assert head[1:3] == ["Host: plain.test", "Proxy-Connection: keep-alive"]
    assert head[-1] == "Connection: keep-alive"


def test_a_callers_own_headers_go_as_given_before_cookie_and_connection():
    # Safari's network stack writes Cookie and Connection last, after every
    # header on the request. Until 2026-12-11 a caller's own header went after
    # Connection. (Sec-Fetch-Site keeps the place it has in Safari's https
    # set, ahead of a name that set lacks.)
    srv, seen = _plain_server()
    base = f"http://plain.example:{srv.server_address[1]}"
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            safari_locale="ca",
            resolve={"plain.example": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            ua = session.fingerprint_envelope()["user_agent"]
            session.get(base + "/a")
            session.get(
                base + "/x",
                headers={
                    "X-Custom": "1",
                    "Accept-Encoding": "br",
                    "Sec-Fetch-Site": "cross-site",
                },
            )
    finally:
        srv.shutdown()
        srv.server_close()
    assert seen[1][2] == _with_values(
        [
            "Host", "User-Agent", "Accept", "Upgrade-Insecure-Requests", "Referer",
            "Accept-Language", "Priority", "Accept-Encoding", "Sec-Fetch-Site",
            "X-Custom", "Cookie", "Connection",
        ],
        base, ua, "/a",
        **{"Accept-Encoding": "br", "X-Custom": "1", "Sec-Fetch-Site": "cross-site"},
    )


def test_a_session_rotated_to_safari_keeps_the_callers_headers_alone():
    # A Chrome session given headers= and rotated to the ladder's Safari rung
    # counted Safari's own headers as the caller's: plain http got Fetch
    # Metadata and br, zstd beside Upgrade-Insecure-Requests, and the
    # caller's X-Me was dropped.
    srv, seen = _plain_server()
    base = f"http://plain.example:{srv.server_address[1]}"
    try:
        with SyncSession(
            headers={"X-Me": "1"},
            safari_locale="ca",
            resolve={"plain.example": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            session._switch_to_safari()
            session._rebuild_client()
            ua = session.fingerprint_envelope()["user_agent"]
            session.get(base + "/a")
    finally:
        srv.shutdown()
        srv.server_close()
    assert seen[0][2] == _with_values(
        [
            "Host", "User-Agent", "Upgrade-Insecure-Requests", "Accept",
            "Accept-Language", "Priority", "Accept-Encoding", "X-Me", "Connection",
        ],
        base, ua, **{"X-Me": "1"},
    )
    assert ua == _MAC_UA


def _tls_recorder(context, routes=None):
    """An HTTPS (HTTP/1.1, one request per connection) recorder on 127.0.0.1
    answering as the WebKit probe's pages did: (server, [(method, path,
    [(name, value)])]). *routes* maps a path to (status, [(name, value)]);
    any other path gets a small HTML page."""
    srv = socket.create_server(("127.0.0.1", 0))
    seen: list = []

    def serve(raw):
        try:
            conn = context.wrap_socket(raw, server_side=True)
        except OSError:
            return
        with conn:
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers = [tuple(line.split(": ", 1)) for line in lines[1:]]
            length = next(
                (int(v) for k, v in headers if k.lower() == "content-length"), 0
            )
            while len(rest) < length:
                rest += conn.recv(65536)
            seen.append((method, path, headers))
            status, extra = (routes or {}).get(path, (200, []))
            body = b"" if 300 <= status < 400 else b"<!doctype html><p>t</p>"
            if body:
                extra = [*extra, ("Content-Type", "text/html; charset=utf-8")]
            conn.sendall(
                f"HTTP/1.1 {status} X\r\n".encode()
                + "".join(f"{k}: {v}\r\n" for k, v in extra).encode()
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )

    def accept():
        while True:
            try:
                raw, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(raw,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return srv, seen


def _names(headers):
    return [name for name, _ in headers]


# WebKit 26.6.2's https requests (WKWebView on macOS 26.6.2, 2026-12-11),
# over HTTP/1.1 with TLS as here: its HTTP/2 order with Host first and
# Connection last.
_TYPED = [
    "Host", "Sec-Fetch-Dest", "User-Agent", "Accept", "Sec-Fetch-Site",
    "Sec-Fetch-Mode", "Accept-Language", "Priority", "Accept-Encoding",
    "Connection",
]
_FROM_A_PAGE = [
    "Host", "Sec-Fetch-Dest", "User-Agent", "Accept", "Referer", "Sec-Fetch-Site",
    "Sec-Fetch-Mode", "Accept-Language", "Priority", "Accept-Encoding", "Cookie",
    "Connection",
]
_HTTPS_POST = [
    "Host", "Accept", "Content-Type", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode",
    "User-Agent", "Referer", "Sec-Fetch-Dest", "Content-Length", "Accept-Language",
    "Priority", "Accept-Encoding", "Cookie", "Connection",
]


def test_https_navigations_go_in_webkits_order(tmp_path, monkeypatch, no_env_proxy):
    # Until 2026-12-11 every one went in the typed navigation's order with
    # Referer (and Origin) after Accept-Encoding: WebKit puts Referer after
    # Accept, has its own order on a redirect target (another when the hop
    # changed origin), puts Origin third on a form POST, and reorders a form
    # POST at each 307 hop.
    context = _trusted_tls(tmp_path, monkeypatch)
    routes = {
        "/a": (200, [("Set-Cookie", "sid=abc; Path=/")]),
        "/r": (302, [("Location", "/c")]),
        "/r7": (307, [("Location", "/c7")]),
    }
    srv, seen = _tls_recorder(context, routes)
    port = srv.getsockname()[1]
    base, other = f"https://tls.test:{port}", f"https://127.0.0.1:{port}"
    routes["/x"] = (302, [("Location", other + "/y")])
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            resolve={"tls.test": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            for path in ("/a", "/b", "/r"):
                session.get(base + path)
            session.post(base + "/p", form={"q": "x"})
            session.post(base + "/r7", form={"q": "x"})
            session.get(base + "/x")
    finally:
        srv.close()
    assert [(method, path) for method, path, _ in seen] == [
        ("GET", "/a"), ("GET", "/b"), ("GET", "/r"), ("GET", "/c"),
        ("POST", "/p"), ("POST", "/r7"), ("POST", "/c7"), ("GET", "/x"),
        ("GET", "/y"),
    ]
    heads = [headers for _, _, headers in seen]
    del heads[7]
    assert _names(heads[0]) == _TYPED
    assert _names(heads[1]) == _names(heads[2]) == _FROM_A_PAGE
    assert _names(heads[3]) == [
        "Host", "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode",
        "User-Agent", "Accept-Language", "Sec-Fetch-Dest", "Referer",
        "Accept-Encoding", "Cookie", "Connection",
    ]
    assert _names(heads[4]) == _names(heads[5]) == _HTTPS_POST
    assert dict(heads[4])["Origin"] == base
    assert _names(heads[6]) == [
        "Host", "Accept", "Content-Type", "Sec-Fetch-Site", "Origin",
        "Content-Length", "Priority", "Sec-Fetch-Mode", "User-Agent", "Referer",
        "Sec-Fetch-Dest", "Accept-Language", "Accept-Encoding", "Cookie",
        "Connection",
    ]
    assert _names(heads[7]) == [
        "Host", "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode",
        "User-Agent", "Accept-Language", "Referer", "Sec-Fetch-Dest",
        "Accept-Encoding", "Connection",
    ]


def test_https_embed_fetches_go_as_webkit_sends_them(
    tmp_path, monkeypatch, no_env_proxy
):
    # Until 2026-12-11 they went with the navigation's "Priority: u=0, i", in
    # the navigation's order with Fetch Metadata appended.
    context = _trusted_tls(tmp_path, monkeypatch)
    srv, seen = _tls_recorder(context)
    port = srv.getsockname()[1]
    page, other = f"https://tls.test:{port}", f"https://127.0.0.1:{port}"
    kwargs = dict(
        profile=Profile.SAFARI,
        embed_origin=page,
        resolve={"tls.test": ["127.0.0.1"]},
        max_retries=0,
    )
    try:
        with SyncSession(embed="xhr", **kwargs) as session:
            session.get(page + "/f")
            session.post(other + "/f", json={"a": 1})
        with SyncSession(embed="xhr-jquery", **kwargs) as session:
            session.get(page + "/j")
    finally:
        srv.close()
    heads = [headers for _, _, headers in seen]
    assert _names(heads[0]) == _TYPED
    assert _names(heads[1]) == [
        "Host", "Accept", "Content-Type", "Sec-Fetch-Site", "Origin",
        "Sec-Fetch-Mode", "User-Agent", "Content-Length", "Sec-Fetch-Dest",
        "Accept-Language", "Priority", "Accept-Encoding", "Connection",
    ]
    assert _names(heads[2]) == [
        "Host", "Sec-Fetch-Dest", "User-Agent", "Accept", "X-Requested-With",
        "Sec-Fetch-Site", "Sec-Fetch-Mode", "Accept-Language", "Priority",
        "Accept-Encoding", "Connection",
    ]
    assert [dict(head)["Priority"] for head in heads] == ["u=3, i"] * 3


def test_an_https_request_after_a_redirect_from_http_keeps_upgrade_insecure_requests(
    tmp_path, monkeypatch, no_env_proxy
):
    # WebKit adds Upgrade-Insecure-Requests to the plain-http request and keeps
    # it on the https one the redirect leads to, in an order of its own.
    # Until 2026-12-11 wafer dropped it there.
    context = _trusted_tls(tmp_path, monkeypatch)
    tls, seen = _tls_recorder(context)
    secure = f"https://tls.test:{tls.getsockname()[1]}"
    srv, _ = _plain_server({"/u": (301, secure + "/u2")})
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            resolve={"tls.test": ["127.0.0.1"], "plain.example": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            session.get(f"http://plain.example:{srv.server_address[1]}/u")
    finally:
        srv.shutdown()
        srv.server_close()
        tls.close()
    [(_, path, headers)] = seen
    assert path == "/u2"
    assert _names(headers) == [
        "Host", "Accept", "Sec-Fetch-Site", "Upgrade-Insecure-Requests",
        "Sec-Fetch-Mode", "User-Agent", "Accept-Language", "Sec-Fetch-Dest",
        "Priority", "Accept-Encoding", "Connection",
    ]
    assert dict(headers)["Upgrade-Insecure-Requests"] == "1"
    assert dict(headers)["Sec-Fetch-Site"] == "none"


def _hop(*names):
    """An https request's names as WebKit sends them over HTTP/1.1 with TLS:
    Host first, Connection last."""
    return ["Host", *names, "Connection"]


def _redirecting_recorder(tmp_path, monkeypatch, redirects):
    """A _tls_recorder on tls.test (A) and 127.0.0.1 (B), one port: (A, B,
    server, seen). *redirects* maps a path to (status, "A" or "B", path)."""
    context = _trusted_tls(tmp_path, monkeypatch)
    routes = {}
    srv, seen = _tls_recorder(context, routes)
    port = srv.getsockname()[1]
    hosts = {"A": f"https://tls.test:{port}", "B": f"https://127.0.0.1:{port}"}
    for path, (status, host, target) in redirects.items():
        routes[path] = (status, [("Location", hosts[host] + target)])
    return hosts["A"], hosts["B"], srv, seen


def test_a_redirect_hops_order_follows_sec_fetch_site_not_its_origin(
    tmp_path, monkeypatch, no_env_proxy
):
    # From a page on A, a chain A -> B -> A: a fresh WebKit view sends
    # cross-site on the hop back (the worst relation over the chain, as
    # Chrome) and, Sec-Fetch-Site being unchanged, the order of a hop within
    # an origin. Earlier on 2026-12-11 wafer sent same-origin in the order of
    # a hop into another origin, a value only a view that had shown a page on
    # B sent.
    page, _, srv, seen = _redirecting_recorder(
        tmp_path, monkeypatch, {"/v4r": (302, "B", "/v5r"), "/v5r": (302, "A", "/v6")}
    )
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            resolve={"tls.test": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            session.get(page + "/v4r", headers={"Referer": page + "/"})
    finally:
        srv.close()
    assert [(path, dict(headers)["Sec-Fetch-Site"]) for _, path, headers in seen] == [
        ("/v4r", "same-origin"), ("/v5r", "cross-site"), ("/v6", "cross-site"),
    ]
    # Into another site, then back to the page's origin: unchanged.
    assert _names(seen[1][2]) == _hop(
        "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Accept-Language", "Referer", "Sec-Fetch-Dest", "Accept-Encoding",
    )
    assert _names(seen[2][2]) == _hop(
        "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Accept-Language", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
    )


def test_a_form_posts_307_hops_go_in_webkits_order_step_by_step(
    tmp_path, monkeypatch, no_env_proxy
):
    # WebKit copies a POST's headers at every 307 hop, so each hop's order
    # follows from the one before it and from the hop: within its origin,
    # into a site further from the page, or across to another origin with
    # Sec-Fetch-Site as it was (fresh WKWebView per chain, 2026-12-11).
    # Earlier on 2026-12-11 wafer went by whether the hop changed origin and
    # gave a step it had not seen its first hop's order.
    page, other, srv, seen = _redirecting_recorder(
        tmp_path, monkeypatch,
        {
            "/s1": (307, "B", "/s2"), "/s2": (307, "A", "/s3"),
            "/s3": (307, "A", "/s4"), "/s4": (307, "A", "/s5"),
            "/t1": (307, "A", "/t2"), "/t2": (307, "A", "/t3"),
            "/u1": (307, "A", "/u2"), "/u2": (307, "A", "/u3"),
        },
    )
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            resolve={"tls.test": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            for url in (page + "/s1", other + "/t1", page + "/u1"):
                session.post(url, form={"q": "x"}, headers={"Referer": page + "/"})
    finally:
        srv.close()
    heads = {path: headers for _, path, headers in seen}
    lead = ("Accept", "Content-Type", "Sec-Fetch-Site", "Origin")
    assert _names(heads["/s2"]) == _hop(  # into another site
        *lead, "Referer", "Priority", "Sec-Fetch-Mode", "Accept-Language",
        "User-Agent", "Content-Length", "Sec-Fetch-Dest", "Accept-Encoding",
    )
    assert _names(heads["/s3"]) == _hop(  # across, back to the page's origin
        *lead, "Referer", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Content-Length", "Accept-Language", "Sec-Fetch-Dest", "Accept-Encoding",
    )
    assert _names(heads["/s4"]) == _hop(  # within
        *lead, "Content-Length", "Priority", "Sec-Fetch-Mode", "Accept-Language",
        "Referer", "Sec-Fetch-Dest", "User-Agent", "Accept-Encoding",
    )
    assert _names(heads["/s5"]) == _hop(
        *lead, "Content-Length", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Referer", "Accept-Language", "Sec-Fetch-Dest", "Accept-Encoding",
    )
    # A cross-site form POST sent back to its page's origin, then within it.
    assert _names(heads["/t2"]) == _hop(
        *lead, "Content-Length", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Accept-Language", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
    )
    assert _names(heads["/t3"]) == _hop(
        *lead, "User-Agent", "Priority", "Sec-Fetch-Mode", "Accept-Language",
        "Content-Length", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
    )
    # A same-origin one within its origin, twice.
    assert _names(heads["/u2"]) == _hop(
        *lead, "Content-Length", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Referer", "Sec-Fetch-Dest", "Accept-Language", "Accept-Encoding",
    )
    assert _names(heads["/u3"]) == _hop(
        *lead, "Content-Length", "Priority", "Sec-Fetch-Mode", "Accept-Language",
        "Referer", "User-Agent", "Sec-Fetch-Dest", "Accept-Encoding",
    )
    assert {dict(heads[p])["Sec-Fetch-Site"] for p in ("/s2", "/s5", "/t2", "/t3")} == {
        "cross-site"
    }
    assert [dict(heads[p])["Origin"] for p in ("/s1", "/s3", "/t1", "/t2")] == [
        page, "null", page, "null",
    ]


def test_https_embed_redirect_hops_go_as_webkit_sends_them(
    tmp_path, monkeypatch, no_env_proxy
):
    # A fetch()'s hop within its page's origin goes in a navigation hop's
    # order; one from another origin leaves Accept-Language and Priority off;
    # one that leaves the page's origin, or returns to it, sends no Fetch
    # Metadata (and Origin: null on the return). Until 2026-12-11 every hop
    # went as its first request.
    page, other, srv, seen = _redirecting_recorder(
        tmp_path, monkeypatch,
        {
            "/f1": (302, "A", "/f2"), "/c1": (302, "B", "/c2"),
            "/o1": (302, "B", "/o2"), "/b1": (302, "A", "/b2"),
        },
    )
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            embed="xhr",
            embed_origin=page,
            embed_referers=[page + "/"],
            resolve={"tls.test": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            for url in (page + "/f1", other + "/c1", page + "/o1", other + "/b1"):
                session.get(url)
    finally:
        srv.close()
    heads = {path: headers for _, path, headers in seen}
    assert _names(heads["/f2"]) == _hop(
        "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Accept-Language", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
    )
    assert dict(heads["/f2"])["Priority"] == "u=3, i"
    assert _names(heads["/c2"]) == _hop(
        "Accept", "Sec-Fetch-Site", "Origin", "Sec-Fetch-Mode", "User-Agent",
        "Referer", "Sec-Fetch-Dest", "Accept-Encoding",
    )
    assert _names(heads["/o2"]) == _hop(
        "User-Agent", "Accept", "Referer", "Origin", "Accept-Language",
        "Priority", "Accept-Encoding",
    )
    assert _names(heads["/b2"]) == _hop(
        "User-Agent", "Accept", "Referer", "Origin", "Accept-Encoding",
    )
    assert [dict(heads[p])["Origin"] for p in ("/c2", "/o2", "/b2")] == [
        page, page, "null",
    ]


def test_https_frame_redirect_hops_go_as_webkit_sends_them(
    tmp_path, monkeypatch, no_env_proxy
):
    # A frame that started on its page's origin hops in a navigation hop's
    # order wherever it goes; one that started on another in the order of a
    # hop into another site, and in one of its own when sent to the page's
    # origin, where its Sec-Fetch-Site stays cross-site. Until 2026-12-11
    # every hop went as a frame's first request, with the hop's own relation.
    page, other, srv, seen = _redirecting_recorder(
        tmp_path, monkeypatch,
        {
            "/l1": (302, "B", "/l2"), "/j1": (302, "A", "/j2"),
            "/k1": (302, "B", "/k2"),
        },
    )
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            embed="iframe",
            embed_origin=page,
            embed_referers=[page + "/"],
            resolve={"tls.test": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            for url in (other + "/l1", other + "/j1", page + "/k1"):
                session.get(url)
    finally:
        srv.close()
    heads = {path: headers for _, path, headers in seen}
    assert _names(heads["/l2"]) == _hop(
        "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Accept-Language", "Referer", "Sec-Fetch-Dest", "Accept-Encoding",
    )
    assert _names(heads["/j2"]) == _hop(
        "Accept", "Sec-Fetch-Site", "Accept-Language", "Sec-Fetch-Mode",
        "User-Agent", "Referer", "Sec-Fetch-Dest", "Priority", "Accept-Encoding",
    )
    assert _names(heads["/k2"]) == _hop(
        "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Accept-Language", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
    )
    assert [dict(heads[p])["Sec-Fetch-Site"] for p in ("/l2", "/j2", "/k2")] == [
        "cross-site"
    ] * 3


def test_a_form_post_with_no_referer_goes_in_webkits_order(
    tmp_path, monkeypatch, no_env_proxy
):
    # A page served "Referrer-Policy: no-referrer" makes one (Origin: null).
    # Until 2026-12-11 it went in the order of a form POST with a Referer.
    page, _, srv, seen = _redirecting_recorder(tmp_path, monkeypatch, {})
    try:
        with SyncSession(
            profile=Profile.SAFARI,
            resolve={"tls.test": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            session.post(
                page + "/n",
                form={"q": "x"},
                headers={
                    "Referer": "", "Origin": "null", "Sec-Fetch-Site": "same-origin"
                },
            )
    finally:
        srv.close()
    [(_, _, headers)] = seen
    assert _names(headers) == _hop(
        "Accept", "Content-Type", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode",
        "User-Agent", "Content-Length", "Sec-Fetch-Dest", "Accept-Language",
        "Priority", "Accept-Encoding",
    )


def test_a_callers_own_header_over_https_goes_where_webkit_puts_it(
    tmp_path, monkeypatch, no_env_proxy
):
    # On a fetch() WebKit puts it in X-Requested-With's slot and sends the
    # rest in its XHR's order; a navigation, which no page can add a header
    # to, keeps it before the Cookie that goes last but for Connection.
    # Until 2026-12-11 the fetch() kept its own order with the header after
    # Accept-Encoding.
    context = _trusted_tls(tmp_path, monkeypatch)
    srv, seen = _tls_recorder(context, {"/a": (200, [("Set-Cookie", "sid=1; Path=/")])})
    page = f"https://tls.test:{srv.getsockname()[1]}"
    kwargs = dict(
        profile=Profile.SAFARI, resolve={"tls.test": ["127.0.0.1"]}, max_retries=0
    )
    try:
        with SyncSession(**kwargs) as session:
            session.get(page + "/a")
            session.get(page + "/b", headers={"X-Custom": "1"})
        with SyncSession(
            embed="xhr", embed_origin=page, embed_referers=[page + "/"], **kwargs
        ) as session:
            session.get(page + "/f", headers={"X-Custom": "1"})
    finally:
        srv.close()
    heads = {path: headers for _, path, headers in seen}
    assert _names(heads["/b"])[-3:] == ["X-Custom", "Cookie", "Connection"]
    assert _names(heads["/f"]) == _hop(
        "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "User-Agent", "Referer",
        "Sec-Fetch-Dest", "X-Custom", "Accept-Language", "Priority",
        "Accept-Encoding",
    )


@pytest.mark.parametrize(
    "identity",
    [
        {"profile": Profile.SAFARI},
        {"profile": Profile.IOS_SAFARI},
        {"embed": "xhr", "embed_origin": "https://tls.test"},
    ],
    ids=["safari", "ios_safari", "chrome_embed"],
)
def test_an_empty_accept_encoding_keeps_the_profiles(
    identity, tmp_path, monkeypatch, no_env_proxy
):
    # wreq writes its own "zstd,gzip,deflate,br" into a request with none, so
    # "" cannot leave it off; the profile's goes instead. Until 2026-12-11 a
    # session's "" sent wreq's wherever no wreq set sat beneath the session's
    # (the Safari identities, embed mode), and from 2026-12-11 a request's ""
    # did over https with SAFARI.
    context = _trusted_tls(tmp_path, monkeypatch)
    tls, secure = _tls_recorder(context)
    srv, plain = _plain_server()
    https = f"https://tls.test:{tls.getsockname()[1]}"
    http = f"http://plain.example:{srv.server_address[1]}"
    kwargs = dict(
        resolve={"tls.test": ["127.0.0.1"], "plain.example": ["127.0.0.1"]},
        max_retries=0,
        **identity,
    )
    try:
        with SyncSession(headers={"Accept-Encoding": ""}, **kwargs) as session:
            session.get(https + "/s")
            session.get(http + "/s")
        with SyncSession(**kwargs) as session:
            session.get(https + "/r", headers={"Accept-Encoding": ""})
    finally:
        srv.shutdown()
        srv.server_close()
        tls.close()
    assert [dict(headers)["Accept-Encoding"] for _, _, headers in secure] == [
        "gzip, deflate, br, zstd"
    ] * 2
    assert dict(plain[0][2])["Accept-Encoding"] == "gzip, deflate"


async def test_async_redirect_hops_go_in_webkits_order(
    tmp_path, monkeypatch, no_env_proxy
):
    # The async loop hands the redirect chain to the header builder as the
    # sync one does; without it a hop went as a first request.
    from wafer import AsyncSession

    page, other, srv, seen = _redirecting_recorder(
        tmp_path, monkeypatch, {"/x": (302, "B", "/y"), "/y": (302, "B", "/z")}
    )
    try:
        async with AsyncSession(
            profile=Profile.SAFARI,
            resolve={"tls.test": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            await session.get(page + "/x", headers={"Referer": page + "/"})
    finally:
        srv.close()
    heads = {path: headers for _, path, headers in seen}
    assert _names(heads["/y"]) == _hop(  # into another site
        "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Accept-Language", "Referer", "Sec-Fetch-Dest", "Accept-Encoding",
    )
    assert _names(heads["/z"]) == _hop(  # within it
        "Accept", "Sec-Fetch-Site", "Priority", "Sec-Fetch-Mode", "User-Agent",
        "Accept-Language", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
    )


@pytest.mark.parametrize("profile", [Profile.SAFARI, Profile.IOS_SAFARI])
def test_headers_keeps_the_identitys_user_agent(
    profile, tmp_path, monkeypatch, no_env_proxy
):
    # A session's headers= replaces a Safari identity's set, which has nothing
    # of wreq's beneath it. Until 2026-12-11 that left no User-Agent on any
    # URL, and over https wreq's own "Accept-Encoding: zstd,gzip,deflate,br".
    context = _trusted_tls(tmp_path, monkeypatch)
    tls, secure = _tls_recorder(context)
    srv, plain = _plain_server()
    with SyncSession(profile=profile) as session:
        identity_ua = session.fingerprint_envelope()["user_agent"]
    try:
        with SyncSession(
            profile=profile,
            headers={"X-Me": "1"},
            resolve={"tls.test": ["127.0.0.1"], "plain.example": ["127.0.0.1"]},
            max_retries=0,
        ) as session:
            reported = session.fingerprint_envelope()["user_agent"]
            session.get(f"https://tls.test:{tls.getsockname()[1]}/a")
            session.get(f"http://plain.example:{srv.server_address[1]}/a")
    finally:
        srv.shutdown()
        srv.server_close()
        tls.close()
    [(_, _, https)], [(_, _, http)] = secure, plain
    assert dict(https).get("User-Agent") == dict(http).get("User-Agent") == identity_ua
    assert dict(https)["Accept-Encoding"] == "gzip, deflate, br, zstd"
    assert dict(https)["X-Me"] == dict(http)["X-Me"] == "1"
    # The rest of the identity's set stays replaced.
    assert "Accept" not in dict(https) and "Accept" not in dict(http)
    assert reported == identity_ua
