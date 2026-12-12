"""A request option no transport can use is the caller's error, raised at once.

wreq 0.13.1 refuses unknown keyword arguments with TypeError (0.13.0 dropped
them: ``data=`` sent an empty body). wafer's retry loop took that TypeError
for a network error, retried it and raised ConnectionFailed.
"""

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from wafer import AsyncSession, SyncSession


@pytest.fixture
def origin():
    hits: list[str] = []

    class Origin(BaseHTTPRequestHandler):
        def do_POST(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        do_GET = do_POST

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}/", hits
    finally:
        srv.shutdown()
        srv.server_close()


def _post(kind, url, **kwargs):
    if kind == "sync":
        return SyncSession(max_retries=2).post(url, **kwargs)

    async def go():
        return await AsyncSession(max_retries=2).post(url, **kwargs)

    return asyncio.run(go())


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_an_unknown_option_is_refused_before_anything_is_sent(origin, kind):
    url, hits = origin
    with pytest.raises(TypeError, match="'data'"):
        _post(kind, url, data="a=1")
    assert hits == []


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_a_wrong_option_value_is_raised_not_retried(origin, kind):
    url, hits = origin
    with pytest.raises(TypeError):
        _post(kind, url, json={1, 2})
    assert hits == []


@pytest.mark.parametrize(
    ("route", "credential"),
    [
        ("native-tls", {"auth": ("u", "p")}),
        ("native-tls", {"basic_auth": "up"}),
        ("opera-mini", {"cookies": 123}),
    ],
    ids=["native-auth-tuple", "native-basic-str", "opera-mini-cookies-int"],
)
def test_a_credential_of_the_wrong_type_is_refused_off_wreq(origin, route, credential):
    # wreq raises TypeError for these. The transports that are not wreq
    # wrote them as headers (Authorization: ('u', 'p'), Basic dTpw) or
    # failed with AttributeError.
    from wafer import Profile

    url, hits = origin
    if route == "native-tls":
        session = SyncSession(max_retries=2)
        session._native_tls_domains.add("127.0.0.1")
        method = "POST"
    else:
        session = SyncSession(profile=Profile.OPERA_MINI)
        method = "GET"
    with pytest.raises(TypeError):
        session.request(method, url, **credential)
    assert hits == []


def _send(kind, route, session_options, *requests):
    """Send each ``(method, url, kwargs)`` in turn on one sync or async
    session that sends them by *route*: wreq, native TLS (the host pinned to
    it) or Opera Mini. Returns the last response."""
    from wafer import Profile

    options = {"max_retries": 2, "timeout": 5, **(session_options or {})}
    if route == "opera-mini":
        options["profile"] = Profile.OPERA_MINI

    def made(cls):
        session = cls(**options)
        if route == "native-tls":
            session._native_tls_domains.add("127.0.0.1")
        return session

    if kind == "sync":
        session = made(SyncSession)
        return [session.request(m, u, **kw) for m, u, kw in requests][-1]

    async def go():
        async with made(AsyncSession) as session:
            return [await session.request(m, u, **kw) for m, u, kw in requests][-1]

    return asyncio.run(go())


def _get(kind, route, url, session_options=None, **kwargs):
    """GET *url* (see ``_send``)."""
    return _send(kind, route, session_options, ("GET", url, kwargs))


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("route", ["wreq", "native-tls", "opera-mini"])
@pytest.mark.parametrize("given", ["session", "request"])
@pytest.mark.parametrize(
    "headers",
    [[("X-Token", "1")], "X-Token: 1", {"X-Token": None}],
    ids=["pairs", "str", "none-value"],
)
def test_headers_of_the_wrong_type_are_refused_before_anything_is_sent(
    origin, kind, route, given, headers
):
    # Pairs or a str raised AttributeError or ValueError from inside wafer
    # (Opera Mini took session pairs and dropped them), and a None value on
    # native TLS was sent again until the timeout.
    url, hits = origin
    with pytest.raises(TypeError):
        if given == "session":
            _get(kind, route, url, {"headers": headers})
        else:
            _get(kind, route, url, headers=headers)
    assert hits == []


@pytest.mark.parametrize("given", ["session", "request"])
def test_any_mapping_of_str_is_taken_as_headers(origin, given):
    from types import MappingProxyType

    url, hits = origin
    headers = MappingProxyType({"X-Token": "1"})
    if given == "session":
        _get("sync", "wreq", url, {"headers": headers})
    else:
        _get("sync", "wreq", url, headers=headers)
    assert hits == ["/"]


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize(
    ("address", "error"),
    [(5, TypeError), (b"127.0.0.1", TypeError), ("localhost", ValueError)],
)
def test_a_local_address_that_is_no_ip_is_refused_before_anything_is_sent(
    origin, kind, address, error
):
    # wreq reads it with str() and its "invalid IP address syntax" came out
    # as ConnectionFailed, after the retries.
    url, hits = origin
    with pytest.raises(error):
        _get(kind, "wreq", url, local_address=address)
    assert hits == []


@pytest.fixture
def auth_origin():
    """(port, the Authorization values of each request received)."""
    seen: list[list[str]] = []

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get_all("Authorization") or [])
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_address[1], seen
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("route", ["wreq", "native-tls", "opera-mini"])
@pytest.mark.parametrize(
    ("credential", "sent"),
    [
        ({}, "Basic dTpw"),
        ({"auth": "Token mine"}, "Token mine"),
        ({"basic_auth": ("me", "pw")}, "Basic bWU6cHc="),
        ({"bearer_auth": "mine"}, "Bearer mine"),
    ],
    ids=["url-only", "auth", "basic_auth", "bearer_auth"],
)
def test_a_credential_given_replaces_the_urls(
    auth_origin, kind, route, credential, sent
):
    # wreq sent the URL's Basic beside auth=, basic_auth= and bearer_auth=:
    # two Authorization headers, where native TLS and Opera Mini sent one.
    port, seen = auth_origin
    _get(kind, route, f"http://u:p@127.0.0.1:{port}/", **credential)
    assert seen == [[sent]]


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("route", ["wreq", "native-tls", "opera-mini"])
@pytest.mark.parametrize(
    ("session_auth", "credential", "sent"),
    [
        (None, {"headers": {"Authorization": "Mine"}, "auth": "Token k"}, "Mine"),
        ("Session s", {"auth": "Token k"}, "Token k"),
        ("Session s", {"headers": {"Authorization": "Mine"}}, "Mine"),
        ("Session s", {}, ("Session s", "Basic dTpw")),
        (
            None,
            {"auth": "Token k", "bearer_auth": "b", "basic_auth": ("me", "pw")},
            "Basic bWU6cHc=",
        ),
        (None, {"auth": "Token k", "bearer_auth": "b"}, "Bearer b"),
        ("Session s", {"auth": ""}, ("Session s", "Basic dTpw")),
        (None, {"bearer_auth": ""}, "Basic dTpw"),
    ],
    ids=[
        "header-over-option",
        "option-over-session",
        "header-over-session",
        "session-over-url",
        "basic-over-bearer-over-auth",
        "bearer-over-auth",
        "empty-auth-not-sent",
        "empty-bearer-not-sent",
    ],
)
def test_one_authorization_goes_in_the_same_order_on_every_route(
    auth_origin, kind, route, session_auth, credential, sent
):
    # wreq sent every source it was given (the request's header and auth=,
    # the session's header and auth=, auth= and bearer_auth=) and an empty
    # auth= or bearer_auth= as "" or "Bearer ". Native TLS and Opera Mini
    # send one: the request's header, an option (the last of auth=,
    # bearer_auth=, basic_auth=), the session's header, the URL's. Opera
    # Mini sends no session headers (the second expectation).
    port, seen = auth_origin
    if isinstance(sent, tuple):
        sent = sent[1] if route == "opera-mini" else sent[0]
    session = {"headers": {"Authorization": session_auth}} if session_auth else None
    _get(kind, route, f"http://u:p@127.0.0.1:{port}/", session, **credential)
    assert seen == [[sent]]


@pytest.fixture
def raw_origin():
    """(base URL, the head lines of each request received). Every answer
    sets the cookie ``jar=1``."""
    import socket

    heads: list[list[str]] = []
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                data = b""
                try:
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    pass
                head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
                heads.append(head.split("\r\n")[1:])
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    b"Set-Cookie: jar=1\r\nContent-Length: 2\r\n"
                    b"Connection: close\r\n\r\nok"
                )

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}", heads
    finally:
        listener.close()


def _lines(head, name):
    return [line for line in head if line.split(":", 1)[0].lower() == name.lower()]


# What a "" keeps off where a route takes no session header of that name:
# native TLS sends its own Accept, and Opera Mini its own set, whatever the
# session's headers= say.
_OWN_DESPITE_SESSION = {
    ("native-tls", "Accept"),
    ("opera-mini", "Accept"),
    ("opera-mini", "User-Agent"),
}


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("route", ["wreq", "native-tls", "opera-mini"])
@pytest.mark.parametrize("given", ["request", "session"])
@pytest.mark.parametrize(
    "name", ["X-Token", "User-Agent", "Accept", "Referer", "Authorization"]
)
def test_an_empty_header_is_kept_off_the_wire(raw_origin, kind, route, given, name):
    # Native TLS and Opera Mini wrote "" as an empty "Name:" line in place
    # of their own value, and native TLS sent its own User-Agent for the
    # session's "".
    base, heads = raw_origin
    session = {"headers": {name: ""}} if given == "session" else None
    request = {"headers": {name: ""}} if given == "request" else {}
    _get(kind, route, f"{base}/", session, **request)
    sent = _lines(heads[-1], name)
    if given == "session" and (route, name) in _OWN_DESPITE_SESSION:
        assert len(sent) == 1 and sent[0].split(":", 1)[1].strip()
    else:
        assert sent == []


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("route", ["wreq", "native-tls", "opera-mini"])
@pytest.mark.parametrize("name", ["Accept-Encoding", "Cookie", "Content-Type"])
def test_an_empty_header_leaves_what_the_transport_writes_itself(
    raw_origin, kind, route, name
):
    # Opera Mini sent "Accept-Encoding: " and "Cookie: " (the jar's cookie
    # lost), native TLS "Content-Type: " for a json= body and the session's
    # Cookie past the request's "". wreq keeps its Accept-Encoding, the
    # jar's cookies and the body's type.
    base, heads = raw_origin
    if name == "Content-Type" and route == "opera-mini":
        pytest.skip("Opera Mini sends GET only")
    first = ("GET", f"{base}/a", {})
    if name == "Content-Type":
        then = ("POST", f"{base}/b", {"headers": {name: ""}, "json": {"a": 1}})
    else:
        then = ("GET", f"{base}/b", {"headers": {name: ""}})
    session = {"headers": {"Cookie": "s=1"}} if name == "Cookie" else None
    _send(kind, route, session, first, then)
    sent = _lines(heads[-1], name)
    if name == "Cookie":
        assert sent == ["Cookie: jar=1"]
    elif name == "Content-Type":
        assert sent == ["Content-Type: application/json"]
    elif route == "native-tls":
        assert sent == []  # it asks for no encoding at all
    else:
        assert len(sent) == 1 and sent[0].split(":", 1)[1].strip()


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("profile", ["chrome", "edge", "firefox", "safari", "ios"])
@pytest.mark.parametrize(
    ("credential", "header"),
    [
        ({"auth": "Token k"}, "Token k"),
        ({"bearer_auth": "b"}, "Bearer b"),
        ({"basic_auth": ("me", "pw")}, "Basic bWU6cHc="),
        ({"userinfo": "u:p@"}, "Basic dTpw"),
    ],
    ids=["auth", "bearer_auth", "basic_auth", "url"],
)
def test_every_authorization_is_written_as_a_header_given_one(
    raw_origin, kind, profile, credential, header
):
    # Over HTTP/1.1 wreq wrote one from an option or the URL as
    # "authorization", and for Safari and iOS Safari after Connection,
    # where an Authorization header goes as "Authorization" before it.
    import wreq

    from wafer import Profile

    base, heads = raw_origin
    session = {
        "chrome": {},
        "edge": {"emulation": wreq.Emulation.Edge148},
        "firefox": {"emulation": wreq.Emulation.Firefox152},
        "safari": {"profile": Profile.SAFARI},
        "ios": {"profile": Profile.IOS_SAFARI},
    }[profile]
    credential = dict(credential)
    userinfo = credential.pop("userinfo", "")
    _get(kind, "wreq", f"{base}/", session, headers={"Authorization": header})
    _get(kind, "wreq", base.replace("//", "//" + userinfo) + "/", session, **credential)
    given, written = heads[-2:]
    assert written == given


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("route", ["wreq", "native-tls"])
@pytest.mark.parametrize(
    ("session_cookie", "options", "sent"),
    [
        (None, {"headers": {"Cookie": "x=1"}}, ["x=1"]),
        ("s=1", {}, ["s=1"]),
        (None, {"cookies": {"k": "1"}}, ["k=1"]),
        ("s=1", {"headers": {"Cookie": "x=1"}}, ["x=1"]),
        ("s=1", {"cookies": {"k": "1"}}, ["s=1", "k=1"]),
        (None, {"headers": {"Cookie": "x=1"}, "cookies": {"k": "1"}}, ["x=1", "k=1"]),
    ],
    ids=[
        "request-header",
        "session-header",
        "cookies",
        "request-over-session",
        "session-and-cookies",
        "request-and-cookies",
    ],
)
def test_the_callers_cookies_replace_the_jars_on_every_route(
    raw_origin, kind, route, session_cookie, options, sent
):
    # Native TLS dropped the request's Cookie header and sent the session's
    # and cookies= after the jar's cookies; wreq sends no jar cookie beside
    # any of them, the jar's when none is given.
    base, heads = raw_origin
    session = {"headers": {"Cookie": session_cookie}} if session_cookie else None
    _send(
        kind,
        route,
        session,
        ("GET", f"{base}/a", {}),
        ("GET", f"{base}/b", options),
        ("GET", f"{base}/c", {}),
    )
    with_options, without = (
        [
            pair.strip()
            for line in _lines(head, "Cookie")
            for pair in line.split(":", 1)[1].split("; ")
        ]
        for head in heads[-2:]
    )
    assert with_options == sent
    assert without == ([session_cookie] if session_cookie else ["jar=1"])


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize(
    "profile", ["chrome", "edge", "firefox", "safari", "ios", "dart"]
)
@pytest.mark.parametrize(
    ("session_cookie", "options"),
    [
        (None, {"headers": {"Cookie": "x=1"}, "cookies": {"k": "1"}}),
        ("x=1", {"cookies": {"k": "1"}}),
        (None, {"cookies": {"x": "1", "k": "1"}}),
    ],
    ids=["header-and-cookies", "session-and-cookies", "two-cookies"],
)
def test_the_callers_cookies_go_as_one_line_over_http1(
    raw_origin, kind, profile, session_cookie, options
):
    # wreq wrote each Cookie value (a header, each cookies= entry) as a line
    # of its own; Chrome, and native TLS, send one. The answer's Set-Cookie
    # still lands in the session's jar.
    import wreq

    from wafer import Profile

    base, heads = raw_origin
    session = {
        "chrome": {},
        "edge": {"emulation": wreq.Emulation.Edge148},
        "firefox": {"emulation": wreq.Emulation.Firefox152},
        "safari": {"profile": Profile.SAFARI},
        "ios": {"profile": Profile.IOS_SAFARI},
        "dart": {"profile": Profile.DART},
    }[profile]
    if session_cookie:
        session = {**session, "headers": {"Cookie": session_cookie}}
    _send(
        kind,
        "wreq",
        session,
        ("GET", f"{base}/p", options),
        ("GET", f"{base}/p", {"headers": {"Cookie": "x=1; k=1"}}),
        ("GET", f"{base}/p", {"headers": {"Cookie": ""}}),
    )
    given, one_header, after = heads[-3:]
    assert given == one_header
    assert [line.split(":", 1)[1].strip() for line in _lines(after, "Cookie")] == [
        "jar=1"
    ]


class _RecordingClient:
    """A session's wreq client that records the options each request is
    handed, then sends it."""

    def __init__(self, client, is_async):
        self._client, self._async, self.handed = client, is_async, []

    def request(self, *args, **kwargs):
        self.handed.append(kwargs)
        if not self._async:
            return self._client.request(*args, **kwargs)

        async def go():
            return await self._client.request(*args, **kwargs)

        return go()

    def __getattr__(self, name):
        return getattr(self._client, name)


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize(
    ("profile", "given", "cookie", "in_a_jar"),
    [
        ("chrome", "request", "x=1; y=2", True),
        ("chrome", "session", "x=1; y=2", True),
        ("chrome", "cookies", "x=1; y=2", True),
        ("chrome", "request", "x=1", False),
        ("dart", "request", "x=1; y=2", False),
    ],
    ids=["several-request", "several-session", "several-option", "one-cookie", "dart"],
)
def test_a_cookie_header_of_several_cookies_goes_as_a_jars(
    raw_origin, kind, profile, given, cookie, in_a_jar
):
    # wreq sent such a header as one HTTP/2 field; Chrome 159 sends one field
    # per cookie, as wreq does for a jar's cookies (loopback, 2026-12-11), so
    # wafer hands wreq them in a jar. The handoff is asserted: nothing here
    # decodes HTTP/2, whose fields docs/ref-wreq.md records. HTTP/1.1 keeps
    # its one line; Dart (HTTP/1.1 only) keeps the header.
    from wafer import Profile

    base, heads = raw_origin
    options = {"max_retries": 1, "timeout": 5}
    if profile == "dart":
        options["profile"] = Profile.DART
    if given == "session":
        options["headers"] = {"Cookie": cookie}
    request = (
        {"headers": {"Cookie": cookie}} if given == "request"
        else {"cookies": cookie} if given == "cookies"
        else {}
    )

    def handed(session):
        session._client = _RecordingClient(session._client, kind == "async")
        return session._client.handed

    if kind == "sync":
        session = SyncSession(**options)
        calls = handed(session)
        session.get(f"{base}/p", **request)
    else:

        async def go():
            async with AsyncSession(**options) as session:
                calls = handed(session)
                await session.get(f"{base}/p", **request)
                return calls

        calls = asyncio.run(go())
    (sent,) = calls
    cookie_headers = [v for k, v in sent["headers"].items() if k.lower() == "cookie"]
    if in_a_jar:
        assert cookie_headers == []
        # wreq then stored the answer's Set-Cookie (jar=1) in it too.
        jar = sent["cookie_provider"].get_all()
        assert [(c.name, c.value) for c in jar][:2] == [("x", "1"), ("y", "2")]
    else:
        assert cookie_headers == [cookie]
        assert "cookie_provider" not in sent
    assert [line.split(":", 1)[1].strip() for line in _lines(heads[-1], "Cookie")] == [
        cookie
    ]


# The first answer flaky_origin gives, as raw HTTP/1.1 head lines (None:
# the connection is closed unanswered) and an optional body, and how a request
# whose streamed body= that attempt read then ends: as it ends when its
# retries are spent, the exception it raises or the status it returns (a 307
# unfollowed).
_FIRST_ANSWERS = {
    "drop": (None, "ConnectionFailed"),
    "307": (b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /again\r\n", 307),
    "503": (b"HTTP/1.1 503 Service Unavailable\r\n", 503),
    "empty-200": (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n", "EmptyResponse"),
    "429": (b"HTTP/1.1 429 Too Many Requests\r\n", "RateLimited"),
    "403": (b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n", 403),
    # Chrome resends a request once for a Critical-CH hint it lacked.
    "critical-ch": (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        b"Accept-CH: Sec-CH-UA-Arch\r\nCritical-CH: Sec-CH-UA-Arch\r\n",
        "EmptyResponse",
    ),
    # A challenge a browser solves (Cloudflare's), and one answered inline
    # (ACW's cookie), each ending in the request sent again.
    "cf-challenge": (
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n"
        b"cf-mitigated: challenge\r\n",
        "ChallengeDetected",
    ),
    "acw": (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "ChallengeDetected",
        b"<html><script>var arg1='0123456789abcdef0123456789abcdef01234567'"
        b"</script>acw_sc__v2</html>",
    ),
}


@pytest.fixture
def flaky_origin(request):
    """A raw HTTP/1.1 origin whose first answer is ``request.param`` (see
    ``_FIRST_ANSWERS``), with an empty body. Every later request gets 200
    "ok". Yields the URL, the body each request carried and the outcome
    expected."""
    import socket

    first, expected, *payload = _FIRST_ANSWERS[request.param]
    payload = payload[0] if payload else b""
    bodies: list[bytes] = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                data = b""
                try:
                    while b"\r\n\r\n" not in data or not data.endswith(b"0\r\n\r\n"):
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    pass
                bodies.append(data.partition(b"\r\n\r\n")[2])
                if len(bodies) > 1:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                        b"Connection: close\r\n\r\nok"
                    )
                elif first is not None:
                    conn.sendall(
                        first
                        + b"Content-Length: %d\r\nConnection: close\r\n\r\n"
                        % len(payload)
                        + payload
                    )

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}/upload", bodies, expected
    finally:
        listener.close()


@pytest.mark.parametrize("flaky_origin", list(_FIRST_ANSWERS), indirect=True)
@pytest.mark.parametrize("kind", ["sync", "async", "async-generator"])
def test_a_streamed_body_is_never_sent_twice(flaky_origin, kind):
    # A generator body= is read once. The retry after a dropped connection,
    # and the 307 hop, sent an empty chunked body and the server answered
    # 200: the caller saw success for an upload that never arrived. Then a
    # spent stream raised ConnectionFailed for every answer worth a retry,
    # an empty 200 or a 503 too, though the server had answered.
    from unittest.mock import AsyncMock, patch

    import wafer

    url, bodies, expected = flaky_origin

    def chunks():
        yield b"hello "
        yield b"world"

    async def async_chunks():
        yield b"hello "
        yield b"world"

    def post():
        if kind == "sync":
            return SyncSession(max_retries=2, max_rotations=1).post(url, body=chunks())

        async def go():
            body = chunks() if kind == "async" else async_chunks()
            async with AsyncSession(max_retries=2, max_rotations=1) as session:
                return await session.post(url, body=body)

        return asyncio.run(go())

    with patch("time.sleep"), patch("asyncio.sleep", new_callable=AsyncMock):
        if isinstance(expected, int):
            assert post().status_code == expected
        else:
            with pytest.raises(getattr(wafer, expected)) as caught:
                post()
            assert "streamed body=" not in str(caught.value)
    assert bodies == [b"6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n"]


@pytest.mark.parametrize("flaky_origin", ["cf-challenge", "acw"], indirect=True)
@pytest.mark.parametrize("kind", ["sync", "async"])
def test_a_spent_stream_gets_no_solve(flaky_origin, kind):
    # A browser or inline solve ends in sending the request again, which a
    # spent stream cannot be: no solve runs, and the request ends as the
    # challenge it is, never as a ConnectionFailed for a resend.
    from unittest.mock import AsyncMock, patch

    from tests.test_browser import MockBrowserSolver
    from wafer import ChallengeDetected

    url, bodies, _ = flaky_origin
    solver = MockBrowserSolver(result=None)

    def chunks():
        yield b"hello "
        yield b"world"

    def post():
        options = dict(max_retries=2, max_rotations=1, browser_solver=solver)
        if kind == "sync":
            return SyncSession(**options).post(url, body=chunks())

        async def go():
            async with AsyncSession(**options) as session:
                return await session.post(url, body=chunks())

        return asyncio.run(go())

    with patch("time.sleep"), patch("asyncio.sleep", new_callable=AsyncMock):
        with pytest.raises(ChallengeDetected):
            post()
    assert solver.solve_kwargs == []
    assert bodies == [b"6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n"]
