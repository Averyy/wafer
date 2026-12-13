"""BrowserSolver proxy and navigation-boundary tests."""

from unittest.mock import MagicMock, patch

import pytest

from wafer._base import BaseSession
from wafer.browser._solver import BrowserSolver, _valid_browser_url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "http://example.com:8080/path?q=1",
        "https://[2606:4700:4700::1111]/",
    ],
)
def test_valid_browser_url_accepts_http_urls(url):
    assert _valid_browser_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "file:///etc/passwd",
        "chrome://settings/",
        "data:text/html,secret",
        "https://user:password@example.com/",
        "https://example.com:0/",
        "https://example.com/\ninternal",
        "https:///missing-host",
        # www.example.com to urllib, 127.0.0.1 to Chrome.
        "http://127.0.0.1\\.example.com/",
    ],
)
def test_valid_browser_url_rejects_non_network_or_ambiguous_urls(url):
    assert not _valid_browser_url(url)


def test_constructor_rejects_invalid_proxy_url():
    with pytest.raises(ValueError):
        BrowserSolver(proxy="file:///tmp/proxy")
    with pytest.raises(ValueError):
        BrowserSolver(proxy="socks5://127.0.0.1")
    with pytest.raises(ValueError):
        BrowserSolver(egress_guard_proxy="socks5://proxy.example:1080")
    with pytest.raises(ValueError):
        BrowserSolver(
            proxy="http://proxy.example:8080",
            egress_guard_proxy="socks5://127.0.0.1:1080",
        )


def test_configure_proxy_only_before_browser_launch():
    solver = BrowserSolver()
    solver.configure_proxy("socks5://127.0.0.1:32123")
    assert solver.proxy_server == "socks5://127.0.0.1:32123"
    solver._browser = MagicMock()
    with pytest.raises(RuntimeError):
        solver.configure_proxy("socks5://127.0.0.1:32124")
    solver._browser = None
    solver.close()


def test_configure_browser_only_egress_guard_before_launch():
    solver = BrowserSolver()
    solver.configure_egress_guard("socks5://127.0.0.1:32123")
    assert solver.egress_guard_proxy == "socks5://127.0.0.1:32123"
    assert solver.proxy_server is None
    with pytest.raises(RuntimeError):
        solver.configure_proxy("http://proxy.example:8080")
    solver.close()


def test_chromium_launch_receives_proxy_and_udp_bypass_guards():
    solver = BrowserSolver(
        headless=False,
        egress_guard_proxy="socks5://127.0.0.1:32123",
    )
    browser = MagicMock()
    browser.version = "149.0.7827.201"
    playwright = MagicMock()
    playwright.chromium.launch.return_value = browser
    starter = MagicMock()
    starter.start.return_value = playwright

    with (
        patch.object(solver, "_ensure_browser_installed"),
        patch("patchright.sync_api.sync_playwright", return_value=starter),
    ):
        solver._ensure_browser()

    kwargs = playwright.chromium.launch.call_args.kwargs
    assert kwargs["proxy"] == {
        "server": "socks5://127.0.0.1:32123",
    }
    assert "--disable-quic" in kwargs["args"]
    assert (
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
        in kwargs["args"]
    )
    solver.close()


def _launch_kwargs(solver):
    """What Chromium is launched with, without launching it."""
    browser = MagicMock()
    browser.version = "149.0.7827.201"
    playwright = MagicMock()
    playwright.chromium.launch.return_value = browser
    starter = MagicMock()
    starter.start.return_value = playwright
    with (
        patch.object(solver, "_ensure_browser_installed"),
        patch("patchright.sync_api.sync_playwright", return_value=starter),
    ):
        solver._ensure_browser()
    return playwright.chromium.launch.call_args.kwargs


@pytest.mark.parametrize(
    "setup, direct",
    [
        (lambda: BrowserSolver(headless=False), True),
        (lambda: BrowserSolver(headless=False, proxy="http://127.0.0.1:32123"), False),
        (lambda: _configured(BrowserSolver(headless=False)), False),
        (
            lambda: BrowserSolver(
                headless=False, egress_guard_proxy="socks5://127.0.0.1:32123"
            ),
            False,
        ),
    ],
    ids=["no proxy", "proxy=", "configure_proxy", "egress guard"],
)
def test_a_solver_without_a_proxy_goes_direct(setup, direct, monkeypatch):
    # wreq 0.13 given no proxy connects directly; Chrome given no proxy flag
    # follows the macOS/Windows system proxy settings (Chrome 159 imports
    # SCDynamicStoreCopyProxies, wreq does not), so a solve could leave from
    # another address than its replay. --no-proxy-server beats --proxy-server
    # (Chrome 159 on loopback, 2026-12-10), so it must never meet a proxy.
    _clear_proxy_environment(monkeypatch)
    solver = setup()
    try:
        kwargs = _launch_kwargs(solver)
        assert ("--no-proxy-server" in kwargs["args"]) is direct
        assert ("proxy" in kwargs) is not direct
    finally:
        solver.close()


def _configured(solver):
    solver.configure_proxy("http://127.0.0.1:32123")
    return solver


def _clear_proxy_environment(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "REQUEST_METHOD"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)


@pytest.mark.parametrize("variable", ["HTTPS_PROXY", "http_proxy", "ALL_PROXY"])
def test_an_environment_proxy_is_never_gone_around(variable, monkeypatch):
    # Linux Chrome without a proxy flag reads these variables, as wreq does:
    # forcing it direct sent a standalone solver around the proxy.
    _clear_proxy_environment(monkeypatch)
    monkeypatch.setenv(variable, "http://127.0.0.1:32123")
    monkeypatch.setattr("wafer.browser._solver.sys.platform", "linux")
    solver = BrowserSolver(headless=False, executable_path="/opt/chrome")
    try:
        assert "--no-proxy-server" not in _launch_kwargs(solver)["args"]
    finally:
        solver.close()


@pytest.mark.parametrize("platform", ["darwin", "win32"])
@pytest.mark.parametrize(
    "variable,proxied",
    [("HTTPS_PROXY", True), ("ALL_PROXY", True), ("http_proxy", False)],
)
def test_outside_linux_a_solver_goes_where_wreq_goes(
    variable, proxied, platform, monkeypatch
):
    # Chrome there reads no proxy variable, only the OS proxy settings, which
    # wreq is never left to read. Launched with no proxy flag it followed
    # those: around the environment's proxy, or through a System Settings
    # one wreq never takes.
    _clear_proxy_environment(monkeypatch)
    monkeypatch.setenv(variable, "http://127.0.0.1:32123")
    monkeypatch.setattr("wafer.browser._solver.sys.platform", platform)
    solver = BrowserSolver(headless=False, executable_path="/opt/chrome")
    try:
        kwargs = _launch_kwargs(solver)
        if proxied:
            assert kwargs["proxy"] == {"server": "http://127.0.0.1:32123"}
            assert "--no-proxy-server" not in kwargs["args"]
            assert solver.proxy_server == "http://127.0.0.1:32123"
        else:
            # HTTP_PROXY alone: wreq sends https URLs direct.
            assert "proxy" not in kwargs
            assert "--no-proxy-server" in kwargs["args"]
    finally:
        solver.close()


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_a_direct_sessions_solver_launches_direct(platform, monkeypatch):
    # A resolve= session takes no environment proxy, so its wreq goes direct;
    # its solver must not take the environment's HTTPS proxy either. Linux
    # Chrome launched with no proxy flag read the variable itself.
    from wafer import SyncSession

    _clear_proxy_environment(monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:32123")
    monkeypatch.setattr("wafer.browser._solver.sys.platform", platform)
    solver = BrowserSolver(headless=False, executable_path="/opt/chrome")
    try:
        SyncSession(resolve={"a.test": ["127.0.0.1"]}, browser_solver=solver)
        kwargs = _launch_kwargs(solver)
        assert "proxy" not in kwargs
        assert "--no-proxy-server" in kwargs["args"]
        assert solver.proxy_server is None
    finally:
        solver.close()


def test_a_browser_started_on_the_environments_proxy_is_replaced(monkeypatch):
    # preflight() starts Linux Chrome before any session: it read the variable
    # itself, and a resolve= session that came later, whose requests go
    # direct, had its solves leave from the proxy's address.
    from wafer import SyncSession

    _clear_proxy_environment(monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:32123")
    monkeypatch.setattr("wafer.browser._solver.sys.platform", "linux")
    solver = BrowserSolver(headless=False, executable_path="/opt/chrome")
    try:
        assert "--no-proxy-server" not in _launch_kwargs(solver)["args"]
        SyncSession(resolve={"a.test": ["127.0.0.1"]}, browser_solver=solver)
        assert "--no-proxy-server" in _launch_kwargs(solver)["args"]
    finally:
        solver.close()


def test_a_direct_session_never_renders_through_a_proxy_set_since(monkeypatch):
    # A shared solver: a resolve= session marks it direct, then a session
    # under HTTPS_PROXY puts it on that proxy before it launches. The first
    # session's render went out through the proxy while its wreq went direct
    # (the other order raised ValueError at construction).
    from wafer import ConnectionFailed, SyncSession

    _clear_proxy_environment(monkeypatch)
    solver = BrowserSolver(headless=False, executable_path="/opt/chrome")
    renders = []
    solver.render = lambda url, timeout=None, max_size=None: renders.append(url)
    try:
        direct = SyncSession(resolve={"a.test": ["127.0.0.1"]}, browser_solver=solver)
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:32123")
        SyncSession(browser_solver=solver)
        assert solver.proxy_server == "http://127.0.0.1:32123"
        with pytest.raises(ConnectionFailed, match="proxy"):
            direct.render("https://a.test/")
        assert renders == []
    finally:
        solver.close()


@pytest.mark.parametrize("session_cls", ["SyncSession", "AsyncSession"])
def test_a_proxied_session_never_renders_through_another_route(
    monkeypatch, session_cls
):
    # The session put its shared solver on HTTPS_PROXY, and the solver was
    # then moved to another proxy before it launched. The render went out
    # through that one: a session with a proxy was taken to have its browser
    # on it without asking the browser.
    import wafer

    _clear_proxy_environment(monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:32123")
    solver = BrowserSolver(headless=False, executable_path="/opt/chrome")
    renders = []
    solver.render = lambda url, timeout=None, max_size=None: renders.append(url)
    try:
        session = getattr(wafer, session_cls)(browser_solver=solver)
        solver.configure_proxy("http://127.0.0.1:32124")
        message = _render_refusal(session, "https://a.test/")
        assert "not on the session's proxy" in message
        assert renders == []
    finally:
        solver.close()


@pytest.mark.parametrize(
    "value", ["http://127.0.0.1:99999", "socks5://user:pw@127.0.0.1:1080"]
)
def test_outside_linux_an_unusable_environment_proxy_is_not_gone_around(
    value, monkeypatch
):
    # wafer cannot read the first, Chrome cannot use the second: launching
    # direct would go around the proxy wreq is kept on.
    _clear_proxy_environment(monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", value)
    monkeypatch.setattr("wafer.browser._solver.sys.platform", "darwin")
    solver = BrowserSolver(headless=False, executable_path="/opt/chrome")
    try:
        with pytest.raises(ValueError, match="HTTPS_PROXY"):
            _launch_kwargs(solver)
        assert solver._browser is None
        assert solver.proxy_server is None
    finally:
        solver.close()


def test_a_socks5_proxy_with_credentials_is_refused_up_front():
    # Chromium cannot authenticate to a SOCKS5 proxy, so it was accepted here
    # and every launch then failed.
    with pytest.raises(ValueError, match="authentication"):
        BrowserSolver(proxy="socks5://user:pw@127.0.0.1:1080")
    solver = BrowserSolver()
    with pytest.raises(ValueError, match="authentication"):
        solver.configure_proxy("socks5://user:pw@127.0.0.1:1080")
    solver.close()


def test_a_socks5h_session_proxy_reaches_chrome_as_socks5():
    # wreq takes socks5h:// (names resolved by the proxy), the session with a
    # browser solver failed to construct; Chrome's socks5 resolves there too.
    from wafer import SyncSession

    solver = BrowserSolver(headless=False)
    try:
        SyncSession(proxy="socks5h://127.0.0.1:32123", browser_solver=solver)
        kwargs = _launch_kwargs(solver)
        assert kwargs["proxy"] == {"server": "socks5://127.0.0.1:32123"}
        assert "--disable-quic" in kwargs["args"]
    finally:
        solver.close()


def test_the_environment_proxy_configures_the_browser(monkeypatch):
    # wreq follows HTTPS_PROXY; Chrome on macOS and Windows ignores it and
    # solved from the address the proxy was hiding.
    import os

    from wafer import SyncSession

    for name in [n for n in os.environ if "proxy" in n.lower()]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:32123")
    solver = BrowserSolver()
    try:
        SyncSession(browser_solver=solver)
        assert solver.proxy_server == "http://127.0.0.1:32123"
    finally:
        solver.close()


def _render_refusal(session, url):
    """The ConnectionFailed a sync or async session's render of *url* raises."""
    import asyncio

    from wafer import AsyncSession, ConnectionFailed

    with pytest.raises(ConnectionFailed) as caught:
        if isinstance(session, AsyncSession):
            asyncio.run(session.render(url))
        else:
            session.render(url)
    return str(caught.value)


@pytest.mark.parametrize("session_cls", ["SyncSession", "AsyncSession"])
def test_a_solver_launched_without_the_environment_proxy_is_never_used(
    monkeypatch, session_cls
):
    # A shared solver already running direct cannot take the proxy any more.
    # The session is built (the caller never passed that proxy), and the
    # browser loads nothing wreq sends through it; the reason names where
    # the proxy came from and never its credentials.
    import os

    import wafer

    for name in [n for n in os.environ if "proxy" in n.lower()]:
        monkeypatch.delenv(name)
    solver = BrowserSolver(headless=False)
    try:
        _launch_kwargs(solver)
        monkeypatch.setenv("HTTPS_PROXY", "http://alice:s3cret@127.0.0.1:32123")
        session = getattr(wafer, session_cls)(browser_solver=solver)
        message = _render_refusal(session, "https://site.test/")
        assert "environment's HTTPS proxy" in message
        assert "BrowserSolver(proxy=" in message
        assert "alice" not in message and "32123" not in message
        assert solver.proxy_server is None
    finally:
        solver.close()


def test_an_unreadable_environment_proxy_keeps_the_browser_off(monkeypatch):
    # wafer cannot tell where wreq sends it, so it cannot keep Chrome on it.
    import os

    from wafer import SyncSession

    for name in [n for n in os.environ if "proxy" in n.lower()]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:99999")
    solver = BrowserSolver()
    try:
        session = SyncSession(browser_solver=solver)
        assert "cannot read" in _render_refusal(session, "https://site.test/")
        assert solver.proxy_server is None
    finally:
        solver.close()


@pytest.fixture
def http_proxy_only(monkeypatch):
    """HTTP_PROXY alone, naming a loopback proxy that answers every request
    with a Cloudflare challenge; yields the paths it saw."""
    import os
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen = []

    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            body = b"<html>Just a moment...</html>"
            self.send_response(403)
            self.send_header("cf-mitigated", "challenge")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for name in [n for n in os.environ if "proxy" in n.lower()]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{srv.server_address[1]}")
    try:
        yield seen
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_url_whose_proxy_the_browser_lacks_is_never_loaded(http_proxy_only):
    # HTTP_PROXY alone: wreq sends an http:// URL through it, but Chrome takes
    # only the HTTPS proxy, so a solve or render of that URL connected
    # directly, from the address the proxy hides (loopback, 2026-12-10).
    from tests.test_browser_outcome import ReportingSolver
    from wafer import ConnectionFailed, SyncSession

    solver = ReportingSolver([])
    session = SyncSession(max_retries=0, max_rotations=0, browser_solver=solver)
    resp = session.get("http://site.test/page")
    with pytest.raises(ConnectionFailed, match="proxy"):
        session.render("http://site.test/page")
    assert http_proxy_only == ["http://site.test/page"]
    assert resp.challenge_type == "cloudflare"
    assert resp.browser_outcome == "failed"
    assert solver.solve_kwargs == []
    assert solver.render_calls == []


async def test_async_never_loads_it_either(http_proxy_only):
    from tests.test_browser_outcome import ReportingSolver
    from wafer import AsyncSession, ConnectionFailed

    solver = ReportingSolver([])
    session = AsyncSession(max_retries=0, max_rotations=0, browser_solver=solver)
    resp = await session.get("http://site.test/page")
    with pytest.raises(ConnectionFailed, match="proxy"):
        await session.render("http://site.test/page")
    assert resp.browser_outcome == "failed"
    assert solver.solve_kwargs == []
    assert solver.render_calls == []


def test_browser_only_guard_does_not_require_native_session_proxy():
    solver = BrowserSolver(
        egress_guard_proxy="socks5://127.0.0.1:32123",
    )
    try:
        session = BaseSession(browser_solver=solver)
        assert session._proxy_url is None
        assert solver.proxy_server is None
        assert solver.egress_guard_proxy == "socks5://127.0.0.1:32123"
    finally:
        solver.close()


def test_a_guarded_solver_with_a_proxied_session_says_why_it_is_refused():
    # A solver with an egress guard takes no proxy at all; the error said it
    # had "already launched" and to build it with the proxy, which it also
    # refuses.
    solver = BrowserSolver(egress_guard_proxy="socks5://127.0.0.1:32123")
    try:
        with pytest.raises(ValueError, match="egress guard"):
            BaseSession(proxy="http://127.0.0.1:9", browser_solver=solver)
    finally:
        solver.close()


def test_invalid_solve_target_is_rejected_before_browser_launch():
    solver = BrowserSolver()
    with patch.object(solver, "_ensure_browser") as ensure:
        assert solver._solve_on_worker("file:///etc/passwd") is None
    ensure.assert_not_called()
    solver.close()


def test_invalid_embedder_is_rejected_before_browser_launch():
    solver = BrowserSolver()
    with patch.object(solver, "_ensure_browser") as ensure:
        assert (
            solver._solve_on_worker(
                "https://example.com/",
                embedder="file:///etc/passwd",
            )
            is None
        )
    ensure.assert_not_called()
    solver.close()


def test_invalid_iframe_target_is_rejected_before_browser_launch():
    solver = BrowserSolver()
    with patch.object(solver, "_ensure_browser") as ensure:
        assert (
            solver._intercept_iframe_on_worker(
                "file:///etc/passwd",
                "example.com",
            )
            is None
        )
    ensure.assert_not_called()
    solver.close()


@pytest.fixture
def proxied_environment(monkeypatch):
    """HTTP_PROXY and HTTPS_PROXY naming a loopback proxy, NO_PROXY naming
    127.0.0.1, and a loopback origin: both answer every request with a
    Cloudflare challenge. Yields the origin's URL (reached directly) and the
    paths both of them saw."""
    import os
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen = []

    class Challenge(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            body = b"<html>Just a moment...</html>"
            self.send_response(403)
            self.send_header("cf-mitigated", "challenge")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    servers = [HTTPServer(("127.0.0.1", 0), Challenge) for _ in range(2)]
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    proxy, origin = (f"127.0.0.1:{srv.server_address[1]}" for srv in servers)
    for name in [n for n in os.environ if "proxy" in n.lower()]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HTTP_PROXY", f"http://{proxy}")
    monkeypatch.setenv("HTTPS_PROXY", f"http://{proxy}")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    try:
        yield f"http://{origin}/direct", seen
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_a_guarded_solver_under_an_environment_proxy_still_builds_a_session(
    proxied_environment, kind, caplog
):
    # fetchaller hands every session a solver behind its egress guard, which
    # takes no proxy, and never passes proxy=. With a proxy in the
    # environment the session raised ValueError at construction, so every
    # fetch failed. The browser connects through the guard, from this
    # machine: it may load what wreq sends directly (a NO_PROXY host), never
    # what wreq sends through the proxy.
    import asyncio
    import logging

    import wafer

    direct_url, seen = proxied_environment
    solver = BrowserSolver(egress_guard_proxy="socks5://127.0.0.1:32123")
    solves, renders = [], []

    def solve(url, challenge_type=None, timeout=None, embedder=None,
              replay=None, max_size=None, *, cookies=None, report=None):
        solves.append(url)
        return None

    def render(url, timeout=None, max_size=None):
        renders.append(url)
        return None

    solver.solve, solver.render = solve, render

    async def run_async():
        session = wafer.AsyncSession(
            max_retries=0, max_rotations=0, browser_solver=solver
        )
        proxied = await session.get("http://site.test/page")
        with pytest.raises(wafer.ConnectionFailed, match="egress guard"):
            await session.render("http://site.test/page")
        direct = await session.get(direct_url)
        return proxied, direct

    caplog.set_level(logging.WARNING, logger="wafer")
    try:
        if kind == "sync":
            session = wafer.SyncSession(
                max_retries=0, max_rotations=0, browser_solver=solver
            )
            proxied = session.get("http://site.test/page")
            with pytest.raises(wafer.ConnectionFailed, match="egress guard"):
                session.render("http://site.test/page")
            direct = session.get(direct_url)
        else:
            proxied, direct = asyncio.run(run_async())
    finally:
        solver.close()
    assert seen == ["http://site.test/page", "/direct"]
    assert proxied.challenge_type == "cloudflare"
    assert proxied.browser_outcome == "failed"
    assert any(
        "Skipping browser solve" in r.getMessage()
        and "egress guard" in r.getMessage()
        for r in caplog.records
    )
    # Only the URL both leave directly for reached the browser.
    assert solves == [direct_url]
    assert renders == []
    assert direct.challenge_type == "cloudflare"
