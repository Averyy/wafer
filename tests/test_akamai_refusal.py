"""Akamai turning an identity away before any page runs (``403``, ``bm_so``).

www.ebay.com does it to Chrome and Firefox that say Linux, at every version
tried, and serves Safari from the same machine and minute (2026-12-12).
"""

import asyncio
import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from wreq import Emulation

from wafer import AsyncSession, ChallengeDetected, SyncSession

_REFUSAL = (
    pathlib.Path(__file__).parent / "fixtures" / "ebay_akamai_refusal_2026-11-03.html"
).read_bytes()
_BEHAVIORAL = (
    b'<html><body><div id="sec-if-cpt-container"></div>behavioral-content'
    b"</body></html>"
)


_LOGINS = [f"{name}=1; Path=/; Max-Age=86400" for name in ("login", "bm_login")]


class _Edge:
    """Serves *served* alone, and answers every other browser with *refusal*.
    A page sets Akamai's cookie and one of the site's own."""

    def __init__(self, refusal, served="Safari"):
        self.agents = []
        self.cookies = []
        self.hints = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                agent = self.headers["User-Agent"]
                outer.cookies.append(self.headers["Cookie"])
                outer.hints.append(self.headers["sec-ch-ua"])
                outer.agents.append(
                    next(
                        (b for b in ("Firefox", "Chrome") if b in agent), "Safari"
                    )
                )
                let_in = outer.agents[-1] == served
                body = b"<html>" + b"<li>cable</li>" * 900 if let_in else refusal
                self.send_response(200 if let_in else 403)
                self.send_header("Server", "AkamaiGHost")
                self.send_header("Content-Type", "text/html")
                for cookie in (
                    ("bm_s=visitor; Path=/; Max-Age=86400", *_LOGINS)
                    if let_in
                    else ("bm_so=AE89~YAAQ; Path=/",)
                ):
                    self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            server_version = sys_version = ""

            def version_string(self):
                return "AkamaiGHost"

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/sch/i.html"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()


async def _get(session_type, url, **kwargs):
    session = session_type(rate_limit=0, max_rotations=2, max_retries=0, **kwargs)
    if session_type is SyncSession:
        with session:
            return session.get(url)
    async with session:
        return await session.get(url)


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_safari_follows_an_identity_akamai_turned_away(session_type):
    edge = _Edge(_REFUSAL)
    try:
        resp = await _get(session_type, edge.url)
    finally:
        edge.close()
    assert resp.status_code == 200
    assert edge.agents == ["Chrome", "Safari"]


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_the_next_session_comes_back_as_the_same_visitor(session_type, tmp_path):
    # Starting over as the refused identity cost every session a refusal and
    # threw the cookies Safari had earned away.
    edge = _Edge(_REFUSAL)
    try:
        for _ in range(2):
            resp = await _get(session_type, edge.url, cache_dir=str(tmp_path))
            assert resp.status_code == 200
    finally:
        edge.close()
    assert edge.agents == ["Chrome", "Safari", "Safari"]
    assert edge.cookies == [None, None, "bm_s=visitor"]


async def test_a_session_told_who_to_be_does_not_come_back_as_safari(tmp_path):
    edge = _Edge(_REFUSAL)
    try:
        await _get(SyncSession, edge.url, cache_dir=str(tmp_path))
        await _get(
            SyncSession,
            edge.url,
            cache_dir=str(tmp_path),
            emulation=Emulation.Chrome154,
        )
    finally:
        edge.close()
    assert edge.agents == ["Chrome", "Safari", "Chrome", "Safari"]


async def test_a_request_with_its_own_user_agent_is_never_safaris(tmp_path):
    agent = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, "
        "like Gecko) Chrome/159.0.0.0 Safari/537.36"
    )
    edge = _Edge(_REFUSAL)
    try:
        await _get(SyncSession, edge.url, cache_dir=str(tmp_path))
        del edge.agents[:], edge.hints[:]
        with SyncSession(rate_limit=0, max_rotations=1, cache_dir=str(tmp_path)) as s:
            with pytest.raises(ChallengeDetected):
                s.get(edge.url, headers={"User-Agent": agent})
    finally:
        edge.close()
    # Chrome's name over Chrome's headers, not over Safari's, refused or not.
    assert edge.agents == ["Chrome", "Chrome"]
    assert all("Chrom" in (hints or "") for hints in edge.hints)


async def test_requests_sent_together_all_come_back_as_the_visitor(tmp_path):
    edge = _Edge(_REFUSAL)
    try:
        await _get(AsyncSession, edge.url, cache_dir=str(tmp_path))
        del edge.agents[:], edge.cookies[:]
        async with AsyncSession(rate_limit=0, cache_dir=str(tmp_path)) as session:
            await asyncio.gather(*(session.get(edge.url) for _ in range(4)))
    finally:
        edge.close()
    assert edge.agents == ["Safari"] * 4
    assert all("bm_s=visitor" in (cookie or "") for cookie in edge.cookies)


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_a_pages_own_cookies_are_not_kept(session_type, tmp_path):
    # cache_dir is shared by sessions: a login is the one's that made it.
    edge = _Edge(_REFUSAL)
    try:
        resp = await _get(
            session_type,
            edge.url.replace("http://", "http://me:secret@") + "?token=secret",
            cache_dir=str(tmp_path),
        )
    finally:
        edge.close()
    assert resp.status_code == 200
    saved = "".join(f.read_text() for f in tmp_path.glob("*.json"))
    assert "bm_s=visitor" in saved
    assert "login=1" not in saved
    assert "secret" not in saved


async def test_the_other_browsers_are_still_tried_after_safari():
    # www.ebay.ca served Firefox on Linux and refused Chrome (2026-11-24).
    edge = _Edge(_REFUSAL, served="Firefox")
    try:
        resp = await _get(SyncSession, edge.url)
    finally:
        edge.close()
    assert resp.status_code == 200
    assert edge.agents == ["Chrome", "Safari", "Firefox"]


async def test_the_refused_identitys_cookies_stay_behind(tmp_path):
    # A session aligned to a started browser keeps its cached cookies on its
    # first rotation, which used to keep the identity too.
    agent = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/159.0.0.0 Safari/537.36"
    )
    solver = SimpleNamespace(
        browser_identity=(agent, "159.0.8154.58"), proxy_server=None
    )
    edge = _Edge(_REFUSAL)
    cached = {"name": "seen", "raw": "seen=1; Path=/", "url": edge.url}
    (tmp_path / "127.0.0.1.json").write_text(
        json.dumps([{**cached, "expires": 4e9, "last_used": 1.0}])
    )
    try:
        resp = await _get(
            SyncSession, edge.url, browser_solver=solver, cache_dir=str(tmp_path)
        )
    finally:
        edge.close()
    assert resp.status_code == 200
    assert edge.cookies == ["seen=1", None]


async def test_akamais_behavioral_page_does_not_change_the_identity():
    # Any browser gets that page, and clears it by running it.
    edge = _Edge(_BEHAVIORAL)
    try:
        with pytest.raises(Exception, match="akamai"):
            await _get(SyncSession, edge.url)
    finally:
        edge.close()
    assert edge.agents == ["Chrome", "Chrome", "Firefox"]
