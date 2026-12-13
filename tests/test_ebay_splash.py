"""eBay's splash (``/splashui/challenge``), answered without a browser.

eBay sends a request it wants to check there with a 307. The page names an
Argon2id puzzle, and its script posts the answers and goes back. A loopback
eBay serves the page captured on 2026-11-03 and checks the answers it gets.
"""

import base64
import contextlib
import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote

import pytest
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from wafer import AsyncSession, ChallengeDetected, SyncSession, _async, _solvers

_PAGE = (
    pathlib.Path(__file__).parent / "fixtures" / "ebay_splash_challenge_2026-11-03.html"
).read_text()
_REFUSAL = (
    pathlib.Path(__file__).parent / "fixtures" / "ebay_akamai_refusal_2026-11-03.html"
).read_text()
_RESULTS = "<html><title>usb c cable for sale | eBay</title>" + "<li>cable</li>" * 900


def _right(answers: str) -> bool:
    """The page's own rule: 30 inputs whose hash is not above the target."""
    salt = base64.b64decode("nFU9pSth1+VW/FPdgamRTCsmF2J1azVNLvQh48TK6XI=")
    inputs = {base64.b64decode(a) for a in unquote(answers).split(",")}
    return len(inputs) == 30 and all(
        len(i) == 32
        and Argon2id(
            salt=salt, length=32, iterations=2, lanes=1, memory_cost=1024
        ).derive(i)[0]
        <= 0xDF
        for i in inputs
    )


class _Ebay:
    """*refuses_chrome*: as from Linux, where only Safari gets in. *refuses*
    is how many visitors it turns away after their right answer."""

    def __init__(self, page=_PAGE, refuses_chrome=False, refuses=0):
        self.log = []
        self.agents = []
        self.cookies = []
        self.credentials = []
        self.referers = []
        self.refuses = refuses
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, body="", headers=()):
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body.encode())))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body.encode())

            def seen(self):
                agent = self.headers["User-Agent"]
                outer.agents.append(
                    next((b for b in ("Firefox", "Chrome") if b in agent), "Safari")
                )
                outer.cookies.append(self.headers["Cookie"] or "")
                outer.credentials.append(self.headers["Authorization"])
                outer.referers.append(self.headers["Referer"] or "")

            def refuse(self, cookie):
                self.answer(
                    403,
                    _REFUSAL,
                    [
                        ("Content-Type", "text/html"),
                        ("Set-Cookie", f"{cookie}=AE89~YAAQ; Path=/"),
                    ],
                )

            def version_string(self):
                return "AkamaiGHost"

            def do_GET(self):
                outer.log.append((self.command, self.path.split("?")[0]))
                self.seen()
                html = [("Content-Type", "text/html; charset=utf-8")]
                if refuses_chrome and outer.agents[-1] == "Chrome":
                    self.refuse("bm_so")
                elif "chlgref=right" in outer.cookies[-1] and outer.refuses:
                    outer.refuses -= 1
                    self.refuse("bm_s")
                elif self.path.startswith("/splashui/challenge?"):
                    here = page.replace("https://www.ebay.ca", outer.origin)
                    here = here.replace("HOST", outer.origin.removeprefix("http://"))
                    self.answer(200, here, html)
                elif "chlgref=right" in outer.cookies[-1]:
                    self.answer(200, _RESULTS, html)
                else:
                    ru = quote(outer.origin + self.path, safe="")
                    splash = f"/splashui/challenge?ap=1&appName=orch&ru={ru}&iid=1"
                    self.answer(
                        307,
                        "",
                        [
                            ("Location", outer.origin + splash),
                            ("Set-Cookie", "bm_s=met; Path=/; Max-Age=86400"),
                        ],
                    )

            do_HEAD = do_GET

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.log.append(("POST", self.path))
                self.seen()
                outer.posted = body
                right = _right(body["encodedAnswers"])
                self.answer(
                    200 if right else 400,
                    "{}",
                    [("Content-Type", "application/json")]
                    + (
                        [
                            ("Set-Cookie", "chlgref=right; Path=/; Max-Age=86400"),
                            ("Set-Cookie", "bm_s=answered; Path=/; Max-Age=86400"),
                            # The site's own, for a visitor who is signed in.
                            ("Set-Cookie", "dp1=me; Path=/; Max-Age=86400"),
                        ]
                        if right
                        else []
                    ),
                )

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self._server.server_address[1]}"
        self.search = self.origin + "/sch/i.html?_nkw=usb+c+cable"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()


class _Answering:
    """Answers every GET the same way."""

    def __init__(self, status, body, headers=()):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body.encode())))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body.encode())

            do_HEAD = do_GET

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/start"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    monkeypatch.setattr(_solvers, "EBAY_SPLASH_ANSWER_AFTER", 0.0)


async def _get(session_type, url, method="GET", **kwargs):
    session = session_type(rate_limit=0, **kwargs)
    if session_type is SyncSession:
        with session:
            return session.request(method, url)
    async with session:
        return await session.request(method, url)


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
@pytest.mark.parametrize("follow_redirects", [True, False])
async def test_the_splash_is_answered_without_a_browser(session_type, follow_redirects):
    ebay = _Ebay()
    try:
        resp = await _get(
            session_type, ebay.search, follow_redirects=follow_redirects
        )
    finally:
        ebay.close()
    assert resp.status_code == 200
    assert "cable for sale" in resp.text
    assert resp.url == ebay.search
    assert ebay.log == [
        ("GET", "/sch/i.html"),
        ("GET", "/splashui/challenge"),
        ("POST", "/splashui/challengesvc/answer"),
        ("GET", "/sch/i.html"),
    ]
    assert ebay.posted["ru"] == ebay.search


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_a_later_session_is_not_asked_again(session_type, tmp_path):
    ebay = _Ebay()
    options = {"cache_dir": str(tmp_path), "follow_redirects": False}
    try:
        await _get(session_type, ebay.search, **options)
        del ebay.log[:]
        resp = await _get(session_type, ebay.search, **options)
    finally:
        ebay.close()
    assert resp.status_code == 200
    assert ebay.log == [("GET", "/sch/i.html")]
    # The answer's copy, not the older one of the redirect that asked for it.
    assert "bm_s=answered" in ebay.cookies[-1]
    assert "dp1=me" not in ebay.cookies[-1]


@pytest.mark.parametrize(
    "page",
    [
        # 4 GiB a hash: the page sets the cost, so it has to be bounded here.
        _PAGE.replace('"p13":"1024"', '"p13":"4194304"'),
        # The answers would go to a host the caller never asked for.
        _PAGE.replace(
            "id=_chlghost value=https://www.ebay.ca",
            "id=_chlghost value=https://answers.example",
        ),
        # A prefix that turns the rest of the address into its query.
        _PAGE.replace(
            "id=_chlghost value=https://www.ebay.ca",
            "id=_chlghost value=https://www.ebay.ca/elsewhere?x=",
        ),
    ],
    ids=["too-costly", "another-host", "another-path"],
)
async def test_a_puzzle_wafer_will_not_answer_is_still_a_challenge(page):
    assert page != _PAGE
    ebay = _Ebay(page)
    try:
        with pytest.raises(ChallengeDetected):
            await _get(SyncSession, ebay.search, max_rotations=1, timeout=20)
    finally:
        ebay.close()
    assert not [path for method, path in ebay.log if method == "POST"]


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_a_redirect_cannot_choose_where_the_answer_goes(session_type):
    # The page itself in a 307 to another host, which the caller did not ask
    # for and, with follow_redirects=False, has yet to vet.
    other = _Ebay()
    page = _PAGE.replace("https://www.ebay.ca", other.origin)
    site = _Answering(
        307,
        page,
        [("Location", other.origin + "/splashui/challenge?ap=1&ru=x&iid=1")],
    )
    try:
        resp = await _get(
            session_type, site.url, follow_redirects=False, max_rotations=0, timeout=20
        )
    finally:
        site.close()
        other.close()
    assert resp.challenge_type == "generic_js"
    assert other.log == []


async def test_the_answer_goes_to_the_host_the_page_came_from():
    # urllib.parse reads this host as the page's own; wreq, like a browser,
    # takes "\\" for "/" and connects to the first.
    other = _Ebay()
    other_host = other.origin.removeprefix("http://")
    ebay = _Ebay(
        _PAGE.replace(
            "id=_chlghost value=https://www.ebay.ca",
            f"id=_chlghost value=http://{other_host}\\@HOST",
        )
    )
    try:
        with pytest.raises(ChallengeDetected):
            await _get(SyncSession, ebay.search, max_rotations=1, timeout=20)
    finally:
        ebay.close()
        other.close()
    assert other.log == []


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_a_splash_behind_another_sites_redirect(session_type, method, tmp_path):
    ebay = _Ebay()
    site = _Answering(302, "", [("Location", ebay.search)])
    try:
        resp = await _get(
            session_type,
            site.url.replace("127.0.0.1", "localhost"),
            method=method,
            headers={
                "Authorization": "Bearer caller",
                "Referer": "http://localhost/cart?token=secret",
            },
            cache_dir=str(tmp_path),
        )
    finally:
        site.close()
        ebay.close()
    assert resp.status_code == 200
    assert ("POST", "/splashui/challengesvc/answer") in ebay.log
    # The caller's credentials and the page they came from stay with their site,
    # eBay's cookies with eBay.
    assert set(ebay.credentials) == {None}
    assert not [referer for referer in ebay.referers if "secret" in referer]
    assert [f.stem for f in tmp_path.glob("*.json")] == ["127.0.0.1"]


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_a_head_is_not_answered_by_the_splash(session_type):
    # The splash answers a HEAD with a bare 200, which read as the page's.
    ebay = _Ebay()
    try:
        resp = await _get(session_type, ebay.search, method="HEAD")
    finally:
        ebay.close()
    assert (resp.status_code, resp.url) == (200, ebay.search)
    assert ebay.log[-1] == ("HEAD", "/sch/i.html")
    assert ("POST", "/splashui/challengesvc/answer") in ebay.log


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_asked_for_the_splash_itself_it_goes_nowhere_else(session_type):
    # The splash URL names the page to go on to. urllib.parse reads this one's
    # host as eBay's; wreq, like a browser, connects to the first.
    ebay, other = _Ebay(), _Ebay()
    hosts = [site.origin.removeprefix("http://") for site in (other, ebay)]
    ru = quote(f"http://{hosts[0]}\\@{hosts[1]}/sch/i.html", safe="")
    try:
        with contextlib.suppress(ChallengeDetected):
            await _get(
                session_type,
                f"{ebay.origin}/splashui/challenge?ap=1&appName=orch&ru={ru}&iid=1",
                follow_redirects=False,
                max_rotations=0,
                timeout=20,
            )
    finally:
        ebay.close()
        other.close()
    assert other.log == []


async def test_a_session_rotated_during_the_puzzle_answers_as_one_browser(monkeypatch):
    # Another request of the session changed its identity meanwhile: an answer
    # from the old client would carry the new one's headers.
    ebay = _Ebay(refuses_chrome=False)
    solve = _async.solve_ebay_splash
    rotated = []

    async with AsyncSession(rate_limit=0) as session:

        def solve_and_rotate(*args):
            if not rotated:
                rotated.append(True)
                session._switch_to_safari()
                session._rebuild_client()
            return solve(*args)

        monkeypatch.setattr(_async, "solve_ebay_splash", solve_and_rotate)
        try:
            resp = await session.get(ebay.search)
        finally:
            ebay.close()
    assert resp.status_code == 200
    answered_as = [a for a, (m, _) in zip(ebay.agents, ebay.log) if m == "POST"]
    assert answered_as == ["Safari"]


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_a_visitor_turned_away_after_the_answer_starts_afresh(
    session_type, tmp_path
):
    # www.ebay.com from Linux, 2026-12-12 18:34 UTC: Safari let in, its answer
    # taken, the request after it refused.
    ebay = _Ebay(refuses_chrome=True, refuses=1)
    try:
        resp = await _get(
            session_type, ebay.search, max_rotations=2, cache_dir=str(tmp_path)
        )
    finally:
        ebay.close()
    assert resp.status_code == 200
    assert ebay.agents == ["Chrome"] + ["Safari"] * 8


@pytest.mark.parametrize("session_type", [SyncSession, AsyncSession])
async def test_a_refused_visitors_cookies_are_not_kept(session_type, tmp_path):
    ebay = _Ebay(refuses_chrome=True, refuses=9)
    try:
        with pytest.raises(ChallengeDetected):
            await _get(
                session_type, ebay.search, max_rotations=1, cache_dir=str(tmp_path)
            )
    finally:
        ebay.close()
    assert "chlgref" not in "".join(f.read_text() for f in tmp_path.glob("*.json"))
