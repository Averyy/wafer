"""The caller's add_cookie() cookies ride into browser renders and solves.

A render or solve runs in a fresh browser context. Before this, the browser
never saw a cookie the caller pinned: AliExpress rendered in the egress IP's
currency with a GBP pin in the jar, and its default then replaced the pin
(2026-11-02, wafer 0.7.10). These use wreq's real jar: MockJar would hide how
wreq reports host-only cookies (no domain).
"""

import ast
import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import MockResponse, make_async_session, make_sync_session
from wafer import AsyncSession, ChallengeDetected, SyncSession, WaferError
from wafer._brave import BRAVE_COOKIES
from wafer._cookies import WAF_COOKIE_PREFIXES, CookieCache, is_waf_cookie
from wafer._solvers import POW_COOKIE_NAME
from wafer.browser import BrowserSolver, CapturedResponse, SolveResult
from wafer.browser._solver import _seed_context_cookies

URL = "https://www.shop.test/w/cables.html"
PIN = "cur=GBP; Domain=.shop.test; Path=/"


_PAGE = MockResponse(200, {"content-type": "text/html"}, "<p>page</p>" * 200)
_CHECK_PAGE = MockResponse(
    200, {"content-type": "text/html"},
    '<html><body><div id="sec-if-cpt-container"></div>'
    '<div class="behavioral-content"></div></body></html>',
)
_DENIAL = MockResponse(
    403,
    {"content-type": "text/html", "server": "AkamaiGHost", "x-reference-error": "x"},
    (
        Path(__file__).parent / "fixtures" / "mouser_akamai_denial_2026-11-20.html"
    ).read_text(),
)


def _page(url=URL, body=b"<html><body>priced</body></html>"):
    return CapturedResponse(
        url=url, status=200, headers={"content-type": "text/html"}, body=body
    )


class _RenderSolver:
    """Records what each render or solve was started with."""

    def __init__(self, cookies_back=(), response=True):
        self.cookies_back = list(cookies_back)
        self.response = response
        # Whether a wait for quiet ended on a page of the site's.
        self.on_a_page = True
        self.render_cookies = []
        self.solve_cookies = []

    def _result(self):
        return SolveResult(
            cookies=[dict(c) for c in self.cookies_back],
            user_agent="Mozilla/5.0 Chrome/154.0.0.0 Safari/537.36",
            response=_page() if self.response else None,
            challenge_absent=True,
        )

    def render(self, url, timeout=None, max_size=None, *, cookies=None):
        self.render_cookies.append(cookies)
        return self._result()

    def solve(self, url, challenge_type=None, timeout=None, embedder=None,
              replay=None, max_size=None, *, cookies=None, report=None):
        self.solve_cookies.append(cookies)
        if report is not None:
            report.update(navigated=True, welcome=self.on_a_page)
        return self._result()

    def close(self, timeout=None):
        pass


class _AsyncRenderSolver(_RenderSolver):
    async def arender(self, url, timeout=None, max_size=None, *, cookies=None):
        return self.render(url, timeout, max_size, cookies=cookies)


class _Wrapper:
    """Counts what goes to a solver, and hands it on."""

    def __init__(self, solver):
        self.solver, self.renders = solver, 0

    def render(self, url, *args, **kwargs):
        self.renders += 1
        return self.solver.render(url, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.solver, name)


class _LegacyRenderSolver(_RenderSolver):
    """A custom solver written before cookies= existed."""

    def render(self, url, timeout=None, max_size=None):
        self.render_cookies.append("not offered")
        return self._result()


class _SolverWithoutReport(_RenderSolver):
    def solve(self, url, challenge_type=None, timeout=None, embedder=None,
              replay=None, max_size=None, *, cookies=None):
        return super().solve(url, challenge_type, cookies=cookies)


def _session(**kwargs):
    kwargs.setdefault("cache_dir", None)
    return SyncSession(**kwargs)


def _abck(visitor, site="shop.test"):
    return {"name": "_abck", "value": f"{visitor}~0~x", "domain": f".{site}",
            "path": "/", "expires": time.time() + 3600}


def _saved(visitor, rest="x"):
    """The entry in cache_dir of a visitor a browser has just been let through as."""
    return {
        "name": "_abck", "url": URL, "domain": ".shop.test", "path": "/",
        "raw": f"_abck={visitor}~0~{rest}; Domain=.shop.test; Path=/; Max-Age=3600",
        "expires": time.time() + 3600, "browser": time.time(),
    }


# ---------------------------------------------------------------------------
# What is seeded
# ---------------------------------------------------------------------------


class TestSeedSelection:
    def test_domain_cookie_seeds_with_its_scope_and_attributes(self):
        s = _session()
        s.add_cookie(
            "cur=GBP; Domain=.shop.test; Path=/; Secure; HttpOnly; "
            "SameSite=Strict; Max-Age=3600",
            URL,
        )
        [seed] = s._browser_seed_cookies(URL)
        assert seed["name"] == "cur"
        assert seed["value"] == "GBP"
        assert seed["domain"] == ".shop.test"
        assert seed["path"] == "/"
        assert seed["secure"] is True
        assert seed["httpOnly"] is True
        assert seed["sameSite"] == "Strict"
        assert time.time() + 3500 < seed["expires"] <= time.time() + 3600

    def test_host_only_cookie_seeds_on_its_exact_host(self):
        s = _session()
        s.add_cookie("lang=en; Path=/", URL)
        [seed] = s._browser_seed_cookies(URL)
        # No leading dot: Chrome keeps it host-only, so it is not promoted to
        # sibling hosts.
        assert seed["domain"] == "www.shop.test"
        assert "expires" not in seed  # a session cookie stays one
        assert "sameSite" not in seed

    def test_same_named_host_only_cookies_keep_their_own_hosts(self):
        s = _session()
        s.add_cookie("lang=en; Path=/", "https://www.shop.test/")
        s.add_cookie("lang=fr; Path=/", "https://api.shop.test/")
        seeds = {c["domain"]: c["value"] for c in s._browser_seed_cookies(URL)}
        assert seeds == {"www.shop.test": "en", "api.shop.test": "fr"}

    def test_cookies_the_session_earned_itself_are_not_seeded(self):
        """A solve's context stays fresh for everything but the caller's."""
        s = _session()
        s.add_cookie(PIN, URL)
        # What a transport response or an earlier browser solve leaves.
        s._client.cookie_jar.add("sid=server; Domain=.shop.test; Path=/", URL)
        s._record_cookie_scope("sid=server; Domain=.shop.test; Path=/", URL)
        assert [c["name"] for c in s._browser_seed_cookies(URL)] == ["cur"]

    def test_only_the_navigated_sites_cookies_are_seeded(self):
        s = _session()
        s.add_cookie(PIN, URL)
        s.add_cookie("other=1; Domain=.elsewhere.test; Path=/", "https://elsewhere.test/")
        assert [c["name"] for c in s._browser_seed_cookies(URL)] == ["cur"]
        # An embedder (solve_origin) on another site brings its own.
        names = {
            c["name"]
            for c in s._browser_seed_cookies(URL, "https://www.elsewhere.test/")
        }
        assert names == {"cur", "other"}
        assert s._browser_seed_cookies("https://unrelated.test/") == []

    def test_seeds_the_jars_current_value(self):
        """The browser carries what the session's own next request would."""
        s = _session()
        s.add_cookie(PIN, URL)
        s._client.cookie_jar.add("cur=EUR; Domain=.shop.test; Path=/", URL)
        [seed] = s._browser_seed_cookies(URL)
        assert seed["value"] == "EUR"

    def test_deleted_cookie_is_not_seeded(self):
        s = _session()
        s.add_cookie(PIN, URL)
        s.add_cookie("cur=; Domain=.shop.test; Path=/; Max-Age=0", URL)
        assert s._browser_seed_cookies(URL) == []

    @pytest.mark.parametrize(
        "raw",
        [
            "cf_clearance=caller; Domain=.shop.test; Path=/",
            "__cf_bm=caller; Domain=.shop.test; Path=/",
            "datadome=caller; Domain=.shop.test; Path=/",
            "_abck=caller; Domain=.shop.test; Path=/",
            "bm_sz=caller; Domain=.shop.test; Path=/",
            "aws-waf-token=caller; Domain=.shop.test; Path=/",
            "_px3=caller; Domain=.shop.test; Path=/",
            "_pxhd=caller; Domain=.shop.test; Path=/",
            "reese84=caller; Domain=.shop.test; Path=/",
            "incap_ses_123_456=caller; Domain=.shop.test; Path=/",
            "x5sec=caller; Domain=.shop.test; Path=/",
            "__uzma=caller; Domain=.shop.test; Path=/",
            "KP_UIDz=caller; Domain=.shop.test; Path=/",
            "_fs_ch_st_FSBmUei20MqUiJb9=caller; Domain=.shop.test; Path=/",
        ],
    )
    def test_waf_cookies_are_never_seeded(self, raw):
        """A seeded clearance would fake a solve or replay a rejected token."""
        s = _session()
        s.add_cookie(raw, URL)
        assert s._browser_seed_cookies(URL) == []
        # It still rides the session's own requests.
        assert s.get_cookie(raw.split("=")[0], URL) == "caller"

    def test_reddit_session_cookies_are_held_back_only_on_reddit(self):
        s = _session()
        s.add_cookie("loid=caller; Domain=.reddit.com; Path=/", "https://www.reddit.com/")
        s.add_cookie("over18=1; Domain=.reddit.com; Path=/", "https://www.reddit.com/")
        s.add_cookie("loid=app; Domain=.shop.test; Path=/", URL)
        reddit = s._browser_seed_cookies("https://www.reddit.com/")
        assert [c["name"] for c in reddit] == ["over18"]
        assert [c["name"] for c in s._browser_seed_cookies(URL)] == ["loid"]

    def test_no_caller_cookies_means_no_jar_read(self):
        s = _session()
        s._client = MagicMock()
        assert s._browser_seed_cookies(URL) == []
        s._client.cookie_jar.get_all.assert_not_called()


# ---------------------------------------------------------------------------
# What the session does with them
# ---------------------------------------------------------------------------


class TestSessionRender:
    def test_render_starts_with_the_pin_and_keeps_it(self, tmp_path):
        seeded_back = {
            "name": "cur", "value": "GBP", "domain": ".shop.test", "path": "/",
            "expires": -1,
        }
        earned = {
            "name": "sid", "value": "browser", "domain": ".shop.test", "path": "/",
            "expires": time.time() + 600,
        }
        solver = _RenderSolver(cookies_back=[seeded_back, earned])
        s = SyncSession(cache_dir=str(tmp_path), browser_solver=solver)
        s.add_cookie(PIN, URL)

        resp = s.render(URL, timeout=5)

        assert resp.status_code == 200
        [seed] = solver.render_cookies
        assert [(c["name"], c["value"]) for c in seed] == [("cur", "GBP")]
        assert s.get_cookie("cur", URL) == "GBP"
        assert s.get_cookie("sid", URL) == "browser"
        # The pin handed back unchanged was not earned, so it is not written
        # to cache_dir as solver state for every session sharing it.
        cached = json.dumps(
            [json.loads(p.read_text()) for p in tmp_path.rglob("*.json")]
        )
        assert "sid" in cached
        assert "GBP" not in cached

    def test_a_value_the_site_changed_replaces_the_pin(self):
        """The site's answer wins, as a transport Set-Cookie would."""
        changed = {
            "name": "cur", "value": "GBP&extra=1", "domain": ".shop.test",
            "path": "/", "expires": -1,
        }
        s = _session(browser_solver=_RenderSolver(cookies_back=[changed]))
        s.add_cookie(PIN, URL)
        s.render(URL, timeout=5)
        assert s.get_cookie("cur", URL) == "GBP&extra=1"
        assert sorted(
            c.value for c in s._client.cookie_jar.get_all() if c.name == "cur"
        ) == ["GBP&extra=1"]

    def test_legacy_render_without_cookies_keyword_still_works(self):
        back = {
            "name": "cur", "value": "GBP", "domain": ".shop.test", "path": "/",
            "expires": -1,
        }
        solver = _LegacyRenderSolver(cookies_back=[back])
        s = _session(browser_solver=solver)
        s.add_cookie(PIN, URL)
        s.render(URL, timeout=5)
        assert solver.render_cookies == ["not offered"]
        # Nothing was seeded, so nothing it returned is mistaken for a seed.
        assert s.get_cookie("cur", URL) == "GBP"

    @pytest.mark.asyncio
    async def test_async_render_seeds_through_arender(self):
        solver = _AsyncRenderSolver()
        s = AsyncSession(cache_dir=None, browser_solver=solver)
        s.add_cookie(PIN, URL)
        await s.render(URL, timeout=5)
        [seed] = solver.render_cookies
        assert [c["value"] for c in seed] == ["GBP"]

    @pytest.mark.asyncio
    async def test_async_render_seeds_through_sync_render(self):
        solver = _RenderSolver()
        s = AsyncSession(cache_dir=None, browser_solver=solver)
        s.add_cookie(PIN, URL)
        await s.render(URL, timeout=5)
        [seed] = solver.render_cookies
        assert [c["value"] for c in seed] == ["GBP"]

    def test_render_without_caller_cookies_passes_none(self):
        solver = _RenderSolver()
        s = _session(browser_solver=solver)
        s.render(URL, timeout=5)
        assert solver.render_cookies == [None]


class TestSessionSolve:
    def test_solve_is_seeded(self):
        solver = _RenderSolver(
            cookies_back=[
                {"name": "x5sec", "value": "new", "domain": ".shop.test",
                 "path": "/", "expires": -1}
            ],
            response=False,
        )
        s = _session(browser_solver=solver)
        s.add_cookie(PIN, URL)
        assert s.browser_solve_challenge(URL, "tmd", timeout=5)
        [seed] = solver.solve_cookies
        assert [c["value"] for c in seed] == ["GBP"]
        assert s.get_cookie("cur", URL) == "GBP"
        assert s.get_cookie("x5sec", URL) == "new"

    @pytest.mark.asyncio
    async def test_async_solve_is_seeded(self):
        solver = _RenderSolver(
            cookies_back=[
                {"name": "x5sec", "value": "new", "domain": ".shop.test",
                 "path": "/", "expires": -1}
            ],
            response=False,
        )
        s = AsyncSession(cache_dir=None, browser_solver=solver)
        s.add_cookie(PIN, URL)
        assert await s.browser_solve_challenge(URL, "tmd", timeout=5)
        [seed] = solver.solve_cookies
        assert [c["value"] for c in seed] == ["GBP"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cls", [SyncSession, AsyncSession])
    async def test_a_datadome_solve_goes_on_as_the_browsers_akamai_visitor(self, cls):
        """mouser.com, 2026-12-24: Akamai let the session through with the
        cookies its browser had earned, and DataDome answered. A browser without
        them is a new visitor, which Akamai judges again first."""

        def cookie(name, value):
            return {"name": name, "value": value, "domain": ".shop.test",
                    "path": "/", "expires": -1}

        solver = _RenderSolver(
            cookies_back=[
                cookie("_abck", "VISITOR~-1~x"), cookie("bm_sz", "s"),
                cookie("datadome", "d"), cookie("sid", "server"),
            ]
        )
        s = cls(cache_dir=None, browser_solver=solver)

        async def seeds(challenge):
            answer = s.browser_solve_challenge(URL, challenge, timeout=5)
            if asyncio.iscoroutine(answer):
                await answer
            return sorted(c["name"] for c in solver.solve_cookies[-1] or ())

        assert await seeds("akamai_denied") == []
        assert await seeds("datadome") == ["_abck", "bm_sz"]
        # Akamai's own challenge refuses that visitor: a new one.
        assert await seeds("akamai_denied") == []
        # A rotated session is another visitor, one the browser never was.
        s.add_cookie("_abck=OTHER~-1~x; Domain=.shop.test; Path=/", URL)
        assert await seeds("datadome") == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "cls,solver_cls",
        [(SyncSession, _RenderSolver), (AsyncSession, _AsyncRenderSolver)],
    )
    async def test_a_render_comes_back_as_the_visitor_akamai_let_through(
        self, cls, solver_cls, tmp_path
    ):
        """mouser.com, 2026-12-25: every render was a stranger, judged anew and
        often refused. The visitor let through before met no check at all."""
        solver = solver_cls(
            cookies_back=[
                {"name": name, "value": value, "domain": ".shop.test", "path": "/",
                 "expires": time.time() + 3600}
                for name, value in (
                    ("_abck", "VISITOR~-1~x"), ("bm_sz", "s"),
                    ("datadome", "d"), ("sid", "server"),
                )
            ]
        )

        def session():
            return cls(cache_dir=str(tmp_path), browser_solver=solver)

        async def seeds(session):
            answer = session.render(URL, timeout=5)
            if asyncio.iscoroutine(answer):
                await answer
            return sorted(c["name"] for c in solver.render_cookies[-1] or ())

        def answered(value):
            CookieCache(str(tmp_path)).save_from_headers(
                "www.shop.test",
                [f"_abck={value}; Domain=.shop.test; Path=/; Max-Age=3600"],
                URL,
            )

        first = session()
        assert await seeds(first) == []
        assert await seeds(first) == ["_abck", "bm_sz", "datadome"]
        # Another session's, after an HTTP answer reissued the visitor's cookie.
        answered("VISITOR~0~y")
        assert await seeds(session()) == ["_abck", "bm_sz", "datadome"]
        # A visitor no browser was.
        answered("OTHER~-1~x")
        assert await seeds(session()) == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "cls,solver_cls",
        [(SyncSession, _RenderSolver), (AsyncSession, _AsyncRenderSolver)],
    )
    @pytest.mark.parametrize("ending", ["challenge", "refusal", "nothing"])
    async def test_a_refused_visitor_is_not_sent_again(
        self, cls, solver_cls, ending, tmp_path
    ):
        """It stayed remembered: every later render of the site, in every session
        on that cache_dir, came back as it and was refused too."""

        class Site(solver_cls):
            turns_away = None

            def render(self, url, timeout=None, max_size=None, *, cookies=None):
                result = super().render(url, timeout, max_size, cookies=cookies)
                held = {c["name"]: c["value"] for c in cookies or ()}
                if self.turns_away is None or held.get("_abck") != self.turns_away:
                    return result
                if ending == "nothing":
                    return None
                headers = {"content-type": "text/html"}
                if ending == "challenge":
                    headers["cf-mitigated"] = "challenge"
                result.response = CapturedResponse(
                    url=url, status=403, headers=headers, body=b"<html>no</html>"
                )
                return result

        solver = Site(cookies_back=[_abck("ONE")])

        def session():
            return cls(cache_dir=str(tmp_path), browser_solver=solver)

        async def came_back_as(session):
            try:
                answer = session.render(URL, timeout=5)
                if asyncio.iscoroutine(answer):
                    await answer
            except WaferError:
                pass
            return [c["value"] for c in solver.render_cookies[-1] or ()]

        first = session()
        assert await came_back_as(first) == []
        solver.turns_away = _abck("ONE")["value"]
        assert await came_back_as(first) == [solver.turns_away]
        later = session()
        solver.cookies_back = [_abck("TWO")]
        assert await came_back_as(first) == []
        # What the one session's new browser was let through as is every one's.
        assert await came_back_as(later) == [_abck("TWO")["value"]]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    async def test_a_visitor_asked_for_its_proof_gives_it_in_the_browser(self, make):
        """mouser.com, 2026-12-25: the session rotated, which threw the visitor
        away, was denied as a new one and sent the browser as another."""
        solver = _RenderSolver(cookies_back=[
            _abck("ONE"), {**_abck("ONE"), "name": "datadome", "value": "d"},
        ])
        s, client = make(
            [_CHECK_PAGE, _PAGE, _CHECK_PAGE], browser_solver=solver,
            max_rotations=1, use_cookie_jar=True,
        )

        async def done(answer):
            return await answer if asyncio.iscoroutine(answer) else answer

        with patch("time.sleep"), patch("asyncio.sleep"):
            # A visitor no browser was: another one may do without.
            assert (await done(s.get(URL))).status_code == 200
            assert (client.request_count, solver.solve_cookies) == (2, [])
            await done(s.render(URL))
            answer = await done(s.get(URL))
        assert answer.content == _page().body
        assert client.request_count == 3
        assert [[c["name"] for c in seeds] for seeds in solver.solve_cookies] == [
            ["_abck", "datadome"]
        ]

    @staticmethod
    def _ask(session):
        if isinstance(session, AsyncSession):
            return session.get(URL)
        return asyncio.to_thread(session.get, URL)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    @pytest.mark.parametrize("met,max_rotations", [(_DENIAL, 1), (_CHECK_PAGE, 0)])
    @pytest.mark.parametrize("first_fails", [False, True])
    async def test_sessions_on_one_cache_dir_earn_one_pass(
        self, make, met, max_rotations, first_fails, tmp_path
    ):
        """Each sent the shared browser as a visitor of its own, one after the
        other, and the last ones ran out of time."""
        sessions = []

        class Browser(_RenderSolver):
            def solve(self, *args, **kwargs):
                give_up = time.monotonic() + 5
                while time.monotonic() < give_up and not all(
                    client.request_count for _, client in sessions
                ):
                    time.sleep(0.01)
                result = super().solve(*args, **kwargs)
                return None if first_fails and len(self.solve_cookies) == 1 else result

        solver = Browser(cookies_back=[_abck("ONE")])
        sessions += [
            make(
                [met, _PAGE], browser_solver=solver, max_rotations=max_rotations,
                cookie_cache=CookieCache(str(tmp_path)), use_cookie_jar=True,
            )
            for _ in range(2)
        ]
        answers = await asyncio.gather(
            *(self._ask(session) for session, _ in sessions), return_exceptions=True
        )
        read = [a for a in answers if getattr(a, "challenge_type", "none") is None]
        # A browser that failed lets the next one try.
        assert len(solver.solve_cookies) == (2 if first_fails else 1)
        assert len(read) == (1 if first_fails else 2)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    async def test_a_pass_is_shared_before_its_own_request_is_answered(
        self, make, tmp_path
    ):
        """The others waited for the whole of that request, which was answered
        late, and ran out of time next to an idle browser."""

        class HandsBackCookies(_RenderSolver):
            def solve(self, *args, **kwargs):
                result = super().solve(*args, **kwargs)
                result.response = None
                return result

        solver = HandsBackCookies(cookies_back=[_abck("ONE")])
        (first, client), (second, _) = [
            make(
                [_CHECK_PAGE, _PAGE], browser_solver=solver, max_rotations=0,
                cookie_cache=CookieCache(str(tmp_path)), use_cookie_jar=True,
            )
            for _ in range(2)
        ]
        send, answers = client.request, []

        if make is make_async_session:
            async def request(*args, **kwargs):
                if client.request_count == 1:
                    answers.append(await second.get(URL, timeout=3))
                return await send(*args, **kwargs)
        else:
            def request(*args, **kwargs):
                if client.request_count == 1:
                    answers.append(second.get(URL, timeout=3))
                return send(*args, **kwargs)

        client.request = request
        answers.append(await self._ask(first))
        assert [a.challenge_type for a in answers] == [None, None]
        assert len(solver.solve_cookies) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    async def test_a_challenged_session_goes_on_with_a_later_pass(self, make, tmp_path):
        """One that another session's browser earned, so without one of its own."""
        cache = CookieCache(str(tmp_path))
        s, client = make(
            [_CHECK_PAGE, _PAGE], cookie_cache=cache, use_cookie_jar=True
        )
        cache.save("www.shop.test", [
            {
                "name": name, "raw": f"{name}=ONE~0~x; Path=/; Max-Age=3600",
                "url": URL, "domain": "www.shop.test", "path": "/",
                "expires": time.time() + 3600, "browser": time.time(),
            }
            for name in ("_abck", "bm_s")
        ])
        answer = await self._ask(s)
        assert answer.challenge_type is None
        assert (client.request_count, answer.rotations) == (2, 0)
        assert s.get_cookie("bm_s", URL) == "ONE~0~x"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cls", [SyncSession, AsyncSession])
    @pytest.mark.parametrize("has_browser", [False, True])
    @pytest.mark.parametrize("lets_strangers_in", [False, True])
    async def test_a_visitor_whose_browser_was_not_to_be_had_is_kept(
        self, lets_strangers_in, has_browser, cls, tmp_path
    ):
        """The request goes on as somebody new, and cache_dir keeps the visitor
        for the sessions with a browser: unless the site needs none of that."""

        class Busy(_RenderSolver):
            def solve(self, *args, report=None, **kwargs):
                report.update(navigated=False, outcome="failed")

        came = []

        class Site(BaseHTTPRequestHandler):
            def do_GET(self):
                came.append("ONE" in (self.headers["Cookie"] or ""))
                known = came[-1] or not lets_strangers_in
                body = (_CHECK_PAGE if known else _PAGE).text().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        cache = CookieCache(str(tmp_path))
        cache.save("www.shop.test", [_saved("ONE")])
        site = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=site.serve_forever, daemon=True).start()
        s = cls(
            cache_dir=str(tmp_path), browser_solver=Busy() if has_browser else None,
            max_rotations=2, resolve={"www.shop.test": ["127.0.0.1"]},
        )
        s._rotation_delay = lambda: 0
        try:
            answer = s.get(f"http://www.shop.test:{site.server_port}/")
            if asyncio.iscoroutine(answer):
                answer = await answer
            assert answer.challenge_type is None and lets_strangers_in
        except ChallengeDetected:
            assert not lets_strangers_in
        finally:
            site.shutdown()
        assert came == ([True, False] if lets_strangers_in else [True, False, False])
        kept = cache.later_pass("shop.test", 0.0)
        assert [c["name"] for c in kept] == ([] if lets_strangers_in else ["_abck"])

    @pytest.mark.asyncio
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    async def test_a_pass_that_is_no_use_over_http_is_taken_once(self, make, tmp_path):
        """Other sessions keep earning later ones, and none was ever the last."""
        cache = CookieCache(str(tmp_path))
        solver = _RenderSolver(cookies_back=[_abck("OWN")])
        s, client = make(
            [_CHECK_PAGE], browser_solver=solver, cookie_cache=cache,
            use_cookie_jar=True,
        )
        send = client.request

        def request(*args, **kwargs):
            cache.save("www.shop.test", [_saved("ONE")])
            return send(*args, **kwargs)

        client.request = request
        assert (await self._ask(s)).challenge_type is None
        assert client.request_count == 2
        assert len(solver.solve_cookies) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    async def test_a_request_to_send_once_takes_no_pass(self, make, tmp_path):
        cache = CookieCache(str(tmp_path))
        s, client = make(
            [_CHECK_PAGE, _PAGE], cookie_cache=cache, use_cookie_jar=True,
            max_retries=0, max_rotations=0,
        )
        cache.save("www.shop.test", [_saved("ONE")])
        assert (await self._ask(s)).challenge_type == "akamai"
        assert client.request_count == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    async def test_an_earned_pass_is_never_out_of_sight(self, make, tmp_path):
        """Between the answer that proves it and its file, others saw none."""
        seen = []

        class Watched(CookieCache):
            def save(self, domain, cookies):
                seen.append(bool(self.later_pass("shop.test", 0.0)))
                super().save(domain, cookies)

        class HandsBackCookies(_RenderSolver):
            def solve(self, *args, **kwargs):
                result = super().solve(*args, **kwargs)
                result.response, result.challenge_absent = None, False
                return result

        s, client = make(
            [_CHECK_PAGE, _PAGE], cookie_cache=Watched(str(tmp_path)),
            browser_solver=HandsBackCookies(cookies_back=[_abck("ONE")]),
            use_cookie_jar=True, max_rotations=0,
        )
        assert (await self._ask(s)).challenge_type is None
        assert seen and all(seen)

    @pytest.mark.asyncio
    async def test_a_sync_session_on_an_event_loop_waits_for_nobody(self, tmp_path):
        """Whom it waits for may need that loop."""
        cache, waits = CookieCache(str(tmp_path)), []
        solver = _RenderSolver(cookies_back=[_abck("ONE")])
        s, _ = make_sync_session(
            [_CHECK_PAGE], browser_solver=solver, cookie_cache=cache,
            use_cookie_jar=True,
        )
        assert cache.claim("shop.test", solver, object(), time.monotonic() + 60)
        with patch("wafer._sync._CLAIM_POLL_SECONDS", 0.0), patch(
            "wafer._sync.time.sleep", side_effect=lambda s: waits.append(s)
        ):
            assert s.get(URL, timeout=3).challenge_type is None
        assert 0.0 not in waits

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cls", [SyncSession, AsyncSession])
    async def test_a_wrapped_render_that_knows_no_report_still_works(self, cls):

        class Before(_RenderSolver):
            def render(self, url, timeout=None, max_size=None, challenge_budget=None,
                       *, cookies=None):
                return super().render(url, timeout, max_size, cookies=cookies)

        solver = Before(cookies_back=[_abck("ONE")])
        s = cls(cache_dir=None, browser_solver=_Wrapper(solver))
        for _ in range(2):
            answer = s.render(URL)
            if asyncio.iscoroutine(answer):
                answer = await answer
            assert answer.status_code == 200
        assert [len(seeds or ()) for seeds in solver.render_cookies] == [0, 1]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("make", [make_sync_session, make_async_session])
    async def test_a_new_visitor_reads_the_page_after_a_refused_retry(self, make):
        """The retry had just been refused as the visitor the solve earned."""

        class HandsBackCookies(_RenderSolver):
            def solve(self, *args, **kwargs):
                result = super().solve(*args, **kwargs)
                result.response = None
                return result

        solver = HandsBackCookies(cookies_back=[_abck("ONE")])
        refusal = MockResponse(
            403, {"content-type": "text/html", "set-cookie": "datadome=x; Path=/"},
            "<html>",
        )
        s, client = make(
            [refusal, refusal], browser_solver=solver, max_rotations=0,
            use_cookie_jar=True,
        )
        answer = s.get(URL)
        if asyncio.iscoroutine(answer):
            answer = await answer
        assert answer.status_code == 200
        assert client.request_count == 2
        assert solver.render_cookies == [None]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cls", [SyncSession, AsyncSession])
    @pytest.mark.parametrize("told", [
        {"navigated": False}, {"navigated": True, "welcome": True},
    ])
    @pytest.mark.parametrize("wrap", [lambda solver: solver, _Wrapper])
    async def test_a_render_that_says_nothing_of_its_visitor_keeps_it(
        self, wrap, cls, told, tmp_path
    ):
        """A shared browser that is busy, or a machine too slow for the page."""

        class Site(_RenderSolver):
            def render(self, url, timeout=None, max_size=None, *, cookies=None,
                       report=None):
                result = super().render(url, timeout, max_size, cookies=cookies)
                if len(self.render_cookies) != 2:
                    return result
                if report is not None:
                    report.update(told)
                return None

        solver = Site(cookies_back=[_abck("ONE")])
        s = cls(cache_dir=str(tmp_path), browser_solver=wrap(solver))
        for _ in range(3):
            try:
                answer = s.render(URL, timeout=5)
                if asyncio.iscoroutine(answer):
                    await answer
            except WaferError:
                pass
        first, *later = [
            [c["value"] for c in seeds or ()] for seeds in solver.render_cookies
        ]
        assert first == []
        assert later == [[_abck("ONE")["value"]]] * 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cls", [SyncSession, AsyncSession])
    @pytest.mark.parametrize("known", [False, True])
    async def test_a_prime_that_ended_on_a_challenge_vouches_for_no_visitor(
        self, cls, known, tmp_path
    ):
        """It succeeds on any page that goes quiet: Akamai's check page, or the
        captcha that DataDome put before a visitor Akamai let through."""
        solver = _RenderSolver(cookies_back=[_abck("ONE")])

        async def visit(name):
            s = cls(cache_dir=str(tmp_path), browser_solver=solver)
            answer = getattr(s, name)(URL, timeout=5)
            return await answer if asyncio.iscoroutine(answer) else answer

        if known:
            await visit("render")
            solver.cookies_back = [{**_abck("ONE"), "value": "ONE~0~reissued"}]
        solver.response, solver.on_a_page = False, False
        assert await visit("browser_prime")
        solver.response = True
        await visit("render")
        assert solver.render_cookies[-1] is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cls", [SyncSession, AsyncSession])
    @pytest.mark.parametrize("solver_cls", [_RenderSolver, _SolverWithoutReport])
    async def test_a_prime_goes_as_the_known_visitor_and_keeps_it(
        self, solver_cls, cls, tmp_path
    ):
        """It went as a stranger, which took that visitor's place in every
        session on the cache_dir, vouched for by nothing if it read no page."""
        solver = solver_cls(cookies_back=[_abck("ONE")])

        async def visit(name):
            s = cls(cache_dir=str(tmp_path), browser_solver=solver)
            answer = getattr(s, name)(URL, timeout=5)
            return await answer if asyncio.iscoroutine(answer) else answer

        await visit("render")
        solver.response = False
        solver.cookies_back = [{**_abck("ONE"), "value": "ONE~0~reissued"}]
        await visit("browser_prime")
        solver.response = True
        await visit("render")
        values = [c["value"] for c in solver.solve_cookies[0] or ()]
        assert values == [_abck("ONE")["value"]]
        assert [c["value"] for c in solver.render_cookies[1]] == ["ONE~0~reissued"]

    def test_one_damaged_entry_keeps_no_other_site_from_loading(self, tmp_path):
        for host in ("a.test", "b.test", "c.test", "d.test"):
            entry = {**_abck("ONE", host), "raw": "_abck=ONE", "browser": True}
            entry["url"] = "http://[" if host == "b.test" else f"https://{host}/"
            (tmp_path / f"{host}.json").write_text(json.dumps([entry]))
        s = _session(cache_dir=str(tmp_path))
        assert sum(c.name == "_abck" for c in s._client.cookie_jar.get_all()) == 3

    def test_a_datadome_solve_leaves_one_akamai_visitor_in_the_jar(self):
        """An async session's other solve can end first, with a visitor of its
        own: this one's reissued _abck joined the other's bm_sz. A solve that
        only hands the visitor back has earned nothing."""

        def cookie(name, value):
            return {"name": name, "value": value, "domain": ".shop.test",
                    "path": "/", "expires": -1}

        class Overtaken(_RenderSolver):
            overtaken = False

            def solve(self, url, challenge_type=None, **kwargs):
                if self.overtaken:
                    for other in ("_abck=OTHER~-1~x", "bm_sz=other", "bm_mi=other"):
                        s.add_cookie(f"{other}; Domain=.shop.test; Path=/", URL)
                    self.cookies_back = [
                        cookie("_abck", "VISITOR~0~y"), cookie("bm_sz", "s"),
                        cookie("datadome", "d"),
                    ]
                return super().solve(url, challenge_type, **kwargs)

        solver = Overtaken(
            cookies_back=[cookie("_abck", "VISITOR~-1~x"), cookie("bm_sz", "s")],
            response=False,
        )
        s = _session(browser_solver=solver)
        s.add_cookie("bm_mi=kept; Path=/", "https://img.shop.test/")
        assert s.browser_solve_challenge(URL, "akamai_denied", timeout=5)
        assert not s.browser_solve_challenge(URL, "datadome", timeout=5)
        solver.overtaken = True
        assert s.browser_solve_challenge(URL, "datadome", timeout=5)
        assert s.get_cookie("_abck", URL) == "VISITOR~0~y"
        assert s.get_cookie("bm_sz", URL) == "s"
        # One this solve's browser never had, and a sibling host's own.
        assert s.get_cookie("bm_mi", URL) is None
        assert s.get_cookie("bm_mi", "https://img.shop.test/") == "kept"

    def test_cache_dir_keeps_one_akamai_visitor(self, tmp_path):
        """A new session loads every saved cookie, and was two visitors at once
        when a solve did not bring each one the solve before it had."""

        def back(visitor, name):
            return [
                {"name": key, "value": value, "domain": ".shop.test", "path": "/",
                 "expires": time.time() + 3600}
                for key, value in (("_abck", f"{visitor}~0~x"), (name, visitor))
            ]

        solver = _RenderSolver(cookies_back=back("ONE", "bm_sv"), response=False)
        s = _session(cache_dir=str(tmp_path), browser_solver=solver)
        assert s.browser_solve_challenge("https://m.shop.test/", "akamai", timeout=5)
        assert s.browser_solve_challenge(URL, "akamai", timeout=5)
        solver.cookies_back = back("TWO", "ak_bmsc")
        assert s.browser_solve_challenge(URL, "akamai", timeout=5)
        later = _session(cache_dir=str(tmp_path))
        assert later.get_cookie("_abck", URL) == "TWO~0~x"
        assert later.get_cookie("ak_bmsc", URL) == "TWO"
        assert later.get_cookie("bm_sv", URL) is None

    @pytest.mark.parametrize("hosts", [("m", "www"), ("www", "m")])
    def test_cache_dir_keeps_the_latest_pass_of_its_visitor(self, hosts, tmp_path):
        """Two hosts of a site had a file each, and new sessions loaded one of
        them last, by its name."""
        cache = CookieCache(str(tmp_path))
        for host, value in zip(hosts, ("old", "new"), strict=True):
            cache.save(f"{host}.shop.test", [_saved("ONE", value)])
        later = _session(cache_dir=str(tmp_path))
        assert later.get_cookie("_abck", URL) == "ONE~0~new"

    @pytest.mark.parametrize("visitor,brings,kept", [
        # A host with no DataDome of its own renews the pass.
        ("ONE", None, ["old"]),
        ("ONE", "new", []),
        ("TWO", None, []),
    ])
    def test_a_later_pass_takes_the_other_hosts_older_cookies(
        self, visitor, brings, kept, tmp_path
    ):
        def cookies(visitor, datadome):
            entry = _saved(visitor)
            return [entry] + [
                {**entry, "name": "datadome", "raw": f"datadome={datadome}; Path=/"}
            ] * bool(datadome)

        cache = CookieCache(str(tmp_path))
        cache.save("www.shop.test", cookies("ONE", "old"))
        for _ in range(2):
            cache.save("m.shop.test", cookies(visitor, brings))
        left = [e["raw"] for e in cache.load("www.shop.test")]
        assert left == [f"datadome={value}; Path=/" for value in kept]

    def test_sessions_get_the_browser_in_the_order_they_came(self, tmp_path):
        """It went to whoever asked first once it was free, so that one could
        wait until its time was up."""
        cache, browser = CookieCache(str(tmp_path)), object()
        until = time.monotonic() + 60
        ask = [
            lambda s=s: cache.claim("shop.test", browser, s, until) for s in "abc"
        ]
        assert [a() for a in ask] == [True, False, False]
        cache.let_go("shop.test", browser, "a", [])
        assert [a() for a in reversed(ask[1:])] == [False, True]
        cache.let_go("shop.test", browser, "b", [])
        assert ask[2]()

    def test_a_refused_visitor_is_offered_no_more(self, tmp_path):
        """Another session's request had yet to prove the same visitor's pass."""
        cache = CookieCache(str(tmp_path))
        earned = [("www.shop.test", [_saved("ONE")], "shop.test")]
        cache.let_go("shop.test", object(), object(), earned)
        assert cache.later_pass("shop.test", 0.0)
        cache.forget_browser_visitor("shop.test", "ONE")
        assert cache.later_pass("shop.test", 0.0) == []

    def test_cache_dir_keeps_its_akamai_visitor_when_the_new_one_is_refused(
        self, tmp_path
    ):
        """The solve worked and the retry was refused: its cookies are not
        saved, and the visitor other sessions go on as was gone too."""

        def abck(visitor):
            raw = f"_abck={visitor}~0~x; Domain=.shop.test; Path=/"
            return {"name": "_abck", "value": f"{visitor}~0~x", "raw": raw,
                    "url": URL, "domain": ".shop.test", "path": "/",
                    "expires": time.time() + 3600}

        cache = CookieCache(str(tmp_path))
        cache.save("www.shop.test", [abck("ONE")])
        refusal = {"cf-mitigated": "challenge", "content-type": "text/html"}
        session, _ = make_sync_session(
            [MockResponse(403, refusal, "Just a moment...")] * 2,
            browser_solver=_RenderSolver(cookies_back=[abck("TWO")], response=False),
            cookie_cache=cache, max_rotations=0, use_cookie_jar=True,
        )
        assert session.get(URL).challenge_type == "cloudflare"
        assert [e["value"] for e in cache.load("www.shop.test")] == ["ONE~0~x"]

    def test_prime_that_only_returns_the_seed_earned_nothing(self):
        """browser_prime's True means state was earned, not echoed back."""
        echo = {
            "name": "cur", "value": "GBP", "domain": ".shop.test", "path": "/",
            "expires": -1,
        }
        s = _session(browser_solver=_RenderSolver(cookies_back=[echo]))
        s.add_cookie(PIN, URL)
        assert s.browser_prime(URL, timeout=5) is False

    def test_seeded_cookies_never_pass_as_reddit_evidence(self):
        """A caller's Reddit cookies are not seeded, so cannot fake the bootstrap."""
        solver = _RenderSolver(response=False)
        s = _session(browser_solver=solver)
        reddit = "https://www.reddit.com/r/python.json"
        for raw in ("loid=caller", "token_v2=caller", "over18=1"):
            s.add_cookie(f"{raw}; Domain=.reddit.com; Path=/", reddit)
        seeds = s._browser_seed_cookies(reddit, "https://www.reddit.com/")
        assert [c["name"] for c in seeds] == ["over18"]


# ---------------------------------------------------------------------------
# BrowserSolver
# ---------------------------------------------------------------------------


class TestSeedContextCookies:
    def test_each_cookie_goes_in_alone_and_a_refused_one_is_skipped(self):
        context = MagicMock()
        context.add_cookies.side_effect = [None, RuntimeError("Invalid"), None]
        cookies = [
            {"name": "a", "value": "1", "domain": ".x.test", "path": "/"},
            {"name": "__Host-b", "value": "2", "domain": ".x.test", "path": "/"},
            {"name": "c", "value": "3", "domain": "www.x.test", "path": "/p"},
        ]
        assert _seed_context_cookies(context, cookies) == 2
        calls = context.add_cookies.call_args_list
        assert [call.args[0][0]["name"] for call in calls] == ["a", "__Host-b", "c"]

    def test_only_playwright_fields_and_a_named_scope_are_passed(self):
        context = MagicMock()
        cookies = [
            {"name": "a", "value": "1", "domain": ".x.test", "path": "/",
             "secure": True, "partitionKey": "x", "junk": object()},
            {"name": "b", "value": "2", "url": "https://x.test/"},  # no scope
            {"name": "", "value": "2", "domain": ".x.test", "path": "/"},
            {"name": "c", "value": None, "domain": ".x.test", "path": "/"},
            {"name": "d", "value": "4", "domain": ".", "path": "/"},
            {"name": "e", "value": "5", "domain": ".x.test", "path": "rel"},
            "not a dict",
        ]
        assert _seed_context_cookies(context, cookies) == 1
        [call] = context.add_cookies.call_args_list
        assert call.args[0] == [
            {"name": "a", "value": "1", "domain": ".x.test", "path": "/",
             "secure": True}
        ]

    def test_create_context_seeds_before_any_page(self):
        solver = BrowserSolver(solve_timeout=1)
        solver._browser = MagicMock()
        context = solver._browser.new_context.return_value
        seed = [{"name": "a", "value": "1", "domain": ".x.test", "path": "/"}]
        assert solver._create_context(cookies=seed) is context
        context.add_cookies.assert_called_once_with(seed)
        context.new_page.assert_not_called()
        solver._browser.new_context.reset_mock()
        solver._create_context()
        solver._browser.new_context.return_value.add_cookies.assert_not_called()


class _ContextRecorder:
    """Stands in for _create_context: records its kwargs, then fails the op."""

    def __init__(self):
        self.calls = []

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        raise RuntimeError("stop after context creation")


def _recording_solver():
    solver = BrowserSolver(solve_timeout=5)
    solver._browser = MagicMock()
    solver._browser.is_connected.return_value = True
    solver._browser_ua = "Chrome/154"
    solver._needs_screenxy_patch = False
    solver._ensure_browser = lambda *a, **k: None
    solver._probe_screenxy_patch = lambda: None
    recorder = _ContextRecorder()
    solver._create_context = recorder
    return solver, recorder


SEED = [{"name": "cur", "value": "GBP", "domain": ".shop.test", "path": "/"}]


class TestSolverEntryPointsForwardCookies:
    def test_solve(self):
        solver, recorder = _recording_solver()
        try:
            assert solver.solve(URL, "cloudflare", timeout=5, cookies=SEED) is None
        finally:
            solver.close(timeout=5)
        assert recorder.calls == [{"cookies": SEED}]

    def test_brave_solve_keeps_its_storage_state(self):
        solver, recorder = _recording_solver()
        try:
            solver.solve(
                "https://search.brave.com/search?q=x", "brave", timeout=5,
                cookies=SEED,
            )
        finally:
            solver.close(timeout=5)
        [call] = recorder.calls
        assert call["cookies"] == SEED
        assert "storage_state" in call

    def test_render(self):
        solver, recorder = _recording_solver()
        try:
            assert solver.render(URL, timeout=5, cookies=SEED) is None
        finally:
            solver.close(timeout=5)
        assert recorder.calls == [{"cookies": SEED}]

    def test_asolve_and_arender(self):
        solver, recorder = _recording_solver()

        async def run():
            await solver.asolve(URL, "cloudflare", timeout=5, cookies=SEED)
            await solver.arender(URL, timeout=5, cookies=SEED)

        try:
            asyncio.run(run())
        finally:
            solver.close(timeout=5)
        assert recorder.calls == [{"cookies": SEED}, {"cookies": SEED}]

    def test_overridden_solve_gets_cookies_only_if_it_takes_them(self):
        seen = []

        class Old(BrowserSolver):
            def solve(self, url, challenge_type=None, timeout=None,
                      embedder=None, replay=None):
                seen.append("old")
                return None

        class New(BrowserSolver):
            def solve(self, url, challenge_type=None, timeout=None,
                      embedder=None, replay=None, *, cookies=None):
                seen.append(cookies)
                return None

        for cls in (Old, New):
            solver = cls(solve_timeout=5)
            try:
                asyncio.run(solver.asolve(URL, "cloudflare", cookies=SEED))
            finally:
                solver.close(timeout=5)
        assert seen == ["old", SEED]


# ---------------------------------------------------------------------------
# The WAF list covers what the browser handlers read
# ---------------------------------------------------------------------------


# The imported package's, so a run against an installed wheel scans it too.
_HANDLERS = Path(_seed_context_cookies.__code__.co_filename).resolve().parent


def _is_name_read(node) -> bool:
    """``c["name"]`` or ``c.get("name")``."""
    if isinstance(node, ast.Subscript):
        return isinstance(node.slice, ast.Constant) and node.slice.value == "name"
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "name"
    )


def _handler_cookie_names() -> set[str]:
    """Cookie names a browser handler compares against, read from its source.

    ``c["name"] == "x"``, ``c.get("name") == "x"``, ``"x" in names`` and the
    tuples a handler matches with ``in``. A handler that starts polling a new
    name fails here until the name is listed in ``WAF_COOKIE_NAMES``.
    """

    names: set[str] = set()
    for path in _HANDLERS.glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare):
                sides = [node.left, *node.comparators]
                if any(_is_name_read(side) for side in sides):
                    names.update(
                        side.value
                        for side in sides
                        if isinstance(side, ast.Constant)
                        and isinstance(side.value, str)
                    )
                if (
                    isinstance(node.left, ast.Constant)
                    and isinstance(node.left.value, str)
                    and isinstance(node.ops[0], ast.In)
                    and isinstance(node.comparators[0], ast.Name)
                    and "name" in node.comparators[0].id
                ):
                    names.add(node.left.value)
            if (
                isinstance(node, ast.Assign)
                and any(
                    isinstance(t, ast.Name) and t.id.endswith("_COOKIES")
                    for t in node.targets
                )
                and isinstance(node.value, ast.Tuple)
            ):
                names.update(
                    e.value for e in node.value.elts if isinstance(e, ast.Constant)
                )
    return names


def _handler_cookie_prefixes() -> set[str]:
    """Cookie-name prefixes a browser handler matches with ``startswith``.

    On a name read, on a variable called ``name``, or on the variable of a
    comprehension over ``names``; the prefix a string, a tuple of them or a
    module-level string constant. A handler that starts matching a new prefix
    fails here until a ``WAF_COOKIE_PREFIXES`` entry covers it.
    """

    prefixes: set[str] = set()
    for path in _HANDLERS.glob("*.py"):
        tree = ast.parse(path.read_text())
        constants = {
            target.id: node.value.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            for target in node.targets
            if isinstance(target, ast.Name)
        }
        name_variables = {"name"} | {
            loop.target.id
            for loop in ast.walk(tree)
            if isinstance(loop, ast.comprehension)
            and isinstance(loop.target, ast.Name)
            and isinstance(loop.iter, ast.Name)
            and "name" in loop.iter.id
        }
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "startswith"
                and node.args
            ):
                continue
            receiver = node.func.value
            if not (
                _is_name_read(receiver)
                or isinstance(receiver, ast.Name) and receiver.id in name_variables
            ):
                continue
            arg = node.args[0]
            for value in arg.elts if isinstance(arg, ast.Tuple) else [arg]:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    prefixes.add(value.value)
                elif isinstance(value, ast.Name) and value.id in constants:
                    prefixes.add(constants[value.id])
    return prefixes


class TestWafCookieList:
    def test_every_cookie_a_handler_polls_is_listed(self):
        names = _handler_cookie_names()
        prefixes = _handler_cookie_prefixes()
        # The scan must see the handlers it guards, or it proves nothing.
        assert {"cf_clearance", "aws-waf-token", "datadome", "_abck",
                "_px3", "_pxhd", "reese84", "x5sec"} <= names
        assert {"cf_chl", "incap_ses_", "_fs_ch_cp_"} <= prefixes
        assert sorted(n for n in names if not is_waf_cookie(n)) == []
        # Every name a prefix matches, not only the prefix itself.
        assert sorted(
            p for p in prefixes if not p.startswith(WAF_COOKIE_PREFIXES)
        ) == []

    def test_wafer_gate_and_brave_tokens_are_listed(self):
        assert all(is_waf_cookie(name) for name in BRAVE_COOKIES)
        assert is_waf_cookie(POW_COOKIE_NAME)

    def test_reddit_evidence_names_are_listed_on_reddit(self):
        from wafer._solvers import reddit_has_cookie_evidence

        assert reddit_has_cookie_evidence({"loid", "token_v2"})
        for name in ("loid", "token_v2", "csv"):
            assert is_waf_cookie(name, ".reddit.com")
            assert not is_waf_cookie(name, "shop.test")

    @pytest.mark.parametrize(
        "name", ["cur", "aep_usuc_f", "_m_h5_tk", "over18", "session", "bmx"]
    )
    def test_app_cookies_are_not_waf_cookies(self, name):
        assert not is_waf_cookie(name, "shop.test")


# ---------------------------------------------------------------------------
# Review findings (2026-11-02)
# ---------------------------------------------------------------------------


class TestSeedEdgeCases:
    def test_equal_host_only_cookies_on_sibling_hosts_keep_their_hosts(self):
        """Same name, path and value on two hosts: one seed per host."""
        s = _session()
        s.add_cookie("lang=en; Path=/", "https://www.shop.test/")
        s.add_cookie("lang=en; Path=/", "https://api.shop.test/")
        hosts = sorted(c["domain"] for c in s._browser_seed_cookies(URL))
        assert hosts == ["api.shop.test", "www.shop.test"]

    @pytest.mark.parametrize("readd", ["https://www.shop.test/", "https://api.shop.test/"])
    def test_sibling_host_only_cookies_keep_their_own_secure_flag(self, readd):
        """Either host may be tried first; each copy keeps its own flags."""
        s = _session()
        s.add_cookie("lang=en; Path=/", "https://www.shop.test/")
        s.add_cookie("lang=en; Path=/; Secure", "https://api.shop.test/")
        # Re-recording one moves it last, so the candidate hosts are tried in
        # the other order against the same jar.
        s._remember_caller_cookie("lang=en; Path=/", readd)
        secure = {c["domain"]: c["secure"] for c in s._browser_seed_cookies(URL)}
        assert secure == {"www.shop.test": False, "api.shop.test": True}

    @pytest.mark.parametrize("readd", ["https://www.shop.test/", "https://api.shop.test/"])
    def test_sibling_host_only_cookies_keep_samesite_and_lifetime(self, readd):
        s = _session()
        s.add_cookie("lang=en; Path=/; SameSite=Strict", "https://www.shop.test/")
        s.add_cookie(
            "lang=en; Path=/; SameSite=Lax; Max-Age=3600", "https://api.shop.test/"
        )
        s._remember_caller_cookie("lang=en; Path=/", readd)
        seeds = {c["domain"]: c for c in s._browser_seed_cookies(URL)}
        assert seeds["www.shop.test"]["sameSite"] == "Strict"
        assert "expires" not in seeds["www.shop.test"]
        assert seeds["api.shop.test"]["sameSite"] == "Lax"
        assert seeds["api.shop.test"]["expires"] > time.time()

    def test_explicit_samesite_none_is_seeded_as_none(self):
        """wreq cannot report SameSite=None; Chrome would default it to Lax."""
        s = _session()
        s.add_cookie(
            "cur=GBP; Domain=.shop.test; Path=/; Secure; SameSite=None", URL
        )
        [seed] = s._browser_seed_cookies(URL)
        assert seed["sameSite"] == "None"

    def test_samesite_none_is_not_kept_once_the_value_is_replaced(self):
        s = _session()
        s.add_cookie(
            "cur=GBP; Domain=.shop.test; Path=/; Secure; SameSite=None", URL
        )
        s._client.cookie_jar.add("cur=EUR; Domain=.shop.test; Path=/; Secure", URL)
        [seed] = s._browser_seed_cookies(URL)
        assert seed["value"] == "EUR"
        assert "sameSite" not in seed


def _seed(**over):
    seed = {"name": "cur", "value": "GBP", "domain": ".shop.test", "path": "/",
            "secure": False, "httpOnly": False}
    seed.update(over)
    return seed


def _back(**over):
    cookie = {"name": "cur", "value": "GBP", "domain": ".shop.test", "path": "/",
              "secure": False, "httpOnly": False, "sameSite": "Lax", "expires": -1}
    cookie.update(over)
    return cookie


class TestUnchangedSeedFilter:
    """Only an exact echo of a seed is dropped; any reissue is the site's."""

    def _kept(self, back, seed):
        return SyncSession._without_seeded_cookies([back], [seed])

    def test_exact_echo_is_dropped(self):
        assert self._kept(_back(), _seed()) == []

    @pytest.mark.parametrize(
        "change",
        [
            {"value": "EUR"},
            {"secure": True},  # upgraded: the jar must not keep the insecure copy
            {"httpOnly": True},
            {"sameSite": "Strict"},
            {"expires": time.time() + 86400},
            {"domain": "www.shop.test"},  # a different (host-only) cookie
        ],
    )
    def test_a_reissue_with_any_difference_is_kept(self, change):
        assert self._kept(_back(**change), _seed()) != []

    def test_persistent_seed_echo_is_dropped(self):
        exp = time.time() + 3600
        assert self._kept(_back(expires=exp + 0.0004), _seed(expires=exp)) == []

    def test_chromes_400_day_cap_is_not_a_change(self):
        """Chrome shortens a seed's lifetime to 400 days by itself."""
        now = time.time()
        far = now + 3 * 365 * 86400
        capped = now + 400 * 86400 - 5
        assert self._kept(_back(expires=capped), _seed(expires=far)) == []

    def test_session_seed_made_persistent_is_kept(self):
        assert self._kept(_back(expires=time.time() + 3600), _seed()) != []

    def test_samesite_none_echo_is_dropped(self):
        back = _back(sameSite="None", secure=True)
        assert self._kept(back, _seed(sameSite="None", secure=True)) == []

    def test_secure_upgrade_replaces_the_jar_copy(self):
        """Security review: the insecure copy must not survive in the jar."""
        upgraded = _back(secure=True)
        solver = _RenderSolver(cookies_back=[upgraded])
        s = _session(browser_solver=solver)
        s.add_cookie(PIN, URL)
        s.render(URL, timeout=5)
        [cur] = [c for c in s._client.cookie_jar.get_all() if c.name == "cur"]
        assert cur.secure is True
        assert s.get_cookie("cur", "http://www.shop.test/w/cables.html") is None


class _OverridingSolver(BrowserSolver):
    """A BrowserSolver subclass whose solve/render predate cookies=."""

    def __init__(self, back):
        super().__init__(solve_timeout=5)
        self.back = back
        self.calls = []

    def _result(self):
        return SolveResult(
            cookies=[dict(self.back)],
            user_agent="Mozilla/5.0 Chrome/154.0.0.0 Safari/537.36",
            response=_page(),
            challenge_absent=True,
        )

    def solve(self, url, challenge_type=None, timeout=None, embedder=None,
              replay=None, max_size=None):
        self.calls.append("solve")
        return self._result()

    def render(self, url, timeout=None, max_size=None):
        self.calls.append("render")
        return self._result()


class TestOverriddenSolverParity:
    """Sync and async must agree that a legacy override was not seeded."""

    def test_sync_prime_adopts_what_the_override_returned(self):
        solver = _OverridingSolver(_back())
        try:
            s = _session(browser_solver=solver)
            s.add_cookie(PIN, URL)
            assert s.browser_prime(URL, timeout=5) is True
        finally:
            solver.close(timeout=5)

    @pytest.mark.asyncio
    async def test_async_prime_adopts_what_the_override_returned(self):
        solver = _OverridingSolver(_back())
        try:
            s = AsyncSession(cache_dir=None, browser_solver=solver)
            s.add_cookie(PIN, URL)
            assert await s.browser_prime(URL, timeout=5) is True
            assert solver.calls == ["solve"]
        finally:
            solver.close(timeout=5)

    @pytest.mark.asyncio
    async def test_async_render_through_an_override_is_not_seeded(self, tmp_path):
        solver = _OverridingSolver(_back(value="GBP"))
        try:
            s = AsyncSession(cache_dir=str(tmp_path), browser_solver=solver)
            s.add_cookie(PIN, URL)
            await s.render(URL, timeout=5)
            assert solver.calls == ["render"]
        finally:
            solver.close(timeout=5)
        # Nothing was seeded, so the returned cookie is the browser's own and
        # goes where browser cookies go.
        cached = json.dumps(
            [json.loads(p.read_text()) for p in tmp_path.rglob("*.json")]
        )
        assert "GBP" in cached

    def test_base_entry_points_take_cookies(self):
        from wafer._base import _solver_takes_cookies

        solver = BrowserSolver(solve_timeout=5)
        try:
            assert _solver_takes_cookies(solver, solver.asolve, "solve")
            assert _solver_takes_cookies(solver, solver.arender, "render")
            assert _solver_takes_cookies(solver, solver.solve, "solve")
        finally:
            solver.close(timeout=5)
