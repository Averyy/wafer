"""Fastly's client challenge, served as an ordinary HTTP 200 (metacpan.org).

A cold GET of a gzip sitemap answered 200 ``text/html`` with Fastly Bot
Management's "Client Challenge" interstitial and a ``_fs_ch_st_<id>`` cookie
(``Max-Age=10``) in place of the file. wafer classified nothing and the
caller read the interstitial as the sitemap (2026-12-10, reproduced
2026-12-11; the fixture is that response's body).
"""

import html
import itertools
import json
import pathlib
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import MockResponse, make_sync_session
from wafer._challenge import detect_challenge
from wafer._errors import ChallengeDetected

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_INTERSTITIAL = (_FIXTURES / "fastly_client_challenge_2026-12-11.html").read_text(
    encoding="utf-8"
)
_SITEMAP = "https://metacpan.org/sitemap-authors.xml.gz"
_HTML = {"content-type": "text/html; charset=utf-8"}


# Seen as 200 only. At 403 the generic-JS fallback took it before this type
# existed, and its wait reports success on any page that goes quiet.
@pytest.mark.parametrize("status", [200, 403])
def test_a_sitemap_answered_with_the_interstitial_raises_at_once(status):
    headers = {
        **_HTML,
        "cache-control": "private, no-store",
        "set-cookie": "_fs_ch_st_FSBmUei20MqUiJb9=AbfE96; Max-Age=10; HttpOnly; Path=/",
    }
    session, mock = make_sync_session(
        [MockResponse(status, headers, _INTERSTITIAL)], max_rotations=3, max_retries=0
    )
    with pytest.raises(ChallengeDetected) as excinfo:
        session.get(_SITEMAP)
    assert excinfo.value.challenge_type == "fastly"
    # Only a browser can run it: rotating would just ask the site again.
    assert len(mock.request_log) == 1


_RUNNER = "/_fs-ch-1T1wmsGaOgGaSxcX/script.js?reload=true"


def _short_page(script: str) -> str:
    """A page with next to no text of its own, as the interstitial has."""
    return (
        f"<html><body><p>The runner: <code>{_RUNNER}</code></p>{script}</body></html>"
    )


@pytest.mark.parametrize(
    "page",
    [
        # A note quoting the interstitial's loader, which carries the whole
        # interstitial in a data block.
        "<html><body><pre><code>"
        + html.escape(f"script.src = '{_RUNNER}';", quote=False)
        + '</code></pre><script type="application/json">'
        + json.dumps({"raw": _INTERSTITIAL}).replace("<", "\\u003c")
        + "</script></body></html>",
        # The runner's path as data in the page's own running code. The review
        # found these flagged on long pages; short is the harder case.
        _short_page(
            "<script>window.__NUXT__=(function(a,b){return {data:[{body:"
            '{children:[{tag:"code",children:[{type:"text",value:a}]}]}}]}}'
            f'("{_RUNNER}",1))</script>'
        ),
        _short_page(f'<script>self.__next_f.push([1,"{_RUNNER}"])</script>'),
        _short_page(f'<script>window.__CONFIG__={{"runner":"{_RUNNER}"}}</script>'),
        _short_page(f"<script>const example = `{_RUNNER}`;</script>"),
        _short_page(f'<script src="/app.js" data-src="{_RUNNER}"></script>'),
        # The loader's code itself, unspaced, inside another string.
        _short_page(f"""<script>window.__D={{"c":"s.src='{_RUNNER}'"}}</script>"""),
        # Code that compares a src with the path, or names a variable src.
        _short_page(f"<script>if (s.src === '{_RUNNER}') s.remove();</script>"),
        _short_page(f"<script>var src = '{_RUNNER}';</script>"),
        # Other files from the same path: another script, the runner's map, a
        # script.js deeper in the path (the interstitial's assets/ folder).
        _short_page(
            '<script src="/_fs-ch-1T1wmsGaOgGaSxcX/challenge.js" defer></script>'
        ),
        _short_page(
            "<script>const s = document.createElement('script');"
            "s.src = '/_fs-ch-1T1wmsGaOgGaSxcX/script.js.map';</script>"
        ),
        _short_page(
            "<script>const s = document.createElement('script');"
            "s.src = '/_fs-ch-1T1wmsGaOgGaSxcX/assets/script.js';</script>"
        ),
        _short_page(
            "<script>const s = document.createElement('script');"
            "s.src = '/_fs-ch-1T1wmsGaOgGaSxcX/script-js';</script>"
        ),
        # A document that loads the runner as the interstitial does, its text
        # after 13 KB of inline CSS (more than the browser's passthrough check
        # reads first).
        "<html><head><script>const s = document.createElement('script');"
        f"s.src = '{_RUNNER}'; document.head.appendChild(s);</script>"
        "<style>" + ".a{color:red}" * 1000 + "</style></head><body>"
        + "<p>The interstitial loads a runner script, then reloads.</p>" * 50
        + "</body></html>",
    ],
    ids=[
        "quoted",
        "nuxt-payload",
        "rsc-push",
        "config-object",
        "template-literal",
        "script-data-src",
        "loader-inside-a-string",
        "src-comparison",
        "variable-named-src",
        "another-script-from-the-path",
        "runner-source-map",
        "a-script-deeper-in-the-path",
        "another-file-named-like-the-runner",
        "document-loading-the-runner",
    ],
)
def test_a_page_naming_fastly_paths_is_content(page):
    from wafer.browser._solver import _is_passthrough_challenge_html

    assert detect_challenge(200, _HTML, page, url="https://example.com/post") is None
    assert not _is_passthrough_challenge_html(page)


@pytest.mark.parametrize(
    "assignment",
    ["script . src = '", "script.src = /* runner */ '", f"script.src{' ' * 16}= '"],
    ids=["spaced-property", "comment-before-the-literal", "far-from-the-literal"],
)
def test_the_runner_load_written_otherwise_is_the_challenge(assignment):
    # Only the captured spelling has been seen; JavaScript reads these the same.
    page = _INTERSTITIAL.replace("script.src = '", assignment, 1)
    assert page != _INTERSTITIAL
    assert detect_challenge(200, _HTML, page, url=_SITEMAP).value == "fastly"


@pytest.mark.parametrize(
    "content_type, body",
    [
        ("application/json", json.dumps({"content": _INTERSTITIAL})),
        ("text/plain; charset=utf-8", _INTERSTITIAL),
    ],
    ids=["json-string", "plain-text"],
)
def test_a_rendered_resource_holding_the_interstitial_is_content(content_type, body):
    # render() returns a JSON or text resource's own bytes and classifies
    # them; a saved interstitial in one is data, as in the session's own reads.
    from tests.test_browser_outcome import URL, ReportingSolver, _rendered

    rendered = _rendered(html=body, headers={"content-type": content_type})
    session, _ = make_sync_session(
        [], browser_solver=ReportingSolver([], renders=[rendered])
    )
    response = session.render(URL, timeout=30)
    assert response.challenge_type is None
    assert response.text == body


def test_the_interstitial_is_never_a_browser_passthrough():
    # A solve whose reload became a download (this sitemap) leaves the
    # interstitial on screen; it must not come back as the file.
    from wafer.browser._solver import _is_passthrough_challenge_html

    assert _is_passthrough_challenge_html(_INTERSTITIAL)


# The completion cookie's id differs from the start cookie's (measured), and
# the interstitial's own response sets the start cookie.
_COMPLETE = "_fs_ch_cp_79UUvfpJ5mWYtLQv"
_START = "_fs_ch_st_FSBmUei20MqUiJb9"
_REAL_PAGE = "<html><body>" + "<p>Module documentation</p>" * 200 + "</body></html>"
_TOKEN = (_COMPLETE, "metacpan.org")
_STARTED = (_START, "metacpan.org")


@pytest.mark.parametrize(
    "jars, shown, cleared",
    [
        # The runner earns the token while the handler watches.
        ([[_STARTED], [_STARTED], [_STARTED, _TOKEN]], [_INTERSTITIAL], True),
        # It earned it before the handler's first look. The session never
        # seeds a caller's Fastly cookie, so a token in the context is earned.
        ([[_STARTED, _TOKEN]], [_INTERSTITIAL], True),
        # Only the start cookie: the runner has not finished.
        ([[_STARTED]], [_INTERSTITIAL], False),
        # A token for another host is not one the page's reload sends.
        ([[_STARTED, (_COMPLETE, "other.example")]], [_INTERSTITIAL], False),
        # The page is past the interstitial (or the browser was never given it).
        ([[]], [_REAL_PAGE], True),
        # A read while the page navigates fails; the token then arrives.
        (
            [[_STARTED], [_STARTED, _TOKEN]],
            [RuntimeError("navigating"), _INTERSTITIAL],
            True,
        ),
    ],
    ids=[
        "token-arrives",
        "token-already-earned",
        "start-cookie-only",
        "token-for-another-host",
        "past-the-page",
        "read-during-navigation",
    ],
)
@patch("time.sleep")
@patch("time.monotonic")
def test_the_browser_clears_it_only_on_evidence(mono, _sleep, jars, shown, cleared):
    from urllib.parse import urlsplit

    from wafer.browser import BrowserSolver

    solver = BrowserSolver()
    page = MagicMock()
    page.url = _SITEMAP
    page.content.side_effect = shown + [shown[-1]] * 100
    polls = iter(jars + [jars[-1]] * 100)

    def cookies(*urls):
        # As Playwright filters them: given a URL, only the cookies a request
        # to it would carry.
        jar = [
            {"name": name, "value": "t", "domain": domain, "path": "/"}
            for name, domain in next(polls)
        ]
        if not urls:
            return jar
        hosts = {urlsplit(url).hostname for url in urls}
        return [c for c in jar if c["domain"] in hosts]

    page.context.cookies.side_effect = cookies
    # A clock that never runs out: time.monotonic is patched process-wide,
    # and a finite list raised StopIteration at any extra read.
    mono.side_effect = (i * 0.1 for i in itertools.count())
    try:
        assert solver._dispatch_challenge(page, "fastly", 10_000) is cleared
    finally:
        solver.close()


@patch("time.sleep")
@patch("time.monotonic")
def test_the_browser_does_not_read_the_page_while_it_navigates(mono, _sleep):
    # The runner reloads the page as it earns the token, and a DOM read under
    # that reload waits for it to commit (66 s at metacpan.org). The token is
    # checked first, but the reload can start between the two.
    from types import SimpleNamespace

    from wafer.browser import BrowserSolver
    from wafer.browser._solver import _MainNavigation

    solver = BrowserSolver()
    page = MagicMock()
    page.url = _SITEMAP
    page.content.return_value = _INTERSTITIAL
    _MainNavigation(page)
    reload = SimpleNamespace(resource_type="document", frame=page.main_frame)
    for event, listener in [c.args for c in page.on.call_args_list]:
        if event == "request":
            listener(reload)
    jars = iter([[], [_COMPLETE]] + [[_COMPLETE]] * 100)
    page.context.cookies.side_effect = lambda *_urls: [
        {"name": name, "value": "t"} for name in next(jars)
    ]
    # A clock that never runs out: time.monotonic is patched process-wide,
    # and a finite list raised StopIteration at any extra read.
    mono.side_effect = (i * 0.1 for i in itertools.count())
    try:
        assert solver._dispatch_challenge(page, "fastly", 10_000) is True
    finally:
        solver.close()
    page.content.assert_not_called()


def test_tracking_a_page_navigation_does_not_keep_the_page_alive():
    # Every browser solve and render() tracks its page's navigation. The
    # registry is keyed weakly on the page, but an entry that held its page
    # kept every solved or rendered page (and its listeners' closures) for
    # the life of the process, past BrowserSolver.close().
    import gc
    import weakref

    from wafer.browser._solver import _MainNavigation

    class Page:
        main_frame = object()

        def on(self, event, listener):
            pass

    page = Page()
    _MainNavigation(page)
    gone = weakref.ref(page)
    del page
    gc.collect()
    assert gone() is None


def test_a_navigation_that_failed_is_not_clearance():
    # Chrome's own error page has none of the interstitial's markup.
    from types import SimpleNamespace

    from wafer.browser import _fastly

    clock = itertools.count(step=0.5)
    page = MagicMock(url="chrome-error://chromewebdata/")
    page.context.cookies.return_value = []
    page.content.return_value = "<html><body>This site can't be reached</body></html>"
    with (
        patch.object(_fastly, "time", SimpleNamespace(monotonic=lambda: next(clock))),
        patch.object(_fastly, "_navigation_pending", return_value=False),
    ):
        assert _fastly.wait_for_fastly(MagicMock(), page, 10_000) is False

