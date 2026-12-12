"""TMD (Alibaba) punishment recognition: wafer/_tmd.py and the detector arm.

A punishment is a document that loads an issued ``/_____tmd_____/punish`` URL
itself. A page that quotes one is a page. On TMD hosts the bare marker still
decides, since the real alibaba.com search punishment names the path only in
a config literal (docs/ref-baxia.md); that capture, and a captured AliExpress
dialog document and iframe element, are in tests/fixtures.
"""

import contextlib
import json
import pathlib
import re
from unittest.mock import patch

import pytest

from tests.conftest import (
    MockResponse,
    hard_bound,
    make_async_session,
    make_sync_session,
)
from wafer import _tmd
from wafer._base import (
    _is_challengeable_content_type,
    _tmd_browser_attempt_count,
    _tmd_is_recaptcha_challenge,
    _tmd_punish_url_from_body,
)
from wafer._challenge import ChallengeType, detect_challenge
from wafer._tmd import (
    MAX_PARSE_CHARS,
    PUNISH_PATH,
    find_tmd_punish_target,
    is_tmd_challenge,
    is_tmd_host,
    is_tmd_punish_page,
)

_P = PUNISH_PATH
_QUERY = "x5secdata=" + "xd" + "9f3c1a7e" * 40
# An MTop punishment as AliExpress issues it, MTop prefix and doubled slash.
_MTOP_URL = (
    "https://acs.aliexpress.com:443//h5/mtop.aliexpress.pdp.pc.query/1.0"
    + _P + "?" + _QUERY + "&x5step=2&action=captcharecaptcha"
)
_DIALOG_URL = (
    "https://recom-acs.aliexpress.com//h5/"
    "mtop.relationrecommend.aliexpressrecommend.recommend/1.0"
    + _P + "?" + _QUERY + "&amp;x5step=2&amp;action=captcharecaptcha"
)
_HTML = {"content-type": "text/html; charset=utf-8"}
_REDIRECT = '<meta http-equiv="refresh" content="0;url=' + _P + '?x=1">'
_BARE_REDIRECT = '<meta http-equiv="refresh" content="0;url=' + _P + '">'

# The URLs production passes with a body: an application URL on a TMD host,
# one elsewhere, and none.
_TMD_URLS = (
    "https://www.aliexpress.com/item/1.html",
    "https://www.alibaba.com/trade/search?SearchText=x",
    "https://s.taobao.com/",
)
_OTHER_URLS = ("https://github.com/some/repo/issues/4", None)


def _detect(body: str, url: str | None, status: int = 200):
    return detect_challenge(status, _HTML, body, url=url)


def _filler(chars: int) -> str:
    """Ordinary page markup, about *chars* long, that names no punish URL."""
    item = (
        '<div class="TimelineItem" id="comment-{0}"><div class="comment-body">'
        "<p>Comment {0}: same here, every product query answers that way."
        "</p></div></div>\n"
    )
    out, size, i = [], 0, 0
    while size < chars:
        piece = item.format(i)
        out.append(piece)
        size += len(piece)
        i += 1
    return "".join(out)


_PADDING = _filler(150_000)


def _issue_tracker_page() -> str:
    """A 190 KB issue page quoting a punish URL 6 times, as reported.

    The reported page (2026-12-01) is a bug report that pastes an MTop
    punishment: in the text, HTML-escaped, and JSON-escaped in the page's
    embedded data. Here: the meta description, an autolinked URL, the pasted
    response in a code block, the embedded JSON's plain value and escaped
    markup inside it, plus one ``\\/``-escaped copy. Its title names the
    punishment page, and one of its scripts navigates.
    """
    escaped = _MTOP_URL.replace("&", "&amp;")
    json_slash = _MTOP_URL.replace("/", "\\/")
    head = (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        + "".join(
            '<script crossorigin="anonymous" defer="defer" type="application/'
            f'javascript" src="https://assets.example.com/chunk-{i}.js"></script>'
            for i in range(40)
        )
        + "<title>Captcha Interception on every product query - Issue #4 - "
        "example/marketplace-client</title>"
        '<meta name="description" content="Calling the product query returns '
        + escaped + ' and then nothing works.">'
        '<script>if (location.hash === "#login") { window.location.href = '
        '"/login?return_to=" + encodeURIComponent(location.pathname); }</script>'
        "</head><body>"
    )
    issue = (
        '<div class="markdown-body"><p>Calling the product query returns '
        f'<a href="{escaped}" rel="nofollow">{escaped}</a></p>'
        "<p>The HTML version of the page answers with:</p>"
        "<pre><code>&lt;script&gt;window.location.href=&quot;"
        + _P + "?" + _QUERY + "&quot;&lt;/script&gt;</code></pre></div>"
    )
    embedded = (
        '<script type="application/json" data-target="react-app.embeddedData">'
        '{"payload":{"issue":{"number":4,"links":[{"url":"' + _MTOP_URL
        + '"},{"url":"' + json_slash
        + '"}],"bodyHTML":"\\u003cpre\\u003e\\u003ccode\\u003ewindow.location.href'
        '=\\"' + _P + "?" + _QUERY + '\\"\\u003c/code\\u003e"}}}</script>'
    )
    page = head + issue + _filler(185_000) + embedded + "</body></html>"
    assert page.count(_P) == 6
    return page


def _rendered_punishment_dom(*, slider_frame: bool, title: bool) -> str:
    """The punishment DOM as a browser serializes it at an application URL.

    About 119 KB, as the alibaba.com/trade/search one was (docs/ref-baxia.md):
    styles, the Baxia punish container and NoCaptcha widget, its config
    script, and the slider frame while it is up.
    """
    styles = "".join(
        f".nc-rule-{i} {{ margin: {i % 7}px; padding: {i % 5}px; color: #4d4d4d; }}\n"
        for i in range(1_600)
    )
    frame = (
        '<iframe id="baxia-dialog-content" frameborder="0" src="https://www.'
        "alibaba.com/" + _P + "?" + _QUERY + '&amp;x5step=1&amp;native=1"></iframe>'
        if slider_frame
        else ""
    )
    sdk = "".join(
        f"function nc{i}(a,b){{return a&&b?a.slice({i % 9}):b;}}\n" for i in range(800)
    )
    return (
        '<!DOCTYPE html><html><head><meta charset="utf-8">'
        + ("<title>Captcha Interception</title>" if title else "")
        + "<style>" + styles + "</style>"
        '<script>window._config_ = {"action":"captcha","HOST":"www.alibaba.com",'
        '"url":"' + _P + "?" + _QUERY + '","NCAPPKEY":"X82Y__key"};</script>'
        '<script src="https://g.alicdn.com/sd/nch5/index.js"></script>'
        "</head><body>"
        '<div id="baxia-punish" class="baxia-punish captcha pc">'
        '<div class="captcha-tips"><div class="warnning-text">'
        "Sorry, we have detected unusual traffic from your network.</div>"
        '<div id="nocaptcha" class="nc-container"><div id="nc_1_wrapper" '
        'class="nc_wrapper"><span id="nc_1_n1z" class="nc_iconfont btn_slide">'
        "</span></div></div></div>" + frame + "</div>"
        "<script>" + sdk + "</script></body></html>"
    )


def _item_page(*, dialog: bool = False, data: str = "") -> str:
    """A hydrated item page as render() reads it, optionally under the
    reCAPTCHA punishment dialog (docs/ref-baxia.md) and with extra *data*."""
    run_params = (
        '<script>window.runParams = {"data":{"productInfo":{"subject":"USB C '
        'cable"},"skus":['
        + ",".join(f'{{"skuId":{i},"price":"{i % 50}.99"}}' for i in range(4_000))
        + "]}};</script>"
    )
    overlay = (
        '<div class="baxia-dialog"><iframe id="baxia-dialog-content" src="'
        + _DIALOG_URL + '"></iframe></div>'
        if dialog
        else ""
    )
    return (
        "<!DOCTYPE html><html><head><title>USB C cable - AliExpress</title></head>"
        '<body><div id="root">' + _filler(60_000) + "</div>"
        + overlay + run_params + data + "</body></html>"
    )


# --- shapes ---------------------------------------------------------------

# Punishment documents, one shape each. All off-family: relative targets, or
# absolute ones on an AliExpress/Alibaba host.
_PUNISH_SHAPES = [
    pytest.param(
        '<html><head><meta http-equiv="refresh" content="0;url='
        + _P + "?" + _QUERY + '&amp;x5step=1"></head><body></body></html>',
        id="meta-refresh",
    ),
    pytest.param(
        '<html><head><meta http-equiv="Refresh" content="0; URL=\''
        "https://www.aliexpress.com/" + _P + "?" + _QUERY + "'\"></head></html>",
        id="meta-refresh-absolute-single-quoted",
    ),
    pytest.param(
        '<html><meta content="0;url=' + _P + '?x=1"></html>',
        id="meta-refresh-without-http-equiv",
    ),
    pytest.param(
        '<script>location="' + _P + "?" + _QUERY + '"</script>',
        id="script-location",
    ),
    pytest.param(
        "<html><script>window.location.href = '"
        + _P + "?" + _QUERY + "';</script></html>",
        id="script-location-href",
    ),
    pytest.param(
        '<script>window.location.replace("//www.aliexpress.com'
        + _P + "?" + _QUERY + '")</script>',
        id="script-location-replace",
    ),
    pytest.param(
        '<script>top.location.assign("' + _P + "?" + _QUERY + '")</script>',
        id="script-location-assign",
    ),
    pytest.param(
        '<script>\nvar punishUrl = "//www.aliexpress.com' + _P + "?"
        + _QUERY + '&x5step=1";\nwindow._config_ = {"action": "captcha"};\n'
        "window.location.replace(punishUrl);\n</script>",
        id="script-redirect-plus-config",
    ),
    pytest.param(
        '<script>window.location.href = location.protocol + "//" + location.host'
        ' + "' + _P + "?" + _QUERY + '";</script>',
        id="script-concatenated",
    ),
    pytest.param(
        '<script type="text/javascript">location.href="' + _P + "?"
        + _QUERY + '\\u0026x5step=2"</script>',
        id="script-js-escaped-query",
    ),
    pytest.param(
        '<html><body><div class="baxia-dialog"><iframe id="baxia-dialog-content"'
        ' frameborder="0" src="' + _DIALOG_URL + '"></iframe></div></body></html>',
        id="dialog-iframe-src",
    ),
    pytest.param(
        '<html><script src="' + _P + "?" + _QUERY
        + '&amp;x5step=1"></script></html>',
        id="script-src",
    ),
    pytest.param(
        '<script>var f = document.createElement("iframe"); f.src = "'
        + _P + "?" + _QUERY + '"; document.body.appendChild(f);</script>',
        id="script-built-iframe",
    ),
    pytest.param(
        "<html><head><title>Captcha Interception</title><script>window._config_ = "
        '{"action":"captcha","url":"' + _P + "?" + _QUERY + '"};'
        '</script></head><body><div id="baxia-punish"></div></body></html>',
        id="punishment-document-title",
    ),
    # Shapes reviews found the first structural rule missed.
    pytest.param(
        "<script>location.href=`${location.origin}" + _P + "?" + _QUERY + "`</script>",
        id="template-literal-on-origin",
    ),
    pytest.param(
        '<script>var u = "' + _P + "?" + _QUERY + '";</script>'
        "<p>Redirecting</p><script>location.replace(u);</script>",
        id="literal-in-one-script-navigation-in-a-later-one",
    ),
    pytest.param(
        "<script>location.replace(u); var u = '" + _P + "?x=1';</script>",
        id="navigation-before-assignment-in-the-same-script",
    ),
    pytest.param(
        '<script>window.open("' + _P + "?" + _QUERY + '", "_self");</script>',
        id="window-open-self",
    ),
    pytest.param(
        '<script>location.href = "' + _P + '?x5secdata=" + data + "&x5step=1"'
        "</script>",
        id="concatenation-starting-with-the-literal",
    ),
    pytest.param(
        '<meta http-equiv="refresh" content=".5;url=' + _P + '?x=1">',
        id="meta-refresh-fractional-delay",
    ),
    pytest.param(
        '<meta http-equiv="refresh" content="5, ' + _P + '?x=1">',
        id="meta-refresh-comma",
    ),
    pytest.param(
        '<iframe title="a > b" src="' + _P + '?x=1"></iframe>',
        id="iframe-attribute-with-gt-before-src",
    ),
    pytest.param(
        '<iframe src=" ' + _P + '?x=1"></iframe>',
        id="iframe-src-leading-space",
    ),
    pytest.param(
        "<script>/* go */ location.href = // the punishment\n'"
        + _P + "?x=1'; // https://example.com/not/a/comment/start</script>",
        id="navigation-around-js-comments",
    ),
    pytest.param(
        "<script>var re = /\"/g; s = s.replace(re, '');"
        ' location.href = "' + _P + '?x=1";</script>',
        id="regex-literal-with-a-quote-before-the-navigation",
    ),
    pytest.param(
        '<iframe src="_____tmd_____/punish?x5secdata=a"></iframe>',
        id="relative-target-without-a-leading-slash",
    ),
    pytest.param('<embed src="' + _P + '?x=1">', id="embed-src"),
    pytest.param('<object data="' + _P + '?x=1"></object>', id="object-data"),
    pytest.param(
        '<svg><path d="M0 0"/></svg><iframe src="' + _P + '?x=1"></iframe>',
        id="svg-closes-before-the-frame",
    ),
    pytest.param(
        # <meta> is on the HTML standard's foreign-content breakout list: it
        # ends the SVG and is a document meta, so a browser refreshes.
        '<svg><meta http-equiv="refresh" content="0;url=' + _P + '?x=1"></svg>',
        id="meta-breaks-out-of-svg",
    ),
    pytest.param(
        '<base href="https://acs.aliexpress.com/h5/x/1.0/">'
        '<iframe src="' + _P + '?x5secdata=a"></iframe>',
        id="relative-target-under-a-tmd-base",
    ),
]


# How pages that are not punishments name the path: prose, links, metadata,
# escaped or inert markup, JSON, and literals no navigation uses.
_QUOTE_SHAPES = [
    pytest.param(
        "<p>Every call redirects to " + _P + "?" + _QUERY + " now.</p>",
        id="prose",
    ),
    pytest.param("see /_____tmd_____/punish in the docs", id="37-byte-prose"),
    pytest.param(
        "<p>You get <code>" + _MTOP_URL + "</code> back.</p>", id="code-quote"
    ),
    pytest.param(
        '<p><a href="' + _MTOP_URL.replace("&", "&amp;") + '" rel="nofollow">'
        + _MTOP_URL.replace("&", "&amp;") + "</a></p>",
        id="link-href-and-text",
    ),
    pytest.param(
        '<meta name="description" content="' + _MTOP_URL.replace("&", "&amp;")
        + '"><meta property="og:description" content="0;url=' + _P + '?x=1">',
        id="metadata-meta",
    ),
    pytest.param(
        '<meta http-equiv="Content-Security-Policy" content="0; ' + _P + '?x=1">',
        id="csp-meta-shaped-like-a-refresh",
    ),
    pytest.param(
        "<pre><code>&lt;meta http-equiv=&quot;refresh&quot; content=&quot;0;url="
        + _P + "?x=1&quot;&gt;\n&lt;script&gt;location=&quot;" + _P
        + "?" + _QUERY + "&quot;&lt;/script&gt;</code></pre>",
        id="html-escaped-markup",
    ),
    pytest.param(
        "<!-- <meta http-equiv=\"refresh\" content=\"0;url=" + _P + "?x=1\"> -->"
        "<!--<iframe src=\"" + _P + "?x=1\"></iframe>-->"
        "<!-- <script>location.href=\"" + _P + "?x=1\"</script> -->",
        id="markup-in-html-comments",
    ),
    pytest.param(
        '<textarea><meta http-equiv="refresh" content="0;url=' + _P + '?x=1">'
        '<script>location.href="' + _P + '?x=1"</script></textarea>',
        id="markup-in-textarea",
    ),
    pytest.param(
        '<template><iframe src="' + _P + '?x=1"></iframe>'
        '<script>location.href="' + _P + '?x=1"</script></template>',
        id="markup-in-template",
    ),
    pytest.param(
        '<style>/* <meta http-equiv="refresh" content="0;url=' + _P
        + '?x=1"> */ .a { color: red; }</style>',
        id="markup-in-style",
    ),
    pytest.param(
        '<xmp><iframe src="' + _P + '?x=1"></iframe></xmp>',
        id="markup-in-xmp",
    ),
    pytest.param(
        '<iframe src="/frame.html"><meta http-equiv="refresh" content="0;url='
        + _P + '?x=1"></iframe><noembed><iframe src="' + _P + '?x=1"></iframe>'
        "</noembed>",
        id="markup-in-iframe-and-noembed-content",
    ),
    pytest.param(
        "<svg><title>Captcha Interception</title></svg><p>" + _P + "?x=1</p>",
        id="svg-title",
    ),
    pytest.param(
        '<script>var html = "<title>Captcha Interception</title>"; var u = "'
        + _P + '?x=1";</script>',
        id="title-in-a-script-string",
    ),
    pytest.param(
        '<script type="application/json">{"title":"<title>Captcha Interception'
        '</title>","url":"' + _P + '?x=1"}</script>',
        id="title-in-json",
    ),
    pytest.param(
        "<title>Captcha Interception on every request</title><p>It redirects to "
        + _P + "?" + _QUERY + "</p>",
        id="title-naming-the-punishment",
    ),
    pytest.param(
        "<body><title>Captcha Interception</title><p>" + _P + "?x=1</p></body>",
        id="title-after-body",
    ),
    pytest.param(
        '<script type="application/json">{"url":"' + _MTOP_URL + '",'
        '"html":"<script>location=\\"' + _P + '\\"<\\/script>"}</script>'
        '<script>if (location.hash === "#login") location.href = "/login";</script>',
        id="json-data-block",
    ),
    pytest.param(
        # The string ends on the quoted code, so the escaped quote is the
        # only thing that tells it from a literal of its own.
        '<script>window.__ISSUE__ = {"body": "It answers location=\\"' + _P
        + "?" + _QUERY + '\\""}; if (!window.__ISSUE__) '
        'location.href = "/login";</script>',
        id="json-escaped-in-navigating-script",
    ),
    pytest.param(
        "<script>var s = 'location.href=\"" + _P + "?x=1\"';</script>",
        id="navigation-inside-a-string",
    ),
    pytest.param(
        '<script>var note = "blocked by ' + _P + '"; '
        'if (window.expired) location.href = "/login";</script>',
        id="literal-not-starting-with-url",
    ),
    pytest.param(
        '<script>location.href = "' + _P + ' is where it sends you";</script>',
        id="literal-running-on-as-prose",
    ),
    pytest.param(
        '<script>window.__ISSUE__ = {"firstLink": "' + _MTOP_URL + '"};</script>',
        id="url-literal-in-script-that-never-navigates",
    ),
    pytest.param(
        '<script>var img = new Image(); img.src = "/pixel.gif?r=1";'
        ' window.__ISSUE__ = {"link": "' + _P + '?x=1"};</script>',
        id="src-set-elsewhere-in-the-script",
    ),
    pytest.param(
        '<script>if (!window.ok) location = "/login";'
        ' var report = {"url": "' + _P + '?x=1"};</script>',
        id="location-set-elsewhere-in-the-script",
    ),
    pytest.param(
        '<script>var u = "' + _P + '?x=1"; var img = new Image(); img.src = u;'
        "</script>",
        id="variable-used-as-an-image-src",
    ),
    pytest.param(
        '<script>new Image().src = "' + _P + '?x=1";</script>',
        id="image-loader-src",
    ),
    pytest.param(
        '<script type="text/x-template">location.href = "' + _P + '?x=1";'
        '</script><script src="/app.js">location.href = "' + _P + '?x=1";'
        "</script>",
        id="navigation-in-scripts-that-do-not-run-their-content",
    ),
    pytest.param(
        '<script>var f = document.createElement("iframe"); f.src = "/ad.html";'
        ' var cfg = {"u": "' + _P + '?x=1"};</script>',
        id="created-frame-loads-something-else",
    ),
    pytest.param(
        '<script>var u = "' + _P + '?x=1";\n// location.replace(u);\n'
        '/* location.href = "' + _P + '?x=1"; */</script>',
        id="navigation-in-js-comments",
    ),
    pytest.param(
        '<script>window.open("' + _P + '?x=1"); window.open("' + _P
        + '?x=1", "_blank");</script>',
        id="window-open-new-window",
    ),
    pytest.param(
        '<script>xhr.open("GET", "' + _P + '?x=1"); fetch("' + _P + '?x=1");'
        "</script>",
        id="requests-not-navigation",
    ),
    pytest.param(
        '<img src="' + _P + '?x=1"><link rel="prefetch" href="' + _P + '?x=1">',
        id="image-and-link",
    ),
    pytest.param(
        '<iframe src="https://evil.example' + _P + '?x=1"></iframe>'
        '<script>location.href = "https://evil.example' + _P + '?x=1";</script>'
        '<meta http-equiv="refresh" content="0;url=//evil.example' + _P + '">',
        id="absolute-targets-off-the-tmd-hosts",
    ),
    pytest.param(
        # Backslashes before the query are read as slashes first, so these
        # never reach is_tmd_host's own backslash check (TestTMDHost has it).
        '<iframe src="https://evil.example\\@acs.aliexpress.com' + _P + '?x=1">'
        '</iframe><iframe src="\\\\evil.example' + _P + '?x=1"></iframe>',
        id="backslash-host-tricks",
    ),
    # Each shape below pins one guard a review found no test held.
    pytest.param(
        '<iframe src="/login?next=' + _P + '"></iframe><iframe src="' + _P
        + '/help?x=1"></iframe>',
        id="path-must-end-with-the-punish-path",
    ),
    pytest.param(
        '<script>report.location = "' + _P + '?x=1";</script>',
        id="location-property-of-another-object",
    ),
    pytest.param(
        "<title>Docs</title><title>Captcha Interception</title><p>" + _P
        + "?x=1</p>",
        id="only-the-first-title-counts",
    ),
    pytest.param(
        '<script>var s = "unterminated\nlocation.href = "' + _P
        + '?x=1";</script>',
        id="unterminated-literal-never-runs",
    ),
    pytest.param(
        '<iframe src="/a" src="' + _P + '?x=1"></iframe>',
        id="first-duplicate-attribute-wins",
    ),
    pytest.param(
        '<iframe src="/x"/><meta http-equiv="refresh" content="0;url=' + _P
        + '?x=1"></iframe>',
        id="self-closing-iframe-stays-open",
    ),
    pytest.param(
        "<script/>var s = '<iframe src=\"" + _P + "?x=1\">';</script>",
        id="tags-inside-a-self-closing-script",
    ),
    pytest.param(
        "<script/>location.href=\"" + _P + "?a=1&amp;b=2\"</script>",
        id="self-closing-script-content-is-not-read",
    ),
    pytest.param(
        '<script>location.href = "see the docs at ' + _P + '"</script>',
        id="literal-with-spaces-is-prose",
    ),
    pytest.param(
        '<svg><script src="' + _P + '?x=1"></script><iframe src="' + _P
        + '?x=1"></iframe></svg>',
        id="svg-script-and-iframe-load-nothing",
    ),
    pytest.param(
        '<script>var u = "' + _P + '?x=1"; location.href = u.replace("punish","ok");'
        "</script>",
        id="variable-used-in-an-expression",
    ),
    pytest.param(
        '<meta content="0' + _P + '?x=1">',
        id="refresh-delay-without-a-separator",
    ),
    pytest.param(
        '<iframe srcdoc="<p>hi</p>" src="' + _P + '?x=1"></iframe>',
        id="srcdoc-wins-over-src",
    ),
    pytest.param(
        '<script type="application/json" src="' + _P + '?x=1"></script>',
        id="data-block-src",
    ),
    pytest.param(
        "<math><title>Captcha Interception</title></math><p>" + _P + "?x=1</p>",
        id="mathml-title",
    ),
    pytest.param(
        '<frame src="' + _P + '?x=1">', id="frame-outside-a-frameset"
    ),
    pytest.param(
        '<template><xmp></template><iframe src="' + _P + '?x=1"></iframe>'
        "</xmp></template>",
        id="raw-text-inside-template",
    ),
    pytest.param(
        '<template><iframe></template><iframe src="' + _P + '?x=1"></iframe>'
        "</template>",
        id="iframe-content-inside-template",
    ),
    pytest.param(
        '<base href="https://evil.example/"><iframe src="' + _P + '?x=1"></iframe>',
        id="relative-target-under-a-foreign-base",
    ),
    pytest.param(
        '<script>location.href="' + _P + '?x=1"',
        id="script-open-at-the-end-of-the-document",
    ),
]


class TestPunishmentDocuments:
    @pytest.mark.parametrize("html", _PUNISH_SHAPES)
    def test_shape_is_tmd_anywhere_and_at_any_size(self, html):
        assert is_tmd_punish_page(html)
        for url in (*_OTHER_URLS, *_TMD_URLS):
            assert _detect(html, url) == ChallengeType.TMD
        # Not a size decision: the same document padded past 150 KB.
        padded = html + _PADDING
        assert is_tmd_punish_page(padded)
        for url in _OTHER_URLS:
            assert _detect(padded, url) == ChallengeType.TMD
        for url in (*_OTHER_URLS, *_TMD_URLS):
            assert _detect(html, url, status=403) is not ChallengeType.TMD

    def test_target_is_the_decoded_url_the_document_loads(self):
        assert find_tmd_punish_target(
            '<meta http-equiv="refresh" content="0;url=' + _P + '?a=1&amp;b=2">'
        ) == _P + "?a=1&b=2"
        assert find_tmd_punish_target(
            '<iframe src="' + _DIALOG_URL + '"></iframe>'
        ) == _DIALOG_URL.replace("&amp;", "&")
        assert find_tmd_punish_target(
            '<script>location.href="' + _P + '?a=1\\u0026b=2"</script>'
        ) == _P + "?a=1&b=2"
        assert find_tmd_punish_target(
            "<script>location.href=`${location.origin}" + _P + "?a=1`</script>"
        ) == _P + "?a=1"

    def test_target_is_what_the_browser_loads(self):
        # Backslashes are slashes only before the query.
        assert find_tmd_punish_target(
            '<script>location.href="' + _P + '?x5secdata=ab\\\\cd"</script>'
        ) == _P + "?x5secdata=ab\\cd"
        assert find_tmd_punish_target(
            '<iframe src="\\_____tmd_____/punish?q=a\\b"></iframe>'
        ) == _P + "?q=a\\b"
        # A relative target resolves against the first <base href>.
        assert find_tmd_punish_target(
            '<base href="https://acs.aliexpress.com/h5/x/1.0/">'
            '<base href="https://evil.example/">'
            '<iframe src="_____tmd_____/punish?x=1"></iframe>'
        ) == "https://acs.aliexpress.com/h5/x/1.0" + _P + "?x=1"

    def test_title_rule_returns_the_first_url_its_scripts_name(self):
        """Not the iframe after it, nor a later literal in the script."""
        body = (
            '<title>Captcha Interception</title><script>var c={"u":"' + _P
            + '?a=1","v":"' + _P + '?c=3"}</script><iframe src="' + _P
            + '?b=2"></iframe>'
        )
        assert find_tmd_punish_target(body) == _P + "?a=1"

    def test_a_redirect_after_hundreds_of_quotes_is_found(self):
        quotes = "".join(f"<p>quote {i}: {_P}?q={i}</p>" for i in range(300))
        body = quotes + _REDIRECT
        assert body.count(_P) == 301
        assert find_tmd_punish_target(body) == _P + "?x=1"


class TestQuotingPages:
    @pytest.mark.parametrize("quote", _QUOTE_SHAPES)
    def test_quote_is_not_tmd_off_the_tmd_hosts(self, quote):
        assert _P in quote
        for body in (quote, quote + _PADDING):
            assert find_tmd_punish_target(body) is None
            for url in _OTHER_URLS:
                assert _detect(body, url) is None

    @pytest.mark.parametrize("quote", _QUOTE_SHAPES)
    def test_quote_on_a_tmd_host_is_tmd(self, quote):
        """There the marker alone decides, quoted or not."""
        for url in _TMD_URLS:
            assert _detect(quote, url) == ChallengeType.TMD

    def test_issue_page_quoting_the_punish_url_is_not_tmd(self):
        """The reported false positive: 200, 190 KB, the path 6 times."""
        page = _issue_tracker_page()
        assert len(page) > 150_000
        assert find_tmd_punish_target(page) is None
        for url in _OTHER_URLS:
            assert _detect(page, url) is None

    @patch("wafer._sync.time.sleep")
    def test_issue_page_comes_back_in_one_request(self, mock_sleep):
        """It was warmed, retried and raised ChallengeDetected (3 requests)."""
        page = _issue_tracker_page()
        session, client = make_sync_session([MockResponse(200, _HTML, page)])
        resp = session.request("GET", "https://www.example.com/issues/4")
        assert resp.status_code == 200
        assert resp.text == page
        assert resp.challenge_type is None
        assert client.request_count == 1

    @pytest.mark.asyncio
    @patch("wafer._async.asyncio.sleep")
    async def test_issue_page_comes_back_in_one_request_async(self, mock_sleep):
        page = _issue_tracker_page()
        session, client = make_async_session([MockResponse(200, _HTML, page)])
        resp = await session.request("GET", "https://www.example.com/issues/4")
        assert resp.status_code == 200
        assert resp.text == page
        assert resp.challenge_type is None
        assert client.request_count == 1

    @patch("wafer._sync.time.sleep")
    def test_mtop_json_punishment_is_exempt_by_content_type(self, mock_sleep):
        """MTop's punishment is JSON, which challenge detection never sees.

        Callers read the issued URL from it and solve it themselves
        (docs/ref-baxia.md). The exemption is the content type, unchanged.
        """
        body = json.dumps(
            {
                "api": "mtop.aliexpress.pdp.pc.query",
                "data": {"url": _MTOP_URL},
                "ret": ["FAIL_SYS_USER_VALIDATE", "RGV587_ERROR::SM::busy"],
                "v": "1.0",
            },
            separators=(",", ":"),
        )
        headers = {"content-type": "application/json;charset=UTF-8"}
        assert not _is_challengeable_content_type(headers["content-type"])
        session, client = make_sync_session([MockResponse(200, headers, body)])
        resp = session.request("GET", "https://acs.aliexpress.com/h5/x/1.0/")
        assert resp.text == body
        assert resp.challenge_type is None
        assert client.request_count == 1


# The consumer's acceptance matrix (docs/ref-baxia.md), run with each URL
# production passes. Expected answers off the TMD hosts; on them every body
# here is TMD, since each names the path.
def _rows(chars: int) -> str:
    row = "<div class=row><span>item</span><p>lorem ipsum dolor</p></div>\n"
    return row * (chars // len(row) + 1)


_MATRIX = [
    pytest.param(_issue_tracker_page(), None, id="issue-page-190kb"),
    pytest.param(
        "<html><body><h1>Scraping AliExpress</h1><p>You get <code>" + _MTOP_URL
        + "</code> back.</p>" + _rows(1500) + "</body></html>",
        None,
        id="code-quote-2kb",
    ),
    pytest.param(
        '<html><body><p>see <a href="' + _MTOP_URL + '">this</a></p></body></html>',
        None,
        id="link-600b",
    ),
    pytest.param(
        '<html><body><pre>&lt;meta http-equiv="refresh" content="0;url=' + _P
        + '?x=1"&gt;</pre></body></html>',
        None,
        id="escaped-meta-in-pre",
    ),
    pytest.param(
        "<html><body>" + _rows(300_000) + '<script type="application/json">'
        '{"body":"' + _MTOP_URL + '"}</script></body></html>',
        None,
        id="json-island-300kb",
    ),
    pytest.param(
        "<html><body>" + _rows(1_000_000) + "<pre>" + _MTOP_URL
        + "</pre></body></html>",
        None,
        id="quote-in-1mb",
    ),
    pytest.param("see /_____tmd_____/punish in the docs", None, id="prose-37b"),
    pytest.param("<html>" + _REDIRECT + "</html>", ChallengeType.TMD, id="meta-82b"),
    pytest.param(
        '<html><script>location="' + _P + '?x5secdata=x"</script></html>',
        ChallengeType.TMD,
        id="script-redirect",
    ),
    pytest.param(
        '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Captcha '
        'Interception</title><script>window._config_={"action":"captcha","url":"'
        + _P + '?x5secdata=abc123&x5step=1"};</script><script src="//g.alicdn.com'
        '/sd/punish/punish.js"></script></head><body></body></html>',
        ChallengeType.TMD,
        id="bare-script-punish-page",
    ),
    pytest.param(
        '<html><body><script>window.location.href="'
        + _MTOP_URL.replace("&action=captcharecaptcha", "")
        + '";</script></body></html>',
        ChallengeType.TMD,
        id="absolute-redirect",
    ),
    pytest.param(
        "<html><head><title>Captcha Interception</title></head><body>"
        + _rows(115_000) + '<script>window._config_={"url":"' + _P
        + '?x5secdata=abc123&x5step=1"};</script></body></html>',
        ChallengeType.TMD,
        id="rendered-dom-119kb",
    ),
    pytest.param(
        "<html><body>" + _rows(370_000) + '<iframe src="' + _MTOP_URL
        + '" width=420 height=480></iframe></body></html>',
        ChallengeType.TMD,
        id="item-page-370kb-with-punish-iframe",
    ),
]


class TestAcceptanceMatrix:
    @pytest.mark.parametrize("url", [*_OTHER_URLS, "https://example.com/p"])
    @pytest.mark.parametrize("body,expected", _MATRIX)
    def test_off_the_tmd_hosts(self, body, expected, url):
        assert _detect(body, url) == expected
        assert detect_challenge(200, {}, body, url=url) == expected
        assert _detect(body, url, status=403) is not ChallengeType.TMD

    @pytest.mark.parametrize("url", _TMD_URLS)
    @pytest.mark.parametrize("body,expected", _MATRIX)
    def test_on_the_tmd_hosts(self, body, expected, url):
        assert _detect(body, url) == ChallengeType.TMD
        assert _detect(body, url, status=403) is not ChallengeType.TMD


class TestRenderedDocuments:
    """What the browser-side checks read: the serialized DOM, at its URL."""

    @pytest.mark.parametrize(
        "slider_frame,title",
        [(True, True), (False, True), (True, False)],
        ids=["slider-up", "slider-torn-down", "untitled-slider-up"],
    )
    def test_rendered_punishment_dom_is_tmd_everywhere(self, slider_frame, title):
        """On a TMD host the marker decides; elsewhere the title or the
        slider frame's src does."""
        dom = _rendered_punishment_dom(slider_frame=slider_frame, title=title)
        assert 100_000 < len(dom) < 140_000
        assert is_tmd_punish_page(dom)
        for url in (*_TMD_URLS, *_OTHER_URLS):
            assert _detect(dom, url) == ChallengeType.TMD

    def test_untitled_torn_down_dom_is_tmd_only_on_a_tmd_host(self):
        """No title and no frame: only a config literal names the path, which
        the structural rule does not take for a load."""
        dom = _rendered_punishment_dom(slider_frame=False, title=False)
        assert not is_tmd_punish_page(dom)
        for url in _TMD_URLS:
            assert _detect(dom, url) == ChallengeType.TMD
        for url in _OTHER_URLS:
            assert _detect(dom, url) is None

    def test_item_page_with_the_punishment_dialog_is_tmd(self):
        """render() of an item page under the reCAPTCHA dialog solves in
        place, off a TMD host too: the dialog iframe loads the punish URL."""
        page = _item_page(dialog=True)
        assert len(page) > 150_000
        assert find_tmd_punish_target(page) == _DIALOG_URL.replace("&amp;", "&")
        for url in (*_TMD_URLS, *_OTHER_URLS):
            assert _detect(page, url) == ChallengeType.TMD

    def test_item_page_naming_a_punish_url_in_its_data(self):
        """On a TMD host any mention decides, so such a page is TMD there;
        off-family a JSON mention is not a load."""
        data = (
            '<script type="application/json" id="mtop-cache">{"ret":'
            '["FAIL_SYS_USER_VALIDATE"],"data":{"url":"' + _MTOP_URL + '"}}</script>'
        )
        page = _item_page(data=data)
        assert find_tmd_punish_target(page) is None
        for url in _TMD_URLS:
            assert _detect(page, url) == ChallengeType.TMD
        for url in _OTHER_URLS:
            assert _detect(page, url) is None

    def test_raw_search_punishment_without_markup_is_tmd_on_its_host(self):
        """The raw alibaba.com search punishment is 89,630 characters with no
        title and no loading markup (see TestCapturedAlibabaSearchPunishment
        for the real one), so on TMD hosts the marker alone decides. A markup
        rule must not be what lets a real punishment through as content."""
        unstructured = "<html><body>" + _filler(89_000) + _P + "</body></html>"
        assert find_tmd_punish_target(unstructured) is None
        for url in _TMD_URLS:
            assert _detect(unstructured, url) == ChallengeType.TMD
            assert _detect(unstructured, url, status=403) is None
        for url in _OTHER_URLS:
            assert _detect(unstructured, url) is None


_FIXTURES = pathlib.Path(__file__).parent / "fixtures"


class TestCapturedAliExpressDialog:
    """The punishment dialog as AliExpress served it on 2026-12-02.

    Loading an item page in a browser answered with the page and, over it, a
    reCAPTCHA dialog: an iframe over the page (the splash itself, "We need to
    check if you are a robot", is a further frame inside the dialog's
    document). Two fixtures, redacted of tokens (x5secdata, uuid, qrcode,
    rand, trid/asid): the dialog's document, as served, and the dialog's
    iframe element as the rendered DOM serialized it, in a wrapper div of the
    same class and nothing else of the real wrapper. The raw item page wafer's
    HTTP client got a moment earlier had no marker (78 KB, 200); the dialog
    exists only in the rendered DOM. The real DOM (381,390 characters, the
    marker at 380,131) was not saved, so the "item page" here is a stand-in:
    filler up to the same offset, then the captured element.
    """

    _DOCUMENT = "aliexpress_tmd_dialog_document_2026-12-02.html"
    _IFRAME_TAG = "aliexpress_tmd_dialog_iframe_tag_2026-12-02.html"
    _ITEM_URL = "https://www.aliexpress.com/item/1005006505041416.html"

    @staticmethod
    def _read(name: str) -> str:
        return (_FIXTURES / name).read_text(encoding="utf-8")

    def _item_page(self, before: str = "") -> str:
        """A page whose only marker sits near its end, as the real one did."""
        return (
            "<html><head><title>UGREEN 100W USB C to USB C Cable</title></head><body>"
            + before
            + '<div class="pdp-item"><p>item</p></div>\n' * 9_500
            + self._read(self._IFRAME_TAG)
            + "</body></html>"
        )

    def test_dialog_document_shape(self):
        """No title, no meta refresh, no navigating script: its only link to
        the punish path is the inner iframe's src and its config literal."""
        body = self._read(self._DOCUMENT)
        assert _P in body
        assert "<title" not in body.lower()
        assert "http-equiv" not in body.lower()
        navigation = (
            r"\blocation(?:\.href)?\s*=(?!=)"
            r"|\blocation\.(?:replace|assign)\s*\("
            r"|\bwindow\.open\s*\("
        )
        assert re.search(navigation, body) is None

    def test_dialog_document_is_tmd_by_markup_alone(self):
        """Off a TMD host, with no URL, the iframe src (protocol-relative,
        port 443, on a TMD host) is what makes it a punishment."""
        body = self._read(self._DOCUMENT)
        assert is_tmd_punish_page(body)
        target = find_tmd_punish_target(body)
        assert target is not None
        assert target.startswith("//recom-acs.aliexpress.com:443/h5/")
        assert target.split("?")[0].endswith(_P)
        for url in (*_TMD_URLS, *_OTHER_URLS):
            assert _detect(body, url) == ChallengeType.TMD

    def test_iframe_in_a_large_item_page_is_tmd_by_markup_alone(self):
        page = self._item_page()
        assert len(page) > 380_000
        assert page.count(_P) == 1
        assert page.index(_P) > 375_000
        assert is_tmd_punish_page(page)
        for url in (self._ITEM_URL, *_TMD_URLS, *_OTHER_URLS):
            assert _detect(page, url) == ChallengeType.TMD

    def test_page_without_the_dialog_is_the_page(self):
        page = self._item_page().replace(self._read(self._IFRAME_TAG), "")
        assert _P not in page
        for url in (self._ITEM_URL, *_OTHER_URLS):
            assert _detect(page, url) is None

    def test_issued_url_is_read_from_the_iframe_and_selects_recaptcha(self):
        """Budgeting and dispatch read the issued URL the document loads:
        the dialog's own iframe carries ``action=captcharecaptcha``, with the
        ``&amp;`` it was serialized with decoded."""
        quoted = (
            "<p>see https://acs.aliexpress.com/h5/x/1.0" + _P + "?x5secdata=old"
            "&x5step=1</p>\n"
        )
        url = _tmd_punish_url_from_body(self._item_page(before=quoted), self._ITEM_URL)
        assert url is not None
        assert "x5secdata=old" not in url
        assert url.startswith("https://recom-acs.aliexpress.com:443//h5/")
        assert "&amp;" not in url
        assert _tmd_is_recaptcha_challenge(url)


class TestCapturedAlibabaSearchPunishment:
    """The alibaba.com search punishment as served on 2026-12-02.

    The first request of a cold wafer session to a search URL answered HTTP
    200 with 89,630 characters (the figure the July note gave). The fixture
    has CRLF line endings normalized to LF and these values redacted:
    x5secdata (copied into SECDATA), NCTOKENSTR (zeroed at both sites; it
    equals the bxuuid response header), qrcode, pp.enc, pp.t and a nonce. It
    is an ordinary page: no title, no meta refresh, no iframe, and the path
    only inside a ``window._config_`` literal that no inline script reads or
    navigates to (the external scripts were not captured). That is the shape
    the TMD-host exception exists for.
    """

    _FIXTURE = "alibaba_tmd_search_punishment_2026-12-02.html"
    _SEARCH_URL = "https://www.alibaba.com/trade/search?SearchText=usb%20c%20cable"

    def _body(self) -> str:
        return (_FIXTURES / self._FIXTURE).read_text(encoding="utf-8")

    def test_shape(self):
        body = self._body()
        assert len(body) > 85_000
        assert body.count(_P) == 1
        assert body.index(_P) > 75_000
        lowered = body.lower()
        assert "<title" not in lowered
        assert "http-equiv" not in lowered
        assert "<iframe" not in lowered
        literal = '"url":"/trade/search' + _P + "?x5secdata=REDACTED"
        assert literal in body
        assert '"action": "captcha"' in body
        navigation = (
            r"\blocation(?:\.href)?\s*=(?!=)"
            r"|\blocation\.(?:replace|assign)\s*\("
            r"|\bwindow\.open\s*\("
        )
        assert re.search(navigation, body) is None

    def test_fixture_is_redacted(self):
        """A re-capture that forgets to redact fails here, not in review."""
        body = self._body()
        assert body.count("REDACTED") == 6
        assert body.count("0" * 32) == 2
        assert "x5secdata=REDACTED" in body
        assert not re.search(r"x5secdata=(?!REDACTED)[^&\"'\s<>]", body)
        assert not re.search(r"\b[0-9a-f]{32}\b", body.replace("0" * 32, ""))

    def test_tmd_hosts_keep_the_bare_marker(self):
        body = self._body()
        for url in (self._SEARCH_URL, *_TMD_URLS):
            assert is_tmd_challenge(body, url)
            assert _detect(body, url) == ChallengeType.TMD

    def test_structural_rule_alone_does_not_recognize_it(self):
        """Characterization, not a goal: off a TMD host nothing in this
        document loads or navigates to the punish URL, so it is read as a
        page that names one. This is why the host exception is load-bearing;
        if this starts failing, the rule has learned the shape and the
        exception can be revisited (docs/ref-baxia.md)."""
        body = self._body()
        assert find_tmd_punish_target(body) is None
        assert not is_tmd_punish_page(body)
        for url in _OTHER_URLS:
            assert _detect(body, url) is None

    def test_only_a_200_counts(self):
        body = self._body()
        assert _detect(body, self._SEARCH_URL, status=403) is None

    def test_issued_url_selects_the_slider(self):
        """Budgeting reads the config literal's URL, which carries no
        ``action``: the slider flavour, not reCAPTCHA."""
        url = _tmd_punish_url_from_body(self._body(), self._SEARCH_URL)
        assert url is not None
        assert url.split("?")[0].endswith(_P)
        assert not _tmd_is_recaptcha_challenge(url)


class TestEachRule:
    """One minimal document per rule, each recognized by that rule alone
    (checked by disabling the rule in a mutation pass, not here)."""

    def test_meta_refresh(self):
        assert find_tmd_punish_target(_REDIRECT) == _P + "?x=1"

    def test_loading_element(self):
        for html, expected in (
            ('<iframe src="' + _P + '?x=1"></iframe>', _P + "?x=1"),
            ('<frameset><frame src="' + _P + '?x=2"></frameset>', _P + "?x=2"),
            ('<embed src="' + _P + '?x=3">', _P + "?x=3"),
            ('<object data="' + _P + '?x=4"></object>', _P + "?x=4"),
            ('<script type="module" src="' + _P + '?x=5"></script>', _P + "?x=5"),
        ):
            assert find_tmd_punish_target(html) == expected

    def test_script_navigates_to_the_literal(self):
        assert find_tmd_punish_target(
            '<script>location.href="' + _P + '?x=1"</script>'
        ) == _P + "?x=1"

    def test_script_navigates_to_a_variable(self):
        assert find_tmd_punish_target(
            '<script>var u="' + _P + '?x=1"</script><script>location.replace(u)'
            "</script>"
        ) == _P + "?x=1"

    def test_script_sets_a_created_frames_src(self):
        assert find_tmd_punish_target(
            '<script>var f=document.createElement("iframe");f.src="' + _P
            + '?x=1"</script>'
        ) == _P + "?x=1"

    def test_title(self):
        assert find_tmd_punish_target(
            "<title> Captcha\n Interception </title><p>" + _P + "</p>"
        ) == _P
        # The first punish URL a script names comes back with it.
        assert find_tmd_punish_target(
            '<title>CAPTCHA INTERCEPTION</title><script>var c={"url":"' + _P
            + '?x=1"}</script>'
        ) == _P + "?x=1"

    def test_tmd_host_marker(self):
        assert is_tmd_challenge(_P, "https://www.aliexpress.com/item/1.html")
        assert not is_tmd_challenge(_P, "https://www.example.com/")
        assert not is_tmd_challenge("<html></html>", "https://www.alibaba.com/")


class TestTMDHost:
    """is_tmd_host itself. Its backslash rejection is tested here directly:
    a target's backslashes are read as slashes before it gets there."""

    @pytest.mark.parametrize(
        "url",
        [
            "https://www.alibaba.com/",
            "https://alibaba.com",
            "http://www.aliexpress.com/item/1.html",
            "https://WWW.AliExpress.COM./item/1.html",
            "https://www.alibaba.com:443/trade/search",
            "https://acs.aliexpress.com:443//h5/mtop.x.y/1.0/",
            "https://www.aliexpress.us/",
            "https://s.taobao.com/search?q=x",
            "https://detail.tmall.com/item.htm?id=1",
            "https://s.1688.com/",
        ],
    )
    def test_tmd_hosts(self, url):
        assert is_tmd_host(url)

    @pytest.mark.parametrize(
        "url",
        [
            None,
            "",
            123,
            b"https://www.alibaba.com/",
            # A browser reads the backslash as a slash: the host is evil.com.
            "https://evil.com\\@www.alibaba.com/",
            "https://www.alibaba.com\\.evil.com/",
            "https://user@www.alibaba.com/",
            "https://www.alibaba.com@evil.com/",
            "https://notalibaba.com/",
            "https://alibaba.com.evil.org/",
            "https://www.alibaba.com.evil.org/",
            "https://evil.org/?next=https://www.alibaba.com/",
            "https://evil.org/#www.alibaba.com",
            "ftp://www.alibaba.com/",
            "www.alibaba.com/item",
            "//www.alibaba.com/item",
            "https://www.alibaba.com:0/",
            "https://www.alibaba.com:99999/",
            "https://[::1/",
            "https://www.alibaba.com /",
            "https://www.alibaba.com\t/",
            "https://www.alibaba.com\x00/",
            "https://www.аlibaba.com/",
            "https://www.alibaba.com../",
            # Not on the list, though Alibaba-group: see docs/ref-baxia.md.
            "https://www.lazada.sg/",
            "https://aliexpress.ru/",
        ],
    )
    def test_not_tmd_hosts(self, url):
        assert not is_tmd_host(url)

    def test_absolute_target_must_be_on_a_tmd_host(self):
        off = '<iframe src="https://evil.example' + _P + '?x=1"></iframe>'
        on = '<iframe src="https://acs.aliexpress.com' + _P + '?x=1"></iframe>'
        assert find_tmd_punish_target(off) is None
        assert _detect(off, None) is None
        assert find_tmd_punish_target(on) == "https://acs.aliexpress.com" + _P + "?x=1"
        assert _detect(on, None) == ChallengeType.TMD


# The longest issued URL extraction may hand on: the host read back, the path
# and the bounded query, with room to spare.
_URL_BOUND = 16_384


class _OverRead(BaseException):
    """A scanner was handed more than its bound. A BaseException, so that it
    stops a super-linear scan at once, through the parser's and the
    detectors' own exception handling."""


class _Reads:
    """Characters handed to each scanner while a block runs, each against a
    bound: the work these tests hold to the input's size, where a clock
    would measure the machine. A charge past a bound raises _OverRead."""

    def __init__(self):
        self.charged: dict[str, int] = {}

    def charge(self, name: str, chars: int, bound: int) -> None:
        total = self.charged.get(name, 0) + chars
        self.charged[name] = total
        if total > bound:
            raise _OverRead(f"{name}: {total}, over {bound}")


class _CountedPattern:
    """A compiled pattern that charges the window each call reads."""

    def __init__(self, pattern, reads: _Reads, name: str, bound: int):
        self._pattern, self._reads, self._name, self._bound = (
            pattern, reads, name, bound,
        )

    def _charge(self, string, pos=0, endpos=None):
        end = len(string) if endpos is None else min(endpos, len(string))
        self._reads.charge(self._name, max(0, end - pos), self._bound)

    def search(self, string, *window):
        self._charge(string, *window)
        return self._pattern.search(string, *window)

    def finditer(self, string, *window):
        self._charge(string, *window)
        return self._pattern.finditer(string, *window)

    def split(self, string, maxsplit=0):
        self._charge(string)
        return self._pattern.split(string, maxsplit=maxsplit)


@contextlib.contextmanager
def _scanner_reads(body: str):
    """Hand the TMD scanners no more than *body* holds: the document parser
    its first MAX_PARSE_CHARS once, and the script masker and the refresh
    reader together no more than the parser got (each script and refresh
    content in it once)."""
    reads = _Reads()
    limit = min(len(body), MAX_PARSE_CHARS)
    feed = _tmd._PunishDocument.feed
    mask, refresh = _tmd._mask_script, _tmd._refresh_url

    def counted_feed(self, data):
        reads.charge("characters parsed", len(data), limit)
        return feed(self, data)

    def counted_mask(source, *args, **kwargs):
        reads.charge("script and refresh characters", len(source), limit)
        return mask(source, *args, **kwargs)

    def counted_refresh(content):
        reads.charge("script and refresh characters", len(content), limit)
        return refresh(content)

    with (
        patch.object(_tmd._PunishDocument, "feed", counted_feed),
        patch.object(_tmd, "_mask_script", counted_mask),
        patch.object(_tmd, "_refresh_url", counted_refresh),
    ):
        yield reads


@contextlib.contextmanager
def _url_reads():
    """Hold issued-URL extraction to bounded windows: one search of the
    body's first MAX_PARSE_CHARS, a look back of at most the host lookback,
    and no URL step (unescape, urljoin, urlparse) handed more than
    _URL_BOUND characters at a time."""
    from wafer import _base

    reads = _Reads()
    search = _CountedPattern(
        _base._TMD_PUNISH_IN_BODY_RE, reads, "body characters searched", MAX_PARSE_CHARS
    )
    stop = _CountedPattern(
        _base._TMD_URL_STOP_RE,
        reads,
        "characters looked back at or cut",
        _base._TMD_HOST_LOOKBACK + _URL_BOUND,
    )

    def per_call(name):
        function = getattr(_base, name)
        label = f"characters one {name} call read"

        def counted(*args, **kwargs):
            chars = sum(len(a) for a in args if isinstance(a, str))
            reads.charged[label] = 0
            reads.charge(label, chars, _URL_BOUND)
            return function(*args, **kwargs)

        return patch.object(_base, name, counted)

    with (
        patch.object(_base, "_TMD_PUNISH_IN_BODY_RE", search),
        patch.object(_base, "_TMD_URL_STOP_RE", stop),
        per_call("unescape"),
        per_call("urljoin"),
        per_call("urlparse"),
    ):
        yield reads


@contextlib.contextmanager
def _fields_decoded():
    """Allow at most two decodes (a name and a value) per query field
    _tmd_is_recaptcha_challenge may read. parse_qs decodes each with
    urllib.parse.unquote."""
    import urllib.parse

    from wafer._base import _TMD_MAX_QUERY_FIELDS

    reads = _Reads()
    unquote = urllib.parse.unquote

    def counted(string, *args, **kwargs):
        reads.charge("query decodes", 1, 2 * _TMD_MAX_QUERY_FIELDS)
        return unquote(string, *args, **kwargs)

    with patch("urllib.parse.unquote", counted):
        yield reads


def _within(call, *counters):
    """*call*() with each counter open: one handed more than its bound fails
    the test. hard_bound is only a hang guard; the work is what is held."""
    try:
        with contextlib.ExitStack() as stack:
            for counter in counters:
                stack.enter_context(counter)
            stack.enter_context(hard_bound(5.0))
            return call()
    except _OverRead as over:
        pytest.fail(str(over))


class TestIssuedURL:
    """_tmd_punish_url_from_body: the URL the document loads, else the first
    issued URL the body names (MTop's JSON), within bounded work."""

    _APP = "https://www.aliexpress.com/item/1.html"
    _ACS = "https://acs.aliexpress.com/h5/mtop.x.y/1.0"

    def test_loaded_url_wins_over_an_earlier_quote(self):
        quoted = "https://acs.aliexpress.com" + _P + "?action=captcharecaptcha&q=1"
        loaded = self._ACS + _P + "?x5secdata=real"
        body = (
            '<p><a href="' + quoted.replace("&", "&amp;") + '">quoted</a></p>'
            '<iframe src="' + loaded + '"></iframe>'
        )
        assert _tmd_punish_url_from_body(body, self._APP) == loaded
        assert _tmd_browser_attempt_count(180.0, loaded) == 3

    def test_relative_target_resolves_against_the_page(self):
        # The quoted URL comes first, so only the loaded-target preference
        # returns the redirect.
        body = (
            "<p>see https://acs.aliexpress.com" + _P + "?q=quoted</p>"
            '<meta http-equiv="refresh" content="0;url=' + _P + '?a=1&amp;b=2">'
        )
        assert _tmd_punish_url_from_body(body, self._APP) == (
            "https://www.aliexpress.com" + _P + "?a=1&b=2"
        )

    def test_absolute_target_is_not_resolved_again(self):
        loaded = "https://acs.aliexpress.com:443//h5/x/1.0" + _P + "?x5secdata=a"
        body = '<iframe src="' + loaded + '"></iframe>'
        for base in (self._APP, "https://www.example.com/a/b", ""):
            assert _tmd_punish_url_from_body(body, base) == loaded

    def test_base_href_decides_the_host(self):
        body = (
            '<base href="https://acs.aliexpress.com/h5/x/1.0/">'
            '<iframe src="' + _P + '?x5secdata=a"></iframe>'
        )
        expected = "https://acs.aliexpress.com" + _P + "?x5secdata=a"
        assert find_tmd_punish_target(body) == expected
        assert _tmd_punish_url_from_body(body, "https://www.example.com/") == expected

    @pytest.mark.parametrize(
        "body,expected",
        [
            pytest.param(
                '{"data":{"url":"https://acs.aliexpress.com:443//h5/x/1.0' + _P
                + '?x5secdata=ab&action=captcharecaptcha"}}',
                "https://acs.aliexpress.com:443//h5/x/1.0" + _P
                + "?x5secdata=ab&action=captcharecaptcha",
                id="mtop-json",
            ),
            pytest.param(
                '<a href="//www.alibaba.com' + _P + '?a=1">x</a>',
                "https://www.alibaba.com" + _P + "?a=1",
                id="protocol-relative",
            ),
            pytest.param(
                "<p>location.href='" + _P + "?a=1'</p>",
                "https://www.aliexpress.com" + _P + "?a=1",
                id="relative",
            ),
            pytest.param(
                "(https://x.alibaba.com" + _P + "?q=1)",
                "https://x.alibaba.com" + _P + "?q=1",
                id="parenthesised",
            ),
            pytest.param(
                "&quot;//acs.aliexpress.com" + _P
                + "?action=captcharecaptcha&amp;x5secdata=z&quot;",
                # The old pattern kept the unescaped closing quote.
                "https://acs.aliexpress.com" + _P
                + "?action=captcharecaptcha&x5secdata=z",
                id="html-escaped",
            ),
        ],
    )
    def test_fallback_reads_the_shapes_the_old_pattern_read(self, body, expected):
        assert _tmd_punish_url_from_body(body, self._APP) == expected

    def test_falls_back_to_the_first_url_in_the_body(self):
        issued = "//acs.aliexpress.com" + _P + "?action=captcharecaptcha&x5secdata=a"
        # MTop's JSON, and a title-only punishment that names no load.
        for body in (
            '{"url":"' + issued + '"}',
            "<title>Captcha Interception</title><p>" + issued + "</p>",
        ):
            assert _tmd_punish_url_from_body(body, self._APP) == "https:" + issued

    def test_absolute_fallback_must_be_on_a_tmd_host(self):
        for issued in (
            "https://evil.example" + _P + "?action=captcharecaptcha",
            "//evil.example" + _P + "?action=captcharecaptcha",
            "https://evil.example\\@acs.aliexpress.com" + _P + "?action=x",
            # urljoin would put this on the page's host; a browser would not.
            "////evil.example" + _P + "?action=captcharecaptcha",
            "/" * 3_000 + _P + "?action=captcharecaptcha",
        ):
            body = '{"url":"' + issued + '"}'
            assert _tmd_punish_url_from_body(body, self._APP) is None
        # A relative one still resolves against the page, whatever its host.
        body = '{"url":"' + _P + '?action=captcharecaptcha"}'
        assert _tmd_punish_url_from_body(body, "https://www.example.com/x") == (
            "https://www.example.com" + _P + "?action=captcharecaptcha"
        )

    @pytest.mark.parametrize(
        "body",
        [
            pytest.param(_BARE_REDIRECT + "/" * 40_000, id="slashes-after-a-redirect"),
            pytest.param(
                _BARE_REDIRECT + "/" * 40_000 + _P + "?x=1",
                id="slashes-before-an-issued-path",
            ),
            pytest.param(
                _BARE_REDIRECT + "//a" * 20_000 + _P + "?x=1", id="slash-slash-a-units"
            ),
            pytest.param(
                _BARE_REDIRECT + "https://" * 10_000 + _P + "?x=1", id="https-units"
            ),
            pytest.param(
                '{"url":"https://acs.aliexpress.com' + _P + "?" + "a&" * 2_000_000
                + '"}',
                id="huge-query",
            ),
        ],
    )
    def test_extraction_is_bounded(self, body):
        """HEAD's pattern took 10.7 s on the redirect plus 40,000 slashes,
        and an unbounded query went whole through every URL step."""

        def extract():
            issued = _tmd_punish_url_from_body(body, self._APP)
            return issued, _tmd_browser_attempt_count(180.0, issued or self._APP)

        issued, attempts = _within(extract, _scanner_reads(body), _url_reads())
        assert issued is None or len(issued) < _URL_BOUND
        assert attempts == 3

    def test_query_fields_are_bounded(self):
        """parse_qs read all 2,000,000 fields of the query."""
        issued = (
            "https://acs.aliexpress.com" + _P + "?" + "a&" * 2_000_000
            + "action=captcharecaptcha"
        )
        assert not _within(
            lambda: _tmd_is_recaptcha_challenge(issued), _fields_decoded()
        )
        assert _tmd_is_recaptcha_challenge(
            "https://acs.aliexpress.com" + _P + "?x5secdata=a&action=captcharecaptcha"
        )


class TestHostileInput:
    """Each input reaches the scanner it targets and stays linear.

    Linear is held as work, not time: each call hands the scanners no more
    than the body holds (_scanner_reads). The regex scan this replaced took
    6 s on the 400 KB body of whitespace runs below; a regex that backtracks
    inside one call cannot be counted, and hard_bound fails it rather than
    let it hang.
    """

    def _scan(self, body):
        """``(target, detected)``, each call within _scanner_reads."""
        return tuple(
            _within(lambda: call(body), _scanner_reads(body))
            for call in (find_tmd_punish_target, lambda b: _detect(b, None))
        )

    def test_whitespace_runs_in_meta_content(self):
        bodies = [
            '<meta content="' + " " * 400_000 + _P + '">',
            '<meta content="0;url=' + " " * 400_000 + _P + ' x">',
            ('<meta content="' + " \t" * 1_000 + "0;" + _P + ' x">') * 200,
            ("<meta content=" + " " * 4_000 + _P + ">") * 100,
        ]
        with patch.object(_tmd, "_refresh_url", wraps=_tmd._refresh_url) as spy:
            for body in bodies:
                assert len(body) < MAX_PARSE_CHARS
                assert self._scan(body) == (None, None)
        # Each body is read twice (the helper, then detect_challenge).
        assert spy.call_count == 2 * (1 + 1 + 200 + 100)
        # The same whitespace before a real target is still a refresh.
        body = '<meta content="' + " " * 400_000 + "0;url=" + _P + '">'
        assert self._scan(body)[0] == _P

    def test_thousands_of_script_openers(self):
        assert self._scan(_P + "<script " * 200_000) == (None, None)
        assert self._scan(_P + "<script" * 200_000) == (None, None)
        scripts = ('<script>var a="' + _P + '?x=1";</script>') * 9_000
        assert len(scripts) < MAX_PARSE_CHARS
        with patch.object(_tmd, "_mask_script", wraps=_tmd._mask_script) as spy:
            assert self._scan(scripts) == (None, None)
        assert spy.call_count == 2 * 9_000

    def test_unclosed_comment_and_tag(self):
        assert self._scan("<!--" + _P + "x" * 2_000_000) == (None, None)
        assert self._scan(("<!--" + _P) * 50_000) == (None, None)
        assert self._scan("<a " + _P + "b" * 2_000_000) == (None, None)
        assert self._scan(("<a " + _P) * 50_000) == (None, None)

    def test_five_megabyte_body_is_judged_on_its_head(self):
        tail = "<p>" + "x" * 5_000_000 + "</p>" + _REDIRECT
        assert self._scan(tail) == (None, None)
        head = _REDIRECT + "<p>" + "x" * 5_000_000 + "</p>"
        assert self._scan(head) == (_P + "?x=1", ChallengeType.TMD)
        dense = _P + "<a>" * 1_700_000
        assert self._scan(dense) == (None, None)

    def test_long_character_references(self):
        """More than 4300 decimal digits makes html.unescape raise, which
        ended the parse before the redirect behind it was read."""
        for digits in ("9" * 5_000, "0" * 5_000 + "65"):
            body = '<a title="&#' + digits + ';">&#' + digits + ";</a>" + _REDIRECT
            assert self._scan(body) == (_P + "?x=1", ChallengeType.TMD)
        many = ("<p>&#" + "9" * 5_000 + ";</p>") * 90 + _REDIRECT
        assert self._scan(many) == (_P + "?x=1", ChallengeType.TMD)

    @pytest.mark.parametrize(
        "script",
        [
            pytest.param(_P + ";" + '"a";' * 120_000, id="many-strings"),
            pytest.param(_P + "(/[" * 160_000, id="failing-regex-literals"),
            pytest.param(_P + '"\\"' * 160_000, id="escaped-quote-runs"),
            pytest.param(_P + "`\\`" * 160_000, id="template-runs"),
            pytest.param(_P + "/*" + "*" * 480_000, id="unclosed-block-comment"),
            pytest.param(('x="' + _P + '";') * 18_000, id="many-assignments"),
            pytest.param("a=" * 240_000 + '"' + _P + '"', id="assignment-run"),
            pytest.param("location=" * 53_000 + '"' + _P + ' x"', id="location-run"),
        ],
    )
    def test_script_scanner(self, script):
        body = "<script>" + script + "</script>"
        assert len(body) < MAX_PARSE_CHARS
        with patch.object(_tmd, "_mask_script", wraps=_tmd._mask_script) as spy:
            self._scan(body)
        assert spy.called

    def test_long_concatenation_chain_still_navigates(self):
        body = "<script>location.href=" + "a+" * 200_000 + '"' + _P + '"</script>'
        assert self._scan(body) == (_P, ChallengeType.TMD)

    def test_many_navigations_after_a_variable(self):
        body = (
            '<script>var u="' + _P + '"</script><script>'
            + "location.href=v;" * 25_000 + "location.replace(u)</script>"
        )
        assert self._scan(body) == (_P, ChallengeType.TMD)

    def test_script_cut_by_the_cap_is_read(self):
        """Its end tag lies past the cap, and the browser runs it."""
        cap = MAX_PARSE_CHARS
        for rest in ("var s = '" + "x" * cap + "';", "x;" * cap):
            body = "<script>location.href='" + _P + "?x=1'; " + rest + "</script>"
            assert self._scan(body) == (_P + "?x=1", ChallengeType.TMD)

    def test_script_open_at_the_real_end_never_runs(self):
        """The HTML standard marks a script still open at the end of the
        document "already started" (the "text" insertion mode's end-of-file
        step), so a browser never runs it."""
        body = '<script>location.href="' + _P + '?x=1"'
        assert self._scan(body) == (None, None)


class TestBxpunishHeader:
    """Alibaba's edge marks a punishment; with the marker it counts anywhere."""

    _OFF_LIST = ("https://www.lazada.sg/catalog/?q=x", "https://example.com/", None)

    def _body(self) -> str:
        return (_FIXTURES / "alibaba_tmd_search_punishment_2026-12-02.html").read_text(
            encoding="utf-8"
        )

    def test_the_captured_punishment_off_the_host_list(self):
        for url in self._OFF_LIST:
            for value in ("1", " 1 "):
                assert (
                    detect_challenge(200, {"bxpunish": value}, self._body(), url)
                    == ChallengeType.TMD
                )

    def test_needs_the_marker_too(self):
        page = "<html><body>an ordinary page</body></html>"
        assert detect_challenge(200, {"bxpunish": "1"}, page, self._OFF_LIST[0]) is None

    def test_other_values_and_statuses_do_not_count(self):
        url = self._OFF_LIST[0]
        for headers in ({}, {"bxpunish": "0"}, {"bxpunish": ""}):
            assert not is_tmd_challenge(self._body(), url, headers)
        for status in (302, 403):
            assert (
                detect_challenge(status, {"bxpunish": "1"}, self._body(), url)
                != ChallengeType.TMD
            )
