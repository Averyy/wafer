"""What a browser does with a document's markup: which scripts run, what text shows.

Challenge detectors key on vendor markers, and a page that writes about a
vendor carries the same words. The difference is where they sit: a challenge
runs the vendor's code and shows next to nothing, while a document shows its
text and keeps quoted code in text, links or data blocks that never run.
Regex-based and linear on hostile input; these run on every response that
carries a marker. The scans are cached on the body (the last two), since
several detectors read the same response.
"""

import functools
import html
import re

# Script types the browser runs: the HTML standard's JavaScript MIME types,
# an empty type and module. Any other (application/json, ld+json,
# text/template) is a data block, never executed. The whole stripped value is
# compared, parameters included: Google Chrome 159 (2026-12-09, a local page)
# ran " TEXT/JavaScript ", "" and "module" but not
# "text/javascript; charset=utf-8", "text/javascript;charset=UTF-8" or
# "javascript".
JS_SCRIPT_TYPES = frozenset({
    "",
    "module",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "text/ecmascript",
    "application/ecmascript",
    "text/jscript",
    "application/x-ecmascript",
    "text/x-ecmascript",
    "text/x-javascript",
    "text/livescript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
})

# HTML whitespace, which the type attribute is stripped of.
_HTML_WS = " \t\n\f\r"

# Blocks whose content a browser never runs as markup, matched left to right so
# a "<!--" inside a script stays code and a "<script>" inside a comment stays
# text: comments, raw-text and inert elements, and <script> itself (opening
# tag attributes, then code up to its end tag or the end of the body). An
# element name must end at whitespace, "/" or ">", so a custom element such as
# <script-loader> or <style-provider> is not taken for one. Attributes stop at
# the next "<" as well as ">", so a run of unclosed tags stays linear.
_HTML_BLOCK_RE = re.compile(
    r"<!--.*?(?:-->|\Z)"
    r"|<(textarea|template|title|noscript|style|xmp)(?=[\s/>])[^<>]*>.*?(?:</\1\s*>|\Z)"
    r"|<script(?=[\s/>])([^<>]*)>(.*?)(?:</script\s*>|\Z)",
    re.IGNORECASE | re.DOTALL,
)
_TYPE_ATTR_RE = re.compile(
    r"""(?:^|[\s/])type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]*))""", re.IGNORECASE
)
# Types a page's own loader runs later in place of the browser: Cloudflare
# Rocket Loader ("<hex>-text/javascript"), WP Rocket and LiteSpeed's delay.
_DEFERRED_SCRIPT_TYPE_RE = re.compile(r"[0-9a-f]{8,}-text/javascript\Z")
_DEFERRED_SCRIPT_TYPES = frozenset({
    "text/rocketscript",
    "rocketlazyloadscript",
    "litespeed/javascript",
})

# What a reader sees: the text left once comments, scripts, styles, noscript
# and template blocks and tags are removed. An unclosed block runs to the end
# of the body, and a tag stops at the next "<" as well as ">", so neither
# pattern rescans.
_INVISIBLE_BLOCK_RE = re.compile(
    r"<!--.*?(?:-->|\Z)"
    r"|<(script|style|noscript|template)(?=[\s/>]).*?(?:</\1\s*>|\Z)",
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<[^<>]*>")

# A string literal in running code is kept unless it holds whitespace: a
# vendor URL (often well over 64 characters with its query), a global's name
# ('istlWasHere') and a hex token have none. Prose always does: a page whose
# text rides in a hydration payload (self.__next_f.push,
# window.__INITIAL_STATE__) quotes markers in spaced strings, and those are
# emptied before any marker is looked for.
_SPACED_RE = re.compile(r"\s|\\[nrtfv]|\\u0020|\\x20")


def script_runs(attributes: str) -> bool:
    """Whether a <script> with these opening-tag attributes is run by a browser
    (or by the page's own script loader, for a deferred type)."""
    # A browser decodes character references in attribute values
    # (type="text&#47;javascript" runs).
    found = _TYPE_ATTR_RE.search(html.unescape(attributes))
    if found is None:
        return True
    value = next(g for g in found.groups() if g is not None)
    value = value.strip(_HTML_WS).lower()
    return (
        value in JS_SCRIPT_TYPES
        or value in _DEFERRED_SCRIPT_TYPES
        or _DEFERRED_SCRIPT_TYPE_RE.match(value) is not None
    )


def running_scripts(body: str):
    """``(attributes, code)`` of each <script> a browser runs, in order.

    A script inside a comment, <template>, <textarea>, <noscript> or another
    inert block is not one, nor is a data block such as
    ``<script type="application/json">``.
    """
    for match in _HTML_BLOCK_RE.finditer(body):
        attributes = match.group(2)
        if attributes is not None and script_runs(attributes):
            yield attributes, match.group(3)


def code_without_quoted_text(code: str, all_strings: bool = False) -> str:
    """*code* with comments dropped and each string holding whitespace emptied
    (every string, with *all_strings*: only identifiers and syntax remain)."""
    from wafer._tmd import (
        _JS_CLOSERS,
        _JS_EOL_RE,
        _JS_REGEX_RE,
        _JS_TOKEN_RE,
        _VALUE,
        _regex_can_start,
    )

    out: list[str] = []
    pos = 0
    prev = ""
    regex_from = 0
    search = _JS_TOKEN_RE.search
    while (match := search(code, pos)) is not None:
        start = match.start()
        if start > pos:
            chunk = code[pos:start]
            out.append(chunk)
            tail = chunk.rstrip()
            if tail:
                prev = tail[-16:]
        token = match.group()
        first = token[0]
        pos = match.end()
        closer = _JS_CLOSERS.get(first)
        if closer is not None:
            value = token[1:-1] if match.group(closer) is not None else token[1:]
            if all_strings or _SPACED_RE.search(value):
                out.append(first * 2)
            else:
                out.append(token)
            prev = _VALUE
        elif len(token) > 1:
            out.append(" ")
        else:
            if start >= regex_from and _regex_can_start(prev):
                regex = _JS_REGEX_RE.match(code, start)
                if regex is not None:
                    out.append(regex.group())
                    prev = _VALUE
                    pos = regex.end()
                    continue
                eol = _JS_EOL_RE.search(code, start)
                regex_from = len(code) if eol is None else eol.start()
            out.append("/")
            prev = "/"
    out.append(code[pos:])
    return "".join(out)


@functools.lru_cache(maxsize=2)
def executable_scripts(body: str, lowercase: bool = True) -> str:
    """The attributes and code of the <script> elements a browser runs.

    A vendor's challenge loads its code here: a ``src`` on the vendor's host
    or path, or inline code naming its globals. A page that only writes about
    the vendor has the same words in its text, in links, in a data block such
    as ``<script type="application/json">`` (GitHub embeds each rendered
    document's raw text in one, 2026-12-09), or in the spaced string literals
    of a hydration payload, which are emptied here
    (``code_without_quoted_text``).
    Markers found only there are quotes. Lowercased unless asked otherwise.
    """
    parts = []
    for attributes, code in running_scripts(body):
        parts.append(attributes)
        parts.append(code_without_quoted_text(code))
    joined = "\n".join(parts)
    return joined.lower() if lowercase else joined


@functools.lru_cache(maxsize=2)
def markup_tags(body: str) -> str:
    """Every tag outside comments and raw-text blocks, lowercased, joined.

    Attributes are markup a page is built from (a stylesheet's href, an
    element's id); text naming the same words is not. A <script>'s own
    opening tag counts, its code does not.
    """
    outside: list[str] = []
    pos = 0
    for match in _HTML_BLOCK_RE.finditer(body):
        outside.append(body[pos : match.start()])
        if match.group(2) is not None:
            outside.append(f"<script{match.group(2)}>")
        pos = match.end()
    outside.append(body[pos:])
    return " ".join(_TAG_RE.findall("".join(outside))).lower()


# What a tag makes the browser fetch: a script, frame, image or embed src, an
# object's data, and a stylesheet's or preload's href. An <a href> or a
# canonical link is where a page points, not something it loads, and a
# write-up links its subject.
_LOADING_TAG_RE = re.compile(
    r"<(script|iframe|frame|img|embed|object|link)\b([^<>]*)>"
)
_SRC_ATTR_RE = re.compile(r"""\ssrc\s*=\s*["']?([^"'\s>]+)""")
_DATA_ATTR_RE = re.compile(r"""\sdata\s*=\s*["']?([^"'\s>]+)""")
_HREF_ATTR_RE = re.compile(r"""\shref\s*=\s*["']?([^"'\s>]+)""")
_REL_LOADS_RE = re.compile(
    r"""\srel\s*=\s*["']?[^"'>]*\b(?:stylesheet|preload|modulepreload)\b"""
)


@functools.lru_cache(maxsize=2)
def loaded_resources(body: str) -> str:
    """The URLs the page's own tags load, lowercased, space-joined."""
    urls: list[str] = []
    for tag in _LOADING_TAG_RE.finditer(markup_tags(body)):
        name, attributes = tag.group(1), tag.group(2)
        if name == "link":
            if _REL_LOADS_RE.search(attributes):
                urls.extend(_HREF_ATTR_RE.findall(attributes))
        elif name == "object":
            urls.extend(_DATA_ATTR_RE.findall(attributes))
        else:
            urls.extend(_SRC_ATTR_RE.findall(attributes))
    return " ".join(urls)


@functools.lru_cache(maxsize=2)
def script_identifiers(body: str) -> str:
    """The code of the scripts a browser runs with every string emptied,
    lowercased: names and syntax only. A URL a script merely mentions (an
    analytics page_location carrying a slug) is gone."""
    return "\n".join(
        code_without_quoted_text(code, all_strings=True)
        for _, code in running_scripts(body)
    ).lower()


@functools.lru_cache(maxsize=2)
def visible_text_length(body: str) -> int:
    """How many characters of text a reader sees, whitespace runs counted once."""
    text = _TAG_RE.sub(" ", _INVISIBLE_BLOCK_RE.sub(" ", body))
    return len(" ".join(text.split()))
