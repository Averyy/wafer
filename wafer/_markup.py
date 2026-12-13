"""What a browser does with a document's markup: which scripts run, what text shows.

Challenge detectors key on vendor markers, and a page that writes about a
vendor carries the same words. The difference is where they sit: a challenge
runs the vendor's code and shows next to nothing, while a document shows its
text and keeps quoted code in text, links or data blocks that never run.
Regex-based and linear on hostile input; these run on every response that
carries a marker. The shared scans are cached on the body (the last two),
since several detectors read the same response.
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

# HTML whitespace, which the type attribute is stripped of and a class list is
# split on.
_HTML_WS = " \t\n\f\r"
_HTML_WS_RE = re.compile(f"[{_HTML_WS}]+")

# Blocks whose content a browser never runs as markup, matched left to right so
# a "<!--" inside a script stays code and a "<script>" inside a comment stays
# text: comments; bogus comments, which run from "<!", "<?" or a "</" not
# followed by a letter to the next ">" (a doctype is read the same way, and so
# is a CDATA section, as the HTML standard reads one outside SVG and MathML:
# inside them it runs to "]]>"); raw-text and inert elements, whose opening tag
# is markup (a <textarea>'s id) and whose content is text; <plaintext>, whose
# text runs to the end of the body, its end tag included ((?P=raw) never
# matches for it); <script> itself (opening tag attributes, then code up to its
# end tag or the end of the body); and <iframe>, whose opening tag is markup
# and whose content is text. An element name must end at whitespace, "/" or
# ">", so a custom element such as <script-loader> or <style-provider> is not
# taken for one. Attributes stop at the next "<" as well as ">", so a run of
# unclosed tags stays linear.
_HTML_BLOCK_RE = re.compile(
    r"<!--.*?(?:-->|\Z)"
    r"|<(?:[!?]|/(?![a-z]))[^>]*>?"
    r"|<(?P<rawtag>(?:plaintext|(?P<raw>textarea|template|title|noscript|style|xmp"
    r"|noembed|noframes))(?=[\s/>])[^<>]*>).*?(?:</(?P=raw)\s*>|\Z)"
    r"|<script(?=[\s/>])(?P<attributes>[^<>]*)>(?P<code>.*?)(?:</script\s*>|\Z)"
    r"|(?P<frame><iframe(?=[\s/>])[^<>]*>).*?(?:</iframe\s*>|\Z)",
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

# The code right before a string literal assigns it to a property named src
# (``script.src = '/x.js'``), matched on the syntax that precedes the literal.
_SRC_ASSIGNMENT_RE = re.compile(r"\.\s*src\s*=\s*\Z")


# A numeric character reference of more than 4300 decimal digits makes
# html.unescape raise (Python's int-string limit). One past U+10FFFF is U+FFFD
# to a browser, so long ones become that first; leading zeros alone are
# dropped, keeping the character.
LONG_CHARREF_RE = re.compile(r"&#(?:[xX]([0-9A-Fa-f]{7,})|([0-9]{8,}));?")


def short_charref(match: re.Match) -> str:
    hexa, decimal = match.groups()
    digits = (hexa if hexa is not None else decimal).lstrip("0") or "0"
    if len(digits) > (6 if hexa is not None else 7):
        return "&#65533;"
    return ("&#x" if hexa is not None else "&#") + digits + ";"


def decoded(text: str) -> str:
    """*text*, from an attribute, with its character references decoded as a
    browser decodes them."""
    if "&" not in text:
        return text
    return html.unescape(LONG_CHARREF_RE.sub(short_charref, text))


def script_runs(attributes: str) -> bool:
    """Whether a <script> with these opening-tag attributes is run by a browser
    (or by the page's own script loader, for a deferred type)."""
    # A browser decodes character references in attribute values
    # (type="text&#47;javascript" runs).
    found = _TYPE_ATTR_RE.search(decoded(attributes))
    if found is None:
        return True
    value = next(g for g in found.groups() if g is not None)
    value = value.strip(_HTML_WS).lower()
    return (
        value in JS_SCRIPT_TYPES
        or value in _DEFERRED_SCRIPT_TYPES
        or _DEFERRED_SCRIPT_TYPE_RE.match(value) is not None
    )


def script_elements(body: str):
    """``(attributes, code)`` of each <script> element of the page's own
    markup, in order, whether it runs or not.

    A script inside a comment, <template>, <textarea>, <noscript> or another
    inert block is not one.
    """
    for match in _HTML_BLOCK_RE.finditer(body):
        attributes = match.group("attributes")
        if attributes is not None:
            yield attributes, match.group("code")


def running_scripts(body: str):
    """``(attributes, code)`` of each <script> a browser runs, in order:
    ``script_elements`` without data blocks such as
    ``<script type="application/json">``.
    """
    for attributes, code in script_elements(body):
        if script_runs(attributes):
            yield attributes, code


# A <script> start tag: the name ends at whitespace, "/" or ">".
_SCRIPT_TAG_RE = re.compile(r"<script(?=[\s/>])", re.IGNORECASE)


def unread_script_tags(body: str) -> int:
    """How many <script> start tags of the page's own markup the scan cannot
    read as an element (a "<" inside its attributes): a browser may run them."""
    tags = len(_SCRIPT_TAG_RE.findall(_outside_blocks(body)))
    return tags - sum(1 for _ in script_elements(body))


def code_without_quoted_text(
    code: str,
    all_strings: bool = False,
    src_values: list[str] | None = None,
    quoted_spans: list[tuple[int, int]] | None = None,
) -> str:
    """*code* with comments dropped and each string holding whitespace emptied
    (every string, with *all_strings*: only identifiers and syntax remain).

    *src_values*, when given, collects each string literal the code assigns
    to a ``.src``, as written (escapes left in). *quoted_spans*, when given,
    collects the ``(start, end)`` of each string, template literal, comment
    and regex literal in *code*, in order: what lies outside them is code.
    """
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
        if quoted_spans is not None and (closer is not None or len(token) > 1):
            quoted_spans.append((start, pos))
        if closer is not None:
            value = token[1:-1] if match.group(closer) is not None else token[1:]
            if src_values is not None and (
                _SRC_ASSIGNMENT_RE.search(prev)
                # prev holds the last 16 characters: spaces can fill them.
                or _SRC_ASSIGNMENT_RE.search(code, max(0, start - 200), start)
            ):
                src_values.append(value)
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
                    if quoted_spans is not None:
                        quoted_spans.append((start, pos))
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


def src_assignments(body: str) -> list[str]:
    """The string literals the scripts a browser runs assign to a ``.src``.

    ``script.src = '/runner.js'`` is how a page's code loads a script it
    creates. The same path elsewhere in that code (an argument, an object's
    value, or text inside another string) is data. As written, in order.
    """
    found: list[str] = []
    for _, code in running_scripts(body):
        code_without_quoted_text(code, src_values=found)
    return found


@functools.lru_cache(maxsize=2)
def _outside_blocks(body: str) -> str:
    """*body* without comments and raw-text blocks; an element's own opening
    tag is kept (a <script>'s, an <iframe>'s, a <textarea>'s), its content is
    not."""
    outside: list[str] = []
    pos = 0
    for match in _HTML_BLOCK_RE.finditer(body):
        outside.append(body[pos : match.start()])
        if match.group("attributes") is not None:
            outside.append(f"<script{match.group('attributes')}>")
        elif match.group("frame") is not None:
            outside.append(match.group("frame"))
        elif match.group("rawtag") is not None:
            outside.append(f"<{match.group('rawtag')}")
        pos = match.end()
    outside.append(body[pos:])
    return "".join(outside)


@functools.lru_cache(maxsize=2)
def markup_tags(body: str) -> str:
    """Every tag outside comments and raw-text blocks, lowercased, joined.

    Attributes are markup a page is built from (a stylesheet's href, an
    element's id); text naming the same words is not. An element's own
    opening tag counts (a <script>'s, an <iframe>'s, a <textarea>'s), its
    content does not. A tag runs to the next "<" or ">", even inside a quoted
    value (``element_ids`` reads quotes).
    """
    return " ".join(_TAG_RE.findall(_outside_blocks(body))).lower()


# A tag read to its real end: its name runs to whitespace, "/" or ">"; each
# attribute's name to whitespace, "/", ">" or "="; a value in double or single
# quotes to its closing quote, "<" and ">" included, as HTML reads it (to the
# end of the body when that quote never comes), and an unquoted one to
# whitespace or ">". Each pattern has one way to match and every match moves
# forward, so a tag is read in one pass whatever it holds.
_TAG_OPEN_RE = re.compile(r"<(/?)[a-z][^\s/>]*")
_ATTRIBUTE_RE = re.compile(
    r"""[\s/]*([^\s/>][^\s/>=]*)(?:\s*=\s*(?:"([^"]*)"?|'([^']*)'?|([^\s>]*)))?"""
)


@functools.lru_cache(maxsize=4)
def _attribute_values(body: str, name: str) -> tuple[str, ...]:
    """The value of attribute *name* on each element the page's own start tags
    create, lowercased.

    The tags outside comments and raw-text blocks, as ``markup_tags`` takes
    them, but each read to its real end: a tag quoted inside another's value
    is that value, and a ">" in a quoted value does not end its tag. An
    element's attribute is the first of that name; an end tag's attributes
    belong to no element.
    """
    text = _outside_blocks(body).lower()
    found: list[str] = []
    pos = 0
    while (tag := _TAG_OPEN_RE.search(text, pos)) is not None:
        pos = tag.end()
        value = None
        while (attribute := _ATTRIBUTE_RE.match(text, pos)) is not None:
            pos = attribute.end()
            if value is None and attribute.group(1) == name:
                values = attribute.group(2, 3, 4)
                value = next((v for v in values if v is not None), "")
        if value is not None and not tag.group(1):
            found.append(decoded(value))
    return tuple(found)


def element_ids(body: str) -> set[str]:
    """The id of each element the page's own start tags create, lowercased
    (see ``_attribute_values``)."""
    return set(_attribute_values(body, "id"))


def script_source(attributes: str) -> str:
    """The URL a <script> with these *attributes* loads, lowercased, "" for
    none (see ``_attribute_values``)."""
    values = _attribute_values(f"<script {attributes}>", "src")
    return values[0].strip() if values else ""


def element_classes(body: str) -> set[str]:
    """Each class name the page's own start tags give an element, lowercased:
    a class attribute is a list of names split on HTML whitespace (see
    ``_attribute_values``)."""
    return {
        name
        for value in _attribute_values(body, "class")
        for name in _HTML_WS_RE.split(value)
        if name
    }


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
# Possessive, as the value may begin with the same spaces: taken both ways, a
# link of 8,000 spaces took a third of a second.
_REL_LOADS_RE = re.compile(
    r"""\srel\s*+=\s*+["']?[^"'>]*\b(?:stylesheet|preload|modulepreload)\b"""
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
