"""Recognition of Alibaba's TMD punishment by structure, not by its marker.

A TMD punishment sends the browser to an issued ``/_____tmd_____/punish``
URL. A page that only quotes one (a bug report, a README, an issue tracker
page: 190 KB, 2026-12-01) is not a punishment, and taking it for one spends a
browser solve on a page with nothing to solve. Detection only: the solvers
live in wafer._solvers and wafer.browser._drag.
"""

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

PUNISH_PATH = "/_____tmd_____/punish"
_MARK = "_____tmd_____"
# The path without its leading slash: a relative target may omit it.
_PUNISH_TAIL = PUNISH_PATH[1:]

# Hosts where the bare marker decides (is_tmd_challenge). Deliberately a
# superset of what the browser solver clears (wafer.browser._drag._baxia_family:
# alibaba.com, aliexpress.com), which controls solve scope. Core cannot import
# the optional browser package, and detection must not under-claim: a real
# punishment returned as content is a silent wrong answer, while a detected one
# the solver cannot clear fails loudly. taobao.com, tmall.com, 1688.com and
# aliexpress.us serve the same punishment (docs/ref-baxia.md).
TMD_HOSTS = (
    "alibaba.com",
    "aliexpress.com",
    "aliexpress.us",
    "taobao.com",
    "tmall.com",
    "1688.com",
)

# Only this much of a body is read, so a body beyond it is judged on its head
# only (wafer._base reads the issued URL from the same head). The worst case,
# 512 KB of nothing but ``<a>`` tags, costs ~0.17 s on Python 3.14 and ~0.18 s
# on 3.12 (2026-12-02), on the event loop for an async session. Real
# punishments and the pages quoting them that wafer has seen are under 400 KB,
# and the cap only matters off TMD hosts, where the marker alone does not
# decide.
MAX_PARSE_CHARS = 512_000
# Variables holding a punish URL remembered across one document's scripts.
_MAX_VARS = 16

_WS = " \t\n\f\r"
_HOST_REJECT_RE = re.compile(r"[\s\\\x00-\x1f\x7f]")


def is_tmd_host(url: str | None) -> bool:
    """Whether *url* is an http(s) URL on a TMD host (any subdomain).

    Strict where parsers disagree: urlsplit reads
    ``https://evil.com\\@www.alibaba.com/`` as alibaba.com, a browser as
    evil.com. So a backslash, whitespace, a control or non-ASCII character,
    or userinfo makes it no TMD host.
    """
    if not isinstance(url, str) or not url or not url.isascii():
        return False
    if _HOST_REJECT_RE.search(url):
        return False
    try:
        parts = urlsplit(url)
        if parts.port == 0:
            return False
    except (TypeError, ValueError):
        return False
    if parts.scheme.lower() not in ("http", "https") or "@" in parts.netloc:
        return False
    host = parts.hostname or ""
    if host.endswith("."):
        host = host[:-1]
    return any(host == name or host.endswith("." + name) for name in TMD_HOSTS)


_URL_STRIP = "".join(map(chr, range(0x21)))
_URL_DROP = str.maketrans("", "", "\t\n\r")
_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_URL_HEAD_RE = re.compile(r"[^?#]*")
# No real punish URL carries these; prose that runs on from one does.
_URL_BAD_RE = re.compile(r"""[\s<>"'`]""")


def _url(value: str) -> str:
    """*value* as a browser reads a URL attribute or string: outer controls
    and spaces stripped, tabs and newlines dropped, and backslashes before
    the query read as slashes (as http(s) reads them)."""
    url = value.strip(_URL_STRIP).translate(_URL_DROP)
    head = _URL_HEAD_RE.match(url).group()
    return head.replace("\\", "/") + url[len(head) :]


def _is_absolute(url: str) -> bool:
    """Whether *url* names its own scheme or host (not page-relative)."""
    return url.startswith("//") or _URL_SCHEME_RE.match(url) is not None


def _punish_target(value: str, base: str | None = None) -> str | None:
    """*value* as a punish URL a browser would load from the page, else None.

    Its path (query and fragment aside) must end with PUNISH_PATH. A relative
    one is resolved against the document's ``<base href>`` when it has one.
    An absolute or protocol-relative result must be on a TMD host, as the
    solver only clears those; a relative one is on the page's own host.
    """
    url = _url(value)
    if _PUNISH_TAIL not in url or _URL_BAD_RE.search(url):
        return None
    if base is not None and not _is_absolute(url):
        try:
            url = urljoin(base, url)
        except ValueError:
            return None
    scheme = _URL_SCHEME_RE.match(url)
    head = _URL_HEAD_RE.match(url).group()
    if scheme is not None:
        if scheme.group().lower() not in ("http:", "https:") or not is_tmd_host(head):
            return None
    elif url.startswith("//") and not is_tmd_host("https:" + head):
        return None
    try:
        path = urlsplit(url).path
    except ValueError:
        return None
    if not ("/" + path.lstrip("/")).rstrip("/").endswith(PUNISH_PATH):
        return None
    return url


def _base_url(href: str) -> str | None:
    """A ``<base href>`` as a base for relative targets, or None when a
    browser would not use it (a scheme other than http or https)."""
    url = _url(href)
    scheme = _URL_SCHEME_RE.match(url)
    if scheme is not None and scheme.group().lower() not in ("http:", "https:"):
        return None
    return url


# A refresh's content, as the HTML standard reads it: a delay (``0``, ``5``,
# ``.5``), then ``;``, ``,`` or whitespace, then the URL, optionally after
# ``url=`` and optionally quoted.
_REFRESH_RE = re.compile(
    r"[ \t\n\f\r]*+(?:\d++|(?=\.))[\d.]*+"
    r"(?:(?:[ \t\n\f\r]++[;,]?|[;,])[ \t\n\f\r]*+(?P<url>.+))?",
    re.DOTALL,
)
_REFRESH_KEY_RE = re.compile(r"url[ \t\n\f\r]*+=[ \t\n\f\r]*+", re.IGNORECASE)


def _refresh_url(content: str) -> str | None:
    match = _REFRESH_RE.fullmatch(content)
    if match is None or match.group("url") is None:
        return None
    url = match.group("url")
    key = _REFRESH_KEY_RE.match(url)
    if key is not None:
        url = url[key.end() :]
    if url[:1] in ("'", '"'):
        url = url[1:].split(url[0], 1)[0]
    return url


# --- inline scripts ---

# Script types the browser runs: the HTML standard's JavaScript MIME types,
# an empty type and module. Any other (application/json, ld+json,
# text/template) is a data block, never executed.
_JS_TYPES = frozenset({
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

# One token a script is masked by: a string or template literal (its closing
# quote group is None when unterminated), a block comment (likewise), a line
# comment (``<!--`` is one in classic scripts) or a slash. Possessive
# throughout, so every match is linear and none is retried.
_JS_TOKEN_RE = re.compile(
    r"""
      "(?:[^"\\\n\r]++|\\(?:\r\n|[\s\S]))*+(?P<dq>")?
    | '(?:[^'\\\n\r]++|\\(?:\r\n|[\s\S]))*+(?P<sq>')?
    | `(?:[^`\\]++|\\[\s\S])*+(?P<bt>`)?
    | /\*(?:[^*]++|\*(?!/))*+(?P<bc>\*/)?
    | (?://|<!--)[^\n\r]*+
    | /
    """,
    re.VERBOSE,
)
_JS_CLOSERS = {'"': "dq", "'": "sq", "`": "bt"}
_JS_REGEX_RE = re.compile(
    r"/(?:[^/\\\[\n\r]++|\\[^\n\r]|\[(?:[^\]\\\n\r]++|\\[^\n\r])*+\])++/"
)
# After these a slash opens a regex literal, not a division.
_JS_REGEX_AFTER = frozenset("(,=:[!&|?{};+-*%<>~^")
_JS_REGEX_KEYWORDS = frozenset({
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
    "throw", "case", "do", "else", "yield", "await",
})
_JS_WORD_TAIL_RE = re.compile(r"[A-Za-z_$][\w$]*\Z")
_JS_EOL_RE = re.compile(r"[\n\r]")
_JS_ESCAPE_RE = re.compile(
    r"\\(?:u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2})|(\r\n|[\s\S]))"
)
_JS_SINGLE_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0",
    "\n": "", "\r": "", "\r\n": "", "\u2028": "", "\u2029": "",
}
# A template literal built on the page's origin: `${location.origin}/...`.
_JS_TEMPLATE_HEAD_RE = re.compile(r"\$\{[^{}`]*\}")

# Placeholders a literal is masked to. The punish one's target is kept aside.
_P_PUNISH = "\x01"
_P_STRING = "\x02"
_P_SELF = "\x03"
_P_FRAME = "\x04"
_P_REGEX = "\x05"
_PLACEHOLDERS_RE = re.compile(r"[\x01-\x05]")
_PLACEHOLDER_FREE = str.maketrans({chr(c): " " for c in range(1, 6)})
_VALUE = "\x00"  # what preceded is a literal value (a slash after it divides)


def _js_unescape(raw: str) -> str:
    def decode(match: re.Match) -> str:
        code = match.group(1) or match.group(2) or match.group(3)
        if code is not None:
            point = int(code, 16)
            return chr(point) if point <= 0x10FFFF else ""
        char = match.group(4)
        return _JS_SINGLE_ESCAPES.get(char, char)

    return _JS_ESCAPE_RE.sub(decode, raw)


def _regex_can_start(prev: str) -> bool:
    if not prev:
        return True
    if prev == _VALUE:
        return False
    if prev[-1] in _JS_REGEX_AFTER:
        return True
    word = _JS_WORD_TAIL_RE.search(prev)
    return word is not None and word.group() in _JS_REGEX_KEYWORDS


def _mask_script(
    source: str, base: str | None = None, cut: bool = False
) -> tuple[str, dict[int, str]] | None:
    """The script's code with comments dropped and each literal replaced by
    one placeholder character, and the punish target each ``_P_PUNISH``
    stands for, by index. None if a literal or comment never closes: that is
    a SyntaxError, and the script never runs. When the body cap *cut* the
    script, a last token running into the cut is dropped instead.

    Masking lets navigation syntax be matched without reading into or across
    a literal (an ``https://`` in a string is no comment). Regex literals are
    told from division by the token before the slash, the usual heuristic.
    """
    if _PLACEHOLDERS_RE.search(source):
        source = source.translate(_PLACEHOLDER_FREE)
    out: list[str] = []
    literals: dict[int, str] = {}
    size = pos = 0
    prev = ""
    regex_from = 0
    search = _JS_TOKEN_RE.search
    while (match := search(source, pos)) is not None:
        start = match.start()
        if start > pos:
            code = source[pos:start]
            out.append(code)
            size += len(code)
            tail = code.rstrip()
            if tail:
                prev = tail[-16:]
        token = match.group()
        first = token[0]
        pos = match.end()
        closer = _JS_CLOSERS.get(first)
        unclosed = (closer is not None and match.group(closer) is None) or (
            token.startswith("/*") and match.group("bc") is None
        )
        if unclosed:
            if cut and pos == len(source):
                break
            return None
        if closer is not None:
            value = token[1:-1]
            if _MARK in value:
                if "\\" in value:
                    value = _js_unescape(value)
                if first == "`":
                    head = _JS_TEMPLATE_HEAD_RE.match(value)
                    if head is not None:
                        value = value[head.end() :]
                target = _punish_target(value, base)
                if target is not None:
                    literals[size] = target
                    out.append(_P_PUNISH)
                else:
                    out.append(_P_STRING)
            elif len(value) <= 6 and value.lower() == "_self":
                out.append(_P_SELF)
            elif len(value) <= 6 and value.lower() in ("iframe", "frame"):
                out.append(_P_FRAME)
            else:
                out.append(_P_STRING)
            size += 1
            prev = _VALUE
        elif len(token) > 1:
            out.append(" ")
            size += 1
        else:
            if start >= regex_from and _regex_can_start(prev):
                regex = _JS_REGEX_RE.match(source, start)
                if regex is not None:
                    out.append(_P_REGEX)
                    size += 1
                    prev = _VALUE
                    pos = regex.end()
                    continue
                # A failed attempt reached the line's end; another one on
                # the same line would rescan it, so divide until then.
                eol = _JS_EOL_RE.search(source, start)
                regex_from = len(source) if eol is None else eol.start()
            out.append("/")
            size += 1
            prev = "/"
    out.append(source[pos:])
    return "".join(out), literals


_JS_ID = r"[A-Za-z_$][\w$]*+"
_JS_LOCATION = r"(?:(?:window|top|self|document|parent)\s*+\.\s*+){0,2}location"
_JS_OPERAND = (
    r"(?:[\x02-\x05]|" + _JS_ID + r"(?:\s*+\??\.\s*+" + _JS_ID + r")*+)"
)
# Operands concatenated before the punish literal: ``a + "//" + b + <url>``.
_JS_CHAIN = r"(?:" + _JS_OPERAND + r"\s*+\+\s*+)*+"
_JS_ASSIGN = r"\s*+=(?![=>])\s*+"
_JS_OPEN = r"(?:(?:window|self|top|parent)\s*+\.\s*+)?open\s*+\(\s*+"
_JS_SELF_ARG = r"(?:\s*+\+\s*+" + _JS_OPERAND + r")*+\s*+,\s*+\x03"
# A punish literal (masked) as what the script navigates to, or as the value
# of a variable or of a ``.src``. Each alternative ends on the literal.
_JS_NAV_RE = re.compile(
    r"(?<![\w$.])(?:"
    + _JS_LOCATION + r"(?:\s*+\.\s*+href)?" + _JS_ASSIGN + _JS_CHAIN + r"(?P<nav>\x01)"
    + r"|" + _JS_LOCATION + r"\s*+\.\s*+(?:replace|assign)\s*+\(\s*+" + _JS_CHAIN
    + r"(?P<call>\x01)"
    + r"|" + _JS_OPEN + _JS_CHAIN + r"(?P<open>\x01)" + _JS_SELF_ARG
    + r"|(?:(?:var|let|const)\s++)?(?:(?:window|self|globalThis)\s*+\.\s*+)?"
    + r"(?P<name>" + _JS_ID + r")" + _JS_ASSIGN + _JS_CHAIN + r"(?P<value>\x01)"
    + r")|\.\s*+src" + _JS_ASSIGN + _JS_CHAIN + r"(?P<src>\x01)"
)
# A variable as what the script navigates to.
_JS_NAV_VAR_RE = re.compile(
    r"(?<![\w$.])(?:"
    + _JS_LOCATION + r"(?:\s*+\.\s*+href)?" + _JS_ASSIGN
    + r"|" + _JS_LOCATION + r"\s*+\.\s*+(?:replace|assign)\s*+\(\s*+"
    + r"|(?P<open>" + _JS_OPEN + r")"
    + r")(?:(?:window|self|globalThis)\s*+\.\s*+)?(?P<name>" + _JS_ID + r")"
    + r"(?!\s*+[.(\[])(?(open)" + _JS_SELF_ARG + r")"
)
_JS_CREATE_FRAME_RE = re.compile(r"createElement\s*+\(\s*+\x04")


# --- the document ---

# Elements whose content a browser never reads as markup (raw text and
# RCDATA). html.parser's own handling of these differs across Python patch
# releases (3.12 still parses tags inside <xmp> or <iframe>), so they are
# tracked here, inside <template> too.
_RAW_TAGS = frozenset({
    "textarea", "xmp", "style", "noembed", "noframes", "plaintext", "title",
    "iframe",
})
# Start tags that end SVG or MathML content and are read as HTML (the HTML
# standard's foreign-content breakout list): <svg><meta> is a document meta.
_BREAKOUT_TAGS = frozenset({
    "b", "big", "blockquote", "body", "br", "center", "code", "dd", "div", "dl",
    "dt", "em", "embed", "h1", "h2", "h3", "h4", "h5", "h6", "head", "hr", "i",
    "img", "li", "listing", "menu", "meta", "nobr", "ol", "p", "pre", "ruby",
    "s", "small", "span", "strong", "strike", "sub", "sup", "table", "tt", "u",
    "ul", "var",
})
_FOREIGN_TAGS = frozenset({"svg", "math"})
# The attribute each element loads as a document.
_LOAD_ATTRS = {"iframe": "src", "frame": "src", "embed": "src", "object": "data"}
_TAGS = _RAW_TAGS | _FOREIGN_TAGS | _LOAD_ATTRS.keys() | {
    "template", "body", "frameset", "base", "meta", "script",
}
_METADATA_ATTRS = ("name", "property", "itemprop")

# A numeric character reference of more than 4300 decimal digits makes
# html.unescape raise (Python's int-string limit), which would end the parse.
# One past U+10FFFF is U+FFFD to a browser, so long ones become that first;
# leading zeros alone are dropped, keeping the character.
_LONG_CHARREF_RE = re.compile(r"&#(?:[xX]([0-9A-Fa-f]{7,})|([0-9]{8,}));?")


def _short_charref(match: re.Match) -> str:
    hexa, decimal = match.groups()
    digits = (hexa if hexa is not None else decimal).lstrip("0") or "0"
    if len(digits) > (6 if hexa is not None else 7):
        return "&#65533;"
    return ("&#x" if hexa is not None else "&#") + digits + ";"


class _Found(Exception):
    """Stops the parse: the target is known."""


def _attrs(attrs: list[tuple[str, str | None]]) -> dict[str, str]:
    # The first of a repeated attribute wins, as in a browser.
    found: dict[str, str] = {}
    for key, value in attrs:
        found.setdefault(key, value or "")
    return found


class _PunishDocument(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title_match = False
        self.first_url: str | None = None
        self._title_seen = False
        self._title: list[str] | None = None
        self._raw: str | None = None
        self._template = 0
        self._foreign = 0
        self._body = False
        self._frameset = False
        self._base: str | None = None
        self._base_seen = False
        self._in_script = False
        self._script: list[str] | None = None
        self._vars: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        self._start(tag, attrs, False)

    def handle_startendtag(self, tag, attrs):
        self._start(tag, attrs, True)
        # Outside SVG and MathML a browser ignores "/>" on a non-void
        # element: an <iframe/> or <script/> stays open until its end tag.
        if tag in _FOREIGN_TAGS or self._foreign:
            self.handle_endtag(tag)

    def _start(self, tag, attrs, self_closing):
        if self._raw is not None or self._in_script:
            return
        if self._foreign and tag in _BREAKOUT_TAGS and not self._template:
            self._foreign = 0
        if tag not in _TAGS:
            return
        # Template content is parsed like any other, but nothing in it loads.
        inert = self._template > 0
        if tag == "template":
            self._template += 1
            return
        if tag == "script":
            self._script_start(_attrs(attrs), inert, self_closing)
            return
        if tag in _RAW_TAGS:
            self._raw = tag
            if tag == "title" and not (
                inert or self._title_seen or self._foreign or self._body
            ):
                self._title_seen = True
                self._title = []
            if tag != "iframe":
                return
        if inert:
            return
        if tag in _FOREIGN_TAGS:
            self._foreign += 1
        elif self._foreign:
            return  # the SVG or MathML element of that name, not HTML's
        elif tag == "body":
            self._body = True
        elif tag == "frameset":
            self._frameset = True
        elif tag == "base":
            found = _attrs(attrs)
            if not self._base_seen and "href" in found:
                self._base_seen = True
                self._base = _base_url(found["href"])
        elif tag == "meta":
            self._meta(_attrs(attrs))
        else:
            found = _attrs(attrs)
            name = _LOAD_ATTRS[tag]
            # srcdoc wins over src, and a <frame> outside <frameset> is dropped.
            if name not in found or (tag == "iframe" and "srcdoc" in found):
                return
            if tag == "frame" and not self._frameset:
                return
            self._load(found[name])

    def _script_start(self, found: dict[str, str], inert: bool, self_closing):
        self._in_script = True
        self._script = None
        runs = found.get("type", "").strip(_WS).lower() in _JS_TYPES
        if inert or not runs:
            return
        if self._foreign:
            # An SVG script loads href, not src, and runs its content.
            self._script = []
        elif "src" in found:
            self._load(found["src"])
        elif not self_closing:
            # A <script/> stays open in a browser too, but html.parser reads
            # what follows as markup with entities decoded, so it is skipped.
            self._script = []

    def handle_endtag(self, tag):
        if self._in_script:
            if tag == "script":
                self._end_script()
            return
        if self._raw is not None:
            if tag == self._raw:
                self._raw = None
                if self._title is not None:
                    self._end_title()
            return
        if tag == "template":
            self._template = max(0, self._template - 1)
        elif tag in _FOREIGN_TAGS and self._foreign and not self._template:
            self._foreign -= 1

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)
        elif self._title is not None:
            self._title.append(data)

    def finish(self, cut: bool):
        """Flush the parser. A script left open where the body cap *cut* it
        is read up to the cut: its end tag lies beyond, and the browser runs
        it. One left open at the document's real end is not: the HTML
        standard marks it already started, so it never runs."""
        self.close()
        if cut and self._in_script:
            self._end_script(cut=True)

    def _load(self, value: str):
        if _MARK in value:
            target = _punish_target(value, self._base)
            if target is not None:
                raise _Found(target)

    def _meta(self, found: dict[str, str]):
        if any(name in found for name in _METADATA_ATTRS):
            return
        # A missing http-equiv is accepted, though a browser would not
        # refresh: wafer's own punishment fixtures omit it
        # (tests/test_browser.py), and no capture of the real redirect exists
        # to say they are wrong. Any other value (a CSP) is no refresh.
        equiv = found.get("http-equiv")
        if equiv is not None and equiv.strip(_WS).lower() != "refresh":
            return
        content = found.get("content", "")
        if _MARK in content:
            url = _refresh_url(content)
            if url is not None:
                self._load(url)

    def _end_title(self):
        text = " ".join("".join(self._title).split()).lower()
        self._title = None
        self.title_match = text == "captcha interception"
        self._check_title()

    def _check_title(self):
        if self.title_match and self.first_url is not None:
            raise _Found(self.first_url)

    def _end_script(self, cut: bool = False):
        parts = self._script
        self._in_script = False
        self._script = None
        if parts is None:
            return
        source = "".join(parts)
        if _MARK in source or any(name in source for name in self._vars):
            self._scan_script(source, cut)

    def _scan_script(self, source: str, cut: bool):
        masked = _mask_script(source, self._base, cut)
        if masked is None:
            return
        text, literals = masked
        script_vars: dict[str, str] = {}
        if literals:
            if self.first_url is None:
                self.first_url = literals[min(literals)]
            frame_src = None
            for match in _JS_NAV_RE.finditer(text):
                kind = match.lastgroup
                target = literals[match.start(kind)]
                if kind == "value":
                    script_vars.setdefault(match.group("name"), target)
                elif kind == "src":
                    frame_src = frame_src or target
                else:
                    raise _Found(target)
            # A .src set counts only on a frame the script creates; image
            # and analytics loaders set one too.
            if frame_src is not None and _JS_CREATE_FRAME_RE.search(text):
                raise _Found(frame_src)
        known = {**self._vars, **script_vars}
        if known:
            for match in _JS_NAV_VAR_RE.finditer(text):
                target = known.get(match.group("name"))
                if target is not None:
                    raise _Found(target)
        for name, target in script_vars.items():
            if len(self._vars) < _MAX_VARS:
                self._vars.setdefault(name, target)
        self._check_title()


def find_tmd_punish_target(body: str) -> str | None:
    """The punish URL *body* loads as its own document or frame, else None.

    A URL "matches" when its path ends with PUNISH_PATH. A relative one is
    resolved against the document's first ``<base href>``; an absolute or
    protocol-relative result must be on a TMD host. The document is a
    punishment when one of these holds:

    1. ``<meta content="<delay>;url=URL">`` with no name/property/itemprop
       and http-equiv absent or ``refresh``.
    2. URL is what an element loads: ``<iframe src>`` (unless it has
       ``srcdoc``), ``<frame src>`` in a frameset, ``<embed src>``,
       ``<object data>``, or ``<script src>`` of a type the browser runs.
    3. An executable inline script where URL is a whole string literal
       (a template may start with ``${...}``) that the script navigates to:
       assigned to ``location``/``location.href`` (also on window, top,
       self, document, parent), passed to ``location.replace``/``assign`` or
       ``window.open(URL, "_self")``, alone or as an operand of a ``+``
       chain of names and literals; or held in a variable this script or a
       later one navigates to; or set as ``.src`` in a script that creates
       an iframe or frame.
    4. The document's own title (the first one before ``<body>``, outside
       SVG and MathML) is ``Captcha Interception``. The return is then the
       first punish URL found in a script, else PUNISH_PATH.

    Comments, ``<template>`` content, ``<textarea>``, ``<xmp>``, ``<style>``
    and the like are never read as markup. Linear in the body; only the first
    MAX_PARSE_CHARS are read, and parsing stops at the first target.
    """
    if not isinstance(body, str):
        return None
    head = body[:MAX_PARSE_CHARS]
    if _PUNISH_TAIL not in head:
        return None
    if "&#" in head:
        head = _LONG_CHARREF_RE.sub(_short_charref, head)
    parser = _PunishDocument()
    try:
        parser.feed(head)
        parser.finish(cut=len(body) > MAX_PARSE_CHARS)
    except _Found as found:
        return found.args[0]
    except (AssertionError, ValueError, RecursionError):
        pass
    if parser.title_match:
        return parser.first_url or PUNISH_PATH
    return None


def is_tmd_punish_page(body: str) -> bool:
    """Whether *body* is a TMD punishment document (find_tmd_punish_target)."""
    return find_tmd_punish_target(body) is not None


def is_tmd_challenge(body: str, url: str | None, headers=None) -> bool:
    """Whether a status-200 *body* fetched from *url* is a TMD punishment.

    On a TMD host the marker alone decides: the real alibaba.com search
    punishment (tests/fixtures, served at 89,630 characters, no title) names
    the path only in a config literal, which the structural rule does not
    recognize. Alibaba's edge also marks a punishment with a ``bxpunish: 1``
    response header (every capture so far), which says the same on a host not in
    the list (Lazada, Daraz, ...): with the marker it decides there too.
    Anywhere else, including ``url=None``, the document must load the punish URL
    itself.
    """
    if _PUNISH_TAIL not in body:
        return False
    marked = str((headers or {}).get("bxpunish", "")).strip() == "1"
    if PUNISH_PATH in body and (marked or is_tmd_host(url)):
        return True
    return is_tmd_punish_page(body)
