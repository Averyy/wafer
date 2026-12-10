"""What a browser does with a document's markup: which scripts run, what text shows.

Challenge detectors key on vendor markers, and a page that writes about a
vendor carries the same words. The difference is where they sit: a challenge
runs the vendor's code and shows next to nothing, while a document shows its
text and keeps quoted code in text, links or data blocks that never run.
Regex-based and linear on hostile input; these run on every response that
carries a marker.
"""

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

# A <script> element: its opening tag's attributes, then its code up to the
# closing tag (or the end of the body if it never closes). The attributes stop
# at the next "<" as well as ">", so a run of unclosed "<script" stays linear.
_SCRIPT_ELEMENT_RE = re.compile(
    r"<script\b([^<>]*)>(.*?)(?:</script\s*>|\Z)", re.IGNORECASE | re.DOTALL
)
_TYPE_ATTR_RE = re.compile(
    r"""(?:^|[\s/])type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]*))""", re.IGNORECASE
)

# What a reader sees: the text left once comments, scripts, styles, noscript
# blocks and tags are removed. An unclosed block runs to the end of the body,
# and a tag stops at the next "<" as well as ">", so neither pattern rescans.
_INVISIBLE_BLOCK_RE = re.compile(
    r"<!--.*?(?:-->|\Z)|<(script|style|noscript)\b.*?(?:</\1\s*>|\Z)",
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<[^<>]*>")


def script_runs(attributes: str) -> bool:
    """Whether a <script> with these opening-tag attributes is run by a browser."""
    found = _TYPE_ATTR_RE.search(attributes)
    if found is None:
        return True
    value = next(g for g in found.groups() if g is not None)
    return value.strip(_HTML_WS).lower() in JS_SCRIPT_TYPES


def executable_scripts(body: str) -> str:
    """The attributes and code of the <script> elements a browser runs, lowercased.

    A vendor's challenge loads its code here: a ``src`` on the vendor's host
    or path, or inline code naming its globals. A page that only writes about
    the vendor has the same words in its text, in links, or in a data block
    such as ``<script type="application/json">``, which is never run (GitHub
    embeds each rendered document's raw text in one, 2026-12-09). Markers
    found only there are quotes.
    """
    parts = []
    for match in _SCRIPT_ELEMENT_RE.finditer(body):
        if script_runs(match.group(1)):
            parts.append(match.group(1))
            parts.append(match.group(2))
    return "\n".join(parts).lower()


def visible_text_length(body: str) -> int:
    """How many characters of text a reader sees, whitespace runs counted once."""
    text = _TAG_RE.sub(" ", _INVISIBLE_BLOCK_RE.sub(" ", body))
    return len(" ".join(text.split()))
