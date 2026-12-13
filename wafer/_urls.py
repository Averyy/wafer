"""URL checks shared by the session and the browser solver.

Core (no browser dependency): the session checks a caller's page URLs with the
same rule the solver applies before it navigates, so a page the browser would
refuse is refused, or passed over, where the session chooses it.
"""

import base64
import encodings.idna as _idna
import re
import unicodedata
from ipaddress import ip_address
from urllib.parse import (
    unquote_plus,
    unquote_to_bytes,
    urlparse,
    urlsplit,
    urlunsplit,
)

# UTS 46 deviation characters. Python's "idna" codec (IDNA 2003) maps ß to
# "ss" and ς to σ and drops the joiners; UTS 46 nontransitional processing,
# which wreq's URL parser and Chrome both use, keeps ß and ς and refuses a
# joiner out of context (wreq raised IdnaError on "a‍b.test", loopback,
# 2026-12-10).
_KEPT_DEVIATIONS = re.compile("([ßς])")
_JOINERS = frozenset("‌‍")


def ascii_host(host: str) -> str:
    """*host* in the ASCII form wreq and Chrome connect to: lowercase, an
    IDN label in punycode (``Bücher.test`` is ``xn--bcher-kva.test``,
    ``straße.test`` is ``xn--strae-oqa.test``, never ``strasse.test``). A
    trailing dot is kept. Raises UnicodeError for a host that has no such
    form (a joiner, a prohibited character, an over-long label)."""
    if host.isascii():
        return host.lower()
    # The capital sharp s is a deviation character too, once lowercase.
    labels = _idna.dots.split(host.replace("\u1e9e", "\xdf"))
    trailing = labels and labels[-1] == ""
    if trailing:
        labels.pop()
    out = []
    for label in labels:
        if _JOINERS.intersection(label):
            raise UnicodeError("a joiner in a host label")
        if not _KEPT_DEVIATIONS.search(label):
            out.append(_idna.ToASCII(label).decode("ascii").lower())
            continue
        # Map everything but the deviation characters as IDNA 2003 does
        # (case, compatibility forms), keep those, and encode the label.
        mapped = unicodedata.normalize(
            "NFC",
            "".join(
                piece if _KEPT_DEVIATIONS.fullmatch(piece) else _idna.nameprep(piece)
                for piece in _KEPT_DEVIATIONS.split(label)
            ),
        )
        encoded = "xn--" + mapped.encode("punycode").decode("ascii")
        if len(encoded) > 63:
            raise UnicodeError("label too long")
        out.append(encoded)
    return ".".join(out) + ("." if trailing else "")


def _query_keys(query: str) -> str:
    """A query's parameter names, never their values (those can be tokens).
    A part with no ``=`` (``?<token>``) is all value, so it is only counted."""
    names = []
    unnamed = 0
    for part in query.split("&"):
        if not part:
            continue
        name = unquote_plus(part.split("=", 1)[0])[:40] if "=" in part else ""
        if name:
            names.append(name)
        else:
            unnamed += 1
    shown = ",".join(dict.fromkeys(names))
    if unnamed:
        shown = f"{shown}, {unnamed} unnamed" if shown else f"{unnamed} unnamed"
    return shown or "-"


def url_for_log(url: str) -> str:
    """*url* as wafer logs a page a site chose: host, port and path, and only
    the names of the query's parameters. Userinfo and fragment are left out."""
    try:
        parts = urlsplit(str(url))
    except ValueError:
        return "?"
    shown = parts.netloc.rsplit("@", 1)[-1] + (parts.path or "/")[:120]
    if parts.query:
        shown += f" (query keys {_query_keys(parts.query)})"
    return shown


def split_userinfo(url: str) -> tuple[str, str | None]:
    """*url* without its userinfo, and the ``Authorization`` value wreq sends
    for it: ``Basic`` with the user name and password percent-decoded to
    their bytes, none when the user name is empty (wreq 0.13.0 and 0.13.1,
    loopback, 2026-12-11). The transports that are not wreq (Opera Mini,
    native TLS) send it so, unless the request has an Authorization of its
    own, and connect to the URL without it: urllib looked
    ``user:password@host`` up in DNS and wrote it into the request line it
    sent a proxy."""
    parts = urlsplit(url)
    if "@" not in parts.netloc:
        return url, None
    userinfo, _, hostport = parts.netloc.rpartition("@")
    # Cut out, not rebuilt: urlunsplit drops the "?" of an empty query.
    bare = url.replace(f"//{parts.netloc}", f"//{hostport}", 1)
    if bare == url:
        bare = urlunsplit(parts._replace(netloc=hostport))
    user, _, password = userinfo.partition(":")
    if not user:
        return bare, None
    pair = unquote_to_bytes(user) + b":" + unquote_to_bytes(password)
    return bare, "Basic " + base64.b64encode(pair).decode("ascii")


def is_potentially_trustworthy(url: str) -> bool:
    """Whether a browser counts *url* as a secure context.

    https and wss always; http and ws only to a loopback host: ``localhost``,
    a name under ``.localhost``, 127.0.0.0/8 or ``[::1]``. Chrome and Firefox
    send Fetch Metadata and UA Client Hints, and offer br and zstd, only to
    such a URL (measured 2026-12-10, docs/ref-sec-fetch.md). An IPv4-mapped
    IPv6 address is not loopback to Chromium, so it is not here either.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False
    scheme = parts.scheme.lower()
    if scheme in ("https", "wss"):
        return True
    if scheme not in ("http", "ws") or not host:
        return False
    host = host.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    return address.is_loopback if address.version == 4 else int(address) == 1


def valid_browser_url(value) -> bool:
    """Whether a value is structurally safe for a browser navigation."""

    if (
        not isinstance(value, str)
        or not value
        or len(value) > 8192
        or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in value)
    ):
        return False
    try:
        parsed = urlparse(value)
        port = parsed.port
    except (TypeError, ValueError):
        return False
    return (
        parsed.scheme in {"http", "https"}
        and bool(parsed.hostname)
        # A browser ends the host at a backslash and urllib does not:
        # http://127.0.0.1\.example.com/ is two different hosts.
        and "\\" not in parsed.netloc
        and parsed.username is None
        and parsed.password is None
        and port != 0
    )
