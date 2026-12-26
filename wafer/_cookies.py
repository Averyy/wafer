"""Cookie cache: JSON disk persistence with TTL and LRU eviction."""

import email.utils
import json
import logging
import os
import re
import tempfile
import threading
import time
import weakref
from pathlib import Path
from urllib.parse import urlparse, urlsplit, urlunsplit

from wafer import _psl
from wafer._bytes import as_text
from wafer._urls import split_userinfo

logger = logging.getLogger("wafer")


def extract_domain(url: str) -> str | None:
    """Extract hostname from a URL, or None for one that does not parse (an
    unclosed ``[`` host): the transport then refuses the request itself."""
    try:
        return urlparse(url).hostname
    except ValueError:
        return None


def registrable_domain(host: str) -> str:
    """Registrable domain of ``host``, PSL-lite-aware.

    ``api2.realtor.ca`` -> ``realtor.ca``; ``www.example.co.uk`` ->
    ``example.co.uk``; ``alice.github.io`` -> ``alice.github.io``. Used to
    group a site's API host with its www host and to scope WAF cookies.
    Backed by ``_psl`` (a curated subset of multi-label public suffixes,
    NOT the full Mozilla PSL); an unlisted multi-label TLD degrades to the
    TLD+1 heuristic. Empty host returns unchanged.
    """
    if not host:
        return host
    return _psl.registrable_domain(host)


def cookie_domain_matches(cookie_domain: str, registrable: str) -> bool:
    """True if a cookie's Domain belongs to ``registrable`` (or a subdomain).

    Boundary-aware: ``realtor.ca`` and ``api2.realtor.ca`` match
    ``realtor.ca``; ``evil-realtor.ca`` does not.
    """
    d = (cookie_domain or "").lstrip(".").rstrip(".").lower()
    registrable = (registrable or "").rstrip(".").lower()
    return bool(registrable) and (
        d == registrable or d.endswith("." + registrable)
    )


# Cookies a WAF issues as clearance or sensor state. They are never seeded into
# a browser context (see BaseSession._browser_seed_cookies), even when the
# caller set them: a solve exists to replace them, and several handlers take a
# cookie's mere presence as a finished solve (cf_clearance, aws-waf-token,
# _px3/_pxhd, reese84, the Brave tokens, Fastly's _fs_ch_cp_, Discourse's
# __Host-cdck-clearance), so a seeded copy would fake one, or hand the browser
# the very token the WAF just rejected. The exception is a visitor a browser was
# let through as before (browser_visitors): its Akamai cookies, and DataDome's
# with them for a render.
WAF_COOKIE_NAMES = frozenset(
    {
        # Discourse's hosting: the client challenge's clearance
        "__Host-cdck-clearance",
        # Cloudflare
        "cf_clearance",
        "__cf_bm",
        "_cfuvid",
        # DataDome
        "datadome",
        # Akamai Bot Manager
        "_abck",
        "ak_bmsc",
        "sec_cpt",
        # AWS WAF
        "aws-waf-token",
        # PerimeterX / HUMAN
        "pxcts",
        # Imperva
        "reese84",
        "___utmvc",
        # Alibaba Cloud WAF and TMD
        "acw_sc__v2",
        "acw_tc",
        # Brave Search's proof-of-work tokens (wafer._brave.BRAVE_COOKIES)
        "__Secure-token#brave-search-captcha-v2",
        "__Secure-token#brave-search-captcha",
        # wafer's PoW gate (wafer._solvers.POW_COOKIE_NAME)
        "pow_bypass",
    }
)
WAF_COOKIE_PREFIXES = (
    "cf_chl",  # Cloudflare challenge state
    "bm_",  # Akamai bm_sz, bm_sv, bm_mi, ...
    "sbsd",  # Akamai sbsd, sbsd_o
    "_px",  # PerimeterX _px2, _px3, _pxhd, _pxvid, ...
    "incap_ses_",  # Imperva classic
    "visid_incap_",
    "nlbi_",
    "__uzm",  # Radware __uzma ... __uzmf
    "KP_UID",  # Kasada
    "x5sec",  # Alibaba TMD clearance
    "_fs_ch_",  # Fastly client challenge: _fs_ch_st_<id> start, _fs_ch_cp_<id> token
)
# Reddit's anonymous session is what its browser bootstrap establishes, and the
# bootstrap takes these names as proof it did (wafer._solvers
# .reddit_has_cookie_evidence). Scoped to Reddit: ``csv`` is a common name.
_REDDIT_STATE_COOKIES = frozenset({"loid", "token_v2", "csv"})


# What Akamai, and Radware beside it on eBay, set on a site's pages, and what
# eBay sets for a right answer to its splash. By exact name: a cookie of the
# site's own may begin like theirs ("bm_login").
_AKAMAI_COOKIES = re.compile(
    r"_abck|ak_bmsc|bm_(?:lso|mi|s|sc|so|ss|sv|sz)|sbsd(?:_o)?|sec_cpt"
)
_EDGE_COOKIES = re.compile(_AKAMAI_COOKIES.pattern + r"|__uzm[a-f]|chlgref")


def is_akamai_cookie(name: str) -> bool:
    """Whether *name* is a cookie Akamai knows a site's visitor by."""
    return _AKAMAI_COOKIES.fullmatch(name) is not None


def akamai_visitor(abck: str) -> str:
    """The visitor an ``_abck`` value names: its start, the same through every
    reissue and another for each cookie-less browser."""
    return abck.split("~", 1)[0]


def is_edge_cookie(name: str) -> bool:
    """Whether a page's cookie *name* is the gate's in front of the site, not
    the site's own: one the sessions that share ``cache_dir`` can share."""
    return _EDGE_COOKIES.fullmatch(name) is not None


def is_waf_cookie(name: str, domain: str = "") -> bool:
    """Whether ``name`` (on ``domain``) is WAF or challenge state, not app state."""
    if name in WAF_COOKIE_NAMES or name.startswith(WAF_COOKIE_PREFIXES):
        return True
    host = (domain or "").lstrip(".").rstrip(".").lower()
    return name in _REDDIT_STATE_COOKIES and (
        host == "reddit.com" or host.endswith(".reddit.com")
    )


def browser_cookie_matches_host(cookie_domain: str, host: str) -> bool:
    """Whether a Playwright cookie is allowed on ``host``.

    Chromium represents Domain cookies with a leading dot and host-only cookies
    without one. Preserve that distinction: a host-only cookie from
    ``www.example.com`` must not be promoted to ``api.example.com``, and a
    Domain cookie for ``.www.example.com`` does not cover that API sibling.

    A cookie with no domain fails closed. ``BrowserContext.cookies()`` always
    populates it, but ``browser_solver`` is a duck-typed extension point, and
    a custom solver's domain-less cookie must not be silently rebound to the
    target host and persisted under it.
    """

    if not cookie_domain:
        return False
    domain_cookie = cookie_domain.startswith(".")
    domain = cookie_domain.lstrip(".").rstrip(".").lower()
    host = (host or "").rstrip(".").lower()
    if not domain or not host:
        return False
    if not domain_cookie:
        return host == domain
    return host == domain or host.endswith("." + domain)


def _parse_cookie_name(raw: str) -> str | None:
    """Extract cookie name from a Set-Cookie header value."""
    eq = raw.find("=")
    if eq <= 0:
        return None
    return raw[:eq].strip()


def _parse_cookie_expires(raw: str) -> float:
    """Extract expiry timestamp from Set-Cookie, or 0 for session cookies."""
    lower = raw.lower()

    # max-age takes precedence over expires
    idx = lower.find("max-age=")
    if idx != -1:
        rest = raw[idx + 8 :]
        semi = rest.find(";")
        val = rest[:semi] if semi != -1 else rest
        try:
            return time.time() + max(0, int(val.strip()))
        except ValueError:
            pass

    # expires attribute
    idx = lower.find("expires=")
    if idx != -1:
        rest = raw[idx + 8 :]
        semi = rest.find(";")
        val = rest[:semi] if semi != -1 else rest
        try:
            dt = email.utils.parsedate_to_datetime(val.strip())
            return dt.timestamp()
        except (ValueError, TypeError):
            pass

    return 0.0


def cookie_entry(raw: str, url: str, identity: str | None = None) -> dict | None:
    """The cache entry for a ``Set-Cookie`` value *url* has just answered with,
    its lifetime counted from now. *identity* names the browser that earned it
    when it is not the session's own. None for one with no name."""
    name = _parse_cookie_name(raw)
    if not name:
        return None
    entry = {
        "name": name,
        "raw": raw,
        "url": url,
        "expires": _parse_cookie_expires(raw),
        "last_used": time.time(),
    }
    if identity:
        entry["identity"] = identity
    return entry


def _entry_url(url: str) -> str:
    """As much of *url* as a cookie's scope is read from: origin and path. The
    rest (a password, a token in the query) is the caller's."""
    try:
        parts = urlsplit(split_userinfo(url)[0])
    except ValueError:
        return ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _default_cookie_path(url: str) -> str:
    """Return RFC 6265's default-path for a cookie-setting request URL."""

    path = urlparse(url).path
    if not path or not path.startswith("/") or path.count("/") <= 1:
        return "/"
    return path.rsplit("/", 1)[0] or "/"


def _cookie_identity(entry: dict) -> tuple[str, str, str]:
    """Return the RFC cookie identity: name, domain, and path."""

    raw = str(entry.get("raw", ""))
    attributes: dict[str, str] = {}
    for part in raw.split(";")[1:]:
        key, separator, value = part.strip().partition("=")
        if separator:
            attributes[key.lower()] = value.strip()

    parsed = urlparse(str(entry.get("url", "")))
    domain = str(
        entry.get("domain")
        or attributes.get("domain")
        or parsed.hostname
        or ""
    ).lstrip(".").lower()
    path_value = entry.get("path")
    if path_value is None:
        path_value = attributes.get("path")
    path = str(path_value or "")
    if not path.startswith("/"):
        path = _default_cookie_path(str(entry.get("url", "")))
    return str(entry.get("name", "")), domain, path


def _entry_visitor(entry: dict) -> str:
    """The Akamai visitor a saved ``_abck`` names."""
    raw = str(entry.get("raw", ""))
    return akamai_visitor(raw.split(";", 1)[0].partition("=")[2])


def browser_visitors(entries: list[dict]) -> dict[str, tuple[str, float]]:
    """The Akamai visitor a browser was let through as, and when, by
    registrable domain, from saved *entries*: the ``_abck`` with the browser's
    latest mark (see :meth:`CookieCache.save`). A damaged entry names none."""
    visitors = {}
    for entry in entries:
        let_through_at = _numeric_timestamp(entry, "browser")
        if entry.get("name") == "_abck" and let_through_at > 0:
            try:
                site = registrable_domain(_cookie_identity(entry)[1])
            except ValueError:
                continue
            if let_through_at > visitors.get(site, ("", 0.0))[1]:
                visitors[site] = (_entry_visitor(entry), let_through_at)
    return visitors


def _numeric_timestamp(entry: dict, key: str) -> float:
    """Read a persisted timestamp without trusting cache-file JSON types."""

    try:
        return float(entry.get(key, 0))
    except (TypeError, ValueError):
        return 0.0


# (cache directory, site) -> its lock, held here only as long as a CookieCache
# that has used it lives.
_SITE_LOCKS: "weakref.WeakValueDictionary" = weakref.WeakValueDictionary()
_SITE_LOCKS_LOCK = threading.Lock()

# (cache directory, site, browser) -> the sessions that want that browser to
# earn a pass there, in the order they came, each with the time it waits until
# at most. The first is the one it works for (CookieCache.claim).
_CLAIMS: dict[tuple[str, str, int], list[tuple[object, float]]] = {}
# (cache directory, site) -> a request's list of the cookies its browser earned
# and no answer has proven yet. It empties the list when it saves or drops them.
_EARNED: dict[tuple[str, str], list] = {}
_CLAIMS_LOCK = threading.Lock()


class CookieCache:
    """JSON-file-per-domain cookie cache with TTL and LRU eviction.

    Each domain gets a JSON file: {cache_dir}/{domain}.json
    Writes are atomic (temp file + rename), and every cache on a directory
    takes the same threading lock for a site, to prevent lost-update races on
    concurrent save(): one session's can clean another host's file.
    """

    def __init__(
        self,
        cache_dir: str,
        max_entries: int = 50,
    ):
        self._cache_dir = Path(cache_dir)
        self._max_entries = max_entries
        self._sweep_counter = 0
        self._sweep_lock = threading.Lock()
        self._site_locks: dict[str, threading.Lock] = {}

    def _domain_path(self, domain: str) -> Path:
        safe = (
            domain.replace("/", "_")
            .replace("\\", "_")
            .replace(":", "_")
        )
        return self._cache_dir / f"{safe}.json"

    def _load_raw(self, domain: str) -> list[dict]:
        """Load entries from disk without TTL filtering."""
        path = self._domain_path(domain)
        if not path.exists():
            return []
        try:
            with open(path) as f:
                data = json.load(f)
            if not isinstance(data, list):
                logger.warning(
                    "Corrupt cookie file for %s, ignoring", domain
                )
                return []
            valid = [entry for entry in data if isinstance(entry, dict)]
            if len(valid) != len(data):
                logger.warning(
                    "Corrupt cookie entries for %s, ignoring invalid values",
                    domain,
                )
            return valid
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(
                "Failed to load cookies for %s: %s", domain, e
            )
            return []

    def load(self, domain: str) -> list[dict]:
        """Load non-expired cookies for a domain."""
        entries = self._load_raw(domain)
        now = time.time()
        valid = []
        for e in entries:
            expires = _numeric_timestamp(e, "expires")
            if expires == 0:
                # Session cookie (no max-age/expires) - skip, these
                # should not survive across process restarts.
                continue
            if expires > now:
                e["last_used"] = now
                valid.append(e)
        # Don't rewrite here to prune expired entries - that would race
        # with save() which holds the domain lock.  Expired entries are
        # cleaned up by save()'s TTL compaction and _sweep_expired().
        return valid

    def _get_domain_lock(self, domain: str) -> threading.Lock:
        # Lock by the actual filename, not the unsanitized caller input.
        # Domains such as IPv6 literals contain ":" and aliases such as
        # "a/b" collide after _domain_path() sanitization; sharing the path
        # must also mean sharing the lock.
        site = registrable_domain(self._domain_path(domain).stem)
        with _SITE_LOCKS_LOCK:
            if site not in self._site_locks:
                self._site_locks[site] = _SITE_LOCKS.setdefault(
                    (os.path.realpath(self._cache_dir), site), threading.Lock()
                )
            return self._site_locks[site]

    def save(self, domain: str, cookies: list[dict]) -> None:
        """Save cookies with merge, TTL compaction, and LRU eviction.

        An entry of a visitor the site let a browser through as says when, in
        ``"browser"``. An ``_abck`` keeps that when an HTTP answer reissues it,
        as it names the same visitor (see :meth:`forget_browser_visitor`).
        """
        if not cookies:
            return

        now = time.time()

        # Sweep stale domain files every ~10 saves
        do_sweep = False
        with self._sweep_lock:
            self._sweep_counter += 1
            if self._sweep_counter >= 10:
                self._sweep_counter = 0
                do_sweep = True
        if do_sweep:
            self._sweep_expired(now)

        with self._get_domain_lock(domain):
            for c in cookies:
                if c.get("name") == "_abck" and _numeric_timestamp(c, "expires") > now:
                    self._keep_one_akamai_visitor(domain, _entry_visitor(c), cookies)
                    break
            existing = self._load_raw(domain)

            by_identity: dict[tuple[str, str, str], dict] = {}
            for e in (*existing, *cookies):
                if isinstance(e.get("url"), str):
                    e["url"] = _entry_url(e["url"])
            for e in existing:
                identity = _cookie_identity(e)
                if identity[0]:
                    by_identity[identity] = e

            for c in cookies:
                c.setdefault("last_used", now)
                identity = _cookie_identity(c)
                if identity[0]:
                    held = by_identity.get(identity)
                    if (
                        identity[0] == "_abck"
                        and held is not None
                        and held.get("browser")
                        and not c.get("browser")
                        and _entry_visitor(held) == _entry_visitor(c)
                    ):
                        c["browser"] = held["browser"]
                    by_identity[identity] = c

            merged = list(by_identity.values())

            # TTL compaction - drop session cookies (expires=0) and expired
            merged = [
                e
                for e in merged
                if _numeric_timestamp(e, "expires") > now
            ]

            # LRU eviction
            if len(merged) > self._max_entries:
                merged.sort(
                    key=lambda c: _numeric_timestamp(c, "last_used")
                )
                evicted = len(merged) - self._max_entries
                merged = merged[evicted:]
                logger.warning(
                    "LRU evicted %d cookies for %s", evicted, domain
                )

            self._write_atomic(domain, merged)

    def save_from_headers(
        self, domain: str, raw_values: list, url: str
    ) -> None:
        """Parse Set-Cookie header bytes and save to cache."""
        entries = (cookie_entry(as_text(raw), url) for raw in raw_values)
        cookies = [entry for entry in entries if entry]
        if cookies:
            self.save(domain, cookies)
            logger.debug(
                "Cached %d cookies for %s", len(cookies), domain
            )

    def forget_browser_visitor(self, site: str, visitor: str) -> None:
        """No longer say that *site* lets a browser through as the Akamai
        *visitor*. Its cookies stay: HTTP requests may still get through."""

        def unmark(entries: list[dict]) -> bool:
            marked = [
                e
                for e in entries
                if e.get("name") == "_abck"
                and e.get("browser")
                and _entry_visitor(e) == visitor
            ]
            for e in marked:
                e["browser"] = False
            return bool(marked)

        with _CLAIMS_LOCK:
            for _, entries, _ in _EARNED.get(
                (os.path.realpath(self._cache_dir), site), ()
            ):
                unmark(entries)
        with self._get_domain_lock(site):
            for domain in self.list_domains():
                if registrable_domain(domain) != site:
                    continue
                saved = self._load_raw(domain)
                if unmark(saved):
                    self._write_atomic(domain, saved)

    def later_pass(self, site: str, than: float) -> list[dict]:
        """The Akamai and DataDome cookies of the visitor a browser was last
        let through as at *site*, if that was after *than*: saved ones, or ones
        a request here has yet to prove (:meth:`let_go`)."""
        with _CLAIMS_LOCK:
            earned = list(
                _EARNED.get((os.path.realpath(self._cache_dir), site), ())
            )
        saved = [
            entry
            for domain in self.list_domains()
            if registrable_domain(domain) == site
            for entry in self.load(domain)
        ]
        newest = []
        for entries in (saved, *(theirs for _, theirs, reg in earned if reg == site)):
            _, let_through_at = browser_visitors(entries).get(site, ("", 0.0))
            if let_through_at > than:
                than, newest = let_through_at, entries
        return [
            entry
            for entry in newest
            if is_akamai_cookie(str(entry.get("name") or ""))
            or entry.get("name") == "datadome"
        ]

    def claim(
        self, site: str, browser: object, session: object, until: float
    ) -> bool:
        """Whether *session* may have *browser* earn a pass at *site* now: not
        while another session on this directory does, as this one can go on
        with that pass (:meth:`later_pass`), nor before one that has waited
        longer. Its place lasts until :meth:`let_go`, and until *until*
        (``time.monotonic()``) at most."""
        key = (os.path.realpath(self._cache_dir), site, id(browser))
        now = time.monotonic()
        with _CLAIMS_LOCK:
            line = [place for place in _CLAIMS.get(key, ()) if place[1] > now]
            if not any(waiting is session for waiting, _ in line):
                line.append((session, until))
            _CLAIMS[key] = line
            return line[0][0] is session

    def let_go(
        self, site: str, browser: object, session: object, earned: list
    ) -> None:
        """End *session*'s claim, or its wait for one, and let the others use
        what its browser *earned* (as ``BaseSession._validated_browser_cookies``
        holds it) at once: the request that proves it can take long to be
        answered."""
        folder = os.path.realpath(self._cache_dir)
        key = (folder, site, id(browser))
        with _CLAIMS_LOCK:
            line = [place for place in _CLAIMS.pop(key, ()) if place[0] is not session]
            if line:
                _CLAIMS[key] = line
            for settled in [k for k, held in _EARNED.items() if not held]:
                del _EARNED[settled]
            if earned:
                _EARNED[folder, site] = earned

    def _keep_one_akamai_visitor(
        self, host: str, visitor: str, cookies: list[dict]
    ) -> None:
        """Drop the saved Akamai cookies *host* would be sent, unless they are
        *visitor*'s, from the file of every host of its site. Akamai's cookies
        name one visitor together, and a new session loads every file: it
        would go on as two. When a browser has just earned *cookies*, what the
        other hosts' files hold is an older copy, *visitor*'s too. So is
        DataDome's cookie there, unless *cookies* bring none and no other
        visitor is there. The caller holds the site's lock."""
        new_pass = any(c.get("name") == "_abck" and c.get("browser") for c in cookies)
        datadome = any(c.get("name") == "datadome" for c in cookies)
        site = registrable_domain(host)
        for domain in self.list_domains():
            if registrable_domain(domain) != site:
                continue
            older = new_pass and domain != self._domain_path(host).stem
            saved = self._load_raw(domain)
            sent = [
                e
                for e in saved
                if (
                    is_akamai_cookie(str(e.get("name") or ""))
                    or e.get("name") == "datadome"
                )
                and browser_cookie_matches_host("." + _cookie_identity(e)[1], host)
            ]
            visitors = {_entry_visitor(e) for e in sent if e["name"] == "_abck"}
            if visitor in visitors and not older:
                continue
            if not older or (visitors <= {visitor} and not datadome):
                sent = [e for e in sent if e["name"] != "datadome"]
            if sent:
                self._write_atomic(domain, [e for e in saved if e not in sent])

    def clear(self, domain: str, *, keep=None) -> None:
        """Delete cookie cache for a domain, unless its entries are some to
        *keep* (a callable)."""
        with self._get_domain_lock(domain):
            if keep is not None and keep(self._load_raw(domain)):
                return
            path = self._domain_path(domain)
            try:
                path.unlink(missing_ok=True)
            except OSError as e:
                logger.warning(
                    "Failed to clear cookies for %s: %s", domain, e
                )

    def list_domains(self) -> list[str]:
        """List all domains with cached cookies."""
        if not self._cache_dir.exists():
            return []
        return [p.stem for p in self._cache_dir.glob("*.json")]

    def _sweep_expired(self, now: float) -> None:
        """Delete domain files where all cookies have expired.

        Only inspects files not modified in the last 24 hours —
        recently-written files almost certainly have valid cookies.
        """
        if not self._cache_dir.exists():
            return
        stale_threshold = now - 86400  # 24 hours
        for path in self._cache_dir.glob("*.json"):
            with self._get_domain_lock(path.stem):
                try:
                    if path.stat().st_mtime > stale_threshold:
                        continue
                    with open(path) as f:
                        entries = json.load(f)
                    if not isinstance(entries, list) or not entries:
                        path.unlink(missing_ok=True)
                        continue
                    has_valid = any(
                        isinstance(e, dict)
                        and _numeric_timestamp(e, "expires") > now
                        for e in entries
                    )
                    if not has_valid:
                        path.unlink(missing_ok=True)
                        logger.debug(
                            "Swept expired cookie file: %s",
                            path.stem,
                        )
                except (json.JSONDecodeError, OSError):
                    pass

    def _write_atomic(self, domain: str, entries: list[dict]) -> None:
        """Atomic write: temp file + rename (same filesystem = atomic on POSIX).

        Cookie files hold WAF-clearance and auth tokens, so each file is
        written 0o600 (owner-only) and the cache dir is created 0o700, so
        other local users can neither read the values nor enumerate the
        cached domains.
        """
        # mode=0o700 only applies when wafer creates the dir; a pre-existing
        # dir the caller set up intentionally is left untouched.
        self._cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self._domain_path(domain)
        fd, tmp_path = tempfile.mkstemp(
            dir=self._cache_dir, suffix=".tmp"
        )
        try:
            # mkstemp already creates 0o600; set it explicitly so the
            # owner-only guarantee survives any future change here (POSIX).
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(entries, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, path)
            if os.name != "nt":
                dir_flags = os.O_RDONLY
                if hasattr(os, "O_DIRECTORY"):
                    dir_flags |= os.O_DIRECTORY
                dir_fd = os.open(self._cache_dir, dir_flags)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
