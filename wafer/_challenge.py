"""Challenge detection for supported WAF types.

Pure logic, no I/O. Inspects status code, headers, and body to identify
which WAF/challenge system is blocking a request.

Detection order is intentional:
1. Inline-solvable challenges first (ACW, PoW, TMD, Amazon, Reddit)
2. Browser-solvable challenges next (Cloudflare, Akamai, DataDome, etc.)
3. Generic JS fallback last
"""

import base64
import binascii
import bisect
import enum
import html
import json
import logging
import re
from urllib.parse import parse_qs, urljoin, urlparse

from wafer import _solvers
from wafer._brave import is_brave_challenge
from wafer._markup import (
    code_without_quoted_text,
    element_classes,
    element_ids,
    executable_scripts,
    loaded_resources,
    markup_tags,
    running_scripts,
    script_source,
    src_assignments,
    unread_script_tags,
    visible_text_length,
)
from wafer._psl import registrable_domain
from wafer._solvers import (
    is_akamai_interstitial,
    is_cookie_gate,
    is_pow_challenge,
    is_reddit_captcha_gate,
    is_reddit_verification,
    reddit_solve_origin,
)
from wafer._tmd import is_tmd_challenge

logger = logging.getLogger("wafer")

# Cloudflare's challenge platform, minus its JS-detections beacon. A zone with
# JS detections on (Bot Fight Mode, Bot Management) injects
# /cdn-cgi/challenge-platform/scripts/jsd/main.js into every HTML document it
# serves, its own WAF block page included (seen 2026-11-24).
# The beacon is telemetry: it runs no challenge and clears nothing. A block
# page carrying it was read as a JS challenge, and a short real page carrying
# it as a challenge left in the browser.
_CF_CHALLENGE_PLATFORM_RE = re.compile(r"challenge-platform(?!/scripts/jsd/)")

# The stylesheet every Cloudflare error page loads, its WAF block included.
_CF_ERROR_STYLESHEET = "/cdn-cgi/styles/cf.errors.css"


def loads_cf_challenge_platform(text: str) -> bool:
    """Whether *text* references Cloudflare's challenge platform for anything
    other than the JS-detections beacon. Case-sensitive: pass lowercased text
    when the source may vary in case.
    """
    return _CF_CHALLENGE_PLATFORM_RE.search(text) is not None


# Scripts Cloudflare adds to documents it proxies, whatever the origin sent:
# the JS-detections loader (sets window.__CF$cv$params and loads the jsd
# beacon), the Web Analytics beacon, and its /cdn-cgi/scripts/ helpers (email
# obfuscation, Rocket Loader). An origin answering a missing session with
# Werkzeug's stock 403 carries only the first two (2026-11-24), and the
# generic-JS fallback read that as a JS challenge.
_CF_INJECTED_SCRIPT_MARKERS = (
    "__cf$cv$params",
    "static.cloudflareinsights.com/beacon.min.js",
    "/cdn-cgi/scripts/",
)


def has_page_script(body_lower: str) -> bool:
    """Whether a lowercased document has a script of its own that a browser
    runs, the ones Cloudflare injects aside. An unclosed ``<script`` counts,
    and so does one the markup scan cannot read as an element. One quoted in
    a comment or a raw-text block (a <textarea> holding an embed code to
    copy) is text, and a data block (``type="application/json"``) never runs.
    """
    if "<script" not in body_lower:
        return False
    for attributes, code in running_scripts(body_lower):
        if not any(
            marker in attributes or marker in code
            for marker in _CF_INJECTED_SCRIPT_MARKERS
        ):
            return True
    return unread_script_tags(body_lower) > 0


# A Turnstile sitekey (production keys start 0x4AAAAAA; the 1x/2x/3x test keys
# never run on a live site).
_TURNSTILE_SITEKEY_RE = re.compile(r"\b0x4AAAAAA[0-9A-Za-z_-]{8,}")


def page_runs_turnstile(
    status_code: int, headers: dict[str, str], body: str | None
) -> bool:
    """Whether a page, fetched over HTTP, runs a Turnstile widget of its own.

    The evidence has to be in the document. A page that loads the widget with
    its own script names it only indirectly: pages seen 2026-11-24 carried
    the sitekey in an inline config, with the api.js URL only in a separate
    script (``/static/turnstile.js``). The sitekey, the widget's class, or
    challenges.cloudflare.com in the document counts.

    The CSP alone does not. That zone sends the same CSP, naming
    challenges.cloudflare.com, on every page, its home page included, which
    has no widget (2026-11-25), so the CSP says only that the site runs
    Turnstile somewhere. It counts only together with the word "turnstile" in
    the document (a page whose own widget script carries the sitekey).
    Only a 2xx document qualifies.
    """
    if not 200 <= status_code < 300 or not body:
        return False
    if _TURNSTILE_SITEKEY_RE.search(body) is not None:
        return True
    lowered = body.lower()
    if "challenges.cloudflare.com" in lowered or "cf-turnstile" in lowered:
        return True
    if "turnstile" not in lowered:
        return False
    csp = next(
        (
            str(v)
            for k, v in headers.items()
            if str(k).lower() == "content-security-policy"
        ),
        "",
    )
    return "challenges.cloudflare.com" in csp.lower()


def is_cloudflare_origin_refusal(status_code: int, headers: dict[str, str]) -> bool:
    """A 403 that came through Cloudflare (``cf-ray``) without being one of
    Cloudflare's own pages: the origin refusing. On a zone whose pages run
    Turnstile it can be the same missing session as the edge's block page:
    an edge that lets a request through on a clearance minted on another of
    the site's subdomains leaves the origin to answer 403 itself.
    """
    return status_code == 403 and any(
        str(k).lower() == "cf-ray" for k in headers
    )


# JS hooks unique to the modern reese "Pardon Our Interruption" interstitial -
# the page that carries the reese84 sensor. They never appear on real content
# pages, so they hold at any body size. Shared with the browser solver, which
# reads them as proof the challenged host will hand a browser a challenge it
# can pass in place (see wafer/browser/_imperva.py).
IMPERVA_INTERSTITIAL_HOOKS = (
    "reeseskipexpirationcheck",
    "__imperva_interstitial_started__",
    'id="interstitial-inprogress"',
    "x-spa-interstitial",
)


def is_imperva_interstitial(body: str) -> bool:
    """True for the reese sensor interstitial, which a browser can solve in place.

    Requires both the Imperva resource loader and an interstitial-only hook.
    The loader alone appears on real protected pages too, and a hookless
    Imperva block (e.g. the ``edet=15`` "Access Denied" page an API host
    returns) carries no sensor to run - neither is solvable by navigating the
    challenged URL.
    """
    body_lower = body.lower()
    return "_incapsula_resource" in body_lower and _imperva_hooks_run(body_lower)


def _imperva_hooks_run(body_lower: str) -> bool:
    """Whether an interstitial-only hook is in a script the page runs.

    support.lutron.com's interstitial sets three in inline scripts (and names
    the resource only in a CSS url, 2026-12-09), while a page quoting a hook
    (GitHub's rendering of docs/site-list.md) has it only in text and a JSON
    data block. The ``id="interstitial-inprogress"`` hook is an element's id,
    so it counts as one, in the page's own tags.
    """
    if not any(hook in body_lower for hook in IMPERVA_INTERSTITIAL_HOOKS):
        return False
    scripts = executable_scripts(body_lower)
    if any(hook in scripts for hook in IMPERVA_INTERSTITIAL_HOOKS):
        return True
    return _IMPERVA_ID_HOOK_RE.search(markup_tags(body_lower)) is not None


# The interstitial's progress element, as an id attribute of a real tag. A page
# quoting it inside an attribute value has its quotes escaped (&quot;).
_IMPERVA_ID_HOOK_RE = re.compile(
    r"""<[a-z][^<>]*\sid\s*=\s*["']?interstitial-inprogress\b"""
)


# Radware Bot Manager (the vendor formerly shipped as ShieldSquare) splits
# cleanly into a sensor that rides on ORDINARY protected pages and a captcha
# template that only ever appears on a block.
#
# The sensor bootstrap is the loader: it declares ``SSJSConnectorObj`` and the
# ``__uzdbm_*`` globals, then pulls Radware's behavioural script. Measured on
# gojobs.gov.on.ca, it is present on the real job page as well as the block -
# exactly like Imperva's _Incapsula_Resource - so it identifies the vendor and
# nothing more. The same goes for the ``__uzm*`` cookie family: the successful
# page sets __uzmc/__uzmd/__uzmf of its own accord, so keying detection on the
# cookies (or on the sensor) would re-flag every page the site serves and spin
# the retry loop forever.
RADWARE_SENSOR_MARKERS = (
    "ssjsconnectorobj",
    "__uzdbm_",
)

# Template-only markers, none of which appear on a real protected page:
# ``captcha.perfdrive.com`` hosts the captcha stylesheet and its ss_captcha.png
# artwork, "shieldsquare" survives in that stylesheet's filename,
# ``SSJSInternal`` is set only by the challenge document, and the title is the
# vendor's own brand string.
RADWARE_CHALLENGE_MARKERS = (
    "captcha.perfdrive.com",
    "shieldsquare",
    "ssjsinternal",
    "radware captcha page",
)


# Radware's bot-management infrastructure. A blocked request is answered by the
# ORIGIN with a 3xx into this domain, and the captcha is then served from
# validate.perfdrive.com. A site has no reason to redirect a visitor into the
# vendor's host for anything else, which is what makes this signal safe on its
# own where the sensor and cookie markers are not.
RADWARE_CHALLENGE_DOMAIN = "perfdrive.com"


def is_radware_challenge_redirect(location: str) -> bool:
    """True for the 3xx hop that fronts the Radware captcha.

    Only a ``follow_redirects=False`` caller ever sees this: with redirects on,
    wafer follows the hop internally and classifies the captcha page instead.
    It matters because that redirect is where the ``__uzm*`` clearance is
    issued, so a caller can replay straight from here and never fetch the
    captcha at all.
    """
    if not location:
        return False
    try:
        parsed = urlparse(location)
    except ValueError:  # an unclosed "[" host: no hop to anywhere
        return False
    # Only a web redirect can be a challenge hop. ``urlparse`` resolves
    # userinfo correctly - "https://validate.perfdrive.com@evil.com/" has
    # hostname evil.com and is rejected here, which is the direction that
    # matters.
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    return host == RADWARE_CHALLENGE_DOMAIN or host.endswith(
        "." + RADWARE_CHALLENGE_DOMAIN
    )


# PerimeterX's block hop on the Walmart platform: a 3xx to /blocked
# (www.walmart.ca, 2026-12-09) or /are-you-human (www.samsclub.com,
# 2026-12-06), carrying the refused path base64-encoded in url=, plus uuid= and
# g=. The page behind it is the captcha. Only a follow_redirects=False caller
# sees the hop; with redirects on, the captcha page itself is classified.
_PX_BLOCK_PATHS = ("/blocked", "/are-you-human")


def is_px_block_redirect(location: str) -> bool:
    """True for the 3xx that sends a refused client to PerimeterX's block page.

    Structural: the path alone is too common, so the hop must also carry the
    ``uuid`` and ``g`` parameters and a ``url`` that decodes to a path.
    """
    if not location:
        return False
    try:
        parsed = urlparse(location)
    except ValueError:
        return False
    if parsed.scheme not in ("", "http", "https"):
        return False
    if parsed.path.rstrip("/") not in _PX_BLOCK_PATHS:
        return False
    query = parse_qs(parsed.query, keep_blank_values=True)
    if not {"url", "uuid", "g"} <= query.keys():
        return False
    # parse_qs reads a "+" of standard base64 as a space.
    encoded = query["url"][0].replace(" ", "+")
    encoded += "=" * (-len(encoded) % 4)
    altchars = b"-_" if "-" in encoded or "_" in encoded else None
    try:
        refused = base64.b64decode(encoded, altchars=altchars, validate=True)
        return refused.decode("ascii").startswith("/")
    except (binascii.Error, ValueError):
        return False


# Amazon's captcha form posts to /errors/validateCaptcha.
_AMAZON_CAPTCHA_FORM_RE = re.compile(
    r"""<form\b[^<>]*\saction\s*=\s*["']?[^"'\s>]*/errors/validatecaptcha"""
)


def _akamai_behavioral_markup(body: str, both: bool) -> bool:
    """The behavioral page's markers as its own element ids and classes
    (sec-if-cpt-container, behavioral-content), not words in its text: the
    docs describing the page name both (issue #4's class)."""
    tags = markup_tags(body)
    found = (
        _AKAMAI_CPT_ATTR_RE.search(tags) is not None,
        _AKAMAI_BEHAVIORAL_ATTR_RE.search(tags) is not None,
    )
    return all(found) if both else any(found)


# The behavioral page's element ids and classes (sec-if-cpt-container,
# behavioral-content), as attributes of its own tags: not a meta description
# or a link naming them.
_AKAMAI_CPT_ATTR_RE = re.compile(r"""\s(?:id|class)\s*+=\s*+["']?[^"'>]*sec-if-cpt""")
_AKAMAI_BEHAVIORAL_ATTR_RE = re.compile(
    r"""\s(?:id|class)\s*+=\s*+["']?[^"'>]*behavioral-content"""
)


# Cloudflare's challenge markers as the page's own: window._cf_chl_opt or
# _cf_chl_ctx in a script it runs, or an element whose id is challenge-form.
_CF_CHALLENGE_SCRIPT_MARKERS = ("window._cf_chl_opt", "_cf_chl_ctx")


def _runs_cf_challenge(body: str) -> bool:
    """Cloudflare's challenge markers as the page's own code or form, not
    words in its text: an error page quoting the challenge's markup is the
    error page it is (issue #4's class). The id is compared lowercased, so
    it matches in any letter case, as the other id checks here do."""
    # Raw case, as code names them; _runs_akamai_sensor reads the same scan.
    scripts = executable_scripts(body, lowercase=False)
    if any(marker in scripts for marker in _CF_CHALLENGE_SCRIPT_MARKERS):
        return True
    return "challenge-form" in element_ids(body)


# Names from Akamai's sensor code, counted only in a script the page runs.
_AKAMAI_SENSOR_MARKERS = ("bmSz", "sensor_data", "_BomA")


def _runs_akamai_sensor(body: str) -> bool:
    """Akamai's sensor markers in code the page runs: an error page that
    quotes them (a logged request, a code sample) carries them as text, and
    a tag's attribute (a form field's name) is not code."""
    scripts = executable_scripts(body, lowercase=False)
    return any(marker in scripts for marker in _AKAMAI_SENSOR_MARKERS)


# The page's ``var arg1='<hex>'``, which the solver reads.
_ACW_ARG1_RE = re.compile(r"\bvar\s+arg1\s*=")


def _is_acw_page(body: str) -> bool:
    """Alibaba Cloud WAF's page: ``var arg1=...`` assigned in code the page
    runs. A write-up about the cookie quotes it in text, a code sample, a data
    block or a hydration payload's strings (issue #4's class)."""
    return _ACW_ARG1_RE.search(executable_scripts(body)) is not None


_GEETEST_MARKERS = ("initgeetest4", "gcaptcha4.geetest.com", "gt4.js")
_ARKOSE_MARKERS = ("arkoselabs.com", "funcaptcha")


def _any_marker(text: str, markers) -> bool:
    return any(m in text for m in markers)


# A file named in full, not a longer name ending in it: dd.js, not add.js;
# ips.js, not tips.js; p.js, not p.json. The name comes first in each pattern,
# so a search jumps from one occurrence of it to the next.
_FILE_NAME_RES = {
    name: re.compile(
        re.escape(name) + rf"(?<![\w.-]{re.escape(name)})(?![\w-])"
    )
    for name in ("dd.js", "ips.js", "p.js")
}


def _page_acts_on(
    body: str,
    body_lower: str,
    markers: tuple[str, ...],
    element_markers: tuple[str, ...] = (),
    files: tuple[str, ...] = (),
) -> bool:
    """Whether the page acts on a vendor's markers, as opposed to naming them.

    A marker counts in a script the page runs (its code, string literals
    without spaces kept, and its tag's attributes) or in a URL its tags load;
    one of *element_markers* also as the whole id or class name of one of its
    own elements;
    and one of *files* named in full (``_FILE_NAME_RES``) in either of the
    first two. A page writing about the vendor (a forum thread, wafer's
    README) has them in its text, a code sample, a link, a meta description
    or a data block (issue #4's class). Every marker is lowercase.
    """
    if not any(m in body_lower for m in markers + element_markers) and not any(
        _FILE_NAME_RES[f].search(body_lower) for f in files
    ):
        return False
    # Scans of the raw body: the Cloudflare arm has made the script scan for
    # every 403 and 429 already (each scan is cached on its body).
    scripts = executable_scripts(body, lowercase=False).lower()
    resources = loaded_resources(body)
    if any(m in scripts or m in resources for m in markers):
        return True
    if any(
        _FILE_NAME_RES[f].search(scripts) or _FILE_NAME_RES[f].search(resources)
        for f in files
    ):
        return True
    if not element_markers:
        return False
    # Whole ids and class names: one merely holding a marker is the page's
    # own (a "no-h-captcha" class), and counted as the vendor's mount.
    names = element_ids(body) | element_classes(body)
    return any(m in names for m in element_markers)


# What each vendor's 403/429 page acts on (see _page_acts_on): its hosts,
# globals and cookie names, and the whole ids or class names of its widget's
# mount.
# Copy ("Press & Hold", "Powered by Imperva", "Incapsula incident ID") is not
# among them: the pages that show it also load the vendor (PerimeterX's
# px-captcha mount, Imperva's _Incapsula_Resource frame), and a write-up
# about them shows the same words.
_DATADOME_MARKERS = ("datadome",)
_DATADOME_FILES = ("dd.js",)
_PX_MARKERS = ("perimeterx", "human.security", "px-captcha")
_PX_ELEMENT_MARKERS = ("px-captcha",)
_IMPERVA_MARKERS = ("incapsula", "imperva")
_KASADA_MARKERS = ("kpsdk",)
_KASADA_FILES = ("ips.js", "p.js")
_AWSWAF_MARKERS = ("aws-waf-token", "awswafjschallenge")
# The globals AWS WAF's 202 challenge page sets before its SDK runs.
_AWSWAF_CHALLENGE_GLOBALS = ("gokuProps", "awsWafCookieDomainList")
_ARKOSE_ELEMENT_MARKERS = ("funcaptcha",)
_HCAPTCHA_MARKERS = ("hcaptcha.com", "h-captcha")
_HCAPTCHA_ELEMENT_MARKERS = ("h-captcha",)
_RECAPTCHA_MARKERS = ("google.com/recaptcha", "g-recaptcha")
# The widget's mount, and the response field it renders.
_RECAPTCHA_ELEMENT_MARKERS = ("g-recaptcha", "g-recaptcha-response")


def _px_block_markup(body: str, body_lower: str) -> bool:
    """PerimeterX's block page by what it loads and mounts (its captcha
    element, its scripts' hosts), not by its copy."""
    return _page_acts_on(body, body_lower, _PX_MARKERS, _PX_ELEMENT_MARKERS)


def _matches_radware_markers(body_lower: str) -> bool:
    """Marker test against an ALREADY-lowercased body.

    Split out so ``detect_challenge`` can reuse the single ``body_lower`` it
    computes for every response. Lowercasing an 85KB body costs ~0.14ms and is
    linear in body size, so doing it a second time here would have added that
    to every response wafer handles, Radware-protected or not.

    The sensor must be in a script the page runs (see ``executable_scripts``):
    the captcha template runs it, while GitHub's rendering of a document
    quoting both halves has them only in text and a JSON data block
    (docs/ref-radware.md, 2026-12-09).
    """
    if not any(m in body_lower for m in RADWARE_CHALLENGE_MARKERS):
        return False
    if not any(m in body_lower for m in RADWARE_SENSOR_MARKERS):
        return False
    scripts = executable_scripts(body_lower)
    if not any(m in scripts for m in RADWARE_SENSOR_MARKERS):
        return False
    # The sensor rides on ordinary pages too; the template half must be part
    # of the page (its stylesheet link, its script), not text naming the
    # vendor, such as a cookie table listing "ShieldSquare".
    # Only what the page loads (its stylesheet, its scripts): a meta
    # description, a link or a cookie table can name the vendor as well.
    resources = loaded_resources(body_lower)
    return any(m in resources or m in scripts for m in RADWARE_CHALLENGE_MARKERS)


def is_radware_challenge(body: str) -> bool:
    """True for the Radware Bot Manager captcha interstitial.

    Requires the sensor bootstrap AND a captcha-template marker. Either half
    alone is unsafe: the sensor rides on real content, and a bare template
    string could be quoted by a page merely writing about the vendor. Demanding
    both is what keeps a solved Radware site from re-detecting on every
    subsequent page.

    Takes a raw body and lowercases it, so callers cannot silently get
    case-sensitive matching wrong.
    """
    return _matches_radware_markers(body.lower())


class ChallengeType(enum.Enum):
    """WAF/challenge types that wafer can detect."""

    CLOUDFLARE = "cloudflare"
    AKAMAI = "akamai"
    AKAMAI_DENIED = "akamai_denied"
    DATADOME = "datadome"
    PERIMETERX = "perimeterx"
    IMPERVA = "imperva"
    KASADA = "kasada"
    SHAPE = "shape"
    RADWARE = "radware"
    AWSWAF = "awswaf"
    FASTLY = "fastly"
    DISCOURSE = "discourse"
    ACW = "acw"
    POW = "pow"
    COOKIE_GATE = "cookie_gate"
    TMD = "tmd"
    AMAZON = "amazon"
    REDDIT = "reddit"
    SEARCHGUARD = "searchguard"
    BRAVE = "brave"
    VERCEL = "vercel"
    ARKOSE = "arkose"
    GEETEST = "geetest"
    HCAPTCHA = "hcaptcha"
    RECAPTCHA = "recaptcha"
    EBAY_CAPTCHA = "ebay_captcha"
    GENERIC_JS = "generic_js"
    CLOUDFLARE_BLOCK = "cloudflare_block"


# Terminal classifications: the WAF denied the request outright instead of
# issuing something to solve. Nothing wafer can vary — fingerprint, headers,
# a real browser — changes the answer, so these never reach the retry,
# rotation, or browser-solve paths; they are reported to the caller at once.
TERMINAL_CHALLENGES = frozenset({ChallengeType.CLOUDFLARE_BLOCK})


# Radware is deliberately absent from JS_ONLY_CHALLENGES below. Its
# interstitial hands over the clearance cookies itself, so replaying the
# request on the same jar clears it without running any JS. Listing it would
# invert that: with no browser configured, JS_ONLY raises ChallengeDetected
# immediately and the free replay never runs.
#
# Challenge types that require JS execution to solve. Fingerprint
# rotation alone cannot help — browser solver should be tried early.
# DataDome is included because its cookie is TLS+IP bound: when the
# TLS client gets 403, rotation to a different fingerprint from the
# same IP rarely helps, and each failed attempt poisons the IP for
# the subsequent browser solve.
JS_ONLY_CHALLENGES = frozenset({
    ChallengeType.AKAMAI_DENIED,
    ChallengeType.BRAVE,
    ChallengeType.AWSWAF,
    ChallengeType.CLOUDFLARE,
    ChallengeType.DATADOME,
    ChallengeType.DISCOURSE,
    ChallengeType.FASTLY,
    ChallengeType.KASADA,
    ChallengeType.TMD,
    ChallengeType.VERCEL,
    ChallengeType.HCAPTCHA,
    ChallengeType.RECAPTCHA,
    ChallengeType.EBAY_CAPTCHA,
    ChallengeType.GENERIC_JS,
    ChallengeType.SEARCHGUARD,
})


# Challenge types the session answers inline over the transport, with no
# browser (``_try_inline_solve``; keep the two in step). They are site gates
# behind the WAF or hand over their own clearance, so a browser solve or
# render whose follow-up lands on one did get past the layer the browser was
# for: its cookies are kept (fccid.io's Continue gate behind Cloudflare).
INLINE_CHALLENGES = frozenset({
    ChallengeType.ACW,
    ChallengeType.AMAZON,
    ChallengeType.COOKIE_GATE,
    ChallengeType.POW,
    ChallengeType.RADWARE,
    ChallengeType.SEARCHGUARD,
})


def _has_cookie(set_cookie: str, name: str) -> bool:
    """Whether *set_cookie* (every Set-Cookie, joined) sets the cookie *name*,
    and not one whose name ends in it ('shop_bm_s' for 'bm_s')."""
    return re.search(rf"(?:^|[;,\s]){re.escape(name)}=", set_cookie) is not None


def is_ebay_splash_challenge(body: str) -> bool:
    """eBay's own JS challenge page ("Pardon Our Interruption", splashui).

    eBay redirects a request it wants to check (307) to
    ``/splashui/challenge``, which answers **200** with a small page whose
    script posts to ``/splashui/challengesvc/answer`` and then navigates back
    to the original URL; a browser clears it in about a second
    (www.ebay.ca, 2026-11-03). Served as a 200 it read as content. Keyed on
    the page's structure, never its copy: the splashui service named in its
    logger payload and eBay's challenge script bundle, both in its first
    6 KB. The bare token, because a browser's serialized DOM escapes the
    payload's quotes (``&quot;serviceName&quot;``).
    """
    lower = body[:60_000].lower()
    if "splashui" not in lower or "/rs/c/challenge-" not in lower:
        return False
    # Both are the page's own markup: the payload attribute of its logger
    # script, and its challenge bundle as a stylesheet href or script src
    # (the stylesheet is in the first 10 KB, which the browser solver reads).
    # A page quoting them (a README on PyPI) has them in text, a link's text or
    # a meta description (issue #4's class).
    scripts = executable_scripts(lower)
    if "splashui" not in scripts:
        return False
    bundle = "/rs/c/challenge-"
    return bundle in loaded_resources(lower) or bundle in scripts


def _is_ebay_captcha_page(body_lower: str) -> bool:
    """``is_ebay_captcha`` on a body already lowercased."""
    # Short-cut only: an eBay page that is not a splashui page never names
    # splashui (a 736 KB product page, 2026-12-10), and parsing its scripts
    # costs more than the scan.
    if "splashui" not in body_lower:
        return False
    if "splashui" not in executable_scripts(body_lower):
        return False
    return "/rs/c/captcha-" in loaded_resources(body_lower)


def is_ebay_captcha(body: str) -> bool:
    """eBay's captcha page ("Security Measure", splashui).

    Its other splashui interstitial: a 307 to ``/splashui/captcha``, which
    answers **200** with a form (www.ebay.com, from the sign-in redirect of a
    logged-out sold-listings search, 2026-12-10 and 2026-12-11). Served as a
    200 it read as content. The page names no captcha provider: its widget
    posts to ``/captcha/init`` and loads the one the reply names (the one
    reply read: ``hcaptcha``, fallback ``recaptcha_v2``), and the page's own
    script submits the form from the widget's callback. Asked for directly
    (a caller that follows redirects itself) it is the same page. Keyed on
    the page's structure, never its copy, as the splash is: the splashui
    service named in a script the page runs, and the captcha bundle as a
    stylesheet href or script src. The whole body is read: something put at
    the top of a live document's ``<head>`` cannot push the markers out of
    the read.
    """
    return _is_ebay_captcha_page(body.lower())


# eBay's splashui pages by path, and the challenge each is. eBay sends a
# request it wants to check to one with a 307 that names the URL to go back to
# in ru=: www.ebay.com's search to /splashui/challenge (2026-12-11), and
# signin.ebay.com's sign-in page to www.ebay.com's /splashui/captcha
# (2026-12-10 and 2026-12-11).
_EBAY_SPLASHUI_PATHS = {
    "/splashui/challenge": "generic_js",
    "/splashui/captcha": "ebay_captcha",
}


def _web_origin(parsed) -> tuple:
    """Scheme, host and port of a parsed http(s) URL, the port defaulted.
    Raises ValueError for a port that does not parse."""
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return parsed.scheme, (parsed.hostname or "").rstrip("."), port


def _ebay_splashui_page(url: str):
    """``(parsed url, ru)`` when *url* is one of eBay's splashui pages over
    http(s) whose ``ru=`` names an http(s) URL, else None."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        if parsed.path not in _EBAY_SPLASHUI_PATHS:
            return None
        ru = parse_qs(parsed.query).get("ru")
        if not ru:
            return None
        target = urlparse(ru[0])
        if target.scheme not in ("http", "https") or not target.hostname:
            return None
    except ValueError:
        return None
    return parsed, ru[0]


def ebay_splashui_redirect(location: str, url: str) -> "ChallengeType | None":
    """The challenge a 3xx from *url* to eBay's splashui sends the client to:
    ``GENERIC_JS`` for the splash, ``EBAY_CAPTCHA`` for the captcha; None for
    any other Location.

    Only a ``follow_redirects=False`` caller sees the hop; with redirects on,
    the page behind it is judged by its body. Structural, as PerimeterX's hop
    is: the path, an http(s) ``ru=``, and the target on *url*'s registrable
    domain. A hop to another site stays the caller's to vet: a solve would
    send the browser there first.
    """
    if not location:
        return None
    try:
        source = urlparse(url).hostname
        page = _ebay_splashui_page(urljoin(url, location))
    except ValueError:
        return None
    if page is None or not source:
        return None
    parsed = page[0]
    if registrable_domain(parsed.hostname.rstrip(".")) != registrable_domain(
        source.rstrip(".")
    ):
        return None
    return ChallengeType(_EBAY_SPLASHUI_PATHS[parsed.path])


def ebay_splash_return_url(url: str) -> str | None:
    """The URL eBay's splash at *url* sends the browser back to: its ``ru=``,
    when *url* is ``/splashui/challenge`` over http(s) and ``ru=`` names a page
    on the same origin (scheme, host and port) that is not a splashui one;
    else None. The page's script goes there about a second after the page
    arrives (www.ebay.com, 2026-12-11).
    """
    page = _ebay_splashui_page(url)
    if page is None:
        return None
    parsed, ru = page
    if _EBAY_SPLASHUI_PATHS[parsed.path] != "generic_js":
        return None
    try:
        target = urlparse(ru)
        if _web_origin(target) != _web_origin(parsed):
            return None
    except ValueError:
        return None
    if target.path in _EBAY_SPLASHUI_PATHS:
        return None
    return ru


# Fastly's interstitial runner as the captured page writes it, its query
# aside: the path /_fs-ch-<id>/script.js, <id> one path segment. The <id> is
# not matched literally: one deployment has been seen.
_FASTLY_RUNNER_PATH_RE = re.compile(r"/_fs-ch-[^/]*/script\.js")

# The interstitial shows 226 characters: its title, and a load-error notice
# that stays hidden unless a script fails (metacpan.org, 2026-12-11).
_FASTLY_MAX_VISIBLE_CHARS = 1000


def is_fastly_challenge(body: str, body_lower: str | None = None) -> bool:
    """Fastly Bot Management's client-challenge interstitial ("Client Challenge").

    Seen as HTTP 200 ``text/html`` in place of two gzip sitemap URLs and an
    HTML page, with a ``_fs_ch_st_<id>`` start cookie (``Max-Age=10``) and
    ``Cache-Control: private, no-store`` (metacpan.org, 2026-12-10 and
    2026-12-11). Its one inline script loads ``/_fs-ch-<id>/errors.js``, then
    creates a script and sets its ``src`` to the runner,
    ``/_fs-ch-<id>/script.js?reload=true``, which earns the token and reloads
    the page.

    Keyed on that load, structurally: running code assigning the runner's path,
    as a whole string, to a ``.src``, in a body with next to no visible text.
    A page naming the runner is content: in its text or a data block, and in
    its own running code too, where the path is data (a Nuxt or RSC payload, a
    config object, the loader's code quoted inside another string). So is a
    document that loads the runner among its own text, and a page that loads
    another script from the same path. Other ways of loading the runner (a
    ``<script src>``, an absolute URL) have not been seen and are not matched.
    """
    lower = body.lower() if body_lower is None else body_lower
    if "/_fs-ch-" not in lower:
        return False
    if not any(
        _FASTLY_RUNNER_PATH_RE.fullmatch(src.partition("?")[0])
        for src in src_assignments(body)
    ):
        return False
    return visible_text_length(body) < _FASTLY_MAX_VISIBLE_CHARS


# The call Discourse's interstitial builds its verify URL with: the page's own
# URL, its query parameter set (meta.discourse.org, 2026-12-11).
_DISCOURSE_VERIFY_CALL_RE = re.compile(
    r"""\.\s*searchParams\s*\.\s*set\s*\(\s*(["'])__cdck_challenge\1\s*,"""
    r"""\s*(["'])verify\2\s*\)"""
)

# The interstitial shows 86 characters: its title, heading and a status line.
_DISCOURSE_MAX_VISIBLE_CHARS = 1000

def _runs_verify_call(code: str) -> bool:
    """Whether a script's *code* calls ``_DISCOURSE_VERIFY_CALL_RE`` as code:
    the call starts outside every string, template literal, comment and
    regex literal. The script is read once, whatever the number of calls:
    reading it again up to each one took 14 to 20 s on 2,000 quoted calls,
    past the request's timeout and on AsyncSession's event loop."""
    spans: list[tuple[int, int]] = []
    code_without_quoted_text(code, quoted_spans=spans)
    starts = [start for start, _ in spans]
    for call in _DISCOURSE_VERIFY_CALL_RE.finditer(code):
        at = bisect.bisect_right(starts, call.start()) - 1
        if at < 0 or call.start() >= spans[at][1]:
            return True
    return False


def is_discourse_challenge(body: str, body_lower: str | None = None) -> bool:
    """Discourse hosting's client-challenge interstitial ("Checking your browser...").

    Served as HTTP 403 ``text/html`` to a page load (meta.discourse.org,
    2026-12-11, a wreq GET and Chrome alike), with ``cache-control:
    no-store`` and a ``cdck-proxy-id`` naming only the balancer. Its one
    script runs a SHA-256 proof of work on the token in its
    ``challenge-data`` block, sets ``__cdck_challenge=verify`` on the page's
    URL with ``searchParams.set``, POSTs the answer there and reloads; the
    browser then holds ``__Host-cdck-clearance``.

    Keyed on that call, structurally: running code (not a string, a template
    literal or a comment in it) calling ``.searchParams.set`` with the
    parameter and value as string literals, in a body with next to no visible
    text. The call quoted in text or in a data block, held as data in a
    page's code, or run by a document among its own text is content.
    """
    lower = body.lower() if body_lower is None else body_lower
    if "__cdck_challenge" not in lower:
        return False
    if not any(
        _runs_verify_call(code)
        for _, code in running_scripts(body)
        if "__cdck_challenge" in code
    ):
        return False
    return visible_text_length(body) < _DISCOURSE_MAX_VISIBLE_CHARS


def is_kasada_api_refusal(
    status_code: int, headers: dict[str, str], content_type: str = ""
) -> bool:
    """A Kasada refusal of an API call, whatever its Content-Type.

    Responses that are not HTML skip challenge detection, so an API's own
    JSON error is never taken for a challenge. Kasada's refusal of an
    unsigned API call is the exception: a bare 403/429 in the API's content
    type (gdx-api.costco.com answers 429 with an empty ``text/plain`` body)
    carrying ``x-kpsdk-*`` headers, which no origin API sends. HTML responses
    are left to :func:`detect_challenge`, which already classifies them.
    """
    if status_code not in (403, 429):
        return False
    ct = (content_type or "").lower().split(";")[0].strip()
    if ct in ("", "text/html", "application/xhtml+xml"):
        return False
    return any(str(key).lower().startswith("x-kpsdk") for key in headers)


def is_akamai_api_refusal(
    status_code: int, headers: dict[str, str], body: str | None
) -> bool:
    """Akamai's edge refusing an API call with a JSON answer of its own.

    Two shapes, both from ``Server: AkamaiGHost`` and never from the origin:

    - homedepot.com's federation gateway answers a POST its Akamai edge will
      not pass with HTTP 206 and the body
      ``{"data":{"GenericError":null},"error":[{"message":"Generic errors"}]}``
      in about 0.3s (2026-10-07, 2026-11-05); the gateway itself, which
      answers as ``server: envoy``, never sees it. Read as a response, it is
      a "success" with nothing in it. A real 206 is a range response and has
      neither that server nor that JSON. Keyed on the structure, the
      ``GenericError`` data key beside an ``error`` list, not on the
      message's copy.
    - api.bjs.com answers a call from a session without the page's Akamai
      clearance with HTTP 429 and ``{"cpr_chlge":"true","t":"785444687"}``
      (2026-12-07, 2026-12-10); the same call after a browser cleared the
      calling page's ``sec-if-cpt`` interstitial got 200. Read as a
      response, it is a rate limit, which holding the host never clears.
    """
    if status_code not in (206, 429) or not body or len(body) > 4096:
        return False
    server = next(
        (str(v) for k, v in headers.items() if str(k).lower() == "server"), ""
    )
    if not server.lower().startswith("akamaighost"):
        return False
    try:
        payload = json.loads(body)
    except ValueError:
        return False
    if not isinstance(payload, dict):
        return False
    if status_code == 429:
        return payload.get("cpr_chlge") in ("true", True)
    data = payload.get("data")
    return (
        isinstance(data, dict)
        and "GenericError" in data
        and isinstance(payload.get("error"), list)
    )


# The whole body of the gate's refusal, as served.
_DISCOURSE_REFUSAL_BODY = "Client challenge clearance required"


def is_discourse_clearance_refusal(
    status_code: int, headers: dict[str, str], body: str | None
) -> bool:
    """Discourse's hosting refusing a request that lacks its challenge clearance.

    A site Discourse hosts (meta.discourse.org, 2026-12-11) can put a client
    challenge in front of it, intermittently: a page load gets an interstitial
    (403 ``text/html``) whose script earns the ``__Host-cdck-clearance``
    cookie, and a request the interstitial cannot run in (a POST) gets HTTP
    403 ``text/plain``, 35 bytes, ``Client challenge clearance required``,
    with ``cache-control: no-store`` and no other header of its own (no
    ``server``, ``date`` or ``cdck-proxy-id``). With the cookie, the same POST
    reached Discourse. Read as a response it is a plain 403, which rotating
    only repeats.

    Keyed on that whole answer: the exact body, in plain text, with
    ``no-store``. The words in a page, in a longer message or in a JSON error
    are the origin's own.
    """
    if status_code != 403 or not body or len(body) > 256:
        return False
    if body.strip() != _DISCOURSE_REFUSAL_BODY:
        return False
    lowered = {str(k).lower(): str(v).lower() for k, v in headers.items()}
    content_type = lowered.get("content-type", "").split(";")[0].strip()
    if content_type != "text/plain":
        return False
    cache_control = {
        part.strip() for part in lowered.get("cache-control", "").split(",")
    }
    return "no-store" in cache_control


def _header_fast_path(
    status_code: int, headers: dict[str, str], set_cookie: str
) -> ChallengeType | None:
    """Header-only detection — no body decode needed.

    Returns a ChallengeType if we can definitively identify the WAF from
    headers alone, otherwise None to fall through to body inspection.
    """
    # Radware — the origin's own 3xx into the vendor's challenge host. Reached
    # only when the caller disabled redirect following; otherwise wafer has
    # already followed this hop and sees the captcha page instead.
    if 300 <= status_code < 400 and is_radware_challenge_redirect(
        headers.get("location", "")
    ):
        return ChallengeType.RADWARE
    if 300 <= status_code < 400 and is_px_block_redirect(headers.get("location", "")):
        return ChallengeType.PERIMETERX

    # Cloudflare explicit challenge header
    if headers.get("cf-mitigated") == "challenge":
        return ChallengeType.CLOUDFLARE

    # Vercel — x-vercel-mitigated: challenge header
    if headers.get("x-vercel-mitigated") == "challenge":
        return ChallengeType.VERCEL

    # Kasada — x-kpsdk-ct/x-kpsdk-cd headers on 403/429
    if status_code in (403, 429):
        for key in headers:
            if key.lower().startswith("x-kpsdk"):
                return ChallengeType.KASADA

    # AWS WAF — x-amzn-waf-action header (captcha/challenge)
    waf_action = headers.get("x-amzn-waf-action", "")
    if waf_action in ("captcha", "challenge"):
        return ChallengeType.AWSWAF

    # DataDome — datadome cookie + 403/429
    if status_code in (403, 429) and _has_cookie(set_cookie, "datadome"):
        return ChallengeType.DATADOME

    # PerimeterX — _px cookies + 403/429
    if status_code in (403, 429):
        if _has_cookie(set_cookie, "_px3") or _has_cookie(set_cookie, "_pxhd"):
            return ChallengeType.PERIMETERX

    # Imperva — reese84 or ___utmvc cookie + 403/429
    if status_code in (403, 429):
        if _has_cookie(set_cookie, "reese84") or _has_cookie(set_cookie, "___utmvc"):
            return ChallengeType.IMPERVA

    # Imperva — x-cdn header identifying Incapsula CDN on block status
    if status_code in (403, 429):
        x_cdn = headers.get("x-cdn", "").lower()
        if "incapsula" in x_cdn or "imperva" in x_cdn:
            return ChallengeType.IMPERVA

    # Akamai — _abck cookie + 403
    if status_code == 403:
        if _has_cookie(set_cookie, "_abck") or _has_cookie(set_cookie, "ak_bmsc"):
            return ChallengeType.AKAMAI

    # Akamai -the script interstitial's own cookies on a refusal. A cold
    # navigation it distrusts gets a small 403 "Error Page" that loads
    # Akamai's script (``/<random path>?v=<uuid>``) and sets bm_so/bm_s
    # rather than _abck; once that script has posted, the same navigation
    # goes through (www.ebay.ca from Linux Chrome, stock Chrome for Testing
    # included, 2026-11-03). It read as generic_js, whose wait never retries
    # the navigation.
    if status_code in (403, 429) and (
        _has_cookie(set_cookie, "bm_so") or _has_cookie(set_cookie, "sbsd_o")
    ):
        return ChallengeType.AKAMAI

    # F5 Shape — sensor response headers on block status.
    #
    # INTENTIONAL HEURISTIC. Shape is server-side with no public header
    # schema (https://my.f5.com/manage/s/article/K000150733), so there is
    # no exact signature to key on. The site-specific sensor header is
    # ``x-<prefix>-a`` carrying an encoded/numeric token. The reliable
    # nordstrom path is the *body* marker (``istlWasHere``) checked later;
    # this header path is a fallback for a bare 403/429 with no body.
    #
    # Tightened (phase 8) to cut false positives: the old check accepted
    # any digit-leading value, so a trivial ``x-cache-a: 1`` /
    # ``x-served-a: 200`` (cache hints, ms timings, status echoes) tripped
    # it. We now require the value to actually *look* like a sensor token:
    # a minimum length AND a token character-class (no spaces / free text),
    # OR a long value. Real Shape tokens are long encoded blobs, so this
    # keeps recall while rejecting short numeric/word noise.
    if status_code in (403, 429):
        for key in headers:
            kl = key.lower()
            # Shape's sensor headers have site-specific prefixes (x-<prefix>-a)
            # but always include the -a suffix for the primary sensor.
            if kl.startswith("x-") and kl.endswith("-a") and len(kl) <= 20:
                val = headers[key]
                if _looks_like_shape_sensor(val):
                    return ChallengeType.SHAPE

    return None


# Token characters seen in Shape sensor response values (base64url / hex /
# numeric, with a few separators). Notably excludes spaces, so free-text
# values like "no-cache" attributes or "200 OK"-style echoes never match.
_SHAPE_TOKEN_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.=/+"
)
# Encoding separators that an ordinary English word would not contain. A
# moderate-length value carrying one of these is much more likely an
# encoded sensor blob than a plain word.
_SHAPE_SEPARATORS = frozenset("-_.=/+")
# Minimum length for the short-token path. Short values (status codes, ms
# timings, cache hit counts, single words) are common on x-*-a headers from
# CDNs and must not be mistaken for a Shape sensor token.
_SHAPE_MIN_TOKEN_LEN = 8

# The statuses Akamai serves its behavioral page under: 200 to a new visitor
# (homedepot.com, chewy.com), 429 at chewy.com, and 403, Akamai's own block
# status, for which the generic-JS fallback below would otherwise take it.
_AKAMAI_BEHAVIORAL_STATUSES = (200, 403, 429)


def _looks_like_shape_sensor(val: str) -> bool:
    """Heuristic: does ``val`` resemble an F5 Shape sensor response token?

    Conservative tightening of the old "digit-leading OR len>40" rule.
    The value must be entirely token characters (no spaces / free text),
    and then either:

    - long (>40 chars) — the typical encoded sensor blob, OR
    - at least ``_SHAPE_MIN_TOKEN_LEN`` chars AND looks encoded: either
      digit-leading (a numeric sensor token) or containing an encoding
      separator (``-_.=/+``), which a plain English word would not.

    This rejects short numeric echoes (``200``), single words (``blocked``,
    ``redirect``), and free text, while still matching numeric tokens and
    base64url blobs that may start with a letter.
    """
    if not val:
        return False
    if not all(c in _SHAPE_TOKEN_CHARS for c in val):
        return False
    if len(val) > 40:
        return True
    if len(val) < _SHAPE_MIN_TOKEN_LEN:
        return False
    return val[0].isdigit() or any(c in _SHAPE_SEPARATORS for c in val)


# Shape's interstitial shows nothing: nordstrom.com on 2026-12-01 served a
# 255 KB document that was one script under an empty <title>, with 0 visible
# characters in 9 of 9 captures (issue #4).
_SHAPE_MAX_VISIBLE_CHARS = 1000


def is_shape_interstitial(body: str, body_lower: str | None = None) -> bool:
    """F5 Shape's interstitial, as opposed to a document quoting its markers.

    The markers are plain words, so wafer's README, its PyPI and GitHub pages
    and any article about Shape carry them too. Those were taken for the
    interstitial and handed to the browser, which waited the whole timeout for
    a marker that is part of the content. The interstitial is all script and
    no text, so a marker counts only in a body with next to no visible text.
    """
    if body_lower is None:
        body_lower = body.lower()
    if "istlwashere" not in body_lower and "_imp_apg_r_" not in body:
        return False
    if visible_text_length(body) >= _SHAPE_MAX_VISIBLE_CHARS:
        return False
    # Both real forms are running code: the interstitial's first statement,
    # window['istlWasHere'] = true, and a script loaded from /_imp_apg_r_/.
    # A short page or an app shell quoting the marker has it in text, a meta
    # tag or a data block.
    scripts = executable_scripts(body)
    return "istlwashere" in scripts or "_imp_apg_r_" in scripts


# Google's "unusual traffic" page (/sorry/index): a reCAPTCHA form posting
# back with the blocked URL in a hidden "continue" input. Served as 429 on
# the redirect, but a render can capture it under a 200 document, and as
# content it is a challenge whatever the status (2026-10-06).
_GOOGLE_SORRY_FORM_RE = re.compile(
    r"""<form[^>]*\bid=["']captcha-form["']""", re.IGNORECASE
)
_GOOGLE_SORRY_CONTINUE_RE = re.compile(
    r"""<input[^>]*\bname=["']continue["']""", re.IGNORECASE
)


def is_google_sorry_page(body: str) -> bool:
    """Whether *body* is Google's reCAPTCHA "unusual traffic" page: the form
    and its input as the page's own tags. A page quoting that markup in a
    comment, a script or a data block is not it (issue #4's class)."""
    if len(body) > 50_000 or "g-recaptcha" not in body:
        return False
    tags = markup_tags(body)
    return (
        _GOOGLE_SORRY_FORM_RE.search(tags) is not None
        and _GOOGLE_SORRY_CONTINUE_RE.search(tags) is not None
    )


def is_google_searchguard(body: str, url: str) -> bool:
    """Recognize Google's SearchGuard shell only on a Google search URL."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or parsed.path != "/search":
        return False
    if not re.fullmatch(r"(?:www\.)?google\.[a-z]{2,}(?:\.[a-z]{2,})?", host):
        return False
    if len(body) > 300_000:
        return False
    body_lower = body.lower()
    return all(
        marker in body_lower
        for marker in ("knitsail", "challenge_version", "sg_ss", "enablejs")
    )


# Reddit's gate copy, tolerant of a curly apostrophe or reflowed whitespace.
_REDDIT_BLOCK_COPY_RE = re.compile(r"blocked\s+by\s+network\s+security", re.IGNORECASE)
# Without a URL, a small page is only taken for Reddit's verification when it
# carries one of the titles Reddit has served for it.
_REDDIT_VERIFICATION_TITLE_RE = re.compile(
    r"<title>\s*reddit(?:\s*-\s*please\s+wait\s+for\s+verification)?\s*</title>",
    re.IGNORECASE,
)


_AKAMAI_DENIAL_TITLE = re.compile(
    r"<title>\s*Access to this page has been denied\.\s*</title>", re.IGNORECASE
)


# PerimeterX's captcha document: the element the captcha script mounts into
# plus the app id it is configured with. Both are on the page PerimeterX serves
# to a refused client and neither is on an ordinary page, so together they
# identify the document whatever the status. www.samsclub.com answers a product
# page with a 307 to /are-you-human, which returns this page as a plain 200
# (2026-12-06), so the 403/429 body markers never saw it.
# The sensor snippet (with the app id) is on ordinary protected pages, and so
# can a hidden px-captcha mount for a modal, so the document must also load the
# captcha script and be interstitial-sized (the captured one is 16 KB).
_PX_CAPTCHA_LOADER = re.compile(
    r"/captcha/captcha\.js|captcha\.px-(?:cdn|cloud)\.net", re.I
)
_PX_CAPTCHA_MAX_CHARS = 64 * 1024
_PX_CAPTCHA_ELEMENT = re.compile(r"""<div\b[^>]*\bid\s*=\s*["']px-captcha["']""", re.I)
_PX_APP_ID = re.compile(r"""_pxAppId\s*=\s*["']PX[0-9A-Za-z]+["']""")


def is_px_captcha_page(body: str) -> bool:
    """Whether *body* is PerimeterX's captcha interstitial, at any status.

    Structural on purpose: a page that merely mentions PerimeterX, quotes the
    ``px-captcha`` id inside escaped markup, or loads its sensor script is not
    a challenge. The captcha mount point, the app id and the captcha script
    must all be there, in a document no bigger than an interstitial.
    """

    if len(body) > _PX_CAPTCHA_MAX_CHARS:
        return False
    if "px-captcha" not in body or "_pxAppId" not in body:
        return False
    if not _PX_CAPTCHA_ELEMENT.search(body):
        return False
    # The app id and the captcha loader are the page's running code (the
    # loader may be a script src); a doc quoting the page has them in text or
    # a code sample (issue #4's class).
    scripts = executable_scripts(body, lowercase=False)
    return bool(_PX_APP_ID.search(scripts) and _PX_CAPTCHA_LOADER.search(scripts))


def is_akamai_denial(status_code: int, headers: dict[str, str], body: str) -> bool:
    """Mouser's explicit Akamai edge refusal, as distinct from its behavioral page.

    PerimeterX's block page has the same title, and a site can serve it
    through Akamai's edge; one carrying PerimeterX's cookies or markup is
    left to PerimeterX detection, which can solve it.
    """
    if not (
        status_code == 403
        and headers.get("server", "").lower() == "akamaighost"
        and bool(headers.get("x-reference-error", "").strip())
        and _AKAMAI_DENIAL_TITLE.search(body) is not None
    ):
        return False
    set_cookie = headers.get("set-cookie", "")
    if _has_cookie(set_cookie, "_px3") or _has_cookie(set_cookie, "_pxhd"):
        return False
    return not _px_block_markup(body, body.lower())


_AKAMAI_ACCESS_DENIED_TITLE = re.compile(
    r"<title[^>]*>\s*Access Denied\s*</title>", re.IGNORECASE
)


def is_akamai_access_denied_page(body: str) -> bool:
    """Whether *body* is the page itself: its title and its
    errors.edgesuite.net reference link."""
    return (
        len(body) < 4096
        and _AKAMAI_ACCESS_DENIED_TITLE.search(body) is not None
        and "errors.edgesuite.net" in html.unescape(body)
    )


def is_akamai_access_denied(
    status_code: int, headers: dict[str, str], body: str
) -> bool:
    """Akamai's own "Access Denied" page, from an edge running Bot Manager.

    To a session that already has Akamai's cookies it sets ``bm_s`` alone
    (api.shoppersdrugmart.ca from Linux, 2026-12-10), and went unflagged; the
    same page to a cold call sets ``bm_so`` too, which the header fast path
    catches. Keyed on the page as well as the edge's server name and the
    cookie: Bot Manager refreshes ``bm_s`` on the site's own answers too, and
    the edge can serve a 403 page of the site's. It cannot tell a Bot Manager
    denial from another Akamai rule's on a host Bot Manager covers: the page is
    the same.
    """
    return (
        status_code == 403
        and headers.get("server", "").lower() == "akamaighost"
        and _has_cookie(headers.get("set-cookie", ""), "bm_s")
        and is_akamai_access_denied_page(body)
    )


# The script of Akamai's refusal page: a random path on the page's own host and
# a UUID for a version.
_AKAMAI_REFUSAL_SCRIPT = re.compile(
    r"/[\w/-]+\?v=[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b"
)


def is_akamai_script_refusal(
    status_code: int, headers: dict[str, str], body: str
) -> bool:
    """Akamai's script refusal of a session that already has its cookies.

    A cold request's copy sets ``bm_so``, which the header fast path catches;
    a later one sets ``bm_s`` alone (www.ebay.com, 2026-12-12). ``bm_s`` comes
    with the site's own answers too, so the page has to load Akamai's script.
    """
    return (
        status_code in (403, 429)
        and headers.get("server", "").lower() == "akamaighost"
        and _has_cookie(headers.get("set-cookie", ""), "bm_s")
        and len(body) < 10_000
        and any(
            _AKAMAI_REFUSAL_SCRIPT.match(script_source(attributes))
            for attributes, _ in running_scripts(body)
        )
    )


def is_akamai_check_page(body: str | None) -> bool:
    """Whether *body* is Akamai's behavioral page, which any browser gets and
    clears by running it."""
    return any(
        marker in (body or "")[:10_000]
        for marker in ("sec-if-cpt", "behavioral-content")
    )


def akamai_turned_away(
    status_code: int, headers: dict[str, str], body: str | None
) -> bool:
    """Whether Akamai's edge refused the identity the request came with.

    A 403 or 429 with Bot Manager's script-detection cookies. Its behavioral
    page can carry the same status and is not one.
    """
    set_cookie = headers.get("set-cookie", "")
    return (
        status_code in (403, 429)
        and (
            _has_cookie(set_cookie, "bm_so")
            or (
                _has_cookie(set_cookie, "bm_s")
                and headers.get("server", "").lower() == "akamaighost"
            )
        )
        and not is_akamai_check_page(body)
    )


def detect_challenge(
    status_code: int, headers: dict[str, str], body: str, url: str | None = None
) -> ChallengeType | None:
    """Detect bot challenge type from HTTP response.

    Args:
        status_code: HTTP status code (int, not StatusCode object).
        headers: Response headers as {name: value} dict. Keys should be
            lowercase for consistent matching. Set-Cookie values may be
            semicolon-delimited or appear multiple times.
        body: Response body as decoded text.

    Returns:
        ChallengeType enum member, or None if no challenge detected.
    """
    set_cookie = headers.get("set-cookie", "")

    # A branded denial can set ordinary edge cookies and load scripts.
    # Identify the actual document before those generic signals.
    if is_akamai_denial(status_code, headers, body):
        logger.info("Challenge detected (body): akamai_denied (HTTP 403)")
        return ChallengeType.AKAMAI_DENIED

    if url is not None and is_google_searchguard(body, url):
        logger.info("Challenge detected: searchguard")
        return ChallengeType.SEARCHGUARD

    # Fast path: header-only detection (no body decode needed)
    result = _header_fast_path(status_code, headers, set_cookie)
    if result is not None:
        logger.info("Challenge detected (header): %s", result.value)
        return result

    if is_akamai_access_denied(status_code, headers, body):
        logger.info("Challenge detected (body): akamai (Access Denied page)")
        return ChallengeType.AKAMAI

    if is_akamai_script_refusal(status_code, headers, body):
        logger.info("Challenge detected (body): akamai (script refusal)")
        return ChallengeType.AKAMAI

    if url is not None and is_brave_challenge(body, url):
        logger.info("Challenge detected: brave")
        return ChallengeType.BRAVE

    # --- Inline-solvable challenges (cheapest first) ---

    # ACW (Alibaba Cloud WAF) — acw_sc__v2 marker in body
    if "acw_sc__v2" in body and "arg1" in body and _is_acw_page(body):
        logger.info("Challenge detected: acw")
        return ChallengeType.ACW

    # Proof-of-work gate — a home-grown SHA-256 puzzle served as a clean
    # HTTP 202 (redflagdeals.com, both hosts). The status is deliberately not
    # checked: to every status-based test the page is a success, which is
    # exactly how it slipped past the 403/429-gated generic-JS arm below and
    # reached callers as an empty document. The check is structural (small
    # body, the data object with its braces, the cookie write) so a page that
    # merely quotes the script - a bug report, docs/ref-pow.md itself - is not
    # taken for the gate.
    if is_pow_challenge(body):
        logger.info("Challenge detected: pow")
        return ChallengeType.POW

    # Cookie gate - a site-owned "Continue" page (fccid.io, as HTTP 200) whose
    # inline script writes a fixed cookie and reloads. Status-agnostic for
    # the same reason as the PoW gate; structural (small page, literal cookie
    # writes, then location.reload() in one inline script) so a page quoting
    # the script is not taken for it.
    if is_cookie_gate(body):
        logger.info("Challenge detected: cookie_gate")
        return ChallengeType.COOKIE_GATE

    # TMD (Alibaba) - punish page, status 200. Structural off Alibaba's own
    # hosts, like the PoW and cookie-gate arms, so a page quoting a punish URL
    # (an issue tracker page, 190 KB, 2026-12-01) is not sent to a browser
    # solve with nothing to solve (see is_tmd_challenge).
    if status_code == 200 and is_tmd_challenge(body, url, headers):
        logger.info("Challenge detected: tmd")
        return ChallengeType.TMD

    # Google's reCAPTCHA page, at any status (see is_google_sorry_page).
    if is_google_sorry_page(body):
        logger.info("Challenge detected: recaptcha (google sorry)")
        return ChallengeType.RECAPTCHA

    # Reddit anonymous-session gates. JSON endpoints return a large Shreddit
    # block template, while direct HTML navigation can return a small, valid
    # 200 verification form. The latter goes through the structural
    # verification parser so an ordinary successful Reddit page cannot become
    # a bootstrap loop. With the request URL known, a non-Reddit host is never
    # a Reddit gate and a Reddit host needs no wording match at all.
    reddit_host = None if url is None else reddit_solve_origin(url) is not None
    if reddit_host is not False:
        # Both markers: Shreddit's private or quarantined subreddit 403 pages
        # also start with theme-beta.
        if (
            status_code == 403
            and "theme-beta" in body[:4096].lower()
            and _REDDIT_BLOCK_COPY_RE.search(body) is not None
        ):
            logger.info("Challenge detected: reddit")
            return ChallengeType.REDDIT
        if (
            status_code == 200
            and (
                reddit_host
                # Bounded prefix: this runs on every 200 that reaches here.
                or _REDDIT_VERIFICATION_TITLE_RE.search(body[:4096]) is not None
            )
            and is_reddit_verification(body)
        ):
            logger.info("Challenge detected: reddit")
            return ChallengeType.REDDIT
        # The reCAPTCHA gate Reddit escalates to. Only a browser can clear it,
        # and as RECAPTCHA it is solved or reported, never returned as content.
        if status_code == 200 and reddit_host and is_reddit_captcha_gate(body):
            logger.info("Challenge detected: recaptcha (reddit gate)")
            return ChallengeType.RECAPTCHA

    # Amazon rate-limit captcha — status 200, small body, "Continue shopping".
    # On an Amazon host, or carrying Amazon's own captcha form: a store's cart
    # page with an Amazon Pay button, or wafer's CHANGELOG quoting the page,
    # says the same words (issue #4). Without a URL (a direct call) the words
    # alone still decide, as before.
    if status_code == 200 and len(body) < 50_000:
        body_lower = body.lower()
        if "continue shopping" in body_lower:
            names_amazon = "amazon" in body_lower or "amzn" in body_lower
            captcha_form = _AMAZON_CAPTCHA_FORM_RE.search(markup_tags(body_lower))
            if captcha_form is not None or (
                names_amazon and (url is None or _solvers._is_amazon_domain(url))
            ):
                logger.info("Challenge detected: amazon")
                return ChallengeType.AMAZON

    # --- Browser-solvable challenges ---

    # Cloudflare — body markers (fallback without cf-mitigated header)
    # CF challenges come on 403 and 503 (older configs omit cf-mitigated), and
    # on 429 when Cloudflare escalates a solved first stage to a second one
    # (stackoverflow.com, 2026-11-03). The browser's DOM reads (a render's
    # 403 fallback, the in-place checks) classify a body without its served
    # headers, so without 429 here that stage read as generic_js and never
    # got the Turnstile handler. The markers count only
    # as the page's own script or form (see _runs_cf_challenge).
    if status_code in (403, 429, 503) and _runs_cf_challenge(body):
        logger.info("Challenge detected (body): cloudflare")
        return ChallengeType.CLOUDFLARE

    # AWS WAF — aws-waf-token cookie + block status (202 = JS challenge)
    if _has_cookie(set_cookie, "aws-waf-token") and status_code in (
        202,
        403,
        405,
        429,
    ):
        logger.info("Challenge detected: awswaf")
        return ChallengeType.AWSWAF

    # AWS WAF — 202 with challenge body (gokuProps is the JS challenge SDK),
    # set in a script the page runs: a write-up quotes it in text.
    if (
        status_code == 202
        and ("gokuProps" in body or "awsWafCookieDomainList" in body)
        and _any_marker(
            executable_scripts(body, lowercase=False), _AWSWAF_CHALLENGE_GLOBALS
        )
    ):
        logger.info("Challenge detected (body): awswaf")
        return ChallengeType.AWSWAF

    # Akamai - _abck cookie + non-200 status with sensor markers in a script
    # the page runs (see _runs_akamai_sensor)
    if _has_cookie(set_cookie, "_abck") or _has_cookie(set_cookie, "ak_bmsc"):
        if status_code != 200 and _runs_akamai_sensor(body):
            logger.info("Challenge detected (body): akamai")
            return ChallengeType.AKAMAI
        # Akamai behavioral challenge — tiny challenge page
        if status_code in _AKAMAI_BEHAVIORAL_STATUSES and len(body) < 10_000:
            if ("sec-if-cpt" in body or "behavioral-content" in body) and (
                _akamai_behavioral_markup(body, both=False)
            ):
                logger.info("Challenge detected (body): akamai behavioral")
                return ChallengeType.AKAMAI

    # The same behavioral page without either cookie: chewy.com serves it that
    # way (2026-10-06, a 2.4KB 200 setting only device-id), and it went
    # undetected and was returned as the product page. Matched on both markers
    # together, which no ordinary page carries. Not only at 200: under 429 or
    # 403 the generic-JS fallback below took it, and the generic wait reports
    # success on any page that goes quiet.
    if (
        status_code in _AKAMAI_BEHAVIORAL_STATUSES
        and len(body) < 10_000
        and "sec-if-cpt" in body
        and "behavioral-content" in body
        and _akamai_behavioral_markup(body, both=True)
    ):
        logger.info("Challenge detected (body): akamai behavioral")
        return ChallengeType.AKAMAI

    # Akamai Bot Manager's bm-verify interstitial (www.amazon.co.uk,
    # 2026-11-03): a 200 page that posts a token and a trivial proof of work,
    # then reloads (see is_akamai_interstitial). Returned as content before;
    # the session answers it inline, and a browser clears it by loading it.
    if is_akamai_interstitial(body):
        logger.info("Challenge detected (body): akamai interstitial")
        return ChallengeType.AKAMAI

    # Compute body_lower once for all remaining case-insensitive checks
    body_lower = body.lower()

    # F5 Shape body markers — checked on any status code because Shape
    # returns 200 for interstitial challenge pages (nordstrom.com). Only in a
    # body with next to no visible text: a page quoting a marker is content.
    if is_shape_interstitial(body, body_lower):
        logger.info("Challenge detected (body): shape")
        return ChallengeType.SHAPE

    # eBay's splash challenge, served as a 200 after a 307 (see
    # is_ebay_splash_challenge). A browser clears it on its own.
    if is_ebay_splash_challenge(body):
        logger.info("Challenge detected (body): ebay splash")
        return ChallengeType.GENERIC_JS

    # eBay's captcha page, also a 200, reached by a 307 or asked for
    # directly (see is_ebay_captcha). A type of its own: the page does not
    # say which captcha it will show, so the browser handler solves whichever
    # widget it renders. Only in a body served as a page, as for Fastly's below.
    if _is_ebay_captcha_page(body_lower):
        from wafer._base import _is_challengeable_content_type

        if _is_challengeable_content_type(headers.get("content-type", "")):
            logger.info("Challenge detected (body): ebay captcha")
            return ChallengeType.EBAY_CAPTCHA

    # Fastly's client challenge, on any status (seen only as a 200; see
    # is_fastly_challenge). Ahead of the 403/429 generic-JS fallback, whose
    # wait reports success on a page that has merely gone quiet. Only in a
    # body served as a page, as the session classifies: render's check of what
    # it returns reads a JSON or text resource's own bytes, where a saved
    # interstitial is a string.
    if is_fastly_challenge(body, body_lower):
        from wafer._base import _is_challengeable_content_type

        if _is_challengeable_content_type(headers.get("content-type", "")):
            logger.info("Challenge detected (body): fastly")
            return ChallengeType.FASTLY

    # Discourse hosting's interstitial (see is_discourse_challenge), on any
    # status (seen as a 403). Ahead of the generic-JS fallback, which took it
    # before: its handler waits for the clearance cookie, not for a page that
    # goes quiet. Only in a body served as a page, as for Fastly's.
    if is_discourse_challenge(body, body_lower):
        from wafer._base import _is_challengeable_content_type

        if _is_challengeable_content_type(headers.get("content-type", "")):
            logger.info("Challenge detected (body): discourse")
            return ChallengeType.DISCOURSE

    # Radware Bot Manager — checked on any status code, and ahead of the
    # 403/429 block below so the generic-JS fallback can never swallow a
    # Radware block that arrives as 403. The measured gojobs.gov.on.ca
    # deployment serves it as a plain HTTP 200: the origin answers the first
    # request with a 302 that sets the __uzm* cookies, then redirects to
    # validate.perfdrive.com, which returns the captcha template as 200. To a
    # caller that is a clean, ordinary success — which is exactly why this
    # needs a body check rather than a status or header one.
    if _matches_radware_markers(body_lower):
        logger.info("Challenge detected (body): radware")
        return ChallengeType.RADWARE

    # PerimeterX's captcha document, on any status (see is_px_captcha_page).
    if is_px_captcha_page(body):
        logger.info("Challenge detected (body): perimeterx")
        return ChallengeType.PERIMETERX

    # Body-based detection for 403/429
    if status_code in (403, 429):

        # Cloudflare WAF *block* (Error 1020 and the 100x IP bans) — a
        # denial, not a challenge. Cloudflare serves its static error
        # stylesheet on every error page, while a real interstitial always
        # loads /cdn-cgi/challenge-platform/... to run the challenge. That
        # pair — error stylesheet present, challenge script absent — is what
        # separates "the request matched a rule" from "prove you're a
        # browser", and only the second one is solvable. The JS-detections
        # beacon Cloudflare injects into the block page is not a challenge
        # script (see loads_cf_challenge_platform). The stylesheet counts as
        # one the page loads: a page naming it is not Cloudflare's, and this
        # verdict is terminal.
        if (
            status_code == 403
            and _CF_ERROR_STYLESHEET in body_lower
            and _CF_ERROR_STYLESHEET in loaded_resources(body_lower)
            and not loads_cf_challenge_platform(body_lower)
            and "cf_chl" not in body_lower
        ):
            logger.info("Challenge detected (body): cloudflare_block")
            return ChallengeType.CLOUDFLARE_BLOCK

        # From here on, each vendor's markers count only where the page acts
        # on them (see _page_acts_on).

        # Akamai body markers — bazadebezolkohpepadr is the obfuscated
        # global variable set by Akamai Bot Manager's sensor script.
        # Only match the sensor marker, not the company name (which
        # appears on CDN docs, privacy policies, and branded error pages).
        if status_code == 403 and _page_acts_on(
            body, body_lower, ("bazadebezolkohpepadr",)
        ):
            logger.info("Challenge detected (body): akamai")
            return ChallengeType.AKAMAI

        if _page_acts_on(body, body_lower, _DATADOME_MARKERS, files=_DATADOME_FILES):
            logger.info("Challenge detected (body): datadome")
            return ChallengeType.DATADOME

        # PerimeterX (also 429 — DigiKey returns 429 with PX challenge)
        if _px_block_markup(body, body_lower):
            logger.info("Challenge detected (body): perimeterx")
            return ChallengeType.PERIMETERX

        # Imperva: its loader or globals, or the reese interstitial's hooks
        # (whose page can name the loader only in a CSS url).
        if _page_acts_on(body, body_lower, _IMPERVA_MARKERS) or (
            _imperva_hooks_run(body_lower)
        ):
            logger.info("Challenge detected (body): imperva")
            return ChallengeType.IMPERVA

        # Kasada: modern Kasada uses p.js via double-UUID paths, legacy uses
        # ips.js; both pages set the KPSDK global first.
        if _page_acts_on(body, body_lower, _KASADA_MARKERS, files=_KASADA_FILES):
            logger.info("Challenge detected (body): kasada")
            return ChallengeType.KASADA

        if _page_acts_on(body, body_lower, _AWSWAF_MARKERS):
            logger.info("Challenge detected (body): awswaf")
            return ChallengeType.AWSWAF

        # Arkose Labs (FunCaptcha)
        if _page_acts_on(body, body_lower, _ARKOSE_MARKERS, _ARKOSE_ELEMENT_MARKERS):
            logger.info("Challenge detected (body): arkose")
            return ChallengeType.ARKOSE

        # hCaptcha — checkbox/image CAPTCHA on login/gate pages
        if _page_acts_on(
            body, body_lower, _HCAPTCHA_MARKERS, _HCAPTCHA_ELEMENT_MARKERS
        ):
            logger.info("Challenge detected (body): hcaptcha")
            return ChallengeType.HCAPTCHA

        # reCAPTCHA — checkbox/invisible CAPTCHA
        if _page_acts_on(
            body, body_lower, _RECAPTCHA_MARKERS, _RECAPTCHA_ELEMENT_MARKERS
        ):
            logger.info("Challenge detected (body): recaptcha")
            return ChallengeType.RECAPTCHA

        # Generic JS fallback — 403/429 with a script of the page's own that
        # runs + small body (see has_page_script). Cloudflare's injected
        # scripts are not the page's: an origin's plain 403 carrying only
        # those is a refusal, not a challenge.
        if len(body) < 50_000 and has_page_script(body_lower):
            logger.info("Challenge detected: generic_js")
            return ChallengeType.GENERIC_JS

    # Imperva interstitials — served as HTTP 200, detected by structural
    # markers, never by locale-dependent text. The _Incapsula_Resource
    # path is the Imperva resource loader, but it appears on BOTH the
    # interstitial AND real protected pages (which embed the reese84
    # sensor script via the same path). So the marker alone is not enough
    # — matching it on every page would cause false re-detection after a
    # solve. NOTE: the x-cdn header is likewise insufficient (real
    # Imperva-CDN pages carry it too). The interstitial is distinguished
    # from a real page by either of two body-only signals:
    #   1. a tiny body (<5KB) — the classic Incapsula "Request
    #      unsuccessful" block page, AND
    #   2. interstitial-only JS hooks from the modern reese "Pardon Our
    #      Interruption" template (e.g. realtor.ca, ~6.4KB). These hooks
    #      never appear on real content pages, so they hold at any size, as
    #      long as one is in a script the page runs (see _imperva_hooks_run).
    if status_code == 200 and "_incapsula_resource" in body_lower:
        small_loader = len(body) < 5_000 and (
            "_incapsula_resource" in loaded_resources(body_lower)
            or "_incapsula_resource" in executable_scripts(body_lower)
        )
        if small_loader or _imperva_hooks_run(body_lower):
            logger.info("Challenge detected (body): imperva interstitial")
            return ChallengeType.IMPERVA

    # Arkose Labs on 200 — embedded enforcement widget on login/signup pages.
    # The widget is loaded by a script; a page that names Arkose in its text
    # or links to it is not one.
    if status_code == 200 and len(body) < 100_000:
        if _any_marker(body_lower, _ARKOSE_MARKERS) and _any_marker(
            executable_scripts(body_lower), _ARKOSE_MARKERS
        ):
            logger.info("Challenge detected (body): arkose")
            return ChallengeType.ARKOSE

    # GeeTest v4 — slide CAPTCHA on login/rate-limit pages.
    # Only trigger on small pages (<100KB) to avoid false positives on
    # normal pages that embed GeeTest as an optional form component, and only
    # when a script the page runs loads or calls it: GeeTest's own deployment
    # guide (docs.geetest.com, 62 KB, 2026-12-09) names gt4.js and
    # initGeetest4 in text, code samples and download links only.
    if (
        status_code == 200
        and len(body) < 100_000
        and _any_marker(body_lower, _GEETEST_MARKERS)
        and _any_marker(executable_scripts(body_lower), _GEETEST_MARKERS)
    ):
        logger.info("Challenge detected (body): geetest")
        return ChallengeType.GEETEST


    return None
