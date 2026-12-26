"""Fingerprint management: profile selection, rotation, pinning, sec-ch-ua."""

import logging
import platform
import re
import struct

from wreq import Emulation, Platform

logger = logging.getLogger("wafer")

# ---------------------------------------------------------------------------
# sec-ch-ua GREASE algorithm (from Chromium source)
# https://source.chromium.org/chromium/chromium/src/+/main:
#   components/embedder_support/user_agent_utils.cc
# ---------------------------------------------------------------------------

_GREASY_CHARS = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"]
_GREASED_VERSIONS = ["8", "99", "24"]
_BRAND_ORDER = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
]


def generate_sec_ch_ua(
    major_version: int, brand: str = "Google Chrome"
) -> str:
    """Generate sec-ch-ua header matching Chrome's deterministic GREASE algorithm.

    Seeded by the Chrome major version number:
    - Brand name: "Not" + char1 + "A" + char2 + "Brand"
    - Brand version: cycles through ["8", "99", "24"]
    - Brand order: 3 brands shuffled via permutation table
      (shuffled[order[i]] = brands[i])
    """
    seed = major_version

    char1 = _GREASY_CHARS[seed % 11]
    char2 = _GREASY_CHARS[(seed + 1) % 11]
    grease_brand = f"Not{char1}A{char2}Brand"
    grease_version = _GREASED_VERSIONS[seed % 3]

    brands = [
        (grease_brand, grease_version),
        ("Chromium", str(major_version)),
        (brand, str(major_version)),
    ]

    order = _BRAND_ORDER[seed % 6]
    shuffled: list[tuple[str, str]] = [("", "")] * 3
    for i in range(3):
        shuffled[order[i]] = brands[i]

    return ", ".join(f'"{b}";v="{v}"' for b, v in shuffled)


def sec_ch_ua(major_version: int, brand: str = "Google Chrome") -> str:
    """Public: build a ``sec-ch-ua`` header value for a Chromium browser.

    Supported, stable wrapper over the internal Chrome GREASE algorithm.
    Pass ``brand="Microsoft Edge"`` for an Edge identity (Chrome and Edge
    share the GREASE ordering; only the brand token differs). Firefox and
    Safari send no ``sec-ch-ua`` at all, so this is Chromium-only.
    """
    return generate_sec_ch_ua(major_version, brand=brand)


# ---------------------------------------------------------------------------
# Platform detection (for sec-ch-ua-platform)
# ---------------------------------------------------------------------------

def _detect_platform() -> str:
    """Detect host platform for sec-ch-ua-platform header."""
    system = platform.system()
    if system == "Darwin":
        return '"macOS"'
    if system == "Linux":
        return '"Linux"'
    if system == "Windows":
        return '"Windows"'
    return '"Windows"'


_HOST_PLATFORM = _detect_platform()


# UA-reduced platform tokens. Chrome's User-Agent Reduction freezes these
# strings (e.g. macOS always reports "Intel Mac OS X 10_15_7" even on Apple
# Silicon), so they match what wreq's Chrome Emulation puts on the wire.
_UA_PLATFORM_TOKENS = {
    "Darwin": "Macintosh; Intel Mac OS X 10_15_7",
    "Windows": "Windows NT 10.0; Win64; x64",
    "Linux": "X11; Linux x86_64",
    "ChromeOS": "X11; CrOS x86_64 14541.0.0",
}


def is_chromeos_user_agent(user_agent: str | None) -> bool:
    """Whether *user_agent* is Chrome's on Chrome OS."""
    return "(X11; CrOS " in (user_agent or "")


def host_user_agent(major_version: int, system: str | None = None) -> str:
    """Build a UA-reduced Chrome User-Agent string for the host platform, or
    for *system*, a key of ``_UA_PLATFORM_TOKENS``.

    Chrome's UA Reduction freezes the platform token and collapses the
    version to ``MAJOR.0.0.0``, so this reproduces what wreq's Chrome
    Emulation sends. Used by the native-TLS fallback transport, which has
    to supply its own UA (urllib doesn't go through wreq's Emulation).
    """
    token = _UA_PLATFORM_TOKENS.get(
        system or platform.system(), _UA_PLATFORM_TOKENS["Windows"]
    )
    return (
        f"Mozilla/5.0 ({token}) AppleWebKit/537.36 (KHTML, like Gecko) "
        f"Chrome/{major_version}.0.0.0 Safari/537.36"
    )


# Firefox freezes the macOS token at "Intel Mac OS X 10.15" (no "_7"),
# unlike the Chromium "Intel Mac OS X 10_15_7". Wire-verified 2026-06-12.
# Linux is the Ubuntu build's token, which wreq's Firefox 133+ profiles send
# on a Linux platform (checked 2026-09-24).
_FIREFOX_UA_PLATFORM_TOKENS = {
    "Darwin": "Macintosh; Intel Mac OS X 10.15",
    "Windows": "Windows NT 10.0; Win64; x64",
    "Linux": "X11; Ubuntu; Linux x86_64",
}


def emulation_user_agent(emulation: Emulation) -> str | None:
    """Reconstruct the User-Agent wreq sends for an Emulation, for the host.

    Follows the real browsers' UA shape, which wreq's current profiles
    (Chrome154, Edge148, Firefox152) send too:

    - Chrome: ``...Chrome/{major}.0.0.0 Safari/537.36`` (UA-reduced)
    - Edge:   ``...Chrome/{major}.0.0.0 Safari/537.36 Edg/{major}.0.0.0``
    - Firefox:``Mozilla/5.0 ({token}; rv:{major}.0) Gecko/20100101
      Firefox/{major}.0``

    Returns ``None`` for families wafer doesn't reconstruct here (Safari,
    Opera, OkHttp - those use their own identity modules or aren't UA-stamped
    from this path). Edge UA-reduces the ``Edg/`` token like Chrome's
    (Microsoft's user-agent guidance shows ``Edg/120.0.0.0``); its real build
    travels only in ``sec-ch-ua-full-version[-list]``.

    Sessions send this UA themselves rather than wreq's, whose literals are
    wrong for some profiles (Edge134-141 omit ``Edg/`` and ``Safari/537.36``,
    Edge146/147 carry the full build, Firefox139 says ``rv:136.0`` on
    Linux/Windows), so it has to be the real browser's.
    """
    family = emulation_family(emulation)
    ver = presented_major_version(emulation)
    if ver is None:
        return None
    if family == "chrome":
        return host_user_agent(ver)
    if family == "edge":
        return f"{host_user_agent(ver)} Edg/{ver}.0.0.0"
    if family == "firefox":
        token = _FIREFOX_UA_PLATFORM_TOKENS.get(
            platform.system(), _FIREFOX_UA_PLATFORM_TOKENS["Windows"]
        )
        return (
            f"Mozilla/5.0 ({token}; rv:{ver}.0) "
            f"Gecko/20100101 Firefox/{ver}.0"
        )
    return None


# ---------------------------------------------------------------------------
# High-entropy Client Hints (Sec-CH-UA-Arch, Bitness, Full-Version, etc.)
# Real Chrome sends these after a site requests them via Accept-CH /
# Critical-CH.  Cloudflare (manta.com) and other strict WAFs require
# them for cf_clearance cookie replay.
# ---------------------------------------------------------------------------

def _detect_arch() -> str:
    """Detect CPU architecture for Sec-CH-UA-Arch."""
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        return '"arm"'
    return '"x86"'


def _detect_bitness() -> str:
    """Detect pointer size for Sec-CH-UA-Bitness."""
    return f'"{struct.calcsize("P") * 8}"'


def _detect_platform_version() -> str:
    """Detect OS version for Sec-CH-UA-Platform-Version."""
    system = platform.system()
    if system == "Darwin":
        # Chrome uses NSProcessInfo.processInfo.operatingSystemVersion,
        # which returns the macOS marketing version (e.g. "26.2.0"),
        # NOT the Darwin kernel version (platform.release()).
        ver = platform.mac_ver()[0]  # e.g. "26.2" or "15.2.1"
        if not ver:
            return '"15.0.0"'
        parts = ver.split(".")
        major = parts[0]
        minor = parts[1] if len(parts) > 1 else "0"
        patch = parts[2] if len(parts) > 2 else "0"
        return f'"{major}.{minor}.{patch}"'
    if system == "Linux":
        # Chrome reports no version on Linux, whatever the kernel:
        # GetPlatformVersion() returns an empty string under IS_LINUX
        # (components/embedder_support/user_agent_utils.cc). wafer sent the
        # kernel's (7.0.0 in a container), which no Linux Chrome sends; stock
        # Google Chrome 157 in the same container reported "" (2026-11-04).
        return '""'
    if system == "Windows":
        return f'"{_windows_platform_version()}"'
    return '"10.0.0"'


# Chrome's Sec-CH-UA-Platform-Version on Windows is the
# Windows.Foundation.UniversalApiContract version, not the Windows build
# (GetUniversalApiContractVersion in user_agent_utils.cc): Windows 11 23H2
# reports "15.0.0", 24H2 "19.0.0". Builds before RS5 (17763) have no registry
# value and map by build, RS4 covering 17134-17762 (base/win/
# windows_version.cc); from RS5 on, a failed read reports the highest version
# Chrome knows.
_PRE_RS5_CONTRACTS = {10240: 1, 10586: 2, 14393: 3, 15063: 4, 16299: 5, 17134: 6}
_RS5_BUILD = 17763
_HIGHEST_KNOWN_CONTRACT = 19


def _windows_platform_version() -> str:
    try:
        build = int(platform.version().split(".")[2])
    except (IndexError, ValueError):
        build = 0
    if build and build < _RS5_BUILD:
        major = max(
            (v for b, v in _PRE_RS5_CONTRACTS.items() if b <= build), default=1
        )
        return f"{major}.0.0"
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\WindowsRuntime\WellKnownContracts",
            0,
            winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY,
        ) as key:
            value, _kind = winreg.QueryValueEx(
                key, "Windows.Foundation.UniversalApiContract"
            )
        value = int(value)
        return f"{(value >> 16) & 0xFFFF}.{value & 0xFFFF}.0"
    except Exception:
        return f"{_HIGHEST_KNOWN_CONTRACT}.0.0"


# Chrome full version format: MAJOR.0.BUILD.PATCH
# Real stable-channel build numbers from versionhistory.googleapis.com. Older
# entries are each major's first stable release; newer ones are whichever
# stable build was current when the entry was added.
_CHROME_BUILDS: dict[int, tuple[int, int]] = {
    130: (6723, 58),
    131: (6778, 69),
    132: (6834, 83),
    133: (6943, 33),
    134: (6998, 35),
    135: (7049, 42),
    136: (7103, 49),
    137: (7151, 37),
    138: (7204, 46),
    139: (7258, 42),
    140: (7339, 34),
    141: (7390, 47),
    142: (7444, 48),
    143: (7499, 52),
    144: (7559, 46),
    145: (7632, 46),
    146: (7680, 31),
    147: (7727, 24),
    148: (7778, 217),
    149: (7827, 201),
    150: (7871, 182),
    151: (7922, 176),
    152: (7977, 85),
    # 153.0.8010.53 is the build the Chrome153 profile was wire-verified
    # against (2026-09-24, Google Chrome on macOS): identical JA4 and sec-ch-ua.
    153: (8010, 53),
    # 154.0.8037.93 is the build the Chrome154 profile was wire-verified
    # against (2026-10-05, Google Chrome on macOS).
    154: (8037, 93),
    # 155-159 are presented over the Chrome154 profile (see
    # _WIRE_IDENTICAL_RELEASES). 155 and 156 are macOS's last stable builds;
    # 157.0.8103.38 is in the stable history of macOS, Linux and Windows, and
    # is what Linux stable reported in its client hints (2026-11-03).
    # 158.0.8127.88 is the one stable build served to all three on
    # 2026-11-24: all of Linux's rollout, a quarter of macOS's and Windows'.
    155: (8059, 86),
    156: (8078, 81),
    157: (8103, 38),
    158: (8127, 88),
    # 159.0.8154.58 is the stable build served to macOS, Windows and Linux on
    # 2026-12-09 (all of Linux's rollout; macOS and Windows mostly got .59).
    159: (8154, 58),
}

# Fallback for versions outside the lookup table. Below it, wreq's old
# profiles (Chrome100-129) follow the 130-era rate of about 61 builds a major.
# Above it, builds come from the newest real entries: Chrome's build numbers
# rose 19-25 a major from 154 to 158, so the 61 step put 159 near 8492 when the
# real 159 is 8154 (versionhistory, 2026-11-24). The real 160 is 8195
# (2026-12-09), above this estimate's 8178.
_FULL_VERSION_ANCHOR = (130, 6723, 58)
_CHROME_BUILDS_DEFAULT_MAJOR = max(_CHROME_BUILDS)
_NEWER_BUILD_SPAN = 4


def _full_version(major: int) -> str:
    """Return a real Chrome full version string, or a plausible approximation."""
    if major in _CHROME_BUILDS:
        build, patch = _CHROME_BUILDS[major]
        return f"{major}.0.{build}.{patch}"
    newest = _CHROME_BUILDS_DEFAULT_MAJOR
    base = newest - _NEWER_BUILD_SPAN
    if major > newest and base in _CHROME_BUILDS:
        newest_build, newest_patch = _CHROME_BUILDS[newest]
        step = (newest_build - _CHROME_BUILDS[base][0]) / _NEWER_BUILD_SPAN
        build = round(newest_build + (major - newest) * step)
        return f"{major}.0.{build}.{newest_patch}"
    anchor_major, anchor_build, anchor_patch = _FULL_VERSION_ANCHOR
    build = anchor_build + (major - anchor_major) * 61
    return f"{major}.0.{build}.{anchor_patch}"


# Microsoft Edge full-version format: MAJOR.0.BUILD.PATCH. The Edge build
# series is DISTINCT from Chrome's (Edge 147 = 147.0.3912.x, Chrome 147 =
# 147.0.7727.x) even though both share the same Chromium MAJOR. Real
# first-stable Edge build numbers from the Microsoft Update Catalog /
# Edge release notes. Used ONLY for the "Microsoft Edge" brand in
# sec-ch-ua-full-version[-list]; the "Chromium" brand keeps the shared Chrome
# build (_CHROME_BUILDS), because Edge IS that Chromium under the hood.
# IMPORTANT: refresh this alongside _CHROME_BUILDS when bumping wreq (see
# CLAUDE.md "When upgrading wreq").
_EDGE_BUILDS: dict[int, tuple[int, int]] = {
    122: (2365, 66),
    127: (2651, 74),
    131: (2903, 48),
    134: (3124, 51),
    135: (3179, 54),
    136: (3240, 50),
    137: (3296, 68),
    138: (3351, 55),
    139: (3405, 86),
    140: (3485, 54),
    141: (3537, 57),
    142: (3595, 53),
    143: (3650, 66),
    144: (3719, 82),
    145: (3800, 58),
    146: (3856, 109),
    147: (3912, 51),
    148: (3967, 96),   # Edge 148 stable (MS Edge update API); wreq's Edge148
                       # UA is reduced to 148.0.0.0 so the build can't be
                       # wire-read - the full build lives only in wafer's
                       # generated full-version-list, which needs a real one.
}

# Linear-approximation fallback for Edge majors not in the table (same
# pattern as Chrome's). Anchor on Edge147 -> 3912; the Edge build series
# advances ~55-56 per major across the recent range (3856->3912->3967->4022).
_EDGE_VERSION_ANCHOR = (147, 3912, 51)
_EDGE_BUILD_STEP = 56


def _edge_full_version(major: int) -> str:
    """Return a real Edge full version string, or a plausible approximation.

    The "Microsoft Edge" brand carries Edge's OWN build, not Chrome's.
    """
    if major in _EDGE_BUILDS:
        build, patch = _EDGE_BUILDS[major]
        return f"{major}.0.{build}.{patch}"
    anchor_major, anchor_build, anchor_patch = _EDGE_VERSION_ANCHOR
    build = anchor_build + (major - anchor_major) * _EDGE_BUILD_STEP
    return f"{major}.0.{build}.{anchor_patch}"


def _brand_full_version(family: str | None, major: int) -> str:
    """Full version for a family's primary brand (Edge build for Edge, else Chrome)."""
    if family == "edge":
        return _edge_full_version(major)
    return _full_version(major)


def full_version(major: int) -> str:
    """Public: a real Chrome full version (``MAJOR.0.BUILD.PATCH``) for ``major``.

    Supported, stable wrapper over the internal Chrome build-number table.
    Returns the real first-stable build number when known, or a plausible
    linear approximation for versions outside the table.
    """
    return _full_version(major)


def generate_sec_ch_ua_full_version_list(
    major_version: int,
    brand: str = "Google Chrome",
    full_version_override: str | None = None,
    brand_full_version: str | None = None,
) -> str:
    """Generate Sec-CH-UA-Full-Version-List with full version numbers.

    The "Chromium" brand always carries the shared Chromium build
    (*full_version_override* if given -- e.g. a real ``browser.version``
    like ``"145.0.7632.117"`` -- else the static Chrome build table).

    *brand_full_version* sets the version for the *primary* brand
    (e.g. "Microsoft Edge") independently. Edge ships a DISTINCT build
    number from the Chromium it embeds (Edge147 = 147.0.3912.51 while
    Chromium147 = 147.0.7727.24), so the Edge brand must NOT inherit the
    Chromium build. When omitted, the primary brand uses the Chromium
    version (correct for "Google Chrome", whose build IS the Chromium one).
    """
    seed = major_version
    chromium_ver = full_version_override or _full_version(major_version)
    primary_ver = brand_full_version or chromium_ver

    char1 = _GREASY_CHARS[seed % 11]
    char2 = _GREASY_CHARS[(seed + 1) % 11]
    grease_brand = f"Not{char1}A{char2}Brand"
    grease_version = _GREASED_VERSIONS[seed % 3]
    grease_full = f"{grease_version}.0.0.0"

    brands = [
        (grease_brand, grease_full),
        ("Chromium", chromium_ver),
        (brand, primary_ver),
    ]

    order = _BRAND_ORDER[seed % 6]
    shuffled: list[tuple[str, str]] = [("", "")] * 3
    for i in range(3):
        shuffled[order[i]] = brands[i]

    return ", ".join(f'"{b}";v="{v}"' for b, v in shuffled)


_HOST_ARCH = _detect_arch()
_HOST_BITNESS = _detect_bitness()
_HOST_PLATFORM_VERSION = _detect_platform_version()

# Chrome OS's stable releases: the Chrome build and the platform version each
# reports. After 152 it has only even versions (docs/ref-headless.md).
_CHROMEOS_BUILDS: dict[int, tuple[str, str]] = {
    144: ("144.0.7559.264", "16503.97.0"),
    145: ("145.0.7632.216", "16552.59.0"),
    146: ("146.0.7680.199", "16581.61.0"),
    147: ("147.0.7727.147", "16610.57.0"),
    148: ("148.0.7778.263", "16640.61.0"),
    149: ("149.0.7827.238", "16667.62.0"),
    150: ("150.0.7871.323", "16700.74.0"),
    151: ("151.0.7922.221", "16733.57.0"),
    152: ("152.0.7977.132", "16765.51.0"),
    154: ("154.0.8037.154", "16805.36.0"),
    156: ("156.0.8078.102", "16836.33.0"),
    158: ("158.0.8127.138", "16868.42.0"),
}


def chromeos_version(major: int) -> int:
    """The Chrome OS release that presents Chrome *major*: the newest one no
    newer than it, or *major* itself below the oldest known."""
    return max((known for known in _CHROMEOS_BUILDS if known <= major), default=major)


def chromeos_full_version(major: int) -> str:
    """Chrome's full version on Chrome OS release *major*."""
    release = _CHROMEOS_BUILDS.get(major)
    return release[0] if release else _full_version(major)


def _hint_platform(user_agent: str | None, major: int) -> tuple[str, str]:
    """``sec-ch-ua-platform`` and its version, quoted, for a browser that sends
    *user_agent*: Chrome OS's when that says so, else the host's. A Chrome
    with no Chrome OS build of its own gets the newest one before it."""
    if not is_chromeos_user_agent(user_agent):
        return _HOST_PLATFORM, _HOST_PLATFORM_VERSION
    release = _CHROMEOS_BUILDS.get(
        chromeos_version(major), _CHROMEOS_BUILDS[min(_CHROMEOS_BUILDS)]
    )
    return '"Chrome OS"', f'"{release[1]}"'


# navigator.platform values per OS (for CDP Emulation.setUserAgentOverride).
_NAVIGATOR_PLATFORM: dict[str, str] = {
    "Darwin": "MacIntel",
    "Windows": "Win32",
    "Linux": "Linux x86_64",
}


def _parse_header_brands(header_str: str) -> list[dict[str, str]]:
    """Parse a ``sec-ch-ua`` style header into ``[{"brand": ..., "version": ...}]``.

    Expected format: ``'"BrandA";v="VerA", "BrandB";v="VerB"'``.
    """
    brands: list[dict[str, str]] = []
    for entry in header_str.split(", "):
        parts = entry.split(";v=", 1)
        if len(parts) != 2:
            continue
        brands.append({
            "brand": parts[0].strip('"'),
            "version": parts[1].strip('"'),
        })
    return brands


def cdp_ua_metadata(
    ua: str, browser_version: str | None = None,
) -> dict:
    """Build the ``Emulation.setUserAgentOverride`` params for CDP.

    Returns a dict ready to pass to ``cdp.send("Emulation.setUserAgentOverride", ...)``.

    *browser_version* is the real full Chrome version from
    ``browser.version`` (e.g. ``"145.0.7632.117"``).  Chrome's UA
    string uses the reduced format (``MAJOR.0.0.0``), so the full
    version can't be extracted from it.  When provided, it's used for
    ``fullVersionList`` and ``fullVersion`` so ``getHighEntropyValues()``
    returns values consistent with the actual browser binary. A Chrome OS
    user agent takes the build that release has instead.
    """
    major = chrome_version_from_ua(ua)
    if major is None:
        major = _CHROME_BUILDS_DEFAULT_MAJOR

    # Use real browser version for fullVersionList (high-entropy).
    # Falls back to our build-number table when browser_version
    # isn't available (e.g. TLS-only usage).
    if is_chromeos_user_agent(ua) and major in _CHROMEOS_BUILDS:
        real_full = chromeos_full_version(major)
    else:
        real_full = browser_version or _full_version(major)
    full_version_list = generate_sec_ch_ua_full_version_list(
        major, full_version_override=real_full,
    )

    system = "Linux" if is_chromeos_user_agent(ua) else platform.system()
    nav_platform = _NAVIGATOR_PLATFORM.get(system, "Linux x86_64")
    hint_platform, hint_platform_version = _hint_platform(ua, major)

    return {
        "userAgent": ua,
        "platform": nav_platform,
        "userAgentMetadata": {
            "brands": _parse_header_brands(generate_sec_ch_ua(major)),
            "fullVersionList": _parse_header_brands(full_version_list),
            "fullVersion": real_full,
            "platform": hint_platform.strip('"'),
            "platformVersion": hint_platform_version.strip('"'),
            "architecture": _HOST_ARCH.strip('"'),
            "bitness": _HOST_BITNESS.strip('"'),
            "model": "",
            "mobile": False,
            "wow64": False,
            "formFactors": ["Desktop"],
        },
    }


# ---------------------------------------------------------------------------
# Browser-family classification
# ---------------------------------------------------------------------------
#
# wreq's Emulation enum spans several browser families (Chrome, Edge,
# Firefox, Opera, Safari). repr(Emulation.XxxNNN) is "Profile.XxxNNN", so
# the family + version can be derived from the repr string. Chrome and Edge
# are Chromium-based (they send sec-ch-ua client hints); Firefox and Safari
# are not (no client hints at all). Each family also has its own navigation
# Accept / Accept-Language envelope.

# Family name -> sec-ch-ua brand token (None = wafer emits no client hints
# for this family). Opera is Chromium and DOES send sec-ch-ua, but wreq's
# Opera Emulation already injects accurate, Opera-correct hints at the
# client level (wire-verified 2026-06-12 against tls.peet.ws:
# `"Not:A-Brand";v="99", "Opera";v="130", "Chromium";v="146"` -- Opera 130
# rides Chromium 146, real Opera GREASE format). wafer's own Chrome-GREASE
# generator produces the WRONG values for Opera (wrong Chromium major, wrong
# GREASE char, Chrome full-version table), and emitting them at the client
# level CLOBBERS wreq's correct native hints (no H2 duplication -- a single
# header line -- but a degraded fingerprint). So wafer emits NOTHING for
# Opera and lets wreq's native hints stand. Firefox/Safari send no hints at
# all. (The envelope still reports family="opera"; only the brand is None.)
_FAMILY_BRAND: dict[str, str | None] = {
    "chrome": "Google Chrome",
    "edge": "Microsoft Edge",
    "firefox": None,
    "opera": None,
    "safari": None,
}

# The optional ``[A-Za-z]+`` between the family name and the version digits
# captures wreq's profile *variants* (e.g. ``FirefoxAndroid135``,
# ``FirefoxPrivate136``, ``SafariIos26_2``, ``SafariIPad18``,
# ``SafariIpad26_2``) so they classify into their base family instead of
# returning None (which would wrongly fall back to Chrome's header envelope).
# OkHttp profiles still match nothing here -> family None -> no client hints.
_FAMILY_RE = re.compile(
    r"^Profile\.(Chrome|Edge|Firefox|Opera|Safari)(?:[A-Za-z]+)?(\d+)"
)


def emulation_family(emulation: Emulation) -> str | None:
    """Classify an Emulation profile into a browser family.

    Returns one of ``"chrome"``, ``"edge"``, ``"firefox"``, ``"opera"``,
    ``"safari"`` (lowercased family name), or ``None`` if the profile's
    ``repr()`` doesn't match a known family (e.g. ``Emulation.random``).
    The family is derived from ``repr(emulation)`` (``"Profile.XxxNNN"``)
    since the enum is not hashable and has no ``.name``.
    """
    m = _FAMILY_RE.match(repr(emulation))
    if m is None:
        return None
    return m.group(1).lower()


def emulation_major_version(emulation: Emulation) -> int | None:
    """Extract the major version from any family's Emulation profile, or None."""
    m = _FAMILY_RE.match(repr(emulation))
    if m is None:
        return None
    return int(m.group(2))


# Mobile Emulation profiles carry a phone/tablet TLS shape + a mobile UA from
# wreq (iPhone/iPad Safari, Android Firefox). They are detected from the
# variant token in the profile repr (``Ios``/``IPad``/``Ipad``/``Android``/
# ``Mobile``). wreq exposes NO mobile *Chromium* profile (verified
# 2026-06-12 via ``dir(Emulation)``: only ``SafariIos*``, ``SafariIPad*``,
# ``SafariIpad*`` and ``FirefoxAndroid*``), so every mobile identity is in the
# safari/firefox families -- which send no sec-ch-ua at all. wafer therefore
# never emits ``sec-ch-ua-mobile: ?1`` (that hint only exists for Chromium,
# and there is no mobile Chromium profile to attach it to).
_MOBILE_RE = re.compile(r"^Profile\.\w*?(Ios|IPad|Ipad|Android|Mobile)", re.I)


def emulation_is_mobile(emulation: Emulation) -> bool:
    """True if the Emulation profile is a mobile (phone/tablet) identity.

    Matches wreq's mobile variants -- iOS / iPad Safari (``SafariIos*``,
    ``SafariIPad*``, ``SafariIpad*``) and Android Firefox
    (``FirefoxAndroid*``). Desktop profiles return ``False``.
    """
    return bool(_MOBILE_RE.match(repr(emulation)))


# wreq builds a bare Profile with ``Platform.MacOS`` whatever the host is
# (wreq-util's ``Platform`` default), so on Linux/Windows the wreq UA said
# "Macintosh" while wafer's own sec-ch-ua-platform said "Linux"/"Windows".
# Desktop families are therefore always built on the host's platform, the
# same one _detect_platform() and host_user_agent() describe.
_WREQ_HOST_PLATFORM = {
    "Darwin": Platform.MacOS,
    "Linux": Platform.Linux,
    "Windows": Platform.Windows,
}.get(platform.system(), Platform.Windows)

# Families whose wreq profile takes a desktop platform. Safari (desktop and
# mobile), Firefox Android and OkHttp carry their own fixed platform, so they
# stay bare Profiles.
_HOST_PLATFORM_FAMILIES = frozenset({"chrome", "edge", "firefox", "opera"})


def wreq_emulation(emulation: Emulation, *, default_headers: bool = True):
    """The value to hand ``wreq.Client(emulation=...)`` for a profile.

    Desktop Chrome/Edge/Firefox/Opera are built on the host platform (see
    ``_WREQ_HOST_PLATFORM``). ``default_headers=False`` drops wreq's own
    per-profile header set so the caller supplies every header and its order
    (embed mode, see ``embed_header_order``); the TLS and HTTP/2 fingerprint
    are unaffected. Any other profile is returned unchanged, which also means
    it keeps wreq's default headers.
    """
    family = emulation_family(emulation)
    if family not in _HOST_PLATFORM_FAMILIES or emulation_is_mobile(emulation):
        return emulation
    return Emulation(
        profile=emulation,
        platform=_WREQ_HOST_PLATFORM,
        headers=default_headers,
    )


# Per-family navigation Accept / Accept-Language / Accept-Encoding envelope.
# Wire-verified 2026-06-12 against tls.peet.ws + tools.scrapfly.io (the
# values wreq itself sends for each Emulation, cross-checked with MDN's
# "List of default Accept values"). Firefox 132+ (our Firefox152 target)
# uses the SHORT Accept - the longer image/avif... form is Firefox 128-131
# and is stale. Edge is Chromium, so it shares Chrome's navigation Accept
# (only the sec-ch-ua brand differs).
_CHROME_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,"
    "image/avif,image/webp,image/apng,*/*;q=0.8,"
    "application/signed-exchange;v=b3;q=0.7"
)
# Chrome's navigation Accept names image/jxl once JPEG XL decoding is on by
# default. Measured 2026-11-03 at tls.peet.ws: Chrome for Testing 154 sends
# _CHROME_ACCEPT; Google Chrome 156 (macOS) and 157 (Linux) send this, and so
# do 158 (macOS, 2026-11-24) and 159 (macOS, 2026-12-09). 155 was not
# captured; it gets the older form.
_CHROME_ACCEPT_JXL = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,"
    "image/avif,image/webp,image/apng,*/*;q=0.8,"
    "application/signed-exchange;v=b3;q=0.7"
)
_CHROME_JXL_ACCEPT_FROM = 156
CHROME_NAVIGATION_ACCEPTS = frozenset({_CHROME_ACCEPT, _CHROME_ACCEPT_JXL})


def chrome_navigation_accept(major: int | None) -> str:
    """Chrome's top-level navigation ``Accept`` for a Chrome *major*."""
    if major is not None and major >= _CHROME_JXL_ACCEPT_FROM:
        return _CHROME_ACCEPT_JXL
    return _CHROME_ACCEPT

_FIREFOX_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
)
# Safari's navigation Accept is the SHORT WebKit form (no image/avif, no
# signed-exchange -- those are Chromium-only). Wire-verified 2026-06-12
# against tls.peet.ws: the identical envelope ships for desktop Safari
# (Emulation.Safari26_2) and mobile iOS/iPad Safari (SafariIos26_2,
# SafariIpad26_2) -- only the TLS shape + UA differ, which wreq sets itself.
# Safari uses `q=0.9` Accept-Language (like Chrome, unlike Firefox's q=0.5),
# `gzip, deflate, br` (NO zstd), and sends NO Cache-Control /
# Upgrade-Insecure-Requests and NO sec-ch-ua client hints.
_SAFARI_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
)

# Navigation header envelope per family (the headers a real browser of
# that family sends on a top-level navigation, minus sec-ch-ua, which is
# generated dynamically per version). No Cache-Control: Chrome sends
# max-age=0 only on a reload or a form POST, which the session adds per
# request (see _build_headers).
_FAMILY_HEADERS: dict[str, dict[str, str]] = {
    # The presented default Chrome's (see _WIRE_IDENTICAL_RELEASES); the
    # session swaps in the older form for a version that predates it.
    "chrome": {
        "Accept": _CHROME_ACCEPT_JXL,
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Upgrade-Insecure-Requests": "1",
    },
    "edge": {
        "Accept": _CHROME_ACCEPT,
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Upgrade-Insecure-Requests": "1",
    },
    "firefox": {
        "Accept": _FIREFOX_ACCEPT,
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Upgrade-Insecure-Requests": "1",
    },
    # wreq's native Safari Emulation profiles (desktop Safari26*, mobile
    # SafariIos*/SafariIPad*). These carry a coherent Safari TLS shape + Safari
    # UA from wreq; without this envelope a Safari-Emulation session would
    # serve Chrome's DEFAULT_HEADERS (image/avif Accept, zstd, Cache-Control,
    # Upgrade-Insecure-Requests) over a Safari fingerprint -- incoherent.
    # NOTE: this is for wreq's Safari Emulation members, distinct from
    # Profile.SAFARI (wafer's custom-TlsOptions Safari identity, which supplies
    # its own headers via SafariIdentity.client_headers()).
    "safari": {
        "Accept": _SAFARI_ACCEPT,
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
    },
}


def family_headers(family: str | None) -> dict[str, str] | None:
    """Return the navigation header envelope for a browser family, or None.

    Returns a fresh copy of the family's Accept / Accept-Language /
    Accept-Encoding (+ navigation) headers, or ``None`` for families with
    no defined envelope (the caller then keeps the Chrome ``DEFAULT_HEADERS``).
    """
    if family is None:
        return None
    env = _FAMILY_HEADERS.get(family)
    return dict(env) if env is not None else None


# ---------------------------------------------------------------------------
# Embed-mode request shapes
# ---------------------------------------------------------------------------
#
# In embed mode wafer supplies every header and its order itself. wreq's
# per-profile header set describes a top-level navigation, and wreq can only
# override a default header, never drop one. Since wreq 0.12.2 that set
# includes Upgrade-Insecure-Requests and Sec-Fetch-User, which then rode
# embed="xhr" requests next to "Sec-Fetch-Mode: cors", a combination no
# browser sends, and marked every embedded iframe load as user-activated.
#
# Orders captured 2026-09-24 from Google Chrome 153.0.8010.53 and Firefox 153
# (Gecko), each issuing a real fetch(), a jQuery-style XMLHttpRequest and a
# script-inserted iframe load, GET and POST, with a cookie set. A name the
# request does not carry is skipped. wafer's high-entropy client hints are
# not listed and follow at the end, as they do on navigations. The
# Sec-Fetch-Storage-Access slot in the fetch()/XHR shapes comes from
# credentialed cross-site requests captured 2026-10-05 (Chrome 154, Firefox
# 153); those 2026-09-24 captures used fetch()'s default credentials, which
# never carry the header.
#
# The iframe shapes are an embed loaded with the page, so there is no user
# activation and no Sec-Fetch-User.
#
# "host" and "connection" order only HTTP/1.1, where both browsers send Host
# first and "Connection: keep-alive": Chrome second, Firefox after the headers
# it knows when it opens the request (Origin and Sec-Fetch-Storage-Access)
# and before Referer and Cookie. Measured 2026-12-10 on loopback HTTP/1.1
# (Chrome 159.0.8154.59, Playwright's Firefox 157), every shape here, same-
# origin and credentialed cross-site. HTTP/2 gets neither: wreq adds Host only
# on an HTTP/1 connection, and wafer adds Connection only to http:// URLs
# (BaseSession._add_connection, docs/ref-wreq.md).
_EMBED_HEADER_ORDER: dict[tuple[str, str], tuple[str, ...]] = {
    ("chromium", "xhr"): (
        "host", "connection",
        "content-length", "sec-ch-ua-platform", "user-agent", "sec-ch-ua",
        "content-type", "sec-ch-ua-mobile", "accept", "origin",
        "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
        "sec-fetch-storage-access", "referer", "accept-encoding",
        "accept-language", "cookie", "priority",
    ),
    ("chromium", "xhr-jquery"): (
        "host", "connection",
        "content-length", "sec-ch-ua-platform", "x-requested-with",
        "user-agent", "accept", "sec-ch-ua", "content-type",
        "sec-ch-ua-mobile", "origin", "sec-fetch-site", "sec-fetch-mode",
        "sec-fetch-dest", "sec-fetch-storage-access", "referer",
        "accept-encoding", "accept-language", "cookie", "priority",
    ),
    ("chromium", "iframe"): (
        "host", "connection",
        "content-length", "cache-control", "sec-ch-ua", "sec-ch-ua-mobile",
        "sec-ch-ua-platform", "upgrade-insecure-requests", "content-type",
        "user-agent", "origin", "accept", "sec-fetch-site", "sec-fetch-mode",
        "sec-fetch-dest", "sec-fetch-storage-access", "referer",
        "accept-encoding", "accept-language", "cookie", "priority",
    ),
    ("firefox", "xhr"): (
        "host",
        "user-agent", "accept", "accept-language", "accept-encoding",
        "referer", "content-type", "content-length", "origin",
        "sec-fetch-storage-access", "connection", "cookie", "sec-fetch-dest",
        "sec-fetch-mode", "sec-fetch-site", "priority", "te",
    ),
    # Also any XMLHttpRequest a page's script makes with only Content-Type
    # set (Akamai's verify call, measured 2026-12-10 over HTTP/2 and 1.1).
    ("firefox", "xhr-jquery"): (
        "host",
        "user-agent", "accept", "accept-language", "accept-encoding",
        "content-type", "x-requested-with", "content-length", "origin",
        "sec-fetch-storage-access", "connection", "referer", "cookie",
        "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "te",
    ),
    ("firefox", "iframe"): (
        "host",
        "user-agent", "accept", "accept-language", "accept-encoding",
        "sec-fetch-storage-access", "content-type", "content-length",
        "origin", "connection", "referer", "cookie",
        "upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode",
        "sec-fetch-site", "priority", "te",
    ),
}

# Priority per request type. Chrome marks fetch()/XHR "u=1, i" and a frame
# navigation "u=0, i". Firefox sends "u=4" for fetch() and frames and no
# Priority header at all on an XMLHttpRequest.
_EMBED_PRIORITY: dict[tuple[str, str], str | None] = {
    ("chromium", "xhr"): "u=1, i",
    ("chromium", "xhr-jquery"): "u=1, i",
    ("chromium", "iframe"): "u=0, i",
    ("firefox", "xhr"): "u=4",
    ("firefox", "xhr-jquery"): None,
    ("firefox", "iframe"): "u=4",
}

# Sec-Fetch-Storage-Access on a cross-site request that may carry cookies:
# an iframe load, and a fetch()/XHR with credentials "include" (wafer's XHR
# modes always send the jar's cookies, so they are that kind). Chrome's
# default (third-party cookies allowed) reports "active"; Firefox's Total
# Cookie Protection partitions them, so it reports "none". Neither browser
# sends it same-site, same-origin, or on a fetch() with its default
# "same-origin" credentials, which carries no cookies cross-site. Captured
# 2026-10-05 from Chrome 154.0.8037.98 and Firefox 151/153 (stock cookie
# behavior), every method, with and without a cookie present; it matches
# Chromium's SetSecFetchStorageAccessHeader and Gecko's
# AddStorageAccessHeadersToRequest.
_EMBED_STORAGE_ACCESS = {"chromium": "active", "firefox": "none"}

_EMBED_FAMILY = {"chrome": "chromium", "edge": "chromium", "firefox": "firefox"}


def embed_header_family(emulation: Emulation) -> str | None:
    """The verified embed request shape for a profile: "chromium", "firefox",
    or None when wafer has no captured shape for it (mobile, Safari, Opera,
    OkHttp), in which case the profile keeps wreq's own headers."""
    if emulation_is_mobile(emulation):
        return None
    return _EMBED_FAMILY.get(emulation_family(emulation) or "")


def _h1_header_case(name: str) -> str:
    # wreq's orig_headers fixes the name's case as well as its position, which
    # shows on HTTP/1.1. Both browsers send Title-Case there, except Chrome's
    # client hints, which stay lowercase. TE is spelled as Gecko spells it
    # ("TE", nsHttpAtomList.h): Firefox sends it only over HTTP/2, but wreq's
    # Firefox set carries it whatever the protocol, so an https server that
    # answers only HTTP/1.1 gets it (docs/ref-wreq.md), and a lowercase "te"
    # there stood out among the Title-Case names.
    if name.startswith("sec-ch-ua"):
        return name
    if name == "te":
        return "TE"
    return "-".join(part.capitalize() for part in name.split("-"))


# The Client Hints a site must ask for with Accept-CH before Chrome sends them.
# The low-entropy three (sec-ch-ua, -mobile, -platform) are always sent.
HIGH_ENTROPY_HINTS = frozenset(
    {
        "sec-ch-ua-arch",
        "sec-ch-ua-bitness",
        "sec-ch-ua-full-version",
        "sec-ch-ua-full-version-list",
        "sec-ch-ua-model",
        "sec-ch-ua-platform-version",
    }
)

# Chrome's top-level navigation order, GET and form POST, with the requested
# high-entropy hints in place. Captured 2026-09-27 from Google Chrome
# 153.0.8010.53 on a site that sent Accept-CH; without hints it reduces to the
# plain navigation order (sec-ch-ua, -mobile, -platform, ...). Chrome 159
# (2026-12-10) sends the same order, with Origin in its slot on every form
# POST, and over HTTP/1.1 puts Host and "Connection: keep-alive" first (see
# _EMBED_HEADER_ORDER).
_CHROMIUM_NAVIGATION_ORDER = (
    "host", "connection",
    "content-length", "cache-control", "sec-ch-ua", "sec-ch-ua-mobile",
    "sec-ch-ua-full-version", "sec-ch-ua-arch", "sec-ch-ua-platform",
    "sec-ch-ua-platform-version", "sec-ch-ua-model", "sec-ch-ua-bitness",
    "sec-ch-ua-full-version-list", "upgrade-insecure-requests", "content-type",
    "user-agent", "origin", "accept", "sec-fetch-site", "sec-fetch-mode",
    "sec-fetch-user", "sec-fetch-dest", "referer", "accept-encoding",
    "accept-language", "cookie", "priority",
)


def chromium_navigation_order(*, hints_after_fetch: bool = False) -> list[str]:
    """Wire order (and HTTP/1.1 casing) of a Chrome/Edge navigation.

    *hints_after_fetch*: the order of a redirect hop. Chrome sends the client
    hints after Sec-Fetch-Dest on every hop of a navigation's redirect chain,
    secure or not, GET or POST (Chrome 159 over HTTP/1.1 and HTTP/2,
    2026-12-10, see docs/ref-sec-fetch.md).
    """
    order = list(_CHROMIUM_NAVIGATION_ORDER)
    if hints_after_fetch:
        hints = [n for n in order if n.startswith("sec-ch-ua")]
        order = [n for n in order if not n.startswith("sec-ch-ua")]
        at = order.index("sec-fetch-dest") + 1
        order[at:at] = hints
    return [_h1_header_case(n) for n in order]


# Firefox's top-level navigation, GET and form POST. Captured 2026-12-10 from
# Playwright's Firefox 157 over HTTP/2 and HTTP/1.1, https and plain http,
# with a cookie set. Outside a secure context it sends no Fetch Metadata, and
# it sends TE only over HTTP/2; Connection and Host only go over HTTP/1.1.
# wreq's own Firefox order covers only the headers it supplies and appended
# Referer, Cookie, Content-Type, Content-Length and Origin after TE.
_FIREFOX_NAVIGATION_ORDER = (
    "host", "user-agent", "accept", "accept-language", "accept-encoding",
    "content-type", "content-length", "origin", "connection", "referer",
    "cookie", "upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode",
    "sec-fetch-site", "sec-fetch-user", "priority", "te",
)


def firefox_navigation_order(*, redirected_post: bool = False) -> list[str]:
    """Wire order (and HTTP/1.1 casing) of a Firefox navigation.

    *redirected_post*: a form POST that a 307/308 sent on, where Firefox
    puts Referer before Origin (Firefox 157, 2026-12-10, a 307 from
    http://plain.test to https://capture.test over HTTP/2; the Cookie and
    Connection slots of such a hop were not measured and keep their order).
    """
    order = list(_FIREFOX_NAVIGATION_ORDER)
    if redirected_post:
        order.remove("referer")
        order.insert(order.index("origin"), "referer")
    return [_h1_header_case(n) for n in order]


# Safari's requests to a plain http:// URL, which go over HTTP/1.1 with Host
# first and Cookie and "Connection: keep-alive" last (Apple's network stack
# writes those two after every header on the request), one order per kind of
# request. Its order is not one list: each kind of request has its own.
#
# Not loopback (no Fetch Metadata, "Accept-Encoding: gzip, deflate"): Safari
# 26.6.2 on macOS 26.6.2 (two runs, the same) and the iOS Simulator's Safari
# 26.5 to a LAN address, 2026-12-10: a typed load, a navigation from a page
# (location.href) with a Referer, the target of a 302, a script-submitted form
# POST and the favicon, with a cookie set. Loopback (127.0.0.1 and localhost
# alike: Fetch Metadata, as a secure context, but still gzip and deflate
# alone) and every kind Safari itself was not driven through: the WebKit
# 26.6.2 Safari runs on, in a WKWebView on the same Mac, 2026-12-11, whose
# typed load, navigation from a page, 302 target and form POST to the LAN
# address matched Safari's captures header for header. iOS's own order was
# measured only for the four navigations and the favicon; its other kinds use
# macOS WebKit's.
#
# Kinds: "typed" (no page), "page" (a navigation from a page), "redirect" (a
# GET a redirect sent on), "post" (a form POST), "hop" and "hop-cross" (a form
# POST a 307/308 sent on, within its origin or out of it), "sync-xhr" (a
# synchronous XMLHttpRequest, Akamai's verify call), "fetch" (a same-origin
# fetch() or asynchronous XHR GET, and the favicon), "fetch-cross" (a
# cross-origin fetch() GET), "fetch-post" (a cross-origin fetch() POST, which
# a same-origin one, not measured, also gets), and "iframe" (a frame's
# navigation; a frame's form POST, not measured, gets "post"). A name a kind
# does not list (jQuery's X-Requested-With, a caller's own) goes before Cookie.
_SAFARI_SYNC_XHR = (
    "user-agent", "content-type", "referer", "origin", "content-length",
    "accept", "accept-language", "priority", "accept-encoding",
)
_SAFARI_HTTP1_ORDERS = {
    False: {
        "typed": (
            "user-agent", "upgrade-insecure-requests", "accept",
            "accept-language", "priority", "accept-encoding",
        ),
        "page": (
            "user-agent", "accept", "upgrade-insecure-requests", "referer",
            "accept-language", "priority", "accept-encoding",
        ),
        "redirect": (
            "user-agent", "upgrade-insecure-requests", "accept", "referer",
            "accept-language", "priority", "accept-encoding",
        ),
        "post": (
            "accept", "origin", "content-type", "upgrade-insecure-requests",
            "user-agent", "referer", "content-length", "accept-language",
            "priority", "accept-encoding",
        ),
        "hop": (
            "accept", "content-type", "origin", "priority",
            "upgrade-insecure-requests", "accept-language", "referer",
            "content-length", "user-agent", "accept-encoding",
        ),
        "hop-cross": (
            "accept", "content-type", "origin", "priority",
            "upgrade-insecure-requests", "user-agent", "content-length",
            "accept-language", "referer", "accept-encoding",
        ),
        "sync-xhr": _SAFARI_SYNC_XHR,
        "fetch": (
            "referer", "accept", "user-agent", "accept-language", "priority",
            "accept-encoding",
        ),
        "fetch-cross": (
            "user-agent", "accept", "referer", "origin", "accept-language",
            "priority", "accept-encoding",
        ),
        "fetch-post": (
            "user-agent", "accept", "content-type", "referer", "origin",
            "content-length", "accept-language", "priority", "accept-encoding",
        ),
        "iframe": (
            "user-agent", "accept", "upgrade-insecure-requests", "referer",
            "accept-language", "priority", "accept-encoding",
        ),
    },
    True: {
        "typed": (
            "sec-fetch-dest", "user-agent", "upgrade-insecure-requests", "accept",
            "sec-fetch-site", "sec-fetch-mode", "accept-language", "priority",
            "accept-encoding",
        ),
        "page": (
            "accept", "sec-fetch-site", "upgrade-insecure-requests",
            "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
            "accept-language", "priority", "accept-encoding",
        ),
        "redirect": (
            "accept", "sec-fetch-site", "priority", "upgrade-insecure-requests",
            "sec-fetch-mode", "user-agent", "accept-language", "sec-fetch-dest",
            "referer", "accept-encoding",
        ),
        "post": (
            "accept", "content-type", "origin", "sec-fetch-site",
            "upgrade-insecure-requests", "sec-fetch-mode", "user-agent",
            "referer", "sec-fetch-dest", "content-length", "accept-language",
            "priority", "accept-encoding",
        ),
        "hop": (
            "content-type", "accept", "sec-fetch-site", "priority",
            "accept-language", "sec-fetch-mode", "origin", "user-agent",
            "referer", "upgrade-insecure-requests", "content-length",
            "sec-fetch-dest", "accept-encoding",
        ),
        "sync-xhr": _SAFARI_SYNC_XHR,
        "fetch": (
            "sec-fetch-dest", "user-agent", "accept", "referer", "sec-fetch-site",
            "sec-fetch-mode", "accept-language", "priority", "accept-encoding",
        ),
        "fetch-cross": (
            "sec-fetch-site", "accept", "origin", "sec-fetch-mode", "user-agent",
            "referer", "sec-fetch-dest", "accept-language", "priority",
            "accept-encoding",
        ),
        "fetch-post": (
            "accept", "content-type", "sec-fetch-site", "origin",
            "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
            "content-length", "accept-language", "priority", "accept-encoding",
        ),
        "iframe": (
            "accept", "sec-fetch-site", "upgrade-insecure-requests",
            "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
            "accept-language", "priority", "accept-encoding",
        ),
    },
}
# A loopback hop that left its origin went in the same order as one that did
# not.
_SAFARI_HTTP1_ORDERS[True]["hop-cross"] = _SAFARI_HTTP1_ORDERS[True]["hop"]
# iOS Safari 26.5 (Simulator, LAN address): its navigation from a page goes in
# the 302 target's order, and its favicon puts User-Agent before Accept.
_IOS_SAFARI_HTTP1_ORDERS = {
    "page": _SAFARI_HTTP1_ORDERS[False]["redirect"],
    "fetch": (
        "referer", "user-agent", "accept", "accept-language", "priority",
        "accept-encoding",
    ),
}


def safari_http1_order(kind: str, request: str, *, secure: bool) -> list[str]:
    """Wire order and case of a Safari request to a plain http:// URL, from
    Host to Connection, without the names a caller added (they go before
    Cookie).

    *kind*: "safari" (macOS) or "ios_safari". *request*: the kind of request
    (see ``_SAFARI_HTTP1_ORDERS``). *secure*: the URL is loopback, a secure
    context.
    """
    order = _SAFARI_HTTP1_ORDERS[secure][request]
    if kind == "ios_safari" and not secure:
        order = _IOS_SAFARI_HTTP1_ORDERS.get(request, order)
    return [_h1_header_case(n) for n in ("host", *order, "cookie", "connection")]


def safari_sync_xhr_order() -> list[str]:
    """Wire order and case of Safari's synchronous XMLHttpRequest over https
    (WebKit 26.6.2, HTTP/2 and HTTP/1.1, 2026-12-11): its plain-http order,
    Cookie and then Connection last, which HTTP/1.1 carries and HTTP/2
    drops."""
    return [
        _h1_header_case(n)
        for n in ("host", *_SAFARI_SYNC_XHR, "cookie", "connection")
    ]


# Safari's requests over https (macOS): WebKit 26.6.2 on macOS 26.6.2 in a
# WKWebView (the engine Safari 26.6.2 runs on; its typed navigation matched
# Safari 26.2/26.3's and its cross-origin fetch() Safari 26.6.2's own, header
# for header), over HTTP/2 to a local server, 2026-12-11. Over HTTP/1.1 with
# TLS it sends the same with Host first and Connection last. Cookie goes after
# every other header, so it is not listed. The order is not one list: it
# follows from the set of names on the request (a Referer, an Origin, an
# X-Requested-With each reorder the rest) and from how the request got there.
# Keyed by (kind, has a Referer). A redirect hop's order (and on a hop back to
# the page's origin its Sec-Fetch-Site) is a fresh view's: a view that had
# earlier shown pages of the sites a chain passes through sent some hops
# another way (docs/ref-sec-fetch.md, "WebKit over https").
#
# Requests a page or the user starts: "navigate" (a typed URL with no
# Referer, a navigation from a page with one, a frame too), "post" (a form
# POST; with no Referer from a page whose policy is no-referrer), "fetch" and
# "xhr" (a fetch() and a jQuery-style XMLHttpRequest with X-Requested-With,
# GET or "-post", to its own origin or "-cross" to another).
#
# Redirect hops (see safari_https_hop for a POST's):
# - A navigation's GET: "redirect" where the hop left Sec-Fetch-Site as it
#   was, "redirect-into" where it rose (same-origin to cross-site, ...),
#   whether or not the hop changed origin; "upgraded" and "upgraded-into" the
#   same after a hop through plain http, which leaves Upgrade-Insecure-Requests
#   on every later request. With no Referer (a typed URL that redirects) one
#   order for all. The GET a 302 makes of a form POST is the same.
# - A frame's GET: "redirect" in a frame that started on its page's origin,
#   "redirect-into" in one that started on another, "frame-home" when such a
#   frame is sent to the page's origin.
# - A fetch()/XHR: "fetch-hop"/"xhr-hop" within its page's origin, "-out" where
#   the hop left it and "-back" where it returned (WebKit sends no Fetch
#   Metadata on either), "-cors" from one other origin to another (no
#   Accept-Language or Priority; Content-Length neither, which wafer cannot
#   leave off a body). A same-origin fetch() POST takes a form POST's hops.
_SAFARI_NAVIGATE = (
    "sec-fetch-dest", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode",
    "accept-language", "priority", "accept-encoding",
)
_SAFARI_FROM_PAGE = (
    "sec-fetch-dest", "user-agent", "accept", "referer", "sec-fetch-site",
    "sec-fetch-mode", "accept-language", "priority", "accept-encoding",
)
_SAFARI_REDIRECT = (
    "accept", "sec-fetch-site", "priority", "sec-fetch-mode", "user-agent",
    "accept-language", "sec-fetch-dest", "referer", "accept-encoding",
)
_SAFARI_REDIRECT_INTO = (
    "accept", "sec-fetch-site", "priority", "sec-fetch-mode", "user-agent",
    "accept-language", "referer", "sec-fetch-dest", "accept-encoding",
)
_SAFARI_REDIRECT_TYPED = (
    "accept", "sec-fetch-site", "sec-fetch-mode", "user-agent", "accept-language",
    "sec-fetch-dest", "priority", "accept-encoding",
)
_SAFARI_UPGRADED_TYPED = (
    "accept", "sec-fetch-site", "upgrade-insecure-requests", "sec-fetch-mode",
    "user-agent", "accept-language", "sec-fetch-dest", "priority",
    "accept-encoding",
)
_SAFARI_POST = (
    "accept", "content-type", "origin", "sec-fetch-site", "sec-fetch-mode",
    "user-agent", "referer", "sec-fetch-dest", "content-length",
    "accept-language", "priority", "accept-encoding",
)
_SAFARI_POST_NO_REFERER = (
    "accept", "content-type", "origin", "sec-fetch-site", "sec-fetch-mode",
    "user-agent", "content-length", "sec-fetch-dest", "accept-language",
    "priority", "accept-encoding",
)
_SAFARI_HTTPS_ORDERS = {
    ("navigate", False): _SAFARI_NAVIGATE,
    ("navigate", True): _SAFARI_FROM_PAGE,
    ("redirect", False): _SAFARI_REDIRECT_TYPED,
    ("redirect", True): _SAFARI_REDIRECT,
    ("redirect-into", False): _SAFARI_REDIRECT_TYPED,
    ("redirect-into", True): _SAFARI_REDIRECT_INTO,
    ("upgraded", False): _SAFARI_UPGRADED_TYPED,
    ("upgraded", True): (
        "accept", "sec-fetch-site", "priority", "upgrade-insecure-requests",
        "sec-fetch-mode", "user-agent", "accept-language", "sec-fetch-dest",
        "referer", "accept-encoding",
    ),
    ("upgraded-into", False): _SAFARI_UPGRADED_TYPED,
    ("upgraded-into", True): (
        "accept", "sec-fetch-site", "priority", "upgrade-insecure-requests",
        "sec-fetch-mode", "user-agent", "accept-language", "referer",
        "sec-fetch-dest", "accept-encoding",
    ),
    ("frame-home", True): (
        "accept", "sec-fetch-site", "accept-language", "sec-fetch-mode",
        "user-agent", "referer", "sec-fetch-dest", "priority", "accept-encoding",
    ),
    ("post", False): _SAFARI_POST_NO_REFERER,
    ("post", True): _SAFARI_POST,
    ("hop", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "content-length",
        "priority", "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
        "accept-language", "accept-encoding",
    ),
    ("hop-2", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "content-length",
        "priority", "sec-fetch-mode", "accept-language", "referer", "user-agent",
        "sec-fetch-dest", "accept-encoding",
    ),
    ("hop-3", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "content-length",
        "priority", "sec-fetch-mode", "user-agent", "referer", "accept-language",
        "sec-fetch-dest", "accept-encoding",
    ),
    ("hop-x", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "referer",
        "priority", "sec-fetch-mode", "accept-language", "user-agent",
        "content-length", "sec-fetch-dest", "accept-encoding",
    ),
    ("hop-xs", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "referer",
        "priority", "sec-fetch-mode", "accept-language", "content-length",
        "sec-fetch-dest", "user-agent", "accept-encoding",
    ),
    ("hop-xx", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "referer",
        "priority", "sec-fetch-mode", "user-agent", "content-length",
        "accept-language", "sec-fetch-dest", "accept-encoding",
    ),
    ("hop-xx2", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "content-length",
        "priority", "sec-fetch-mode", "accept-language", "referer",
        "sec-fetch-dest", "user-agent", "accept-encoding",
    ),
    ("hop-b", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "content-length",
        "priority", "sec-fetch-mode", "user-agent", "accept-language",
        "sec-fetch-dest", "referer", "accept-encoding",
    ),
    ("hop-c", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "content-length",
        "priority", "sec-fetch-mode", "accept-language", "user-agent",
        "sec-fetch-dest", "referer", "accept-encoding",
    ),
    ("hop-b2", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "user-agent",
        "priority", "sec-fetch-mode", "accept-language", "content-length",
        "sec-fetch-dest", "referer", "accept-encoding",
    ),
    ("upgraded-hop", True): (
        "content-type", "accept", "sec-fetch-site", "priority", "accept-language",
        "sec-fetch-mode", "origin", "user-agent", "referer",
        "upgrade-insecure-requests", "content-length", "sec-fetch-dest",
        "accept-encoding",
    ),
    ("fetch", False): _SAFARI_NAVIGATE,
    ("fetch", True): _SAFARI_FROM_PAGE,
    ("fetch-cross", False): (
        "sec-fetch-dest", "user-agent", "accept", "sec-fetch-site", "origin",
        "sec-fetch-mode", "accept-language", "priority", "accept-encoding",
    ),
    ("fetch-cross", True): (
        "sec-fetch-site", "accept", "origin", "sec-fetch-mode", "user-agent",
        "referer", "sec-fetch-dest", "accept-language", "priority",
        "accept-encoding",
    ),
    ("fetch-post", False): _SAFARI_POST_NO_REFERER,
    ("fetch-post", True): _SAFARI_POST,
    ("fetch-post-cross", False): (
        "accept", "content-type", "sec-fetch-site", "origin", "sec-fetch-mode",
        "user-agent", "content-length", "sec-fetch-dest", "accept-language",
        "priority", "accept-encoding",
    ),
    ("fetch-post-cross", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "sec-fetch-mode",
        "user-agent", "referer", "sec-fetch-dest", "content-length",
        "accept-language", "priority", "accept-encoding",
    ),
    ("xhr", False): (
        "sec-fetch-dest", "user-agent", "accept", "x-requested-with",
        "sec-fetch-site", "sec-fetch-mode", "accept-language", "priority",
        "accept-encoding",
    ),
    ("xhr", True): (
        "accept", "sec-fetch-site", "sec-fetch-mode", "user-agent", "referer",
        "sec-fetch-dest", "x-requested-with", "accept-language", "priority",
        "accept-encoding",
    ),
    ("xhr-cross", False): (
        "accept", "sec-fetch-site", "origin", "sec-fetch-mode", "user-agent",
        "sec-fetch-dest", "x-requested-with", "accept-language", "priority",
        "accept-encoding",
    ),
    ("xhr-cross", True): (
        "sec-fetch-site", "accept", "origin", "sec-fetch-mode", "user-agent",
        "referer", "sec-fetch-dest", "x-requested-with", "accept-language",
        "priority", "accept-encoding",
    ),
    ("xhr-post", False): (
        "accept", "content-type", "origin", "sec-fetch-site", "sec-fetch-mode",
        "user-agent", "content-length", "sec-fetch-dest", "x-requested-with",
        "accept-language", "priority", "accept-encoding",
    ),
    ("xhr-post", True): (
        "accept", "content-type", "origin", "sec-fetch-site", "content-length",
        "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
        "x-requested-with", "accept-language", "priority", "accept-encoding",
    ),
    ("xhr-post-cross", False): (
        "accept", "content-type", "sec-fetch-site", "origin", "sec-fetch-mode",
        "user-agent", "content-length", "sec-fetch-dest", "x-requested-with",
        "accept-language", "priority", "accept-encoding",
    ),
    ("xhr-post-cross", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "content-length",
        "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
        "x-requested-with", "accept-language", "priority", "accept-encoding",
    ),
    ("fetch-hop", False): _SAFARI_REDIRECT_TYPED,
    ("fetch-hop", True): _SAFARI_REDIRECT,
    ("fetch-hop-out", False): (
        "origin", "accept", "user-agent", "accept-language", "priority",
        "accept-encoding",
    ),
    ("fetch-hop-out", True): (
        "user-agent", "accept", "referer", "origin", "accept-language", "priority",
        "accept-encoding",
    ),
    ("fetch-hop-cors", False): (
        "sec-fetch-dest", "user-agent", "accept", "sec-fetch-site", "origin",
        "sec-fetch-mode", "accept-encoding",
    ),
    ("fetch-hop-cors", True): (
        "accept", "sec-fetch-site", "origin", "sec-fetch-mode", "user-agent",
        "referer", "sec-fetch-dest", "accept-encoding",
    ),
    ("fetch-post-hop-cors", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "sec-fetch-mode",
        "user-agent", "referer", "sec-fetch-dest", "content-length",
        "accept-encoding",
    ),
    ("xhr-hop", True): (
        "accept", "sec-fetch-site", "priority", "x-requested-with",
        "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
        "accept-language", "accept-encoding",
    ),
    ("xhr-hop-out", True): (
        "user-agent", "accept", "x-requested-with", "referer", "origin",
        "accept-language", "priority", "accept-encoding",
    ),
    ("xhr-hop-cors", True): (
        "accept", "sec-fetch-site", "origin", "sec-fetch-mode", "user-agent",
        "referer", "sec-fetch-dest", "x-requested-with", "accept-encoding",
    ),
    ("xhr-post-hop", True): (
        "content-type", "accept", "x-requested-with", "sec-fetch-site",
        "priority", "accept-language", "sec-fetch-mode", "origin", "referer",
        "user-agent", "content-length", "sec-fetch-dest", "accept-encoding",
    ),
    ("xhr-post-hop-cors", True): (
        "accept", "content-type", "sec-fetch-site", "origin", "sec-fetch-mode",
        "user-agent", "referer", "sec-fetch-dest", "x-requested-with",
        "content-length", "accept-encoding",
    ),
}

# Kinds WebKit was not seen sending, and the measured kind whose order they
# take: a fetch()/XHR sent back to its page's origin goes as one sent out of
# it, less what it drops (_SAFARI_HTTPS_DROPS); a POST sent out of or back to
# it as the GET (its body's names before Cookie).
_SAFARI_HTTPS_NEAREST = {
    "fetch-hop-back": "fetch-hop-out",
    "xhr-hop-back": "xhr-hop-out",
    "fetch-post-hop-out": "fetch-hop-out",
    "fetch-post-hop-back": "fetch-hop-out",
    "xhr-post-hop-out": "xhr-hop-out",
    "xhr-post-hop-back": "xhr-hop-out",
}

# What WebKit leaves off a fetch()/XHR redirect hop: no Fetch Metadata on one
# that left or returned to its page's origin, no Accept-Language or Priority
# on one from another origin (WebKit 26.6.2, WKWebView, 2026-12-11).
_SAFARI_FETCH_METADATA = ("sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest")
_SAFARI_HTTPS_DROPS = {
    "out": _SAFARI_FETCH_METADATA,
    "back": (*_SAFARI_FETCH_METADATA, "accept-language", "priority"),
    "cors": ("accept-language", "priority"),
}


def safari_https_drops(request: str) -> tuple[str, ...]:
    """The lowercase names WebKit leaves off a request of kind *request*
    (see ``_SAFARI_HTTPS_ORDERS``)."""
    if not request.startswith(("fetch", "xhr")):
        return ()
    return _SAFARI_HTTPS_DROPS.get(request.rsplit("-", 1)[-1], ())


# A form POST that 307/308 hops send on (a same-origin fetch() POST too).
# WebKit copies the request's headers at every hop, so a hop's order follows
# from the order before it and from the hop: "within" its origin, "into" a
# site further from the page (Sec-Fetch-Site rose; Origin becomes "null"), or
# "across" to another origin with Sec-Fetch-Site as it was (back to the
# page's origin or on to a third: the same order). Measured on chains of up to
# five hops, each in a fresh view (WebKit 26.6.2, WKWebView, 2026-12-11).
# Every "into" measured went to hop-x; one from a state reached only at
# cross-site (from same-site, the one way it can still rise) was not measured
# and goes there too.
_SAFARI_HTTPS_HOPS: dict[str, tuple[str, str, str]] = {
    # state: (within, into, across)
    "post": ("hop", "hop-x", "hop-b"),
    "hop": ("hop-2", "hop-x", "hop-c"),
    "hop-2": ("hop-3", "hop-x", "hop-b"),
    "hop-3": ("hop-2", "hop-x", "hop-c"),
    "hop-x": ("hop-xs", "hop-x", "hop-xx"),
    "hop-xs": ("hop", "hop-x", "hop-b"),
    "hop-xx": ("hop-xx2", "hop-x", "hop-2"),
    "hop-xx2": ("hop-3", "hop-x", "hop-b"),
    "hop-b": ("hop-b2", "hop-x", "hop-b2"),
    "hop-c": ("hop-b2", "hop-x", "hop-b2"),
    "hop-b2": ("hop-b2", "hop-x", "hop-b2"),
}
_SAFARI_HOP_EVENTS = ("within", "into", "across")


def safari_https_hop(events: list[str]) -> str:
    """The order (a ``_SAFARI_HTTPS_ORDERS`` kind) of a form POST that 307/308
    hops sent on, one event per hop so far: "within", "into" or "across"
    (``_SAFARI_HTTPS_HOPS``)."""
    state = "post"
    for event in events:
        state = _SAFARI_HTTPS_HOPS[state][_SAFARI_HOP_EVENTS.index(event)]
    return state


def safari_https_order(request: str, *, referer: bool) -> list[str]:
    """Wire order and case of a Safari (macOS) request over https, from Host
    (which only HTTP/1.1 carries) to Cookie, without the names a caller added
    (they go before Cookie) and Connection (HTTP/1.1 only, after Cookie).

    *request*: the kind of request (see ``_SAFARI_HTTPS_ORDERS``). *referer*:
    it carries one. A kind WebKit was not seen sending takes its nearest
    measured kind's order (``_SAFARI_HTTPS_NEAREST``), and a combination not
    measured without a Referer the kind's order with one.
    """
    request = _SAFARI_HTTPS_NEAREST.get(request, request)
    order = _SAFARI_HTTPS_ORDERS.get((request, referer)) or _SAFARI_HTTPS_ORDERS[
        (request, True)
    ]
    return [_h1_header_case(n) for n in ("host", *order, "cookie")]


def embed_header_order(
    kind: str, embed: str, *, hints: bool = True, body: bool = True
) -> list[str]:
    """Wire order (and HTTP/1.1 casing) for an embed request of shape ``kind``.

    Chrome orders a script's request headers by the set present, not as set
    (``setRequestHeader`` order changed nothing). With no client hints
    (*hints* False: outside a secure context) and no body, so no
    Content-Type, a jQuery-style XHR sends X-Requested-With after Accept
    (Chrome 159 on http://plain.test, loopback, 2026-12-10); with a body, or
    hints, it leads as captured.
    """
    order = list(_EMBED_HEADER_ORDER[(kind, embed)])
    if (kind, embed) == ("chromium", "xhr-jquery") and not hints and not body:
        order.remove("x-requested-with")
        order.insert(order.index("accept") + 1, "x-requested-with")
    return [_h1_header_case(n) for n in order]


def embed_priority(kind: str, embed: str) -> str | None:
    """Priority header value for an embed request, or None to send none."""
    return _EMBED_PRIORITY[(kind, embed)]


def embed_storage_access(kind: str) -> str:
    """Sec-Fetch-Storage-Access value for a cross-site embed request."""
    return _EMBED_STORAGE_ACCESS[kind]


# ---------------------------------------------------------------------------
# Chrome profile discovery
# ---------------------------------------------------------------------------

_CHROME_RE = re.compile(r"^Chrome(\d+)$")


def _discover_chrome_profiles() -> list[tuple[int, Emulation]]:
    """Discover Chrome Emulation profiles from wreq, sorted newest-first."""
    profiles = []
    for name in dir(Emulation):
        m = _CHROME_RE.match(name)
        if m:
            profiles.append((int(m.group(1)), getattr(Emulation, name)))
    profiles.sort(reverse=True)
    return profiles


CHROME_PROFILES: list[tuple[int, Emulation]] = _discover_chrome_profiles()

_VERSION_BY_REPR: dict[str, int] = {
    repr(em): ver for ver, em in CHROME_PROFILES
}

_EMULATION_BY_VERSION: dict[int, Emulation] = {
    ver: em for ver, em in CHROME_PROFILES
}


# Chrome releases newer than a wreq Chrome profile whose navigation wire is
# that profile's: the same ClientHello (JA4, peetprint) and the same HTTP/2
# SETTINGS, WINDOW_UPDATE and pseudo-header order. wafer presents the newest
# of them over the profile's TLS (UA, client hints and the version-dependent
# Accept), as pin_to_browser does for a solving browser. Chrome's stable
# channel moves every four weeks and wreq ships profiles later, and an old
# version is something a WAF can see: in one window, www.ebay.ca's Akamai
# refused alternating cold navigations claiming Chrome 154 from Linux (403
# "Error Page", 3 of 3) and served the same ones claiming 157, then current
# stable, over the same TLS (200, 3 of 3; 2026-11-03). Its verdict also
# moved with other state later that day, for both versions.
#
# Only add a release after capturing real Chrome of that version at
# tls.peet.ws: Chrome changed its ClientHello at 150 and again at 152 (see
# pin_to_browser), and presenting a version over a ClientHello it never sent
# is the skew a JA4-aware WAF looks for. Measured 2026-11-03: Google Chrome
# 156.0.8078.80 (macOS) and 157.0.8103.38 (Linux) both send JA4
# t13d1517h2_8daaf6152771_cb7bf5808d99 and Akamai HTTP/2
# 1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p, exactly Chrome154's.
# 155 was not captured; it lies between two identical releases. Measured
# 2026-11-24: Google Chrome 158.0.8127.38 (macOS, headless=new, a fresh
# profile) sends the same JA4, the same peetprint
# (fc97c1cdfb1409c9a9326c1b726d1dee), the same Akamai HTTP/2 and frames, and
# the same navigation header order and Accept as wafer's Chrome154 wire; JA3
# differs only by Chrome's per-connection extension shuffle. Measured
# 2026-12-09 the same way: Google Chrome 159.0.8154.59 (macOS) matches on all
# of those, and its sec-ch-ua is exactly generate_sec_ch_ua(159).
_WIRE_IDENTICAL_RELEASES: dict[int, tuple[int, ...]] = {
    154: (155, 156, 157, 158, 159),
}
_PROFILE_FOR_RELEASE: dict[int, int] = {
    release: profile
    for profile, releases in _WIRE_IDENTICAL_RELEASES.items()
    for release in releases
}


def chrome_version(emulation: Emulation) -> int | None:
    """Extract Chrome major version from an Emulation profile, or None."""
    return _VERSION_BY_REPR.get(repr(emulation))


def presented_chrome_version(emulation: Emulation) -> int | None:
    """The Chrome major wafer presents for a Chrome profile, or None.

    The newest release whose wire is identical to the profile's (see
    ``_WIRE_IDENTICAL_RELEASES``), else the profile's own version.
    """
    ver = chrome_version(emulation)
    if ver is None:
        return None
    newer = _WIRE_IDENTICAL_RELEASES.get(ver)
    return max(newer) if newer else ver


def presented_major_version(emulation: Emulation) -> int | None:
    """The major version wafer presents for any family's profile, or None.

    Chrome profiles present their newest wire-identical release; every other
    family presents the profile's own version.
    """
    return presented_chrome_version(emulation) or emulation_major_version(
        emulation
    )


def wire_identical_chrome(major: int, emulation: Emulation) -> bool:
    """Whether Chrome *major* sends exactly *emulation*'s navigation wire."""
    ver = chrome_version(emulation)
    return ver is not None and (
        major == ver or _PROFILE_FOR_RELEASE.get(major) == ver
    )


def chrome_full_version(emulation: Emulation) -> str | None:
    """Return the exact Chrome version represented by an Emulation profile.

    The returned four-part version is the same value wafer emits in
    high-entropy Chrome client hints. Non-Chrome profiles return ``None``.
    """
    major = presented_chrome_version(emulation)
    return _full_version(major) if major is not None else None


def emulation_for_version(version: int) -> Emulation | None:
    """The Emulation profile whose wire Chrome *version* sends, or None.

    The profile of that version, or the older one it is wire-identical to
    (see ``_WIRE_IDENTICAL_RELEASES``).
    """
    exact = _EMULATION_BY_VERSION.get(version)
    if exact is not None:
        return exact
    profile = _PROFILE_FOR_RELEASE.get(version)
    return _EMULATION_BY_VERSION.get(profile) if profile is not None else None


# ---------------------------------------------------------------------------
# Cross-family rotation ladder
# ---------------------------------------------------------------------------
#
# WAF reputation pools key on BROWSER FAMILY, so the strongest rotation axis
# is to escalate ACROSS families (Chrome -> Firefox -> Safari -> Edge) before
# cycling versions WITHIN a family (Chrome145 -> 146 -> 147 all share one
# Chromium reputation pool, so version bumps are the *weakest* axis). The
# ladder is therefore: a fresh TLS session on the starting family (handled in
# the retry loop), then each *other* family in turn, then version cycling.
#
# "safari" is intentionally a string sentinel, not an Emulation: wafer's
# Safari fingerprint is a custom TlsOptions/Http2Options identity (Safari
# 26.6.2 on Apple silicon, wafer/_safari.py) that wreq's own Emulation.Safari26*
# profiles do NOT match. The retry loop maps the "safari" rung onto SafariIdentity via
# _switch_to_safari(); the Emulation families map onto FingerprintManager.

# Newest wreq Emulation member per non-Chrome family used in the ladder.
# Pinned to concrete members (not auto-discovered) so the ladder is
# deterministic and so a wreq bump that adds a newer member is a conscious
# update (mirrors DEFAULT_EMULATION). Refresh alongside DEFAULT_EMULATION.
FIREFOX_LADDER_EMULATION = Emulation.Firefox152
EDGE_LADDER_EMULATION = Emulation.Edge148

# The deterministic family escalation order. "chrome" is the implicit start
# (the default family); the loop walks the *remaining* rungs in this order
# after the rotation-1 fresh-session retry. Each rung is either an Emulation
# (mapped via FingerprintManager) or the "safari" sentinel (mapped via
# SafariIdentity). The trailing None means "fall back to cycling versions
# within the current family" (FingerprintManager.rotate over Chrome versions).
ROTATION_LADDER: list[object] = [
    FIREFOX_LADDER_EMULATION,  # rung 2: Firefox (Gecko TLS, no client hints)
    "safari",                  # rung 3: Safari (custom TlsOptions identity)
    EDGE_LADDER_EMULATION,     # rung 4: Edge (Chromium, "Microsoft Edge" brand)
    None,                      # rung 5+: cycle Chrome versions within family
]


_UA_CHROME_RE = re.compile(r"Chrome/(\d+)")
_UA_CHROME_FULL_RE = re.compile(r"Chrome/(\d+\.\d+\.\d+\.\d+)")


def chrome_version_from_ua(user_agent: str) -> int | None:
    """Extract Chrome major version from a User-Agent string."""
    m = _UA_CHROME_RE.search(user_agent)
    return int(m.group(1)) if m else None


def chrome_full_version_from_ua(user_agent: str) -> str | None:
    """Extract the full Chrome version (e.g. ``145.0.7632.117``) from a UA."""
    m = _UA_CHROME_FULL_RE.search(user_agent)
    return m.group(1) if m else None


# ---------------------------------------------------------------------------
# FingerprintManager
# ---------------------------------------------------------------------------


class FingerprintManager:
    """Manages Emulation profile selection, rotation on 403, and pinning.

    With *chromeos* every Chrome identity says Chrome OS instead of the host,
    before a solve, after a reset and on every rotated Chrome profile alike,
    and names a version Chrome OS has (:func:`chromeos_version`).
    """

    def __init__(self, initial: Emulation | None = None, *, chromeos: bool = False):
        if initial is None:
            initial = CHROME_PROFILES[0][1]
        self._chromeos = chromeos
        self._current = initial
        self._pinned = False
        # True while the only pin is a BrowserSolver preflight's alignment:
        # the first request carries the browser's identity, but no solve has
        # earned cookies bound to it, so rotation may still leave it.
        self._preflight_only = False
        # Identity overrides set after a browser solve (pin_to_browser).
        # They let the replayed UA + client hints match the EXACT Chrome
        # version of the solving browser even when wreq has no matching
        # Emulation (Patchright's Chromium is often newer than wreq's newest
        # profile), so UA/CH-bound WAF cookies (cf_clearance, DataDome)
        # validate on the wreq replay. ``None`` = use the Emulation defaults.
        self._ua_override: str | None = None
        self._ch_version_override: int | None = None
        self._ch_full_version_override: str | None = None

    @property
    def current(self) -> Emulation:
        return self._current

    @property
    def pinned(self) -> bool:
        return self._pinned

    @property
    def locks_rotation(self) -> bool:
        """Whether rotation must keep this identity: pinned by a browser solve
        whose cookies are bound to it. A preflight alignment alone does not
        lock it (see :meth:`pin_to_browser`)."""
        return self._pinned and not self._preflight_only

    @property
    def ua_override(self) -> str | None:
        """User-Agent to send instead of the Emulation default, or None.

        Set by :meth:`pin_to_browser` so a browser-solved session replays
        the solving browser's exact UA (WAF clearance cookies are UA-bound).
        Without one, a manager for Chrome OS names it for a Chrome profile.
        """
        release = self._chromeos_release(self._current)
        if self._ua_override is None and release is not None:
            return host_user_agent(release, "ChromeOS")
        return self._ua_override

    def _chromeos_release(self, emulation: Emulation) -> int | None:
        """The Chrome OS release this manager presents a Chrome profile as, or
        None when it presents the host's Chrome or another family."""
        version = presented_chrome_version(emulation) if self._chromeos else None
        return None if version is None else chromeos_version(version)

    @property
    def ch_version_override(self) -> int | None:
        """Client-hint major version to present, or None for the Emulation's.

        Set by :meth:`pin_to_browser`; lets diagnostics/tooling read the
        version actually on the wire when it differs from the TLS profile.
        A manager for Chrome OS names one Chrome OS has without it.
        """
        if self._ch_version_override is None:
            return self._chromeos_release(self._current)
        return self._ch_version_override

    @property
    def ch_full_version_override(self) -> str | None:
        """Client-hint full build to present, or None for the Emulation's."""
        if self._ch_version_override is None:
            release = self._chromeos_release(self._current)
            return None if release is None else chromeos_full_version(release)
        return self._ch_full_version_override

    @property
    def presented_version(self) -> int | None:
        """The major version on the wire: a solving browser's after
        :meth:`pin_to_browser`, else the profile's presented one (a Chrome
        profile presents its newest wire-identical release, or the newest of
        those that Chrome OS has)."""
        if self.ch_version_override is not None:
            return self.ch_version_override
        return presented_major_version(self._current)

    def pin(self) -> None:
        """Pin current fingerprint (cookies are bound to this TLS identity)."""
        self._preflight_only = False
        if not self._pinned:
            self._pinned = True
            logger.debug("Fingerprint pinned to %s", self._current)

    def pin_to_browser(
        self,
        user_agent: str,
        major_version: int,
        full_version: str | None = None,
        *,
        preflight: bool = False,
    ) -> None:
        """Align the replay identity to a browser that just solved a challenge.

        WAF clearance cookies (Cloudflare ``cf_clearance``, DataDome, ...) are
        bound to the solving browser's TLS shape AND its User-Agent +
        client-hint version. This pins the TLS emulation to the closest
        available Chrome profile (exact match if wreq has it, else the newest)
        and records the browser's EXACT UA + client-hint version so the cookie
        validates when replayed over wreq.

        Patchright's bundled Chromium is often NEWER than wreq's newest
        Emulation. The UA + hints must still follow the real browser, because
        replaying the freshly minted cookie under the wrong UA is rejected on
        the very first request (the whole reason a solve "doesn't stick"). The
        TLS side is only as close as wreq allows: the newest profile matches a
        newer browser's ClientHello only while Chrome has not changed it in
        between, and Chrome does change it. Measured 2026-09-24: 149 -> 150
        added ML-DSA signature algorithms and 151 -> 152 added extension
        0xca34, each a new JA4 (HTTP/2 was identical across 149-153); 153 ->
        154 changed neither (measured 2026-10-05). A JA4-aware WAF can see
        that skew, which is why the warning below asks for a wreq bump.
        """
        exact = emulation_for_version(major_version)
        self._current = exact or CHROME_PROFILES[0][1]
        self._pinned = True
        self._ua_override = user_agent
        self._ch_version_override = major_version
        self._ch_full_version_override = full_version
        # A preflight aligns the first request to the browser before anything
        # is solved; a solve's pin (preflight=False) binds its cookies.
        self._preflight_only = preflight
        if exact is None:
            # The solving browser (Patchright's Chromium) is NEWER than any wreq
            # Emulation. TLS pins the newest profile and the UA/hints follow the
            # real browser, so a UA-bound cookie replays, but the ClientHello
            # may not be the browser's (see the docstring). Surfaced at WARNING
            # so the skew is visible (it used to fail silently) -- bump
            # DEFAULT_EMULATION + _CHROME_BUILDS once wreq ships this Chrome
            # profile so the TLS shape tracks it too. See CLAUDE.md
            # wreq-upgrade steps.
            logger.warning(
                "Browser is Chrome %s, which no wreq profile has been measured "
                "to match: sending its UA and client hints over wreq's "
                "Chrome%s TLS, which may not be the ClientHello Chrome %s "
                "sends (measure it and add it to _WIRE_IDENTICAL_RELEASES, or "
                "update wreq)",
                major_version,
                emulation_major_version(self._current),
                major_version,
            )
        else:
            logger.debug(
                "Fingerprint pinned to browser: emulation=%s ua_version=%s (%s)",
                self._current,
                major_version,
                full_version or "reduced",
            )

    def rotate(self) -> Emulation:
        """Rotate to a different Chrome profile. Returns the new Emulation.

        No-op if pinned. Steps to the next Chrome profile in
        ``CHROME_PROFILES`` order (newest first, wrapping), or to the newest
        when the current profile is another family's (the ladder's Firefox or
        Edge rung). Picking by an index into the list without the current
        profile skipped one: from the Edge rung it went 154, then 152.
        """
        if self.locks_rotation:
            logger.debug("Fingerprint is pinned, skipping rotation")
            return self._current
        if self._pinned:
            # Only a preflight's alignment: leaving it drops the browser's UA
            # and client-hint overrides, which describe the profile left behind.
            self._pinned = False
            self._preflight_only = False
            self._ua_override = None
            self._ch_version_override = None
            self._ch_full_version_override = None

        # Two profiles can share a Chrome OS release; only the one whose TLS
        # that release sends is a step.
        profiles = [
            em
            for _, em in CHROME_PROFILES
            if (release := self._chromeos_release(em)) is None
            or wire_identical_chrome(release, em)
        ]
        if not profiles or profiles == [self._current]:
            logger.warning("No alternative Chrome profiles for rotation")
            return self._current

        if self._current in profiles:
            nxt = profiles[(profiles.index(self._current) + 1) % len(profiles)]
        else:
            nxt = profiles[0]
        self._current = nxt
        logger.debug("Rotated fingerprint to %s", self._current)
        return self._current

    def reset(self, emulation: Emulation | None = None) -> None:
        """Full identity reset: new fingerprint, clear pinning and overrides."""
        self._current = emulation or CHROME_PROFILES[0][1]
        self._pinned = False
        self._preflight_only = False
        self._ua_override = None
        self._ch_version_override = None
        self._ch_full_version_override = None
        logger.debug("Fingerprint reset to %s", self._current)

    def sec_ch_ua_headers(self, high_entropy: bool = True) -> dict[str, str]:
        """Generate sec-ch-ua headers for the current emulation profile.

        Family-aware: Chrome and Edge send the full low- + high-entropy
        Client Hint set with the family's brand token ("Google Chrome" /
        "Microsoft Edge"). Firefox, Safari, AND Opera return ``{}`` here:
        Firefox/Safari send no client hints at all, and Opera's hints are
        injected accurately by wreq's own Emulation (wafer would clobber
        them with wrong Chrome-GREASE values -- see ``_FAMILY_BRAND``).

        Returns the low-entropy hints Chrome always sends and, unless
        ``high_entropy=False``, the high-entropy ones it sends only to an
        origin that asked for them with Accept-CH (the session filters them
        per origin). Strict WAFs (Cloudflare) ask for them and check them on
        cf_clearance replay.
        """
        family = emulation_family(self._current)
        brand = _FAMILY_BRAND.get(family) if family else None
        # After a browser solve the client-hint version follows the solving
        # browser (pin_to_browser), which may be newer than any wreq profile.
        ver = self.presented_version
        # Firefox/Safari (brand None) and unknown profiles send no hints.
        if brand is None or ver is None:
            return {}
        # The primary brand's full version is family-specific: Edge ships its
        # own build, so the "Microsoft Edge" brand must NOT carry Chrome's.
        brand_full = (
            self.ch_full_version_override
            if self.ch_full_version_override is not None
            else _brand_full_version(family, ver)
        )
        # After a Chrome browser solve the override IS the real browser.version,
        # so the "Chromium" brand must carry that exact build too (real Chrome
        # sends the same build for "Chromium" and "Google Chrome"). None leaves
        # the Chromium build to the static table. Only Chrome sets the override
        # (pin_to_browser always pins a Chrome emulation); Edge keeps its
        # distinct-build behaviour.
        chromium_full = self.ch_full_version_override
        hint_platform, hint_platform_version = _hint_platform(
            self.ua_override, ver
        )
        hints = {
            # Low-entropy (always sent by Chromium browsers)
            "sec-ch-ua": generate_sec_ch_ua(ver, brand=brand),
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": hint_platform,
            # High-entropy (sent after Accept-CH / Critical-CH)
            "sec-ch-ua-arch": _HOST_ARCH,
            "sec-ch-ua-bitness": _HOST_BITNESS,
            "sec-ch-ua-full-version": f'"{brand_full}"',
            "sec-ch-ua-full-version-list": (
                generate_sec_ch_ua_full_version_list(
                    ver,
                    brand=brand,
                    full_version_override=chromium_full,
                    brand_full_version=brand_full,
                )
            ),
            "sec-ch-ua-model": '""',
            "sec-ch-ua-platform-version": hint_platform_version,
        }
        if not high_entropy:
            return {k: v for k, v in hints.items() if k not in HIGH_ENTROPY_HINTS}
        return hints


# ---------------------------------------------------------------------------
# Public fingerprint envelope
# ---------------------------------------------------------------------------


def build_fingerprint_envelope(
    emulation: Emulation,
    user_agent: str | None = None,
    *,
    ch_major_version: int | None = None,
    ch_full_version: str | None = None,
    ch_user_agent: str | None = None,
) -> dict:
    """Build the coherent client-identity envelope for an Emulation profile.

    Returns the User-Agent + Client Hint identity that wafer actually puts
    on the wire for ``emulation``, kept consistent with
    ``FingerprintManager.sec_ch_ua_headers`` (same builders, same brand,
    same host entropy).

    ``ch_major_version`` / ``ch_full_version`` override the client-hint
    version (and full build) independently of ``emulation``. wafer sets them
    after a browser solve so the envelope reflects the solving browser's real
    version even when it is newer than any wreq Emulation (Chrome family only).
    ``ch_user_agent`` is that browser's own user agent, which names the
    client hints' platform (``BrowserSolver(platform="chromeos")``).

    Keys (always present):

    - ``user_agent``: ``str | None`` -- the UA the caller supplies. A session
      sends its own UA for desktop Chrome/Edge/Firefox
      (``emulation_user_agent``); ``session.fingerprint_envelope()`` fills it in
    - ``family``: ``"chrome" | "edge" | "firefox" | "opera" | "safari" | None``
    - ``emulation``: ``repr(emulation)`` (e.g. ``"Profile.Chrome154"``)
    - ``sec_ch_ua`` / ``sec_ch_ua_mobile`` / ``sec_ch_ua_platform``:
      the low-entropy Client Hints. ``None`` for Firefox/Safari (no client
      hints) and for Opera (wreq's Emulation emits accurate Opera hints
      itself; wafer doesn't re-derive them -- only Chrome/Edge are populated)
    - ``full_version_list``: the ``Sec-CH-UA-Full-Version-List`` value
      (``None`` except for Chrome/Edge). For Edge the "Microsoft Edge" brand
      carries Edge's OWN build (e.g. ``147.0.3912.51``) while "Chromium"
      keeps the shared Chrome build -- they are deliberately different.
    - ``platform_version``: ``Sec-CH-UA-Platform-Version`` (``None`` except
      for Chrome/Edge)
    - ``user_agent_data``: the ``navigator.userAgentData`` shape Chromium
      exposes to JS (``brands`` / ``mobile`` / ``platform``), ``None`` except
      for Chrome/Edge
    - ``is_mobile``: ``bool`` -- ``True`` for a mobile (phone/tablet) wreq
      Emulation identity (iOS/iPad Safari, Android Firefox). These send NO
      ``sec-ch-ua`` (Safari/Firefox have no client hints), so ``is_mobile``
      is the only mobility signal; wreq exposes no mobile Chromium profile,
      so ``sec_ch_ua_mobile`` is never ``"?1"``
    """
    family = emulation_family(emulation)
    brand = _FAMILY_BRAND.get(family) if family else None
    # The version overrides exist for the Chrome browser solver only (wafer's
    # solver is always Chromium). Ignore them for any other family so a caller
    # can't produce an incoherent Edge envelope (Edge ships a build distinct
    # from Chromium, so an override would wrongly collapse the two brands).
    if family != "chrome":
        ch_major_version = None
        ch_full_version = None
    # A full-build override without its major would desync the sec-ch-ua major
    # from the full-version-list build; the two are meant to be supplied together
    # (pin_to_browser always does). Drop a lone full-version override.
    if ch_major_version is None:
        ch_full_version = None
    ver = (
        ch_major_version
        if ch_major_version is not None
        else presented_major_version(emulation)
    )
    is_mobile = emulation_is_mobile(emulation)

    envelope: dict = {
        "user_agent": user_agent,
        "family": family,
        "emulation": repr(emulation),
        "sec_ch_ua": None,
        "sec_ch_ua_mobile": None,
        "sec_ch_ua_platform": None,
        "full_version_list": None,
        "platform_version": None,
        "user_agent_data": None,
        "is_mobile": is_mobile,
    }

    # Firefox / Safari (brand None) and unknown profiles: no client hints,
    # no navigator.userAgentData. Leave the CH fields as None. Mobile Safari /
    # Firefox land here too -- is_mobile is set, but no sec-ch-ua (those
    # families send none, mobile or not).
    if brand is None or ver is None:
        return envelope

    brand_full = (
        ch_full_version
        if ch_full_version is not None
        else _brand_full_version(family, ver)
    )
    # Chrome browser-solve override: "Chromium" carries the same real build as
    # "Google Chrome" (see sec_ch_ua_headers). None keeps the static table.
    chromium_full = ch_full_version
    hint_platform, hint_platform_version = _hint_platform(ch_user_agent, ver)
    full_version_list = generate_sec_ch_ua_full_version_list(
        ver,
        brand=brand,
        full_version_override=chromium_full,
        brand_full_version=brand_full,
    )
    envelope.update(
        {
            "sec_ch_ua": generate_sec_ch_ua(ver, brand=brand),
            "sec_ch_ua_mobile": "?0",
            "sec_ch_ua_platform": hint_platform,
            "full_version_list": full_version_list,
            "platform_version": hint_platform_version,
            "user_agent_data": {
                "brands": _parse_header_brands(
                    generate_sec_ch_ua(ver, brand=brand)
                ),
                "fullVersionList": _parse_header_brands(full_version_list),
                "mobile": False,
                "platform": hint_platform.strip('"'),
                "platformVersion": hint_platform_version.strip('"'),
                "architecture": _HOST_ARCH.strip('"'),
                "bitness": _HOST_BITNESS.strip('"'),
                "model": "",
            },
        }
    )
    return envelope
