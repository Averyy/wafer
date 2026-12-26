# wafer

Anti-detection HTTP client for Python. Built on [wreq](https://github.com/0x676e67/wreq-python) (Rust + BoringSSL).

Handles TLS fingerprinting, WAF challenge detection/solving, cookie caching, retry with backoff, rate limiting, embed mode for iframe/XHR impersonation, proxy support, and completion of incomplete certificate chains (servers that send only their leaf certificate load in a browser and fail in every other HTTP client).

Many protected sites need no solving at all: a TLS and HTTP/2 fingerprint that matches a real browser is enough. When a challenge does appear, wafer solves it inline or in a real browser and carries on. Solving has been verified live against Cloudflare, Akamai, DataDome, PerimeterX/HUMAN, Imperva, Kasada, F5 Shape, AWS WAF, Radware, Alibaba Baxia, GeeTest v4, reCAPTCHA v2 and Brave Search's proof of work. Per-site results, with dates, are in [docs/site-list.md](docs/site-list.md).

```bash
pip install wafer-py
```

> **Upgrading from rnet?** wafer's underlying HTTP library was renamed from `rnet` to `wreq`. If upgrading, run `pip uninstall rnet` first, then reinstall wafer.

## Quick Start

```python
import wafer

# One-shot request
resp = wafer.get("https://example.com")
print(resp.status_code)  # 200
print(resp.text)          # HTML string
print(resp.json())        # parsed JSON
print(resp.content)       # raw bytes (for PDFs, images, etc.)

# Session (reuses TLS identity, cookies, fingerprint)
with wafer.SyncSession() as session:
    resp = session.get("https://example.com")
    resp.raise_for_status()

# Async
async with wafer.AsyncSession() as session:
    resp = await session.get("https://example.com")
```

## Response API

Every request returns a `WaferResponse` with a requests/httpx-compatible interface:

```python
resp = wafer.get("https://example.com")

resp.status_code   # int -HTTP status code
resp.ok            # bool -True if 200 <= status < 300
resp.text          # str -decoded body (lazy, charset-aware: Content-Type charset,
                   #       HTML <meta charset>, then UTF-8; never raises)
resp.content       # bytes -decompressed response body in its original encoding
                   #         (NOT a utf-8 re-encode of .text; safe for binary)
resp.headers       # dict[str, str] -lowercase keys
resp.url           # str -final URL after redirects
resp.history       # list of (status_code, url) named tuples -one per followed
                   #   redirect hop, in order; [] when not redirected
resp.cookies       # dict[str, str] -cookies set by THIS response (name -> value,
                   #   attributes dropped); per-response, not the session jar
resp.json()        # parsed JSON
resp.raise_for_status()  # raises WaferHTTPError if not ok
resp.get_all(key)  # list[str] -all values for a header (e.g. Set-Cookie)
resp.retry_after   # float | None -parsed Retry-After header (seconds)

# Metadata
resp.elapsed        # float -seconds from request to response
resp.was_retried    # bool -True if retries/rotations were used
resp.retries        # int -normal retries used (5xx, connection errors)
resp.rotations      # int -fingerprint rotations used (403/challenge)
resp.inline_solves  # int -inline challenge solves used (ACW, PoW, Amazon, TMD, Reddit)
resp.challenge_type # str | None -WAF challenge type if detected
resp.browser_outcome # str | None -set with challenge_type: how the browser
                    #   attempt at the URL ended, as ChallengeDetected's
resp.needs_render   # bool -HTML that ships script but under 1000 chars of
                    #   visible text (a client-rendered shell): a hint to
                    #   call session.render(url)
resp.emulation      # str | None -the identity that served this response, for
                    #   diagnosing a 403 (e.g. "Profile.Chrome154", "safari",
                    #   "reddit_app" for a Reddit JSON read via the app API)
```

To read the session's *accumulated* cookie state (not just one response's Set-Cookie headers), use `session.get_cookie(name, url)`:

```python
# Scoped to url by RFC 6265: a Domain cookie applies to subdomains, a host-only
# one only to the host that set it; the longest matching Path wins; Secure
# cookies only for https:// URLs. Covers every transport. None if absent;
# never raises.
cf = session.get_cookie("cf_clearance", "https://example.com")

# Value-free jar inspection for diagnosing a protected flow (no cookie values):
scopes = session.cookie_scope_summary("https://example.com")
# -> [{"name": ..., "domain": ..., "path": ..., "secure": ...}, ...]
```

## Session Configuration

```python
import datetime
from wafer import AsyncSession, Profile, SyncSession
from wreq import Emulation

session = SyncSession(
    # TLS fingerprint (defaults to newest Chrome)
    emulation=None,  # or Emulation.Chrome154
    profile=None,    # or Profile.SAFARI / IOS_SAFARI / DART / OPERA_MINI
    safari_locale="us",  # "us" or "ca" for Safari profiles
    headers=None,    # optional complete replacement for DEFAULT_HEADERS

    # Timeouts (float seconds or timedelta)
    timeout=30,      # TOTAL budget for the whole call: all retries, rotations,
                     # waits and browser solves. Overridable per request
    connect_timeout=datetime.timedelta(seconds=10),
    attempt_timeout=None,  # cap on each attempt, so retries/rotations can fire
                           # while a server hangs. Overridable per request

    # Retry behavior
    max_retries=3,       # retries on 5xx / connection errors / empty 200
    max_rotations=2,     # fingerprint rotations on 403/challenge (cross-family ladder)
    max_failures=3,      # consecutive failures before session retirement (None to disable)

    # Response-size cap: a decompressed body over this many bytes raises
    # ResponseTooLarge, on every transport. Overridable per request
    max_response_size=None,

    # Opt-in: rotate through a fixed list WITHOUT retiring (max_failures ignored)
    fingerprint_pool=None,   # list[wreq.Emulation] | None

    cache_dir=None,      # set a path to persist browser/inline solver cookies

    # Rate limiting (default 0.0: off)
    rate_limit=1.0,      # seconds between requests to the same hostname
    rate_jitter=0.5,     # random jitter added to interval

    rotate_every=None,   # rebuild TLS session every N requests (None to disable)
    follow_redirects=True,
    max_redirects=10,

    # HTTP/HTTPS/SOCKS4/SOCKS5 (socks4a/socks5h resolve at the proxy). Without
    # it, HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY apply as wreq reads
    # them, read once when the session is built; OS proxy settings never are.
    # See "Proxies" below
    proxy="socks5://user:pass@host:port",

    # DNS pinning for non-browser transports. Cannot be combined with proxy=.
    resolve=None,  # dict[str, list[str]] mapping hostnames to validated IPs

    # Reddit JSON reads through Reddit's Android app API (see Inline Solvers)
    reddit_app=True,     # False sends them through the web path like any URL

    # Embed mode (see below); embed_origin alone implies embed="xhr"
    embed="xhr",  # or "xhr-jquery" or "iframe"
    embed_origin="https://embedder.example.com",  # ValueError here if it does
                                                  # not parse or has a control char
    embed_referers=["https://embedder.example.com/page"],

    # Browser solver (see below)
    browser_solver=None,
    solve_origin=None,   # page the auto-solve navigates to mint the WAF token
                         # (for JSON/XHR APIs that can't be top-navigated);
                         # must be a URL the browser will load, or ValueError
)
```

`AsyncSession` accepts the same parameters. All are optional.

### Proxies

`proxy=` serves every transport: wreq, Opera Mini, the native-TLS Imperva fallback, certificate-chain fetches and the browser. A proxy URL that is not plain `scheme://[user:password@]host:port` (a backslash, whitespace, a %-encoded host) raises `ValueError`, since the transports would read it as different proxies. With `socks4://` or `socks5://`, wreq resolves targets itself from the hosts file and resolv.conf (no mDNS or VPN split DNS); use `socks4a://`/`socks5h://` to resolve at the proxy.

A per-request `proxy=` (a URL string or a `wreq.Proxy`) also carries wafer's own follow-ups for that request. A `wreq.Proxy` hides its URL, so the certificate-chain fetch and browser solves are skipped for it; a string is browser-solved only when it equals the solver's proxy.

The session's browser takes the session's proxy (or the environment's HTTPS proxy) for every host, NO_PROXY ones too, and with none connects directly. It never loads a URL wreq sends by a route it does not take (an http:// URL with `HTTP_PROXY` alone): that solve is skipped and a render raises `ConnectionFailed`. Details, including a solver no session configured, are under [Browser Solving](#browser-solving) and in `llms.txt`.

## HTTP Methods

Module-level functions create a one-shot session per call; sessions reuse connection, cookies and fingerprint:

```python
wafer.get(url, **kwargs)   # also post, put, delete, head, options, patch
session.get(url, **kwargs)
session.request("PATCH", url, **kwargs)  # any method
```

Per-request kwargs: `headers`, `params`, `json`, `form`, `body` (bytes or str; an iterator or async generator is streamed and sent once, never retried), `multipart`, `timeout`, `attempt_timeout`, `max_response_size`, `proxy`, and the other `wreq.Client.request` options (`query`, `cookies`, `auth`, `bearer_auth`, `basic_auth`, `version`, ...). Any other name (`data=` included) raises `TypeError` before anything is sent.

## TLS Fingerprinting

Wafer uses wreq's `Emulation` profiles for TLS and HTTP/2 fingerprints (including JA3, JA4, SETTINGS frames, and header order). It defaults to the newest available Chrome profile.

```python
session = SyncSession()  # newest Chrome
session = SyncSession(emulation=Emulation.Chrome154)  # a specific profile
```

The request around that handshake is the browser's too:

- **Client hints.** `sec-ch-ua` is generated for the emulated Chrome version with Chromium's GREASE algorithm. Low-entropy hints go on every request to a secure context; high-entropy ones only to an origin that asked with `Accept-CH` (a `Critical-CH` response is resent once).
- **Secure contexts.** Client hints and `Sec-Fetch-*` go only to https and loopback URLs. Any other `http://` URL gets neither, with `Accept-Encoding: gzip, deflate`, decided again on every redirect hop, and every `http://` URL (and an https server that answers only HTTP/1.1) gets the browser's HTTP/1.1 request shape.
- **Path and query** go as the browser writes them: dot segments resolved, non-ASCII percent-encoded as UTF-8 (`/crème?q=é` as `/cr%C3%A8me?q=%C3%A9`). `resp.url` keeps your spelling.
- **Referer** is set from the last HTML page on the same host that was fetched, rendered, or opened by `browser_prime()` or a `solve_origin` solve, with the `Sec-Fetch-Site` it implies, trimmed as browsers trim it (only the origin to another port or scheme, nothing from https to http). API responses, empty-body error pages and challenge pages never become one; a redirect hop keeps the first request's Referer.
- **Origin.** Any method but GET and HEAD, outside embed mode, is a form submission from that page and carries its `Origin` (or `null` where browsers send it), on every redirect hop that keeps the method. A POST a 301 or 302 moved, and any method but GET and HEAD a 303 moved, goes on as a GET with no body, as Fetch has it. A POST with no page before it sends no `Origin`; pass `headers={"Referer": form_page}` or fetch the page first.

Your own header values are sent as given, and a header of your own goes after the browser's, in the order you gave. This covers Chrome, Edge and Firefox emulations and the Safari profiles, embed mode included. Exact header sets and orders, with the captures behind them, are in [docs/ref-sec-fetch.md](docs/ref-sec-fetch.md).

### Non-Chrome family profiles (Firefox / Edge)

Pass any wreq `Emulation` and wafer applies the matching HTTP header envelope automatically -you do not set headers yourself:

```python
# Edge: Chromium TLS, Chrome-like Accept, sec-ch-ua brand "Microsoft Edge"
# (carrying Edge's own build number, distinct from the Chromium build).
session = SyncSession(emulation=Emulation.Edge148)

# Firefox: Gecko TLS/H2, Firefox Accept and Accept-Language (...;q=0.5),
# and NO sec-ch-ua client hints at all (Firefox sends none).
session = SyncSession(emulation=Emulation.Firefox152)
```

A non-Chrome `emulation` only sets the starting identity; the same cross-family rotation ladder still applies (see [Retry and Rotation](#retry-and-rotation)).

### Mobile profiles

wreq's mobile identities (mobile TLS shape and UA from wreq, wafer's family envelope: no sec-ch-ua, family-correct `Accept`):

```python
session = SyncSession(emulation=Emulation.SafariIos26_2)    # iPhone Safari
session = SyncSession(emulation=Emulation.SafariIpad26_2)   # iPad Safari
session = SyncSession(emulation=Emulation.FirefoxAndroid135)  # Android Firefox
```

There is no mobile Chromium profile in wreq, so wafer never sends `sec-ch-ua-mobile: ?1`. `emulation_is_mobile(...)` (and `fingerprint_envelope()["is_mobile"]`) is the only mobility signal.

### Inspecting the identity

```python
# What this session currently serves with (UA + client hints, on the wire):
env = session.fingerprint_envelope()
# {"user_agent": ..., "family": "chrome"|"edge"|"firefox"|..., "emulation": ...,
#  "sec_ch_ua": ..., "full_version_list": ..., "is_mobile": False, ...}

# Module-level helpers (stable public surface -do NOT reach into wafer._fingerprint):
wafer.sec_ch_ua(147)                          # '"Google Chrome";v="147", ...'
wafer.sec_ch_ua(147, brand="Microsoft Edge")  # Edge brand
wafer.full_version(147)                       # "147.0.7727.24"
wafer.chrome_full_version(Emulation.Chrome154)  # "159.0.8154.58" (presented over Chrome154's TLS)
wafer.emulation_family(Emulation.Edge148)     # "edge"
wafer.emulation_is_mobile(Emulation.SafariIos26_2)  # True
wafer.build_fingerprint_envelope(Emulation.Chrome154, user_agent="...")  # full dict
```

## Opera Mini Profile

`Profile.OPERA_MINI` impersonates Opera Mini in Extreme/Mini data-saving mode, for server-rendered variants of pages. It bypasses wreq for Python's stdlib HTTP over system OpenSSL, the server-side proxy fingerprint real Opera Mini has. HTTP/1.1 only, no `Sec-Ch-Ua` or `Sec-Fetch-*`, and its own header set: a session's `headers=` is not sent (per-request `headers=` are).

Real Opera Mini runs no JavaScript, so the transport is minimal: GET only (`ValueError` on other methods and on a per-request option it cannot apply, such as a body, a proxy, a source-address binding or `version=`); rate limiting, `follow_redirects`, `max_redirects`, `resolve=`, `http://` proxies only (other schemes raise `ValueError`; environment proxies are read as wreq reads them) and a URL's `user:password@` as `Authorization: Basic`; no challenge detection, rotation, retries or browser solving.

Google no longer serves search results to this profile. For browserless Google results and pagination use the [Docs research HTTP API](docs/ref-google-research.md), which works with any HTTP client; the [fetchaller handoff](docs/google-search-fetchaller-handoff.md) covers request parsing, pagination and the verified document pool.

```python
with SyncSession(profile=Profile.OPERA_MINI) as session:
    resp = session.get("https://example.com")
```

## Safari Profile

`Profile.SAFARI` impersonates Safari 26.6.2 on macOS (Apple silicon) with custom `TlsOptions` and `Http2Options`: the ClientHello and HTTP/2 settings real Safari 26.6.2 sends to public sites. Like Safari, it draws a new TLS extension order for every connection (JA3 changes, JA4 stays put) and resumes the TLS session on later connections to the same server ([fingerprints](docs/ref-wreq.md)). Each kind of https request (typed, from a page, form POST, embed fetch/XHR, frame, and their redirect hops) goes with the headers and order WebKit 26.6.2 sends for it; the few known differences are in [docs/ref-sec-fetch.md](docs/ref-sec-fetch.md) ("WebKit over https"). Given `headers=`, it keeps its User-Agent and Accept-Encoding under yours (so do `Profile.IOS_SAFARI` and `Profile.DART`).

Safari gets all of wafer's features: challenge detection, cookie caching, retry, rate limiting and browser solving. A rotation starts a fresh TLS session and cookie jar but keeps the Safari identity. It supplies a non-Chromium TLS/H2 and header identity for sites where changing Chromium versions does not alter challenge behavior.

```python
with SyncSession(profile=Profile.SAFARI) as session:
    resp = session.get("https://example.com")

with SyncSession(profile=Profile.SAFARI, safari_locale="ca") as session:  # Canadian English
    resp = session.get("https://example.com")
```

## iOS Safari Profile

`Profile.IOS_SAFARI` impersonates Safari 26.5.2 on a real iPhone, with a dedicated, wire-verified mobile TLS and HTTP/2 identity rather than wreq's built-in `SafariIos*` emulations ([measured fingerprint](docs/ref-ios.md)). Its UA deliberately contains both `CPU iPhone OS 18_7` and `Version/26.5.2`: those are the real browser's tokens, not a version-normalization error. `safari_locale="ca"` works as for `Profile.SAFARI`.

Challenge detection, retries, cookies, redirects, proxies, rate limiting and embed headers all work. To keep the identity coherent, this profile takes no browser solver (wafer's is desktop Chromium) and skips the Imperva native-OpenSSL fallback.

```python
with SyncSession(profile=Profile.IOS_SAFARI) as session:
    resp = session.get("https://example.com")
```

## Challenge Detection

Wafer identifies 28 WAF challenge/block types from status, headers, and body, and handles them automatically. The "Handled by" column shows how: `inline` (over HTTP, no browser), `browser` (with a configured `browser_solver`), or `detect-only` (raises `ChallengeDetected` for your code to handle).

| WAF | Detection | Handled by |
|-----|-----------|-----------|
| Cloudflare | `cf-mitigated` header, or at 403/429/503 the challenge page's own script (`window._cf_chl_opt` or `_cf_chl_ctx`) or an element whose id is `challenge-form` | browser |
| Akamai | `_abck` cookie patterns, sensor names in a script the page runs, a refusal page setting `bm_so`, the edge's own "Access Denied" page setting `bm_s`, the bm-verify interstitial (`/_sec/verify?provider=interstitial`); and an API call its edge (`Server: AkamaiGHost`) refuses with its own JSON: HTTP 206 "Generic errors" or HTTP 429 `{"cpr_chlge":"true",...}` | browser; the interstitial inline; a JSON API refusal is cleared on the calling page (`solve_origin`, else your `Referer`, `Origin` or `embed_origin`), then retried once over HTTP, no rotation; an API call answered with the "Access Denied" page rotates first, then is cleared on that page if it is on the same site |
| Akamai's "Access to this page has been denied" page (`akamai_denied`) | HTTP 403 from the Akamai edge (`x-reference-error`) with Mouser's denial title, no PerimeterX cookie or markup | browser: moves the mouse, asks again and clears the check behind it; while Akamai keeps denying, starts over in a fresh browser session (up to four times); a persistent denial is raised without rotating |
| DataDome | `datadome` cookie, challenge page markers | browser |
| PerimeterX / HUMAN | `_px` cookies, captcha page (mount element plus app id and loader in its scripts), at 403/429 its `px-captcha` mount or its scripts' hosts, a 3xx to the `/blocked` or `/are-you-human` block page | browser |
| Imperva / Incapsula | `reese84`/`___utmvc` cookie, `_Incapsula_Resource` script, 200 "Pardon Our Interruption" interstitial | inline (native-TLS) + browser under load |
| Kasada | `429` with Kasada script markers; a signed API's bare 403/429 with `x-kpsdk-*` headers, whatever its content type | browser (a signed API call is made from the site's page) |
| F5 Shape | `istlWasHere` interstitial page with no text of its own | browser |
| Radware Bot Manager | Radware sensor in a script the page runs, plus a captcha-template marker (`captcha.perfdrive.com`, `SSJSInternal`); served as a plain 200 | inline (clearance replay) |
| AWS WAF | `aws-waf-token` cookie, `AwsWafIntegration` script | browser |
| Fastly Bot Management | "Client Challenge" interstitial: a near-empty page whose running code assigns `/_fs-ch-<id>/script.js` as a string literal to a `.src`; a plain 200 `text/html`, also in place of a file URL | browser (waits for the `_fs_ch_cp_` token); Fastly's CAPTCHA is not handled ([details](docs/ref-fastly.md)) |
| Discourse hosting (`discourse`) | Its "Checking your browser..." page (403): a near-empty page whose running code calls `searchParams.set("__cdck_challenge", "verify")`; and its refusal of a request without the clearance: 403 `text/plain`, body exactly `Client challenge clearance required`, `Cache-Control: no-store` | browser: the `__Host-cdck-clearance` cookie is earned on the URL (for the refusal, on your calling page on that origin), then the request is resent once, no rotation ([details](docs/ref-discourse.md)) |
| ACW (Alibaba) | `acw_sc__v2` with `var arg1=` in a script the page runs | inline |
| Proof-of-work gate | `POW_CHALLENGE_DATA` script, served as a plain HTTP 202 (redflagdeals.com) | inline (SHA-256 solve) |
| Cookie gate | small page whose inline script writes a fixed `document.cookie` and reloads, e.g. a "Continue" button (fccid.io, fcc.report) | inline (writes the cookie) |
| TMD | TMD session validation pattern | inline (+ browser slider) |
| Amazon | "Continue shopping" CAPTCHA page on an Amazon host, or with its `validateCaptcha` form | inline |
| Reddit | cold-session JSON block, 200 HTML verification, or "Prove your humanity" reCAPTCHA page (JSON reads skip them via the app API) | inline first; optional browser cookie recovery; a reCAPTCHA that survives is `recaptcha` |
| Brave Search PoW | First-party Svelte `/captcha` work set or hydrated captcha wrapper on `search.brave.com` | browser (Argon2id + complete blind-token protocol) |
| Google SearchGuard | Google `/search` JS shell with SearchGuard protocol markers | inline QuickJS-NG (experimental) |
| Arkose / FunCaptcha | `arkoselabs.com` or `funcaptcha` in a script the page runs | detect-only |
| GeeTest v4 | `initGeetest4`, `gcaptcha4.geetest.com`, `gt4.js` in a script the page runs | browser |
| hCaptcha | `hcaptcha.com` script, `h-captcha` div | browser |
| reCAPTCHA | `google.com/recaptcha` script, `g-recaptcha` div | browser for v2 (checkbox + grid); v3 score tokens are minted browser-free via [`session.mint_recaptcha_v3()`](#recaptcha-v3-token-minting) |
| eBay captcha (`ebay_captcha`) | eBay's `/splashui/captcha` page (200), redirected to or requested directly: the splashui logger in a script the page runs, and its `/rs/c/captcha-` bundle loaded; a same-site 3xx to it (`follow_redirects=False`) | browser: the hCaptcha checkbox or reCAPTCHA v2 it shows ([details](docs/ref-ebay.md)); one solve per request, then no rotation or browser re-read |
| eBay splash (`generic_js`) | eBay's `/splashui/challenge` page ("Pardon Our Interruption", 200): the splashui logger and its `/rs/c/challenge-` bundle; a same-site 3xx to it (`follow_redirects=False`) | inline (Argon2id puzzle, answers posted back), else browser ([details](docs/ref-ebay.md)) |
| Vercel | Vercel bot protection challenge | browser (generic JS wait) |
| Generic JS | Unclassified JavaScript challenges | browser (generic JS wait) |
| Cloudflare WAF block | Error 1020 / IP-ban page: `cf.errors.css` loaded, `challenge-platform` absent | **terminal** -raises `RequestBlocked` at once, no retry or rotation |

When a challenge is detected, wafer escalates automatically:
1. Inline solving/warm-up (ACW, PoW, cookie gate, Amazon, Reddit, Radware, eBay's splash, LinkedIn's guest 429, and the first TMD warm-up)
2. For Imperva, a native OpenSSL transport that TLS-fingerprinting sites free-pass (no browser - see [Imperva bypass](#imperva--incapsula-no-browser-bypass))
3. For a JS-only challenge (Cloudflare, DataDome, Kasada, AWS WAF, Fastly, Discourse, TMD, Vercel, generic JS, hCaptcha, reCAPTCHA, eBay's captcha, SearchGuard, `akamai_denied`, Brave), the browser solver at once if configured, then rotation if it did not clear the request (some types raise instead; see `llms.txt`). Without a browser solver it raises at once. Imperva (`reese84` under heavy load included) goes to the browser here too, once its native transport has failed
4. Other challenges: cross-family fingerprint rotation (fresh current family -> Firefox -> Safari -> Edge), then the browser solver once rotations run out (except Reddit, which has its own browser cookie recovery)
5. Raises `ChallengeDetected` if all attempts fail

A browser solve returns the browser's page itself only when that page is the request's answer: a document at the URL's path, or at the path a redirect the request would follow led to (`follow_redirects=True` and enough `max_redirects` left), on the URL's origin, over 1 KB and not slow to load. The query is not compared there, so a challenge page that reloaded itself with a query of its own, or rewrote its address with `pushState`/`replaceState`, still counts; a page the browser was sent to at another path by script or meta refresh (a sign-in or home page) does not, nor one reached through another origin (`example.com` to `www.example.com`, or Chrome's own HSTS upgrade to https, which wreq does not make). URLs are compared as Chrome writes them, so non-ASCII and IDN URLs work. Nor is it the answer to a GET with a body, a login or a header of your own that a page load does not send (`Authorization`, `X-Api-Key`). Otherwise the solve hands back cookies and the request is retried over HTTP. A returned page's redirect hops are added to `resp.history`, and `resp.url` is the URL the server's bytes answered, or for a page serialized from the browser, its address (which its script may have changed).

When the browser got past the challenge but the HTTP retry with its cookies is still refused, a plain GET is read in the browser once more (not with `solve_origin`, for Reddit or Brave Search, nor after a browser attempt at eBay's captcha page). That page is returned unless it is a challenge, an HTTP error with an empty body, or not the URL's answer by the rules above (with `follow_redirects=False` its address must be the URL itself, query included); size and load time do not count here. Its cookies join the session either way (unless it ended on a challenge wafer does not answer inline) but are not written to `cache_dir`. The rules and the checks behind them are in [docs/ref-passthrough.md](docs/ref-passthrough.md).

`ChallengeDetected` carries `browser_outcome`: `"refused"` (the browser was refused at this URL, so `session.render(url)` would repeat it), `"cleared"` (it got past the challenge but neither the retry nor the browser read returned the URL's page, also when the browser ended on another page, where a render may end again), `"other_page"` (it ran only on another page), `"failed"` (no verdict: busy, no time, crash, or no solve because the browser would not leave through the request's proxy), or `None` (no attempt). Its `e.response`, and a challenge returned under `max_rotations=0`, carry the same value as `resp.browser_outcome`.

A terminal block skips all of it. A Cloudflare WAF *block* page is a denial, not a challenge: nothing is issued to solve, and no identity answers it differently. Wafer raises `RequestBlocked` on the first response, spending no budget. Brave also skips rotation: its bounded browser attempt either returns validated search content or reports the identified challenge. Ordinary 429s retain their rate-limit handling.

## Inline Solvers

These challenge types have an inline path that needs no browser; Reddit can fall back to the configured browser if its inline bootstrap fails. They run automatically during the retry loop.

- **ACW (Alibaba Cloud WAF)** -Extracts the obfuscated cookie value from the challenge page JavaScript, computes the XOR-shuffle, and sets the `acw_sc__v2` cookie.
- **Proof-of-work gate** -A home-grown SHA-256 puzzle (redflagdeals.com) served as a clean HTTP 202 whose body is one script. wafer runs the same hash loop the script would, sets the `pow_bypass` cookie for the page's `cookie_duration` on its `cookie_domain`, and replays. One solve covers every host of the site for an hour and is persisted to the cookie cache with that expiry.
- **Cookie gate** -A site's own "Continue" page (fccid.io, fcc.report) whose script writes a fixed cookie and reloads. wafer writes the same cookie and replays, and persists it for the page's `Max-Age` (capped at a day).
- **LinkedIn guest 429** -The page LinkedIn puts in front of its guest job pages extends a cookie it was served with. wafer writes the same cookie and replays; the browser is asked only if that fails. See [docs/ref-linkedin.md](docs/ref-linkedin.md).
- **Radware Bot Manager** -The redirect that fronts the captcha page already sets the `__uzm*` clearance on the origin, so wafer replays the original URL on the same jar.
- **Amazon CAPTCHA** -Parses the captcha form and submits it programmatically.
- **Amazon cold-visitor error page** -Amazon answers a deep link from a visitor with no session with its 503 "Something went wrong" page. On a GET, wafer visits that marketplace's homepage once (solving its AWS WAF challenge with the browser solver) and sends your request again. Without a solver, or if Amazon is really down, you get the 503.
- **TMD (Alibaba TMD)** -Detected on an HTTP 200 page that names the `/_____tmd_____/punish` path: on Alibaba, AliExpress, Taobao, Tmall and 1688 hosts that is enough; elsewhere the page has to load that URL itself (a redirect, a frame, a navigating script), so a page that only quotes one is content. wafer first warms the session with the homepage; if the punishment persists, the browser solves its Baxia slider or reCAPTCHA (up to three fresh browser contexts while the deadline allows) and the new `x5sec` is replayed over HTTP, or a validated challenge-free GET document is returned directly. AliExpress MTop can return `FAIL_SYS_USER_VALIDATE` with a punishment URL inside an ordinary JSON response, which is not challenge-checked: `session.browser_prime("https://www.aliexpress.com/")` can avoid it (no guarantee; `True` means state was imported), and if challenged, solve the URL with `session.browser_solve_challenge(url, "tmd")`, read the signing token again and retry. See [docs/ref-baxia.md](docs/ref-baxia.md).
- **Reddit** -JSON reads go through Reddit's Android app API as a logged-out app install, so they meet no web gate (`resp.emulation == "reddit_app"`; `reddit_app=False` turns it off). Everything else (HTML, account requests, reads the app route declines) uses the web path: wafer solves New Reddit's JS verification at `https://www.reddit.com/` inline and replays, which also clears the reCAPTCHA page a cold subreddit gets; if that fails, a configured browser recovers the cookies at the same root. Old Reddit is fetched only when you ask for it. See [docs/ref-reddit.md](docs/ref-reddit.md).

## reCAPTCHA v3 token minting

reCAPTCHA **v3** issues a *score* token rather than a checkbox/grid challenge. wafer mints these tokens **browser-free** (no Patchright, no JS execution) under the session's own TLS-emulated client, so the token rides a real browser fingerprint:

```python
token = session.mint_recaptcha_v3(
    sitekey="6Lc...",                  # readable from the page
    action="login",                    # the action name
    origin="https://www.example.com",  # site origin the sitekey is bound to
)
# Submit `token` as a browser would (g-recaptcha-response form field, or the
# site's JSON field).
```

`v` (the api.js release hash) is auto-scraped and cached on the session; `enterprise=True` switches to the Enterprise endpoints. Raises `TokenMintFailed` if a token can't be extracted. Embed-mode sessions are handled automatically. This is distinct from the browser-based **v2** solver. The *score* Google assigns depends on request reputation (IP, TLS, cookies), and each site sets its own threshold.

## Cookie Cache

Cookies are always enabled in memory. Set `cache_dir` to persist browser and inline solver cookies across sessions:

```python
session = SyncSession(cache_dir="./data/wafer/cookies")  # disk persistence
session = SyncSession(cache_dir=None)                     # in-memory only (default)
```

- Per-domain JSON files with thread-safe atomic writes, TTL expiry (`Expires` / `Max-Age`) and LRU eviction (max 50 entries per domain by default)
- A page's ordinary cookies are never cached. The WAF's own are, when the page answers as Safari after Akamai refused the session's identity, or after eBay's splash, so that the next session comes back as the same visitor
- Solver cookies are cached only once accepted: a solve's cookies are dropped when its retry is still challenged, and a render that ends on a WAF challenge keeps none, so a rejected solve never poisons other sessions sharing the directory
- Where Akamai let a browser through, `render()`, `browser_prime()` and later sessions on the same directory come back as that visitor, so that Akamai does not judge each of them anew. About once an hour it asks that visitor for its check again, which the browser clears in seconds, once for all the sessions that share the directory and the `browser_solver`. A visitor that Akamai refuses is forgotten, and the browser starts over as a new one

## Rate Limiting

Per-hostname rate limiting with configurable intervals and jitter:

```python
session = SyncSession(
    rate_limit=2.0,    # at least 2s between requests to the same hostname
    rate_jitter=1.0,   # add 0-1s random jitter
)
```

Sync and async sessions wait until the limit allows the next request, capped by the call's total `timeout=` (a too-tight `timeout` raises `WaferTimeout` rather than over-waiting). Every HTTP request wafer sends counts, on every transport: redirect hops, retries, the native-TLS Imperva fallback, Opera Mini, and wafer's own follow-ups (inline challenge answers, the Reddit bootstrap, warm-ups). Browser solves and renders are not paced, nor are certificate-chain fetches.

## Retry and Rotation

Wafer uses separate counters for different failure modes:

- **Retries** (`max_retries=3`): For 5xx server errors, connection failures, and empty 200s. Exponential backoff. A challenge served at 5xx is not a server error: it is solved, rotated or raised as at 403.
- **Rotations** (`max_rotations=2`): For 403/challenge responses. Escalates across browser families before cycling versions (see the ladder below).

After `max_failures` consecutive failures on a domain, the session is retired (full identity reset). Set to `None` to disable.

### Cross-family rotation ladder

Each family switch also swaps the HTTP header envelope (Accept, Accept-Language, sec-ch-ua) so the headers stay coherent with the new TLS fingerprint:

1. **Fresh TLS session** (rotation 1) -rebuilds the wreq client (new TLS session, empty cookie jar) on the *same* family. Often enough when the 403 is from a stale session or tainted cookies. A session aligned to a preflighted browser keeps the cookies here, since its identity has not changed.
2. **Firefox** (rotation 2) -`Emulation.Firefox152`: Gecko TLS/H2, no sec-ch-ua.
3. **Safari** (rotation 3) -wafer's Safari 26.6.2 identity. A session's own `headers=` go over Safari's headers there.
4. **Edge** (rotation 4) -`Emulation.Edge148`: Chromium TLS, "Microsoft Edge" brand.
5. **Chrome version cycling** (rotation 5+) -returns to the newest Chrome, then steps to each older version in turn (154, 153, 152, ...).

When Akamai turns the identity itself away (a 403 or 429 that sets `bm_so` or `bm_s`, not its behavioral page), rotation 1 goes straight to Safari. wafer's Safari says macOS on every host, and some sites refuse any browser that says Linux ([eBay](docs/ref-ebay.md)). With `cache_dir`, a later session whose first request goes to that host sends it as Safari, with the cookies it earned.

The default `max_rotations=2` gives one cross-family jump (fresh Chrome session, then Firefox) before wafer raises; the full ladder needs `max_rotations>=4` (version cycling `>=5`). A session started on a non-Chrome `emulation=` skips its own starting family; `profile=` identities (Safari/iOS Safari/Dart/Opera Mini) are not forced into the ladder. A fingerprint pinned after earning browser-bound challenge state does not rotate (Reddit browser recovery and challenge-absent Cloudflare passthrough do not pin). A session created with a preflighted `browser_solver` starts on the browser's UA and client hints but still climbs the ladder (on a site that refuses Chrome and serves Firefox, that is what gets the page); with your own `User-Agent` in `headers=` the identity is yours and is kept.

### Fingerprint pool

`fingerprint_pool=[...]` is an opt-in alternative to the ladder: a fixed list of `Emulation` identities to cycle through, with **per-identity backoff** (a failing identity rests longer before it is retried) and **no session retirement** (`max_failures` is ignored). `max_rotations` still bounds rotations per request.

```python
session = SyncSession(
    fingerprint_pool=[Emulation.Chrome154, Emulation.Firefox152, Emulation.Edge148],
    max_rotations=6,  # bound how many pool steps one request may take
)
```

### Empty-200 as a rotation signal

A `200 OK` with an empty body from a host that *already* returned real content this session is treated as a soft block on the current identity. After same-identity retries are spent, wafer rotates (within `max_rotations`) before raising `EmptyResponse`. A first-request empty 200 is not rotated: it could legitimately be an empty endpoint.

### Exhaustion behavior

When all rotations are exhausted, wafer either raises or returns the response depending on the failure type:

| Failure | Default (`max_rotations > 0`) | Bulk (`max_rotations = 0`) |
|---------|-------------------------------|---------------------------|
| Challenge detected (several are served as 200; one served at 5xx is not retried as a server error) | Raises `ChallengeDetected`; at once, without rotating, for a JS-only type when there is no browser solver | Returns response |
| 403 + no challenge | Returns response | Returns response |
| 429 without a challenge | Raises `RateLimited` | Returns response; a Reddit JSON read that could not be sent (its budget spent, or a 429 on the app's token) raises |
| 429 + Cloudflare challenge | Raises `ChallengeDetected`, without rotating | Returns response |
| 5xx without a challenge | Returns response | Returns response |
| Empty 200 | Raises `EmptyResponse` | Returns response |
| Connection error | Raises `ConnectionFailed` | Raises `ConnectionFailed` |
| Server hang past total `timeout` | Raises `WaferTimeout` | Raises `WaferTimeout` |

Callers using default mode should catch `ChallengeDetected` and `RateLimited` in addition to checking `raise_for_status()`:

```python
try:
    resp = session.get("https://example.com")
    resp.raise_for_status()
except ChallengeDetected as e:
    ...  # e.challenge_type, e.url, e.status_code
except RateLimited as e:
    ...  # e.retry_after (seconds or None)
```

## Embed Mode

Impersonate requests that originate from an iframe or fetch() call inside another page. Useful for scraping embedded widgets, map tiles, and API endpoints that validate `Sec-Fetch-*`, `Origin`, or `Referer` headers.

In every embed mode wafer sends the complete header set, in the order the emulated browser (Chrome, Edge or Firefox) uses for that kind of request, captured from real browsers, without the browser's navigation defaults. Any other `emulation=` raises `ValueError` at construction; `Profile.SAFARI` and `Profile.IOS_SAFARI` send WebKit's fetch(), XHR and frame requests. The `Referer` is one of `embed_referers`, trimmed as the browser trims a page's URL: whole to that page's own origin, the origin alone to another (the examples below send `https://seaway-greatlakes.com/`), none from https to http. See [docs/ref-sec-fetch.md](docs/ref-sec-fetch.md) for the exact header values of each mode.

### XHR Mode (fetch/CORS)

Emulates a modern `fetch()` call: `Sec-Fetch-Mode: cors`, `Sec-Fetch-Dest: empty`, `Accept: */*`, `Origin` from `embed_origin` (not on a same-origin GET), no navigation headers (`Upgrade-Insecure-Requests`, `Cache-Control`, `Sec-Fetch-User`).

```python
session = SyncSession(
    embed="xhr",
    embed_origin="https://seaway-greatlakes.com",
    embed_referers=["https://seaway-greatlakes.com/marine_traffic/en/marineTraffic_stCatherine.html"],
)
resp = session.get("https://www.marinetraffic.com/getData/get_data_json_4/z:11/X:285/Y:374/station:0")
```

### jQuery XHR Mode (`embed="xhr-jquery"`)

Same as `"xhr"`, plus the two markers a legacy jQuery `$.ajax` / `XMLHttpRequest` call sends: `X-Requested-With: XMLHttpRequest` and `Accept: application/json, text/javascript, */*; q=0.01`. Many older `/ajax`, `getData`, tile and autocomplete endpoints reject requests without `X-Requested-With`; use plain `"xhr"` for modern `fetch()` endpoints.

```python
session = SyncSession(
    embed="xhr-jquery",
    embed_origin="https://example.com",
    embed_referers=["https://example.com/page"],
)
resp = session.get("https://example.com/ajax/autocomplete?q=foo")
```

### Iframe Mode (navigation)

```python
session = SyncSession(
    embed="iframe",
    embed_origin="https://seaway-greatlakes.com",
    embed_referers=["https://seaway-greatlakes.com/marine_traffic/en/marineTraffic_stCatherine.html"],
)
resp = session.get("https://www.marinetraffic.com/widget")
```

An iframe load is one made with the page (no `Sec-Fetch-User`); cross-site loads carry `Sec-Fetch-Storage-Access`.

### When to Use Which

| Scenario | Mode |
|----------|------|
| Widget's API/data endpoints (JSON, tiles) | `xhr` |
| Initial iframe page load (HTML) | `iframe` |
| Target only checks Referer/Origin headers | Either -no browser needed |
| Target requires JS execution or challenge solving | Use iframe intercept (see below) |

## Browser Solving

For challenges that require real JavaScript execution (Cloudflare Turnstile, PerimeterX press-and-hold, etc.):

```bash
pip install wafer-py[browser]
```

```python
from wafer.browser import BrowserSolver

solver = BrowserSolver(
    headless=False,       # default; headed solves the most
    idle_timeout=300.0,   # restart a browser unused this long, on its next use
    solve_timeout=30.0,   # for direct solve()/render() calls; a session's
                          # solves get what is left of its timeout= instead
    # proxy="http://user:pass@proxy.example:8080",  # optional; a session
    # otherwise gives it the session's proxy (see "Proxies" below)
    egress_guard_proxy=None,  # optional loopback SOCKS5 destination guard
    executable_path=None, # optional Chrome/Chromium executable override
    timezone=None,        # IANA zone for the browser, e.g. "America/Toronto";
                          # None inherits the process clock; no guarantee of
                          # avoiding challenges
    platform=None,        # "chromeos" presents a Linux host's Chrome as Chrome
                          # OS's, for sites that refuse Linux browsers
)
# Non-blocking readiness signal for health checks: true after Chrome launches,
# cleared on disconnect or close().
assert solver.runtime_ready is False

# Use with a session -automatic solving inside the retry loop
session = SyncSession(browser_solver=solver)
resp = session.get("https://protected-site.com")  # auto-solves challenges

# Or solve manually
result = solver.solve("https://protected-site.com", challenge_type="cloudflare")

# Or render manually (what session.render() drives; arender() is the async form)
rendered = solver.render("https://spa.example.com/")
if result:
    print(result.cookies)     # extracted cookies
    print(result.user_agent)  # browser's real UA
    print(result.response)    # CapturedResponse | None
    print(result.challenge_absent)  # True for validated content without new clearance
```

Uses [Patchright](https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python) (patched Playwright) with the installed Chrome. Chrome can auto-update ahead of wreq's newest emulation; the skew is logged and accepted, and solves that earn browser-bound challenge state align the session's User-Agent and client hints to the launched browser. A solver that has run `preflight()` publishes its identity, and a Chrome session created with it sends that UA and those client hints from its first request (it can still rotate). Reddit recovery and challenge-absent Cloudflare or Brave passthrough do not pin the session. The browser persists between solves, which are serialized. A solver passed to a session stays yours: exiting the session does not close it, so call `solver.close()` when done. Automatic solves keep 10% of the remaining request timeout (up to five seconds) for the HTTP retry with the earned cookies.

Cloudflare can be transparent to the real browser even when the wreq request was challenged. If no Cloudflare challenge appears, wafer validates the browser's main-document response and returns its status, headers, body and `Set-Cookie` values, for a non-empty 2xx HTML `GET` with no server redirect only (not known challenge/block bodies, cross-site or path-changing navigation, embedder/`solve_origin` loads, attachments or non-GET requests). This merges the browser's cookies without pinning the fingerprint.

**Proxies.** A session with a proxy (`proxy=`, or else the environment's HTTPS proxy) configures its solver to the same proxy before Chrome launches. With `proxy=`, a solver already set to another proxy, one that cannot expose or configure its proxy, one already launched without it (build it with `BrowserSolver(proxy=...)`) or one behind an egress guard is rejected with `ValueError`, so a challenge never mints IP-bound cookies on a different egress. When the proxy comes only from the environment the session is built anyway, and the browser loads only URLs wreq sends by its own route: other solves are skipped (`browser_outcome` `"failed"`) and a render raises `ConnectionFailed`. A request with its own `proxy=` is browser-solved only when that is a URL string equal to the solver's. Chrome cannot authenticate to a SOCKS5 proxy, so the solver refuses one with credentials; `socks5h://` reaches it as `socks5://`. A solver no session configured takes the environment's HTTPS proxy on macOS and Windows (direct without one); on Linux, with any proxy in the environment, it launches without a proxy flag and Chrome applies its own Linux proxy configuration.

Supports: Cloudflare (managed + Turnstile), Akamai, DataDome (WASM PoW auto-resolve + confirm click), PerimeterX (including press-and-hold), Imperva, Kasada, F5 Shape, AWS WAF, Fastly's Client Challenge, Discourse hosting's client challenge, GeeTest v4 (slide puzzle), Alibaba Baxia (slider), hCaptcha (checkbox), reCAPTCHA v2 (checkbox + image grid via EfficientNet + D-FINE), Reddit fixed-origin cookie recovery, Brave Search proof of work, and generic JS challenges. eBay's captcha page is handed to the hCaptcha checkbox or reCAPTCHA v2 handler, but no solve of it has been seen yet: eBay's hCaptcha went to an image round, which wafer does not solve ([docs/ref-ebay.md](docs/ref-ebay.md)).

### Brave Search proof of work

Brave's large first-party HTTP 429 interstitial is `challenge_type="brave"`. Pass a `BrowserSolver` and allow enough time, for example `SyncSession(browser_solver=solver, timeout=150, rate_limit=6, max_retries=0, max_rotations=0)` (a session's solves are bounded by its `timeout`, not by `solve_timeout`). The bounded handler runs Brave's own Argon2 and blind-token code, clicks Verify once for large sets, lets small sets auto-start, and stops on rejection, error, a non-PoW captcha, or timeout.

Only the real completed search response with the original query/page is returned; a navigation that meets no gate returns that response without claiming clearance. Browser exchanges respect the session limiter and total deadline. Validated cookies use the normal jar and cache; Brave consumes them, and later gates spend spare blind tokens, which stay in the session's memory (never shared through `BrowserSolver` or written to disk), so after a restart an exhausted cookie can need new work. `get()` solves; `render()` only reports the gate. Protocol, limits and evidence: [docs/ref-brave.md](docs/ref-brave.md).

### Rendering a JavaScript-built page (`session.render`)

Some pages have no content to fetch: the server ships a shell (a `<div id="root">` and a script bundle) and the client writes the text. `session.render()` loads the URL in the browser solver, waits for rendering to settle, and returns the finished document as an ordinary `WaferResponse`:

```python
resp = session.get("https://spa.example.com/careers")
if resp.needs_render:                       # HTML + script, almost no text
    resp = session.render("https://spa.example.com/careers")
print(resp.text)                            # the DOM after hydration
```

No transport request is made. For an HTML document `resp.text` is the serialized DOM (`Content-Type: text/html; charset=utf-8`). A non-HTML resource (JSON, XML, plain text, an image) comes back as the bytes the server sent under its real `Content-Type`, so `resp.json()` on a rendered API URL works. Status and headers describe the document the body came from. The browser follows redirects regardless of `follow_redirects`: `resp.history` lists them (with Chrome's own HSTS upgrade to https as the `307` Chrome reports), and `resp.url` is the page's address as its script left it. Cookies the page set merge into the session jar, and a rendered HTML page becomes its host's next Referer. A URL the browser cannot reach, or one wreq sends by a route the browser does not take, raises `ConnectionFailed`; an HTTP error with an empty body comes back as its status with an empty body, never as the browser's own error page.

A render that lands on a WAF interstitial solves it in place with the same per-WAF handlers, then re-captures the page, so render works on protected sites; the earned cookies land in the jar and the session pins to the solving browser, so the clearance survives the next ordinary request. A document still a challenge after that raises `ChallengeDetected` and keeps none of its cookies. A reCAPTCHA that escalates to image grids can outlast the session's 30s default, so without a `timeout=` a render that lands on one, or on eBay's captcha page, may run up to 150s; an explicit `timeout=` always wins.

A session with no `browser_solver=` creates one on its first render and closes it on exit; from then on it can also browser-solve ordinary requests, and a per-request `headers={"User-Agent": ...}` that does not match the launched browser raises `ValueError`. A solver you passed in stays yours to close.

### Solving on an origin page (`solve_origin`)

A real browser never runs a WAF's challenge on a raw-JSON URL (it just renders the JSON, so the solve times out). For a JSON/XHR API, point the auto-solve at the site's real page with `solve_origin=`:

```python
session = SyncSession(
    browser_solver=solver,
    solve_origin="https://www.example.com/",  # real page; mints the WAF token
)
resp = session.get("https://api.example.com/v1/data")  # JSON API
```

On a challenge, the browser navigates `solve_origin`, runs the challenge there, earns the (registrable-domain-scoped) cookies, and they replay to the API host on the retried request. It applies to **all** challenge types and overrides Imperva's auto-derived origin. Which page mints the token is yours to supply. If that page shows no Cloudflare challenge while the API does, the browser opens the API's URL and clears it there.

### Driving your own browser (`hardened_launch_config`, `harden_page`)

`session.render()` returns the settled document. When you need the per-exchange request/response log instead (which XHR a page issues, and what it answered), drive Playwright yourself with the hardening wafer's own solver uses: `hardened_driver_env` for starting Playwright, `hardened_launch_config` for the launch, `harden_page` (or `harden_page_async`) for each page.

```python
from patchright.async_api import async_playwright

from wafer.browser import (
    harden_page_async,
    hardened_driver_env,
    hardened_launch_config,
    scrub_headless_ua,
)

# Start the driver under hardened_driver_env, so shared workers wait for
# harden_page instead of being resumed by Playwright before it can act.
with hardened_driver_env():
    pw = await async_playwright().start()

# Headless: read the browser's own UA from a first launch, then relaunch with it
# on the command line. Chrome puts "HeadlessChrome" in its default UA, and
# service and shared workers read that default before anything can change it.
base = hardened_launch_config(headless=True)
probe = await pw.chromium.launch(
    channel="chrome",
    headless=True,
    # No network for this launch (loopback included): its background traffic
    # would carry the HeadlessChrome UA it was started with.
    args=list(base.args)
    + ["--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=<-loopback>",
       "--disable-background-networking"],
    ignore_default_args=list(base.ignore_default_args),
)
page = await probe.new_page()
ua = scrub_headless_ua(await page.evaluate("navigator.userAgent"))
await probe.close()

config = hardened_launch_config(headless=True, user_agent=ua)
browser = await pw.chromium.launch(
    channel="chrome",
    headless=True,
    args=list(config.args),
    ignore_default_args=list(config.ignore_default_args),
)
# No viewport emulation: the launch sized the window and described the Mac's
# real display, so every frame reports headed Chrome's geometry natively.
context = await browser.new_context(no_viewport=True)   # no user_agent= either
page = await context.new_page()
await harden_page_async(page, headless=True)   # before the first navigation
```

`harden_page` gives the page, and every iframe and worker it starts, the user agent with full client-hint metadata, so `sec-ch-ua`, `sec-ch-ua-full-version-list` and `navigator.userAgentData` agree everywhere, and fixes `navigator.languages`. Headless on macOS, `hardened_launch_config` describes the Mac's real main display to Chrome and opens a real-sized window, so with `no_viewport=True` every frame reports what headed Chrome on that Mac does (screen, available area, colours, `devicePixelRatio`, window size) with no script injected; `viewport=(w, h)` picks the page size (default: the largest common size that fits). Headed Chrome needs only `hardened_launch_config(headless=False)` and `harden_page(page, headless=False)`. The one difference from wafer's solver is there: `BrowserSolver` leaves headed Google Chrome's own user agent alone, while `harden_page`, which cannot tell Google Chrome from Chromium, overrides it with the same values.

Things that silently undo it:

- **A context-level `user_agent=`.** Playwright attaches its own client-hint metadata, and cross-site iframes then report `architecture: x86` and `platformVersion: 10.15.7` whatever the host.
- **Playwright's default headless binary.** `headless=True` with no `channel` or `executable_path` launches chrome-headless-shell, which ignores `--headless=new` and brands its workers `HeadlessChrome`. `harden_page` warns.
- **A headless launch without `user_agent=`.** Service and shared workers then report `HeadlessChrome`. `harden_page` warns.
- **A `viewport=` on a headless macOS context.** It replaces the display with the viewport, so `harden_page` falls back to a plausible but not native window geometry (fixed from the viewport when it runs), and a `device_scale_factor` other than the display's leaves the top document disagreeing with its iframes (`harden_page` warns).
- **`Page.evaluate` to patch or read page state.** Patchright evaluates in an isolated world the page cannot see, and Playwright flags every evaluation as a user gesture.

With the sync API, wait with `page.wait_for_timeout`, not `time.sleep`: new iframes and workers are held paused until your thread's next Playwright call (so are worker scripts, and in headless mode `<object>` loads). `hardened_driver_env()` should wrap only the Playwright start; it lets `harden_page` decide when new shared workers and popups start, so each gets its full client hints (without it, headless ones can read them empty), and it sets the process-wide `NODE_OPTIONS` and `WAFER_UA_PARAMS` for the block. Popups are hardened as they appear; pages you create with `new_page()` need their own `harden_page` call.

Set `proxied=True` only when the browser runs behind a proxy: it adds UDP-containment switches that otherwise change the launch fingerprint for no benefit. `direct=True` adds `--no-proxy-server`, so a launch with no proxy connects directly instead of following the system proxy settings, as `BrowserSolver` does when it launches without a proxy (except on Linux when no session set it direct and the environment names a proxy). Chrome lets that switch override a Playwright `proxy=` launch option, so never pass it with one (with `proxied=True` it raises `ValueError`).

## Imperva / Incapsula (no-browser bypass)

Some Imperva deployments (e.g. `api2.realtor.ca`) fingerprint the **TLS stack itself** and challenge every BoringSSL client, so wreq's Chrome/Safari/Edge emulations are all challenged and rotating between them can't help, while a generic OpenSSL client sending the minimal "API client" header set (no `Sec-Fetch-*`) gets a free pass. On Imperva detection wafer falls back to a stdlib `http.client` transport over system OpenSSL (curl-byte-identical), pinned per host. No browser, no `[browser]` extra:

```python
session = wafer.AsyncSession()  # no browser_solver needed for light usage
resp = await session.get(
    "https://api2.realtor.ca/Location.svc/SubAreaSearch",
    params={"Area": "Ottawa", "ApplicationId": "1", "CultureId": "1",
            "Version": "7.0", "CurrentPage": "1"},
    headers={"Origin": "https://www.realtor.ca",
             "Referer": "https://www.realtor.ca/"},
)
data = resp.json()  # real JSON, no challenge
```

Under **heavy load** these sites revoke the free pass and demand the `reese84` JS token from every client. With a `browser_solver`, wafer solves `reese84` once in a real browser and reuses the token across the session, so bursts keep returning data; without one, the heavy state raises `ChallengeDetected`. The classic `reese84` interstitial on full pages (amadeus, hkbea, realtor.ca's main site) is browser-solved. See [`docs/ref-imperva.md`](docs/ref-imperva.md); for the general origin-page solve, [`solve_origin`](#solving-on-an-origin-page-solve_origin).

## Iframe Intercept

For embedded content that requires real browser bootstrapping -when the iframe runs JavaScript to generate auth tokens, solve challenges, or set cookies before API calls work.

```python
from wafer.browser import BrowserSolver

solver = BrowserSolver()

# Navigate to the embedder page, capture traffic from the target domain
result = solver.intercept_iframe(
    embedder_url="https://seaway-greatlakes.com/marine_traffic/en/marineTraffic_stCatherine.html",
    target_domain="marinetraffic.com",
    timeout=30.0,
)

if result:
    result.cookies    # cookies set for marinetraffic.com (by JS, challenges, etc.)
    result.responses  # all HTTP responses from marinetraffic.com during load
    result.user_agent # browser's real User-Agent
```

The embedder page loads in real Chrome, so its iframes load naturally (CSP, CORS and X-Frame-Options all pass); every response from the target domain across all frames, and the browser's cookies for it, come back in an `InterceptResult` for replay via wreq.

## Mouse Recorder (Mousse)

Dev tool for recording human mouse movements and labeling reCAPTCHA training data. Recordings drive PerimeterX press-and-hold, drag/slide puzzle solvers (GeeTest, Baxia/AliExpress), reCAPTCHA grid tile clicking, and browse replay (background mouse/scroll activity during all solver wait loops). Seven recording modes: idle, path, hold, drag (puzzle), slide (full-width "slide to verify"), grid (short tile-to-tile hops for reCAPTCHA 3x3 grids), and browse. Slide takes are pace-checked at record time -a slide is a fast confident flick that overshoots the end (0.35-1.40s pressed phase), not a puzzle drag, and takes outside that envelope are discarded. Two labeling modes: DET (annotate 4x4 detection grids with ground truth cells, auto-copies to CLS training data) and CLS (label individual 3x3 classification tiles into 16 object classes). See [`wafer/browser/mousse/README.md`](wafer/browser/mousse/README.md) for full documentation.

```bash
uv run python -m wafer.browser.mousse
```

## Errors

All exceptions inherit from `WaferError`:

```python
from wafer import (
    WaferError,          # base
    WaferTimeout,        # request exceeded timeout (also a TimeoutError)
    ChallengeDetected,   # WAF challenge unsolvable
    RequestBlocked,      # WAF rule denied the request (subclass of ChallengeDetected)
    RateLimited,         # HTTP 429
    ConnectionFailed,    # network error
    EmptyResponse,       # 200 with empty body
    TooManyRedirects,    # redirect loop
    ResponseTooLarge,    # body exceeded max_response_size cap
    TokenMintFailed,     # mint_recaptcha_v3() or Reddit's app token not granted
    WaferHTTPError,      # raise_for_status() on non-2xx
)

try:
    resp = session.get("https://protected-site.com")
except ChallengeDetected as e:
    print(e.challenge_type)  # "cloudflare"
    print(e.url)
    print(e.status_code)
    print(e.response)        # final WaferResponse (body/headers), or None
    print(e.browser_outcome) # "refused" | "cleared" | "other_page" | "failed" | None
except WaferTimeout as e:
    print(e.timeout_secs)    # deadline exceeded
except RateLimited as e:
    print(e.retry_after)     # seconds, or None
    print(e.response)        # final 429 WaferResponse, or None
except ResponseTooLarge as e:
    print(e.size, e.limit)   # bytes seen when the cap hit, and the cap
```

`ChallengeDetected`, `RateLimited`, and `EmptyResponse` carry the final blocked `WaferResponse` as `e.response` (body, headers, status): read `e.response.text` instead of string-matching `str(e)`, which shows a URL's `user:password@` as `***@` (`e.url` keeps it). It can be `None` where no response was in hand, so check before dereferencing, and it may be a full WAF challenge page with embedded tokens: do not log it unscrubbed. `TokenMintFailed` carries `.stage` (`"anchor"`/`"reload"`/`"apijs"`, or `"reddit_app"` for Reddit's app token) and `.status_code`.

`RequestBlocked` subclasses `ChallengeDetected`, so existing handlers still catch it. Catch it separately to tell "try again later" from "this will never work as-is": a challenge can be solved, a block cannot, and only changing the request itself (path, origin, egress address, or state the site's own pages set) changes the answer. Its `.challenge_type` is `"cloudflare_block"`, or `"reddit"` for a read Reddit refuses to logged-out clients; `max_rotations=0` returns the block instead, with the same `resp.challenge_type` and `resp.browser_outcome`.

Some Cloudflare blocks wait for the site's own session cookie, which its pages earn by running Turnstile; behind the edge, the origin can refuse the same way with its own 403. With a `browser_solver`, such a refusal on a request that names a page on the same site (`solve_origin`, `Referer`, `Origin` or `embed_origin`) gets one recovery when that page runs Turnstile (checked with one HTTP fetch of the page): a browser solve on the page, then one retry with its cookies. A page that showed no Turnstile, or whose solve did not help, is left alone by the session for 10 minutes; one whose solve passed but left the request refused is skipped by every session sharing that `browser_solver`:

```python
resp = session.get(
    "https://www.example.org/api/data",
    headers={"Referer": "https://www.example.org/page-with-the-widget"},
)
```

Malformed URLs: a caller `Referer` or `Origin` that does not parse is sent as given (with `Sec-Fetch-Site: cross-site` and a WARNING) and never raises. A request URL that does not parse at all (an unclosed `[` host) raises `ValueError` before anything is sent; one with a port out of range raises `ConnectionFailed` from the transport. A 3xx whose `Location` is not a URL raises `ConnectionFailed` when followed, and is returned with `follow_redirects=False`.

`ConnectionFailed.reason` names a sinkholed DNS answer when that is the cause: a host that resolves only to `0.0.0.0` / `::` was refused by the resolver, not unreachable. Pin the address with `resolve={"host": ["1.2.3.4"]}` or use another resolver.

`WaferTimeout` inherits from both `WaferError` and `TimeoutError`, so `except WaferError` catches everything including timeouts.

## Limits

- Arkose Labs / FunCaptcha is detected, not solved.
- DataDome's interactive captchas (slider, audio) are not solved; its non-interactive check is.
- hCaptcha is solved when the checkbox is enough; image rounds are not.
- Google's SearchGuard solver is experimental. For Google results use the [Docs research HTTP API](docs/ref-google-research.md).
- Site-specific in-house sliders (JD, Shopee, Binance) have no solver.

## Logging

Silent by default. Enable via standard logging:

```python
import logging
logging.getLogger("wafer").setLevel(logging.DEBUG)
```

Logs retry attempts, fingerprint rotations, challenge detection, cookie cache operations, rate limit delays, browser solver activity, and embed mode header details.

## LLM Integration

For LLMs (Claude Code, Copilot, etc.) writing code that uses wafer, see [`llms.txt`](llms.txt) for the complete API reference with exact types, defaults, constraints, and common mistakes.

## Development

```bash
uv venv && uv pip install -e ".[dev]"
uv run pytest tests/ -x -q
uv run ruff check wafer/ tests/
```

## License

Apache 2.0
