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
resp.needs_render   # bool -body is HTML that ships script but under 1000 chars
                    #   of visible text, i.e. a client-rendered shell. A hint
                    #   for deciding to call session.render(url)
resp.emulation      # str | None -the identity that served this response, for
                    #   diagnosing a 403 (e.g. "Profile.Chrome154", "safari",
                    #   "reddit_app" for a Reddit JSON read via the app API)
```

To read the session's *accumulated* cookie state (not just one response's
Set-Cookie headers), use `session.get_cookie(name, url)`:

```python
# Scoped to url by RFC 6265 rules. A Domain cookie (Set-Cookie carried
# Domain=.example.com) is returned for www.example.com; a host-only cookie
# (Set-Cookie omitted Domain) only on the exact host it was set on, so one set
# on www.example.com is not visible at api.example.com. Path must match too,
# and the longest matching path wins. Covers every transport the session uses.
# Secure cookies are only returned for https:// URLs. None if absent; never
# raises.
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
    timeout=30,                                    # float/int seconds. The TOTAL
                                                   # budget for the whole call (all
                                                   # retries, rotations, backoff/
                                                   # rate-limit/Retry-After waits,
                                                   # browser solves), session or
                                                   # per-request. attempt_timeout=
                                                   # bounds each individual try.
    connect_timeout=datetime.timedelta(seconds=10),  # or timedelta
    attempt_timeout=None,  # default None (no per-attempt cap). Caps each individual
                           # attempt so retries/rotations can fire while a server
                           # hangs. Overridable per-request.

    # Retry behavior
    max_retries=3,       # retries on 5xx / connection errors / empty 200
    max_rotations=2,     # fingerprint rotations on 403/challenge (cross-family ladder)

    # Cookies (disk cache for browser/inline solver cookies)
    cache_dir=None,  # default: in-memory only; set a path to persist solver cookies

    # Session health
    max_failures=3,      # consecutive failures before session retirement (None to disable)

    # Response-size cap (memory safety)
    max_response_size=None,  # None = no cap. When set, a body over this many bytes
                             # raises ResponseTooLarge (Content-Length short-circuit
                             # before reading, else streamed early-abort). Applies to
                             # every transport. Overridable per-request.

    # Fingerprint pool (opt-in; rotate through a fixed list WITHOUT retiring)
    fingerprint_pool=None,   # list[wreq.Emulation] | None. Overrides the default
                             # ladder; per-identity backoff; max_failures ignored.

    # Rate limiting
    rate_limit=1.0,      # seconds between requests to the same hostname
    rate_jitter=0.5,     # random jitter added to interval

    # TLS rotation
    rotate_every=None,   # rebuild TLS session every N requests (None to disable)

    # Redirects
    follow_redirects=True,
    max_redirects=10,

    # Proxy
    proxy="socks5://user:pass@host:port",  # HTTP/HTTPS/SOCKS4/SOCKS5

    # DNS pinning for non-browser transports. Cannot be combined with proxy=.
    resolve=None,  # dict[str, list[str]] mapping hostnames to validated IPs

    # Reddit JSON reads through Reddit's Android app API (see Inline Solvers)
    reddit_app=True,     # False sends them through the web path like any URL

    # Embed mode (see below)
    embed="xhr",  # or "xhr-jquery" or "iframe"
    embed_origin="https://embedder.example.com",  # ValueError here if it does
                                                  # not parse or has a control char
    embed_referers=["https://embedder.example.com/page"],

    # Browser solver (see below)
    browser_solver=None,
    solve_origin=None,   # origin page the auto-solve navigates to mint the WAF
                         # token (for JSON/XHR APIs that can't be top-navigated);
                         # must be a URL the browser will load, or ValueError here
)
```

`AsyncSession` accepts the same parameters. All are optional.

## HTTP Methods

Module-level convenience functions (create a one-shot session per call):

```python
wafer.get(url, **kwargs)
wafer.post(url, **kwargs)
wafer.put(url, **kwargs)
wafer.delete(url, **kwargs)
wafer.head(url, **kwargs)
wafer.options(url, **kwargs)
wafer.patch(url, **kwargs)
```

Session methods (reuse connection, cookies, fingerprint):

```python
session.get(url, **kwargs)
session.post(url, **kwargs)
session.request("PATCH", url, **kwargs)
# ... all standard HTTP methods (GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH, TRACE)
```

Per-request kwargs: `headers`, `params`, `json`, `form`, `body`, `multipart`, `timeout`, `attempt_timeout`, `max_response_size`.

## TLS Fingerprinting

Wafer uses wreq's `Emulation` profiles for TLS and HTTP/2 fingerprints
(including JA3, JA4, SETTINGS frames, and header order). It defaults to the
newest available Chrome profile.

```python
# Automatic -newest Chrome
session = SyncSession()

# Specific profile
from wreq import Emulation
session = SyncSession(emulation=Emulation.Chrome154)
```

The `sec-ch-ua` header is auto-generated to match the emulated Chrome version using the same GREASE algorithm as Chromium source. As in Chrome, the low-entropy hints go on every request and the high-entropy ones only to an origin that asked with `Accept-CH` (a `Critical-CH` response is resent once); only a POST-style navigation (a form submission) carries `Cache-Control: max-age=0`.

Referer is set automatically from the last HTML page fetched on the same host, with the `Sec-Fetch-Site` it implies (`same-origin`, like a link click). An API or other non-HTML response never becomes a Referer, and a redirect hop keeps the first request's Referer (only its origin when the hop leaves the origin), as browsers do.

### Non-Chrome family profiles (Firefox / Edge)

Pass any wreq `Emulation` and wafer applies the matching HTTP header envelope automatically -you do not set headers yourself. The family is derived from the emulation:

```python
from wreq import Emulation

# Edge: Chromium TLS, Chrome-like Accept, but sec-ch-ua brand "Microsoft Edge"
# (carrying Edge's own build number, distinct from the Chromium build).
session = SyncSession(emulation=Emulation.Edge148)

# Firefox: Gecko TLS/H2, Firefox Accept and Accept-Language (...;q=0.5),
# and NO sec-ch-ua client hints at all (Firefox sends none).
session = SyncSession(emulation=Emulation.Firefox152)
```

Selecting a non-Chrome `emulation` only sets a coherent starting identity; the same cross-family rotation ladder still applies (see [Retry and Rotation](#retry-and-rotation)).

### Mobile profiles

wreq exposes mobile Emulation identities; the mobile TLS shape and mobile UA come from wreq, and wafer applies the family envelope (no sec-ch-ua, family-correct `Accept`):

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
import wafer
from wreq import Emulation
wafer.sec_ch_ua(147)                          # '"Google Chrome";v="147", ...'
wafer.sec_ch_ua(147, brand="Microsoft Edge")  # Edge brand
wafer.full_version(147)                       # "147.0.7727.24"
wafer.chrome_full_version(Emulation.Chrome154)  # "159.0.8154.58" (presented over Chrome154's TLS)
wafer.emulation_family(Emulation.Edge148)     # "edge"
wafer.emulation_is_mobile(Emulation.SafariIos26_2)  # True
wafer.build_fingerprint_envelope(Emulation.Chrome154, user_agent="...")  # full dict
```

On a 403 or challenge, wafer rotates across browser families (Chrome ->
Firefox -> Safari -> Edge), swapping the header envelope to match each TLS
fingerprint before cycling Chrome versions. See
[Retry and Rotation](#retry-and-rotation).

## Opera Mini Profile

`Profile.OPERA_MINI` impersonates Opera Mini in Extreme/Mini data-saving mode. Bypasses wreq entirely -uses Python's stdlib `urllib` with system OpenSSL, producing a server-side proxy TLS fingerprint (OpenSSL, not BoringSSL). HTTP/1.1 only, no `Sec-Ch-Ua` or `Sec-Fetch-*` headers.

It is a deliberately minimal transport, since real Opera Mini runs no JavaScript: GET only (`ValueError` on other methods), with rate limiting, `follow_redirects`, `max_redirects`, `resolve=` and `http://` proxies (other proxy schemes raise `ValueError`, since urllib cannot reach them), and without challenge detection, rotation, retries or browser solving.

For browserless Google web results and pagination, use the
[Docs research HTTP API](docs/ref-google-research.md) (Google no longer serves them to this profile).
It works with ordinary HTTP clients without impersonation, a browser, or a wafer
upgrade. The [fetchaller handoff](docs/google-search-fetchaller-handoff.md) covers
request parsing, pagination, and the verified document pool.

```python
from wafer import SyncSession, AsyncSession, Profile

with SyncSession(profile=Profile.OPERA_MINI) as session:
    resp = session.get("https://example.com")

async with AsyncSession(profile=Profile.OPERA_MINI) as session:
    resp = await session.get("https://example.com")
```

## Safari Profile

`Profile.SAFARI` impersonates Safari 26 on macOS (M3/M4 hardware). Uses wreq with custom `TlsOptions` and `Http2Options` instead of Chrome's `Emulation` profiles, producing a TLS+H2 fingerprint matching real Safari 26.2/26.3 M3/M4 exactly.

Safari gets all of wafer's features -challenge detection, cookie caching, retry, rate limiting, browser solving, and session rotation.

```python
from wafer import SyncSession, AsyncSession, Profile

with SyncSession(profile=Profile.SAFARI) as session:
    resp = session.get("https://example.com")

# Canadian English locale
with SyncSession(profile=Profile.SAFARI, safari_locale="ca") as session:
    resp = session.get("https://example.com")

async with AsyncSession(profile=Profile.SAFARI) as session:
    resp = await session.get("https://example.com")
```

Safari supplies a non-Chromium TLS/H2 and header identity for sites where
changing Chromium versions does not alter challenge behavior.

## iOS Safari Profile

`Profile.IOS_SAFARI` impersonates Safari 26.5.2 on a real iPhone. It uses a
dedicated, wire-verified mobile TLS and HTTP/2 identity rather than wreq's
built-in `SafariIos*` emulations.

```python
from wafer import SyncSession, AsyncSession, Profile

with SyncSession(profile=Profile.IOS_SAFARI) as session:
    resp = session.get("https://example.com")

# Canadian English locale
with SyncSession(
    profile=Profile.IOS_SAFARI,
    safari_locale="ca",
) as session:
    resp = session.get("https://example.com")

async with AsyncSession(profile=Profile.IOS_SAFARI) as session:
    resp = await session.get("https://example.com")
```

The profile reproduces JA3 `ecdf4f49dd59effc439639da29186671`, JA4
`t13d2013h2_a09f3c656075_7f0f34a4126d`, and HTTP/2 fingerprint
`2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p`. Its UA deliberately contains
both `CPU iPhone OS 18_7` and `Version/26.5.2`; those are the exact tokens
sent by the real browser, not a version-normalization error.

Challenge detection, retries, cookies, redirects, proxies, rate limiting and
embed headers all work. To keep the identity coherent, this profile takes no
browser solver (wafer's is desktop Chromium) and skips the Imperva
native-OpenSSL fallback. See [docs/ref-ios.md](docs/ref-ios.md) for the
measured fingerprint.

## Challenge Detection

Wafer identifies 25 WAF challenge/block types from status, headers, and body,
and handles them automatically. The "Handled by" column shows how: `inline`
(over HTTP, no browser), `browser` (with a configured `browser_solver`), or
`detect-only` (raises `ChallengeDetected` for your code to handle).

| WAF | Detection | Handled by |
|-----|-----------|-----------|
| Cloudflare | `cf-mitigated` header, managed challenge HTML | browser |
| Akamai | `_abck` cookie patterns, sensor script references, a refusal page setting `bm_so`, the bm-verify interstitial (`/_sec/verify?provider=interstitial`) | browser; the interstitial inline |
| Akamai access denial (`akamai_denied`) | HTTP 403 from the Akamai edge (`x-reference-error`) with Mouser's denial title, no PerimeterX cookie or markup | browser, one attempt; a persistent denial is raised without rotating |
| DataDome | `datadome` cookie, challenge page markers | browser |
| PerimeterX / HUMAN | `_px` cookies, captcha page (mount element plus app id and loader in its scripts), press-and-hold, a 3xx to the `/blocked` or `/are-you-human` block page | browser |
| Imperva / Incapsula | `reese84`/`___utmvc` cookie, `_Incapsula_Resource` script, 200 "Pardon Our Interruption" interstitial | inline (native-TLS) + browser under load |
| Kasada | `429` with Kasada script markers; a signed API's bare 403/429 with `x-kpsdk-*` headers, whatever its content type | browser (a signed API call is made from the site's page) |
| F5 Shape | `istlWasHere` interstitial page with no text of its own | browser |
| Radware Bot Manager | Radware sensor in a script the page runs, plus a captcha-template marker (`captcha.perfdrive.com`, `SSJSInternal`); served as a plain 200 | inline (clearance replay) |
| AWS WAF | `aws-waf-token` cookie, `AwsWafIntegration` script | browser |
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
| Vercel | Vercel bot protection challenge | browser (generic JS wait) |
| Generic JS | Unclassified JavaScript challenges | browser (generic JS wait) |
| Cloudflare WAF block | Error 1020 / IP-ban page: `cf.errors.css` present, `challenge-platform` absent | **terminal** -raises `RequestBlocked` at once, no retry or rotation |

When a challenge is detected, wafer escalates automatically:
1. Inline solving/warm-up (ACW, PoW, cookie gate, Amazon, Reddit, Radware,
   and the first TMD warm-up)
2. For Imperva, a native OpenSSL transport that TLS-fingerprinting sites
   free-pass (no browser - see [Imperva bypass](#imperva--incapsula-no-browser-bypass))
3. Browser solver if configured (JS challenges: Cloudflare, DataDome, reCAPTCHA,
   Brave Search PoW, and Imperva `reese84` under heavy load)
4. Cross-family fingerprint rotation: fresh current family -> Firefox -> Safari -> Edge
5. Raises `ChallengeDetected` if all attempts fail

When the browser got past the challenge at the URL but the HTTP retry with its
cookies is still refused, a plain GET is read in the browser once more and that
page is returned if the browser ended on the request's origin (with
`follow_redirects=False`, on the URL itself). A solve hands back only cookies
when the page it reached is under 1 KB, redirects to another site, or loads
slowly. The read's cookies are not written to `cache_dir`. `ChallengeDetected`
carries `browser_outcome`: `"refused"` (the browser was refused at this URL, so
`session.render(url)` would repeat it), `"cleared"` (it got through but neither
the retry nor the browser read worked), `"other_page"` (it ran on another
page), `"failed"` (no verdict: busy, no time, crash), or `None` (no attempt).

A terminal block skips all of it. A Cloudflare WAF *block* page is a denial, not
a challenge: nothing is issued to solve, and no identity answers it differently.
Wafer raises `RequestBlocked` on the first response, spending no budget.
Brave also skips rotation: its bounded browser attempt either returns validated
search content or reports the identified challenge. Ordinary 429s retain their
rate-limit handling.

## Inline Solvers

Eight challenge types have an inline path that does not require a browser.
Reddit can optionally fall back to the configured browser if its strict inline
bootstrap fails:

- **ACW (Alibaba Cloud WAF)** -Extracts the obfuscated cookie value from the challenge page JavaScript, computes the XOR-shuffle, and sets the `acw_sc__v2` cookie.
- **Proof-of-work gate** -A home-grown SHA-256 puzzle (redflagdeals.com) served
  as a clean HTTP 202 whose body is one script. wafer reads the nonce,
  difficulty and HMAC from the page, runs the same hash loop the script would,
  sets the `pow_bypass` cookie for the page's `cookie_duration` on its
  `cookie_domain`, and replays. One solve covers every host of the site for an
  hour and is persisted to the cookie cache with that expiry.
- **Cookie gate** -A site's own "Continue" page (fccid.io, fcc.report) whose
  script writes a fixed cookie and reloads. wafer writes the same cookie and
  replays, and persists it for the page's `Max-Age` (capped at a day).
- **Radware Bot Manager** -The redirect that fronts the captcha page already
  sets the `__uzm*` clearance on the origin, so wafer replays the original URL
  on the same jar.
- **Amazon CAPTCHA** -Parses the captcha form and submits it programmatically.
- **Amazon cold-visitor error page** -Amazon answers a deep link from a visitor
  with no session with its 503 "Something went wrong" page. On a GET, wafer
  visits that marketplace's homepage once (solving its AWS WAF challenge with
  the browser solver) and sends your request again. Without a solver, or if
  Amazon is really down, you get the 503 as before.
- **TMD (Alibaba TMD)** -Detected on an HTTP 200 page that names the
  `/_____tmd_____/punish` path. On Alibaba, AliExpress, Taobao, Tmall and 1688
  hosts that is enough. On any other host the page has to load that URL itself
  (a redirect, a frame, a script that navigates to it), so a page that only
  quotes one, such as an issue tracker page or a README, is returned as
  content. First warms the session by fetching the homepage.
  If the issued punishment flow persists, the configured browser handles its
  Baxia slider or reCAPTCHA. A new target-scoped `x5sec` is imported for the
  authoritative native-HTTP replay. If Chrome instead reaches a validated,
  challenge-free exact GET document without transferable clearance, wafer
  returns that browser response directly and does not claim later HTTP requests
  are unlocked. A rejected or still-challenged Baxia document is discarded.
  When the total request deadline can fund them, wafer tries up to three fresh
  browser contexts with distinct recorded drags and a fair share of the
  remaining time, reserving up to 15 seconds for HTTP replay.
  AliExpress MTop can return `FAIL_SYS_USER_VALIDATE` and an issued punishment
  URL inside an ordinary JSON response, which is not automatically
  challenge-checked. `session.browser_prime("https://www.aliexpress.com/")`
  imports browser state such as `_baxia_sec_cookie_` and `_m_h5_tk`, and can
  avoid that challenge. Its `True` result means state was imported; validate
  the signed MTop response separately. `BrowserSolver(timezone=...)` controls
  the browser clock, but neither priming nor a timezone guarantees acceptance.
  If challenged, solve the issued URL with
  `session.browser_solve_challenge(url, "tmd")`, read the signing token again,
  and retry within the caller's deadline. See `docs/ref-baxia.md`.
- **Reddit** -JSON reads go through Reddit's Android app API as a logged-out
  app install, so they meet no web gate (`resp.emulation == "reddit_app"`;
  `reddit_app=False` turns it off). Everything else (HTML, account requests,
  reads the app route declines) uses the web path: wafer solves New Reddit's JS
  verification at `https://www.reddit.com/` inline and replays, which also
  clears the reCAPTCHA page a cold subreddit gets. If that
  fails, a configured browser recovers the cookies at the same root. Old
  Reddit is fetched only when you ask for it. See `docs/ref-reddit.md`.

These run automatically during the retry loop.

## reCAPTCHA v3 token minting

reCAPTCHA **v3** issues a *score* token rather than a checkbox/grid challenge.
wafer mints these tokens **browser-free** -no Patchright, no JS execution -via
the cross-origin anchor + reload flow against Google's endpoints, run under the
session's own TLS-emulated client (so the token rides a real browser
fingerprint):

```python
token = session.mint_recaptcha_v3(
    sitekey="6Lc...",                  # readable from the page
    action="login",                    # the action name
    origin="https://www.example.com",  # site origin the sitekey is bound to
)
# Submit `token` to the site exactly as a browser would (g-recaptcha-response
# form field, or a JSON body to the site's verify endpoint).
```

`v` (the api.js release hash) is auto-scraped and cached on the session;
`enterprise=True` switches to the Enterprise endpoints. Raises `TokenMintFailed`
if a token can't be extracted. Embed-mode sessions are handled automatically
(embed headers are suspended for the Google requests). This is distinct from the
browser-based **v2** checkbox/grid solver in the table above.

The *score* Google assigns a token depends on request reputation (IP, TLS,
cookies), and each site sets its own threshold.

## Cookie Cache

Cookies are always enabled in memory. Set `cache_dir` to persist browser and
inline solver cookies across sessions:

```python
# Disk persistence for browser/inline solver cookies
session = SyncSession(cache_dir="./data/wafer/cookies")

# In-memory only (default)
session = SyncSession(cache_dir=None)
```

Features:
- Per-domain JSON files with thread-safe atomic writes
- TTL-based expiration (respects `Expires` / `Max-Age`)
- LRU eviction (max 50 entries per domain by default)
- Cookies from browser solving are automatically cached, never rejected ones: a
  solve's cookies are dropped when its retry is still challenged, and a render
  that ends on a WAF challenge keeps none, so a rejected solve never poisons
  other sessions sharing the directory

## Rate Limiting

Per-hostname rate limiting with configurable intervals and jitter:

```python
session = SyncSession(
    rate_limit=2.0,    # at least 2s between requests to the same hostname
    rate_jitter=1.0,   # add 0-1s random jitter
)
```

Both sync and async sessions block/await until the rate limit allows the next request. The wait is capped by the call's total `timeout=`, so rate-limit spacing never holds a request past its deadline (the total budget wins; a too-tight `timeout` raises `WaferTimeout` rather than over-waiting).

## Retry and Rotation

Wafer uses separate counters for different failure modes:

- **Retries** (`max_retries=3`): For 5xx server errors, connection failures, and empty 200s. Exponential backoff.
- **Rotations** (`max_rotations=2`): For 403/challenge responses. Escalates across browser families before cycling versions (see the ladder below).

After `max_failures` consecutive failures on a domain, the session is retired (full identity reset). Set to `None` to disable.

### Cross-family rotation ladder

Wafer escalates across browser families before cycling versions within one.
Each family switch also swaps the HTTP header envelope (Accept,
Accept-Language, sec-ch-ua) so the headers stay coherent with the new TLS
fingerprint:

1. **Fresh TLS session** (rotation 1) -rebuilds the wreq client (new TLS session, empty cookie jar) on the *same* family. Often enough when the 403 is from a stale session or tainted cookies. A session aligned to a preflighted browser keeps the cookies here, since its identity has not changed (see Browser Solving).
2. **Firefox** (rotation 2) -`Emulation.Firefox152`: Gecko TLS/H2, no sec-ch-ua.
3. **Safari** (rotation 3) -wafer's wire-verified Safari 26 (custom TlsOptions/Http2Options).
4. **Edge** (rotation 4) -`Emulation.Edge148`: Chromium TLS, "Microsoft Edge" brand.
5. **Chrome version cycling** (rotation 5+) -returns to the newest Chrome, then steps to each older version in turn (154, 153, 152, ...).

The rung you reach is bounded by `max_rotations`: the **full**
Chrome->Firefox->Safari->Edge ladder needs `max_rotations>=4` (Safari `>=3`,
Edge `>=4`, version cycling `>=5`). The default `max_rotations=2` gives one
cross-family jump (fresh Chrome session, then Firefox) before wafer raises. A
higher budget tries more identities against the same host. A session started
on a non-Chrome `emulation=` walks the same ladder, skipping its own starting
family; `profile=` identities (Safari/iOS Safari/Dart/Opera Mini) keep their
own special-casing and are not forced into the ladder. A fingerprint pinned
after earning browser-bound challenge state does not rotate. A session created
with a preflighted `browser_solver` starts on the browser's UA and client hints,
but nothing is bound to them yet, so it still climbs the ladder (on a site that
refuses Chrome and serves Firefox, that is what gets the page); with your own
`User-Agent` in `headers=` the identity is yours and is kept, and a session
started on another family is not aligned to the Chrome browser at all. Reddit
browser recovery and challenge-absent Cloudflare passthrough do not pin.

### Fingerprint pool

`fingerprint_pool=[...]` is an opt-in alternative to the ladder: a fixed list of `Emulation` identities to rotate through (cycling), with **per-identity backoff** and **no session retirement** (`max_failures` is ignored). A failing identity accrues a strike and rests longer before it is retried, while the others are tried. `max_rotations` still bounds rotations per request.

```python
from wreq import Emulation
session = SyncSession(
    fingerprint_pool=[Emulation.Chrome154, Emulation.Firefox152, Emulation.Edge148],
    max_rotations=6,  # bound how many pool steps one request may take
)
```

### Empty-200 as a rotation signal

A `200 OK` with an empty body from a host that *already* returned real content this session is treated as a soft block on the current identity, not a real empty resource. After same-identity retries are spent, wafer rotates to a fresh identity (within `max_rotations`) and retries before raising `EmptyResponse`. A first-request empty 200 (host never proven content-capable) is not rotated -it could legitimately be an empty endpoint.

### Exhaustion behavior

When all rotations are exhausted, wafer either raises or returns the response depending on the failure type:

| Failure | Default (`max_rotations > 0`) | Bulk (`max_rotations = 0`) |
|---------|-------------------------------|---------------------------|
| 403 + challenge detected | Raises `ChallengeDetected` | Returns response |
| 403 + no challenge | Returns response | Returns response |
| 429 | Raises `RateLimited` | Returns response |
| 429 + Cloudflare challenge | Raises `ChallengeDetected`, without rotating | Returns response |
| 5xx / empty 200 | Returns response | Returns response |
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

### XHR Mode (fetch/CORS)

Emulates a modern `fetch()` call: `Sec-Fetch-Mode: cors`, `Sec-Fetch-Dest: empty`, `Accept: */*`, `Origin` from `embed_origin` (not on a same-origin GET), no navigation headers (`Upgrade-Insecure-Requests`, `Cache-Control`, `Sec-Fetch-User`).

In every embed mode wafer sends the complete header set, in the order the emulated browser (Chrome, Edge or Firefox) uses for that kind of request, captured from real browsers. The browser's navigation defaults are not mixed in. Any other `emulation=` raises `ValueError` at construction (use `profile=Profile.SAFARI` for Safari).

```python
session = SyncSession(
    embed="xhr",
    embed_origin="https://seaway-greatlakes.com",
    embed_referers=["https://seaway-greatlakes.com/marine_traffic/en/marineTraffic_stCatherine.html"],
)
resp = session.get("https://www.marinetraffic.com/getData/get_data_json_4/z:11/X:285/Y:374/station:0")
```

### jQuery XHR Mode (`embed="xhr-jquery"`)

Same as `"xhr"` (identical CORS `Sec-Fetch-*`, `Origin`, Referer, no navigation headers), plus the two markers a legacy jQuery `$.ajax` / `XMLHttpRequest` call sends:

- `X-Requested-With: XMLHttpRequest`
- `Accept: application/json, text/javascript, */*; q=0.01` (the jQuery Accept, instead of `"xhr"`'s `*/*`)

Use this instead of plain `"xhr"` when the endpoint is a classic jQuery/XHR backend that expects `X-Requested-With` -many older `/ajax`, `getData`, tile, and autocomplete endpoints reject requests without it. Use plain `"xhr"` for modern `fetch()` endpoints (no `X-Requested-With`). Both markers are set at the client level to avoid HTTP/2 header duplication.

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

See [`docs/ref-sec-fetch.md`](docs/ref-sec-fetch.md) for exact header values set by each mode.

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
    # proxy="http://user:pass@proxy.example:8080",  # optional manual use
    egress_guard_proxy=None,  # optional loopback SOCKS5 destination guard
    executable_path=None, # optional Chrome/Chromium executable override
    timezone=None,        # IANA zone for the browser, e.g. "America/Toronto";
                          # None inherits the process clock; no guarantee of
                          # avoiding challenges
)
# Non-blocking readiness signal for health checks. It becomes true after Chrome
# launches and clears on disconnect or close().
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

Uses [Patchright](https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python)
(patched Playwright) with the installed Chrome. Chrome can auto-update ahead
of wreq's newest emulation; version skew is logged and accepted. Solve paths
that earn browser-bound challenge state align the session's User-Agent/client
hints to the launched browser. A solver that has run `preflight()` publishes
its identity, and a Chrome session created with it sends that UA and those
client hints from its first request (it can still rotate; see the ladder
above). Reddit recovery and challenge-absent Cloudflare
or Brave passthrough do not pin the session. The browser instance persists
between solves, which are serialized. A solver passed to a session remains
caller-owned: exiting the session does not close it, so call `solver.close()`
when it is no longer needed.

For automatic solves, the session keeps 10% of the remaining request timeout
(up to five seconds) outside the browser so it can inject the earned cookies
and retry the protected HTTP request before the caller's total deadline.

Cloudflare can be transparent to the real browser even when the initial wreq
request was challenged. If no Cloudflare iframe appears, wafer validates the
actual Playwright main-document response and returns its status, headers, and
body plus individual `Set-Cookie` values. This pass-through is limited to a
non-empty 2xx HTML `GET` with no server redirect. It rejects known
challenge/block bodies, cross-site or path-changing client navigation,
embedder/`solve_origin` loads, attachments, and original non-GET methods.
Query/fragment-only history rewrites are allowed. Because Patchright returns a
decoded body, stale wire `Content-Encoding`, `Content-Length`, and
`Transfer-Encoding` headers are removed. This path merges browser cookies
without pinning the fingerprint or rebuilding the wreq client.

When a session has both `proxy=` and `browser_solver=`, wafer configures the
solver to the same proxy before Chrome launches. A preconfigured, mismatched
solver (or a custom solver that cannot expose/configure its proxy) is rejected
so a browser challenge cannot bypass the session proxy or mint IP-bound cookies
on a different egress.

Supports: Cloudflare (managed + Turnstile), Akamai, DataDome (WASM PoW
auto-resolve + confirm click), PerimeterX
(including press-and-hold), Imperva, Kasada, F5 Shape, AWS WAF, GeeTest v4
(slide puzzle), Alibaba Baxia (slider), hCaptcha (checkbox), reCAPTCHA v2
(checkbox + image grid via EfficientNet + D-FINE), Reddit fixed-origin cookie
recovery, Brave Search proof of work, and generic JS challenges.

### Brave Search proof of work

Brave's large first-party HTTP 429 interstitial is `challenge_type="brave"`.
Pass a `BrowserSolver` and allow enough time, for example
`SyncSession(browser_solver=solver, timeout=150, rate_limit=6,
max_retries=0, max_rotations=0)` (a session's solves are bounded by its
`timeout`, not by `solve_timeout`).
Both sync and async sessions use the same bounded handler. It runs Brave's own
Argon2 and blind-token code, clicks Verify once for large sets, lets small sets
auto-start, and stops on rejection, error, a non-PoW captcha, or timeout.

Only the real completed search network response with the original query/page
is returned. A browser navigation that encounters no gate returns that exact
response without claiming clearance. First-party browser exchanges respect the
session limiter and total deadline. Validated cookies use the normal jar/cache;
spare blind tokens are scoped to the origin and session in memory, never shared
through BrowserSolver or persisted to disk. `get()` supports this solve path;
`render()` reports an encountered Brave gate without solving it.

Live verification covers accepted PoW, the completed search response, native
HTTP token replay, and a fresh process loading an unspent cookie from disk.
Brave consumes and clears these cookies: later gates use retained spare tokens
through the browser without repeating PoW. Spare tokens remain in session memory;
after restart, an exhausted cookie can require new work. See
[Brave protocol, limits, and evidence](docs/ref-brave.md).

Fast spare-token recovery retains the earlier network gate as evidence even
when it finishes before the first DOM poll, so it remains
`challenge_absent=False`. A genuinely challenge-free navigation stays `True`.

### Rendering a JavaScript-built page (`session.render`)

Some pages have no content to fetch. The server ships a shell -a `<div id="root">`
and a script bundle -and the text, nav, and job listings are written by the client.
No fingerprint recovers markup that was never in the bytes. `session.render()`
loads the URL in the browser solver, waits for rendering to settle, and returns
the finished document as an ordinary `WaferResponse`:

```python
resp = session.get("https://spa.example.com/careers")
if resp.needs_render:                       # HTML + script, almost no text
    resp = session.render("https://spa.example.com/careers")
print(resp.text)                            # the DOM after hydration
```

No transport request is made -the render replaces the fetch. For an HTML document
`resp.text` is the serialized DOM (`Content-Type: text/html; charset=utf-8`). A
non-HTML resource -JSON, XML, plain text, an image -comes back as the bytes the
server sent under its real `Content-Type`, since Chrome displays those inside a
generated viewer document and serializing that would return the wrapper instead of
the resource; `resp.json()` on a rendered API URL works normally. Status and headers
always describe the document the body came from, including after a client-side
redirect. The browser follows redirects regardless of `follow_redirects`, so
`resp.url` is the final URL and `resp.history` is empty. Cookies the page set are
merged into the session jar. A render that ends on a WAF challenge raises
`ChallengeDetected` and keeps none of its cookies.

A session with no `browser_solver=` creates one on its first render and closes it
on exit; from then on that session can also browser-solve challenges on ordinary
requests -and the usual solver rule applies, so a per-request
`headers={"User-Agent": ...}` that does not match the launched browser raises
`ValueError`. A solver you passed in stays yours to close.

A render that lands on a WAF interstitial solves it in place with the same per-WAF
handlers the solve path uses, then re-captures the page -so render works on
protected sites, not just open ones. The earned cookies land in the session jar
and the session pins its replay identity to the solving browser, so the
clearance survives the next ordinary request. Verified on `miata.net`
(Cloudflare): plain TLS gets a 403 challenge, the render returns the real 200
page in ~7s, and the follow-up `session.get()` returns 200 with no challenge. If the document is still a challenge
after that, `ChallengeDetected` is raised rather than the interstitial being
returned as content. A reCAPTCHA that escalates to image grids can take 60-110s,
longer than the session's 30s default, so without a `timeout=` a render that
lands on one may run up to 150s; an explicit `timeout=` always wins. Google
search pages solved this way (its `/sorry/` reCAPTCHA) in 16-62s.

Rendered challenge classification starts with the document's real status.
Blocking-status fallback detection is limited to structurally recognized
interstitials, so an ordinary 200 page that merely references a WAF-related
script name is not routed into the wrong solver.

### Solving on an origin page (`solve_origin`)

When the request URL is a **JSON/XHR API** that can't be top-navigated (a real browser never navigates to a raw-JSON endpoint -the page just renders the JSON, the WAF's challenge JS never runs, and the solve times out), point the auto-solve at the site's real origin page with `solve_origin=`:

```python
session = SyncSession(
    browser_solver=solver,
    solve_origin="https://www.example.com/",  # real page; mints the WAF token
)
resp = session.get("https://api.example.com/v1/data")  # JSON API
```

On a challenge, the browser navigates `solve_origin`, runs the challenge there, earns the (registrable-domain-scoped) cookies, and they replay to the API host on the retried TLS request. Applies to **all** challenge types (it generalizes the Imperva "Error 15" origin-page solve); an explicit `solve_origin` overrides Imperva's auto-derived origin. Where to earn the token is wafer's job; the per-site *value* of `solve_origin` (which page mints it) is yours to supply.

### Driving your own browser (`hardened_launch_config`, `harden_page`)

`session.render()` returns the settled document. When you need the per-exchange
request/response log instead -observing which XHR a page issues, and what it
answered -you have to drive Playwright yourself. wafer exports the hardening its
own solver uses so you don't reimplement it: `hardened_driver_env` for starting
Playwright, `hardened_launch_config` for the launch, `harden_page` (or
`harden_page_async`) for each page.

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
    # No network for this launch: its background traffic (Chrome's time
    # sync, for one) would carry the HeadlessChrome UA it was started with.
    args=list(base.args)
    + ["--proxy-server=http://127.0.0.1:9", "--disable-background-networking"],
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

`harden_page` gives the page, and every iframe and worker it starts, the user agent
with full client-hint metadata, so `sec-ch-ua`, `sec-ch-ua-full-version-list` and
`navigator.userAgentData` agree in every frame and worker; it also fixes
`navigator.languages`. In headless mode on macOS, `hardened_launch_config`
describes the Mac's real main display to Chrome (size, menu bar, Dock, P3 color
depth, scale) and opens a real-sized window; with `no_viewport=True` every frame
then reports exactly what headed Chrome on that Mac does (screen, available area,
`colorDepth`, `devicePixelRatio`, a window 87px taller than the page) with no
script injected. `hardened_launch_config(viewport=(w, h))` picks the page size;
by default it is the largest common size that fits the display. Headed Chrome
needs only `hardened_launch_config(headless=False)` and
`harden_page(page, headless=False)`.

Things that silently undo it:

- **A context-level `user_agent=`.** Playwright attaches its own client-hint
  metadata to it, and cross-site iframes then report `architecture: x86` and
  `platformVersion: 10.15.7` whatever the host.
- **Playwright's default headless binary.** `headless=True` with no `channel` or
  `executable_path` launches chrome-headless-shell, which ignores
  `--headless=new` and brands its workers `HeadlessChrome`. `harden_page` warns.
- **A headless launch without `user_agent=`.** Service and shared workers then
  report `HeadlessChrome`. `harden_page` warns.
- **A `viewport=` on a headless macOS context.** Viewport emulation replaces
  the display with the viewport (no menu bar or Dock), so `harden_page` falls
  back to a window script whose geometry is plausible but not the Mac's own. A
  `device_scale_factor` other than the display's then also leaves the top
  document disagreeing with its iframes (`harden_page` warns).
- **`Page.evaluate` to patch or read page state.** Patchright evaluates in an
  isolated world the page cannot see, and Playwright flags every evaluation as a
  user gesture, which leaves `navigator.userActivation.hasBeenActive` true.

With the sync API, wait with `page.wait_for_timeout`, not `time.sleep`: new
iframes and workers are held paused until your thread's next Playwright call
releases them (in headless mode, so are worker scripts and `<object>` loads).
Start Playwright under `hardened_driver_env()`, wrapping only the start. It lets
`harden_page` decide when new shared workers and popups start, so each starts
with its full client hints; without it, one that reads them in its first script
can see them empty (headless only). It sets the process-wide `NODE_OPTIONS` and
`WAFER_UA_PARAMS` for the length of the block. Popups are hardened as they
appear; pages you create with `new_page()` need their own `harden_page` call.
With a `viewport=` context, the patched window geometry is fixed from the
viewport when `harden_page` runs. Set
`proxied=True` only when the browser runs behind a proxy: it adds UDP-containment
switches that otherwise change the launch fingerprint for no benefit. The CDP
screenX/screenY patch is deliberately excluded, because it is only correct on a
Chrome whose event descriptors are already wrong - wafer establishes that with a
real-input probe at solve time.

## Imperva / Incapsula (no-browser bypass)

Some Imperva deployments (e.g. `api2.realtor.ca`) fingerprint the **TLS stack
itself** and challenge every BoringSSL client - so wreq's Chrome/Safari/Edge
emulations are all challenged and rotating between them can't help. A generic
OpenSSL client that sends the minimal "API client" header set (no `Sec-Fetch-*`)
gets a free pass instead. wreq can't produce an OpenSSL fingerprint, so wafer
automatically falls back to a stdlib `http.client` transport over system OpenSSL
(curl-byte-identical) on Imperva detection, pinned per host. No browser, no
`[browser]` extra:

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

Under **heavy load** these sites revoke the free pass and demand the `reese84`
JS token from every client. With a `browser_solver` configured, wafer solves
`reese84` once in a real browser and reuses the token across the session
(exactly how a real browser behaves) - so bursts keep returning data; without
one, the heavy state raises `ChallengeDetected`. The classic `reese84` JS
interstitial on full pages (amadeus, hkbea, realtor.ca's main site) is
browser-solved as before. See [`docs/ref-imperva.md`](docs/ref-imperva.md).

The Imperva "solve on the origin page, not the API host" trick is now also
available as a general, WAF-agnostic session option: pass `solve_origin=` (the
site's real page) and the auto-solve navigates there for **any** challenge type,
not just Imperva. Use it when the request URL is a JSON/XHR API that can't be
top-navigated. An explicit `solve_origin` overrides Imperva's auto-derived
origin heuristic. See [Browser Solving](#browser-solving) and `llms.txt`.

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

How it works:
1. Navigates to the embedder page in real Chrome
2. Iframes load naturally -CSP, CORS, X-Frame-Options all pass (it's a real browser)
3. Playwright captures every HTTP response from the target domain across all frames
4. Cookies for the target domain are extracted from the browser context
5. Everything is returned in an `InterceptResult` for replay via wreq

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
    TokenMintFailed,     # mint_recaptcha_v3() could not extract a token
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

`ChallengeDetected`, `RateLimited`, and `EmptyResponse` carry the final blocked
`WaferResponse` as `e.response` (body, headers, status) -read
`e.response.text` instead of string-matching `str(e)`. It can be `None` in edge
cases where no response was in hand, so check before dereferencing. (Caution:
`e.response` may be a full WAF challenge page with embedded tokens -do not log it
unscrubbed.) `TokenMintFailed` carries `.stage` (`"anchor"`/`"reload"`/`"apijs"`)
and `.status_code`; see [reCAPTCHA v3 token minting](#recaptcha-v3-token-minting).

`RequestBlocked` subclasses `ChallengeDetected`, so existing handlers still
catch it. Catch it separately to tell "try again later" from "this will never
work as-is": a challenge can be solved, a block cannot, and only changing the
request itself (path, origin, egress address, or state the site's own pages
set) changes the answer. Its `.challenge_type` is `"cloudflare_block"`, which
is also what `resp.challenge_type` carries when `max_rotations=0` returns the
block instead of raising.

Some Cloudflare blocks wait for the site's own session cookie, which its pages
earn by running Turnstile in place; behind the edge, the origin can refuse the
same way with its own 403. With a `browser_solver`, such a refusal on a request
that names a page on the same site (`solve_origin`, `Referer`, `Origin` or
`embed_origin`) gets one recovery when that page runs Turnstile (checked with
one HTTP fetch of the page): a browser solve on the page, then one retry with
the cookies it earned. A page that showed no Turnstile, or whose solve did not
help, is left alone by the session for 10 minutes; a page whose solve passed
but left the request refused is skipped by every session sharing that
`browser_solver`:

```python
resp = session.get(
    "https://www.example.org/api/data",
    headers={"Referer": "https://www.example.org/page-with-the-widget"},
)
```

Malformed URLs: a caller `Referer` or `Origin` that does not parse is sent as
given (with `Sec-Fetch-Site: cross-site` and a WARNING) and never raises. A
request URL that does not parse at all (an unclosed `[` host) raises
`ValueError` before anything is sent; one with a port out of range raises
`ConnectionFailed` from the transport. A 3xx whose `Location` is not a URL
raises `ConnectionFailed` when followed, and is returned with
`follow_redirects=False`.

`ConnectionFailed.reason` names a sinkholed DNS answer when that is the cause -
a host that resolves only to `0.0.0.0` / `::` was refused by the resolver, not
unreachable. Pin the address with `resolve={"host": ["1.2.3.4"]}` or use another
resolver.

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

## Architecture

```
wafer/
  __init__.py       # SyncSession, AsyncSession, module-level get/post/etc
  _base.py          # BaseSession -shared config and logic, zero I/O
  _sync.py          # SyncSession -wraps wreq.blocking.Client
  _async.py         # AsyncSession -wraps wreq.Client
  _response.py      # WaferResponse wrapper
  _challenge.py     # Challenge detection (25 WAF/challenge/block types)
  _brave.py         # Brave Search structural detection and URL identity
  _solvers.py       # Inline solvers (ACW, PoW, Amazon, TMD, Reddit)
  _cookies.py       # JSON disk cache with TTL and LRU
  _fingerprint.py   # Emulation profiles, sec-ch-ua generation
  _profiles.py      # Profile enum (OPERA_MINI, SAFARI, IOS_SAFARI, DART)
  _opera_mini.py    # Opera Mini identity generation + stdlib HTTP transport
  _safari.py        # Safari 26 identity -TLS options, H2 options, headers
  _ios.py           # iOS Safari 26.5.2 identity -mobile TLS, H2, headers
  _dart.py          # Dart 3.11 (Flutter) identity -TLS options, headers
  _native_tls.py    # Native OpenSSL transport (Imperva TLS-fingerprint bypass)
  _reddit_app.py    # Reddit Android app identity, token and state (JSON reads)
  _kasada.py        # Kasada CD (proof-of-work) generation
  _retry.py         # Retry strategy and backoff
  _ratelimit.py     # Per-hostname rate limiting
  _errors.py        # Typed exceptions
  browser/
    __init__.py     # BrowserSolver, SolveResult, CapturedResponse, InterceptResult
    _solver.py      # Core BrowserSolver + mouse replay
    _brave.py       # Brave Search Argon2id/blind-token PoW handler
    _cloudflare.py  # Cloudflare challenge solver
    _akamai.py      # Akamai challenge solver
    _datadome.py    # DataDome challenge solver
    _perimeterx.py  # PerimeterX press-and-hold solver
    _imperva.py     # Imperva/Incapsula challenge solver
    _kasada.py      # Kasada challenge solver
    _shape.py       # F5 Shape challenge solver
    _awswaf.py      # AWS WAF challenge solver
    _hcaptcha.py    # hCaptcha checkbox solver
    _recaptcha.py   # reCAPTCHA v2 checkbox + image grid dispatch
    _recaptcha_grid.py  # reCAPTCHA v2 image grid solver (EfficientNet + D-FINE)
    _drag.py        # GeeTest / Baxia drag/slider puzzle solver
    _cv.py          # CV notch detection for drag/slider puzzles
```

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
