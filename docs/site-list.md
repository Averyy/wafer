# Site List -WAF Benchmark Targets

> **Every site in this list must be manually verified before relying on its WAF classification.**
> WAFs change vendors, update configurations, and add/remove protections frequently.
> Never assume a site's challenge type -confirm by inspecting response headers, cookies,
> and body content against a live fetch. Mark unverified sites accordingly.

## Maintenance Rules

**Keep this list continuously up to date.** WAF challenges are intermittent -a site that passes today may challenge tomorrow. Update whenever:

- A site escalates to a browser challenge or interactive CAPTCHA during testing
- A previously-passing site starts returning 403s or challenge pages
- A new WAF vendor, challenge type, or unique behavior is encountered
- A site's tier changes (e.g., was Tier 2 TLS-only, now requires browser solve)
- Live testing produces new status data (pass/fail/browser-solve)

When updating, change the **Status** column and add a date + note. Don't assume a site's current behavior is permanent.

**Status values:**
- `pass` -confirmed working via TLS only (wreq Emulation)
- `inline` -wafer answers the challenge itself, no browser
- `browser-solve` -needs browser solver, confirmed working
- `browser-passthrough` -browser returns the validated response body directly
- `no-solver` -challenge has no dedicated wafer solver
- `no-drag` -challenge needs a dedicated drag flow wafer does not implement
- `no-image-solver` -wafer's solver runs, and the challenge escalated to an image round wafer does not solve
- `untested` -not yet tested
- `unverified` -WAF claim not confirmed in latest smoke test (may trigger on deeper pages)
- `blocked` -wafer did not reproduce the successful real-browser behavior; record the observed code path without attributing the cause externally
- `render` -no WAF; the server ships a client-rendered shell and the content only exists after `session.render()`

---

## Tier 0: No Protection (baseline)

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `httpbin.org/get` | None | pass | JSON with correct headers |
| `httpbin.org/headers` | None | pass | Echoes all headers |
| `httpbin.org/anything` | None | pass | Full request echo |
| `example.com` | None | pass | Static HTML |
| `docs.google.com/document/d/{id}/explore/search` | None observed | pass | 2026-10-25: Google general-web search JSON API, separate from normal `/search`. Stock curl without cookies, custom UA, or impersonation returned pages 1 and 2 using each of three publicly linked Kubernetes documents: 10 Reddit results per page, zero overlap. Wafer core sync/async requests also returned real web results and pagination. No browser or login used. Eligible public document context remains required; see [handoff](google-search-fetchaller-handoff.md), [recipe](ref-google-research.md), and [verified pool](google-search-document-pool.json). |

## Tier 0c: Certificate Chain Targets (no WAF, TLS-layer only)

Not WAF challenges -these exercise AIA chasing (`docs/ref-tls-chain.md`).
The negative controls matter as much as the positives: a change that makes
them pass is a security regression, not an improvement. Verified 2026-08-12.

| URL | Chain | Status | Notes |
|---|---|---|---|
| `incomplete-chain.badssl.com` | 1 sent, 2 hops needed | pass | Canonical control. Leaf -> `YR2` -> `Root YR`, cross-signed into `ISRG Root X1`. Any leaf-only server on a current Let's Encrypt certificate needs both hops -this is why the chase is not limited to one |
| `www.lincoln.ca` | 1 sent, 1 hop needed | pass | Motivating case. Fetches `GeoTrust TLS RSA CA G1`, which carries pathLen:0 -do not "harden" by refusing pathLen:0, it breaks this site |
| `www.welland.ca` | 2 sent | pass | Complete. Counting certificates sent is not a completeness test: leaf + intermediate is all that is needed when the root is in the store |
| `www.pelham.ca`, `www.thorold.ca` | 3 sent | pass | Complete, untouched by the chase |
| `expired.badssl.com` | complete | **must fail** | Expired leaf. Chases up to a genuine CA; must add nothing |
| `wrong.host.badssl.com` | complete | **must fail** | Name mismatch |
| `self-signed.badssl.com` | 1 sent | **must fail** | No path to any trusted root |
| `untrusted-root.badssl.com` | 2 sent | **must fail** | Root not in the store |
| `www.notl.org` | 3 sent | **must fail** | Serves a certificate for `notl.com` / `www.notl.com` only. Chrome rejects it too -not a wafer bug |

## Tier 0b: Client-Rendered Shells (no WAF, needs render)

The server answers 200 with a shell; the content is written by JavaScript.
`resp.needs_render` is True on the plain fetch and `session.render(url)` returns
the finished document. These are render regression targets, not WAF targets.

| URL | Shell -> Rendered (visible text) | Status | Notes |
|---|---|---|---|
| `www.greypointindustries.com` | 20 -> ~2,900 chars | render | Vite SPA, `<div id="root">`; whole page is client-written (verified 2026-07-29) |
| `strategicmissions.ca/careers` | 539 -> ~1,900 chars | render | Open Roles fetched client-side from BambooHR (verified 2026-07-29) |
| `www.lodge.tech` | 846 -> ~400 chars | render | Framer. Raw HTML carries duplicated breakpoint variants; the render de-duplicates them and adds the nav + footer the shell omits. Lower char count is correct -the site is a one-pager (verified 2026-07-29) |
| `csmc.bamboohr.com/careers` | 8 chars of visible text | render | Job data is embedded JSON; 200 over TLS, render only needed for visible text (verified 2026-07-29) |

## Terminal Blocks (nothing to solve)

Denials, not challenges. wafer classifies these as `cloudflare_block` and raises
`RequestBlocked` with zero rotations: on the first response, or after one browser
solve on the page the request names when the site's own page clears the block
(see `docs/ref-cloudflare.md`). They are regression targets for that
classification.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `airmatrix.ca` | `cloudflare_block` | blocked | Parked/abandoned zone (Cloudflare NS, no live origin); the company's real site is `airmatrix.ai`, which fetches 200 over plain TLS. Error 1020 to every client from every network -verified against wafer, a real headed Chrome, curl, and check-host nodes in 4 countries (2026-07-29). Body captured at `tests/fixtures/cloudflare_waf_block_1020.html` |

## Tier 1: UA Check Only

Should pass with any Chrome Emulation profile.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `ticketmaster.com` | Akamai (lenient) | pass | Basic UA check |
| `nytimes.com` | Minimal | pass | Basic UA check, Datadog RUM only |

## Tier 2: TLS Fingerprint Required

Passes with wreq Chrome Emulation (JA3/JA4 + H2 fingerprint match).

### Cloudflare

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `vinted.com` | Cloudflare + JA3 | pass | 200 with Chrome TLS; CF at network level |
| `car.gr` | Cloudflare | pass | 2026-02-21: 200 176KB via TLS. Greek automotive marketplace |
| `draftkings.com` | Cloudflare | pass | 2026-02-21: 200 200KB via TLS. Sports betting |
| `nbcsports.com` | Cloudflare | pass | 2026-02-21: 200 1.1MB via TLS. NBC media/sports |
| `www.canadacomputers.com` | Cloudflare (JS detections, no challenge) | pass | 2026-12-25: 200 839 KB via TLS. In a browser its page sets a `cf_clearance` with no challenge passed (`ref-cloudflare.md`). www.discogs.com and www.crunchbase.com carry the same script |

### Akamai

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `aircanada.com` | Akamai (_abck + bm_sz) | pass | 301 -> Akamai challenge page with sensor scripts |
| `crateandbarrel.com` | Akamai (_abck) | pass | 2026-02-21: 200 689KB via TLS. Sensor script + akam-sw.js service worker confirmed |
| `nike.com` | Akamai (_abck + bm_sz) | pass | 2026-02-21: 200 691KB via TLS |
| `www.ebay.com` | Akamai (_abck) | pass | 2026-02-21: 200 806KB via TLS. Bare `ebay.com` redirects to `www.` | **2026-12-12, from Linux with no browser used:** Chrome is refused, Safari is mostly let in, and the splash is answered inline: 20 of 20 in an hour (searches, an item, a category, the home page, ebay.ca, ebay.co.uk, ebay.de), then 0 of 4 as a new visitor each time, then 8 of 8 after an hour's pause by two visitors who kept their cookies; 0.8.2 in fetchaller's server image 4 of 4 (2026-12-13, `docs/ref-ebay.md`). **2026-11-03 `www.ebay.ca/sch/i.html?_nkw=usb+c+cable`:** macOS and Windows identities pass via TLS (200 1.6MB); a cold Linux identity claiming Chrome 154 drew Akamai's script refusal (403 1.9KB "Error Page", sets `bm_s`/`bm_so`, loads `/<random path>?v=<uuid>`, fixture `tests/fixtures/ebay_akamai_refusal_2026-11-03.html`). Stock Chrome for Testing in fetchaller's image gets the same 403; once its script has posted, one reload goes through eBay's own splash challenge (307 to `/splashui/challenge`, 200 "Pardon Our Interruption", fixture `tests/fixtures/ebay_splash_challenge_2026-11-03.html`) to the results page, and a second reload was refused again. Both used to be misread: the refusal as `generic_js` (no retry, replay refused), the splash as a 200 page. Now `akamai` (one retried navigation in the browser) and `generic_js` (detected): image `get()` 200 1.6MB in 22-26s, 2 of 2; macOS while eBay served every identity the splash, `get()` 200 1.6MB in 9.6s. **Version:** alternating plain-client requests from the image minutes apart, claiming 154 refused 3 of 3, claiming 157 (current stable, same TLS/H2) served 3 of 3; stock Google Chrome stable 157 served 3 of 3. Later the verdict moved for both (refused or splash; stock Chrome got the splash), and after a 45-minute pause both were served. wafer then presented 157 by default, and from 2026-11-24 it presents 158. **2026-11-24 (macOS):** cold requests claiming 157 and 158 both got the 403 "Error Page" (3 of 3 each, alternating 30 s apart). Cold stock Google Chrome 158 got the same 403 in that window. The default `get()` returned the results page by rotating to Firefox 152. The same evening in fetchaller's linux/amd64 image, stock Google Chrome stable 158 (plain Patchright, no wafer code) was refused on load and on reload, as was wafer's browser-only path. Default `get()` there returned 1.56 MB in 4.1 s via Firefox 152. **2026-12-10:** a logged-out sold-listings search leads to eBay's captcha page; see its row under Tier 4. **2026-12-25**, a native Linux container without a GPU, as Chrome OS 158: a search answered over plain HTTP, 2 of 2 (1.1 s, and 3.3 s with the splash answered inline). |
| `www.delta.com` | Akamai | pass | 2026-02-21: 200 16KB via TLS. Airline-grade Akamai; small homepage. Bare `delta.com` refuses connections -must use `www.` |
| `costco.com` | Akamai | pass | 2026-02-21: 200 3.4MB via TLS. Major US warehouse retail |
| `kroger.com` | Akamai | pass | 2026-02-21: 200 513KB via TLS. Major US grocery |
| `samsclub.com` | Akamai | pass | 2026-02-21: 200 495KB via TLS. Walmart subsidiary |

### PerimeterX/HUMAN

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `stockx.com` | PerimeterX | pass | PX appId `PX16uD0kOF` confirmed |
| `digikey.com` | PX + Cloudflare | browser-solve | PX appId `lO2Z493J` confirmed. **2026-11-25: Cloudflare challenges every request without a clearance**; see the Cloudflare browser-solve table |
| `weedmaps.com` | PerimeterX | pass | 2026-02-21: 200 466KB via TLS. Cannabis marketplace |
| `citygear.com` | PerimeterX | pass | 2026-02-21: 200 359KB via TLS. Redirects to dtlr.com |
| `asda.com` | PerimeterX | pass | 2026-02-21: 200 369KB via TLS. UK grocery retailer |

### AWS WAF

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `traveloka.com` | AWS WAF (aws-waf-token) | pass | 2026-02-21: 200 990KB via TLS. No WAF challenge on homepage |
| `similarweb.com` | AWS WAF | pass | 2026-02-21: 200 832KB via TLS. `awswaf.com` SDK + `challenge.js` confirmed |

### Imperva/Incapsula

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `whoscored.com` | Imperva (unverified) | pass | 2026-02-21: 200 553KB via TLS. Sports stats; no Imperva challenge on homepage |
| `psacard.com` | Imperva (unverified) | pass | 2026-02-21: 200 126KB via TLS. Redirects to /en-CA. Collectibles grading |

### DataDome

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `marketwatch.com` | DataDome (unverified) | pass | 2026-02-21: 200 638KB via TLS. Financial news; no DD challenge on homepage |

### Kasada

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `godaddy.com` | Kasada (unverified) | pass | 2026-02-21: 200 339KB via TLS. Redirects to /en-ca. Largest Kasada deployment |
| `arcteryx.com` | Kasada (unverified) | pass | 2026-02-21: 200 234KB via TLS. Redirects to /ca/en. Kasada press-and-hold reported |

### F5 Shape

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `chase.com` | Shape (unverified) | pass | 2026-02-21: 200 403KB via TLS. Banking; no Shape interstitial on homepage |

### Radware Bot Manager

Interstitial is an HTTP **200**, so a status-only check reads it as success. The
302 that fronts it sets the `__uzm*` clearance on the origin; wafer replays the
original URL inline. See `docs/ref-radware.md`.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `gojobs.gov.on.ca/Preview.aspx?JobID=232882` | Radware Bot Manager | pass | 2026-08-10: inline clearance replay verified. Cold `wafer.get()` -> 302 sets `__uzm*` -> 200 captcha at `validate.perfdrive.com` -> replay -> 200 85KB real job page. No browser. Job ID will eventually close |
| `gojobs.gov.on.ca/Preview.aspx` with `follow_redirects=False` | Radware Bot Manager | pass | 2026-08-10: 302 detected by `Location` host; replayed to 200 85KB without ever fetching the captcha |
| `gojobs.gov.on.ca/Search.aspx` | Radware Bot Manager | pass | 2026-08-10: 200 66KB after inline replay |
| `gojobs.gov.on.ca/JobsAlert.aspx` | Radware Bot Manager | pass | 2026-08-10: 200 88KB on a warm session, no re-challenge |
| `sos.state.mn.us` | Radware Bot Manager | pass | 2026-08-10: 200 62KB, no challenge issued. Different tenant; sensor + `__uzm*` cookies present on the real page and correctly NOT detected |
| `sedarplus.ca/landingpage/` | Radware Bot Manager | pass | 2026-08-10: 200 42KB, no challenge issued. Also serves an ordinary same-site 301 stamped `server: rdwr` -a real negative control for the redirect signal, correctly not detected |
| `mndor.state.mn.us/ecrv_search/...` | Radware Bot Manager | pass | 2026-08-10: real 404 with the sensor present, correctly not detected |

Detection was exercised against four distinct Radware tenants. Only gojobs
served a block; the other three confirm the sensor and `__uzm*` cookies ride on
ordinary 200/301/404 responses without tripping detection. The block-side
markers are therefore backed by **one** deployment -treat a new Radware site
that fails as a marker-coverage question first.

The gojobs block is reputation-gated: after the verification runs above it
stopped challenging this egress altogether, and cold sessions now return the
real page on the first request. Not reproducing the block does not mean the
solver broke -it needs an egress without recent standing.


### Proof-of-work gate (home-grown)

The gate answers HTTP **202** with a 2.7 KB body that is only a script, on
every page of both hosts; feeds and `robots.txt` are exempt. wafer solves the
SHA-256 puzzle inline and replays. See `docs/ref-pow.md`.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `forums.redflagdeals.com/viewtopic.php?t=2789391` | PoW gate | pass | 2026-09-07: cold `wafer.get()` -> 202 gate (fresh nonce, `pow_trace` set) -> inline solve (90 hashes) -> replay -> 200 180KB phpBB thread. No browser. `inline_solves == 1` |
| `www.redflagdeals.com/` | PoW gate | pass | 2026-09-07: 200 528KB on the same jar with no re-solve; the `.redflagdeals.com` cookie from the forums solve covers the front page. Cold async session also 200 with one solve |
| `forums.redflagdeals.com/feed/forum/9` | PoW gate (exempt route) | pass | 2026-09-07: 200 Atom 20KB, no challenge issued. Negative control: `pow_trace`-less, no script, correctly not detected |
| `forums.redflagdeals.com/robots.txt` | PoW gate (exempt route) | pass | 2026-09-07: 200, no challenge issued |

### Cookie gate (site-owned "Continue" page)

A small page whose script writes a fixed cookie and reloads. wafer writes the
cookie and replays. See `docs/ref-cookie-gate.md`.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `fccid.io/2AC7Z-ESPWROOM32` | Cloudflare managed + cookie gate (`fcc_continue`) | browser-solve + inline | 2026-09-26: 403 CF managed challenge (site-branded "Security check" template) -> headless browser solve -> 200 2.4KB Continue gate (not passed through) -> replay -> inline gate solve -> 200 72KB filing in 4.1s. A second session on the same `cache_dir` with no browser got the filing directly, 0 solves. 2026-12-07: the 403 is now the site's own "Access temporarily blocked" page (`generic_js`) whose POST Cloudflare challenges (`docs/ref-cloudflare.md`); `get()` 200 in 9.8s, next read over HTTP, `render()` 200 |
| `fcc.report/FCC-ID/2AC7Z-ESPWROOM32` | Cloudflare managed + cookie gate (`fcc_report_continue`) + 301 to fccid.io | browser-solve + inline | 2026-09-26: `follow_redirects=False` -> 301 to fccid.io surfaced (the browser's cross-host landing is no longer passed through). Default redirects -> one browser solve per host plus both gates inline -> 200 fccid.io filing in 7.3s |

### Unknown / Other

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `footdistrict.com` | Unknown | pass | 2026-02-21: 200 1.6MB via TLS. European sneaker store; WAF not identified |

## Tier 3: Browser Challenge

Requires the browser solver. Depending on the WAF, wafer either replays earned
cookies through the TLS client or returns a validated browser response.

### Cloudflare

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `scrapingcourse.com/cloudflare-challenge` | CF + Turnstile | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→cf_clearance→200 4KB. **2026-07-27 re-verified on system Chrome 150.0.7871.182** (newer than `DEFAULT_EMULATION`): challenge→browser passthrough (7 cookies)→200 4,264B in 6.2s, `cf_clearance` present, and the immediate replay returned 200 in **0.3s with no challenge**. Confirms a UA-bound CF clearance minted by Chrome 150 replays over wreq under the pinned Chrome 150 UA + Chrome 149 TLS. **2026-08-02 re-verified after the `hardened_launch_config` extraction**, both modes on Chrome 150.0.7871.187: headed 200/4,264B in 5.6s and headless 200/4,264B in 5.5s, 7 cookies and 0 rotations each, replay 200 in 0.3s/0.4s. Byte-identical body and cookie count to the 2026-07-27 baseline. Headless UA reported `Chrome/150.0.0.0` with no `Headless` token, confirming the extracted scrub works on a real launch. **2026-10-06 headless-leak comparison** (system Chrome 154, direct `solver.solve`): v0.3.4, v0.7.1 and the hardening fix all solved headed and headless (cf_clearance, 200 4.3KB, 2.3-3.3s); the iframe/worker identity leaks made no difference here. |
| `scrapingcourse.com/antibot-challenge` | CF + Turnstile | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→cf_clearance→200 4KB |
| `nowsecure.nl` | Cloudflare Turnstile | pass | 2026-02-21: 200 180KB via TLS -no challenge triggered |
| `hltv.org` | Cloudflare | pass | 2026-02-21: 200 421KB via TLS. CF CDN confirmed; challenge not triggered |
| `crunchbase.com` | Cloudflare | pass | 2026-02-21: 200 799KB via TLS. No CF challenge on homepage; login wall on company data |
| `capterra.com/categories` | Cloudflare | pass | 2026-02-21: 200 616KB via TLS |
| `fiverr.com` | Cloudflare | pass | 2026-02-21: 200 1.9MB via TLS |
| `miata.net` | Cloudflare | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→cf_clearance→200 26KB. 2026-07-29: `session.render()` solved the challenge in place and returned the real 200 page in ~7s; the follow-up `session.get()` got 200 with no challenge |
| `researchgate.net/publication/352299571_Additives_in_pet_food_are_they_safe` | CF managed + Turnstile | browser-solve | 2026-03-06: Browser-solve verified. 403→browser→passthrough→200 710KB. Custom CF challenge page (ResearchGate branding). Alternates between managed (auto-solve) and interactive Turnstile. Detected `--disable-site-isolation-trials` flag - required removing it for Turnstile to resolve. |
| `glassdoor.com` | Cloudflare | pass | 2026-02-21: 200 648KB via TLS. **2026-11-03, fetchaller's Linux image (Canadian IP):** `www.glassdoor.com/` 301s to `www.glassdoor.ca/index.htm?countryRedirect=true` and Cloudflare challenges both origins (macOS was not challenged). The browser solves .com, lands on .ca, and the session replays across the redirect and solves .ca: 2 solves, `get()` 200 733KB in 50-55s (0.7.11 back to back: 50.5s, and one failed run). The staged-challenge change briefly read .ca's challenge as a next stage of .com's and solved it in place, then threw that away (3 solves, 71s); a challenge on another origin is now left to the replay. |
| `digikey.com` (www, also `.ca`, `.co.uk`) | Cloudflare JS challenge (cType `non-interactive`) | browser-solve | 2026-11-25 from about 17:56 UTC: every request without a clearance, home page and `/products/api/v5/*` alike, gets 403 `cf-mitigated: challenge` in under 0.1 s. That held for wafer 0.7.15 and 0.7.18 and for every wreq profile, and for stock Google Chrome 158 with a fresh profile, headed and with no automation, on its first navigation; Chrome passed after running the challenge JS (about 2 s). `api.digikey.com` was not challenged. `solve_origin="https://www.digikey.com/"`: browser solve 2.3 s (macOS), then the JSON API over plain wafer; the first call gets F5's `"Invalid Request."` 400 (it sets F5's cookie) and the next 200. A new process with no browser and the same `cache_dir` got 200 from the saved cookies. fetchaller's Linux image (Chrome for Testing 158.0.8127.88): `browser_prime()` read the challenge as passed (1 cookie) until generic solves were routed to the Cloudflare handler; then 12.5 s, `cf_clearance`, first JSON call with no solve. **2026-12-21:** refuses Linux browsers on server addresses, stock Chrome and Firefox included; `BrowserSolver(platform="chromeos")` passed 5 of 5 there. **2026-12-22:** refused that too on one server, 7 of about 16 solves in five hours, then none of 58 from 23:50 UTC to 19:13 the next day. The API's 400 is a missing `Referer`, not a cookie (`ref-cloudflare.md`, "Linux browsers on server addresses"). **2026-12-24:** its home page showed no challenge from about 16:27 to 18:51 UTC, then again. **2026-12-25:** `/robots.txt` is not challenged and `/products/api/v5/*` is, which makes it the test for a `solve_origin` that is open (`ref-cloudflare.md`, "A `cf_clearance` that passed no challenge"). |
| `kick.com` | Cloudflare | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→cf_clearance→200 502KB. **Reclassified from Kasada to Cloudflare** |
| `fbref.com` | Cloudflare | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→cf_clearance→200 554KB. Sports reference |
| `manta.com` | Cloudflare | browser-passthrough | 2026-07-28: reverified live. Initial wreq response was a Cloudflare challenge; headed Chrome reached the real page and wafer returned the post-solve HTML passthrough (200, 110,183 bytes, 20 cookies, zero rotations). This supersedes the 2026-02-21 `blocked` classification. |
| `apollomapping.com` | Cloudflare | browser-passthrough | 2026-07-28: wreq receives a CF 403 while headed Chrome receives the real page with no challenge iframe. Verified the challenge-absent main-document passthrough returns the actual 200 HTML response (218,487 bytes on final recheck), with zero fingerprint rotations, no fingerprint pin, the original wreq client preserved, and stale wire encoding/length headers removed. |
| `stackoverflow.com/questions/49005651/how-does-asyncio-actually-work` | CF managed, staged (non-interactive precursor, then Turnstile) | browser-passthrough | 2026-11-03: cold `get()` draws `cf-mitigated: challenge` 403. The browser's first stage sets `cf_clearance`, and Cloudflare sometimes answers the form POST carrying it with a second challenge (**429** + Turnstile, at times a 403 precursor after that) before the 200 page. The handler returned on the first stage's clearance, so the replay got the 429 and the session retired (5 of 12 runs on macOS, also fetchaller's Linux image). It now waits for the newest main-frame document to stop being a challenge: macOS 11 of 11 `get()` (5 went through a second stage, 3.6-8.3s), 4 of 4 `render()`; fetchaller's image `get()` 2 of 2 (32-35s), `render()` 1 of 1 (45s). In the image the 3s no-iframe grace also fired mid-precursor; it no longer applies while a challenge document is up. `render()` read the 429 stage as `generic_js` (body markers were 403/503-only). |

### Cloudflare Turnstile

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `scrapingcourse.com/login/cf-turnstile` | Turnstile + login | pass | 2026-02-21: 200 9KB via TLS -login form renders without challenge |
| `2captcha.com/demo/cloudflare-turnstile` | Turnstile widget | pass | 2026-02-21: 200 243KB via TLS -demo page renders without challenge |

### DataDome

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `stopandshop.com` | DataDome | browser-solve | 2026-12-07: macOS and fetchaller's Linux image pass (200, interstitial resolves by itself; `render()` 375KB in the image). The image was refused until the solver stopped using SwiftShader for DataDome (see `ref-datadome.md`). 2026-12-24, GitHub's servers: passes as Chrome OS and mostly as Linux; a few machines get a captcha no browser clears. |
| `londondrugs.com/category/kettle-chips/c/1417` | DataDome | pass | 2026-12-24: 200 850KB via TLS from home and from most GitHub servers. Challenged now and then there; a browser saying Chrome OS passed 29 of 29, Linux 8 of 14 (see `ref-datadome.md`). |
| `g2.com` | DataDome | pass | 2026-02-21: 200 420KB via TLS -no DD challenge on homepage. Previously required browser-solve. |
| `airbnb.com` | DataDome | pass | 2026-02-21: 200 583KB via TLS -no DD challenge on homepage |
| `neimanmarcus.com` | DataDome | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→datadome cookie→200 760KB. 2026-02-22: passed TLS-only (intermittent) |
| `idealista.com` | DataDome | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→datadome cookie→200 89KB **2026-10-06 (system Chrome 154, headed): v0.4.0-v0.7.1 regression confirmed live.** Any solve with a context-level UA (after `preflight()` or a solver's first solve) escalated to the interactive captcha and failed, 5 of 5; without it (v0.3.4, v0.7.1's first solve or no preflight, the hardening fix including second solves) passed with the real 231KB page, 7 of 7, alternating order. Cause: Playwright's metadata for a context-level UA put `architecture: x86` / `platformVersion: 10.15.7` in the captcha iframe. |
| `ra.co` | DataDome | pass | 2026-02-21: 200 340KB via TLS (3.0s slow) |
| `klwines.com` | DataDome | pass | 2026-02-21: 200 292KB via TLS |
| `leboncoin.fr` | DataDome | pass | 2026-02-21: 200 357KB via TLS -no DD challenge on homepage |
| `allegro.pl` | DataDome | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→datadome cookie→200 1.3MB **2026-10-06 (system Chrome 154):** headed two-solve: v0.7.1's second solve failed ("hard block detected", wafer's own misleading log), the hardening fix's second solve passed (200 1.9MB). Headless, alternating: v0.7.1 failed 2 of 2, the hardening fix passed 3 of 3 (200 1.9MB). |
| `deezer.com` | DataDome | pass | 2026-02-21: 200 188KB via TLS |
| `tripadvisor.com` | DataDome | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→datadome cookie→200 379KB. Major travel site. 2026-02-22: passed TLS-only (intermittent) |
| `wellfound.com` (4 SSR page types) | DataDome (white-labeled `ddm.wellfound.com`) | pass + browser-solve | 2026-06-06: All 4 SSR types verified 2/2 live, each returns the real initial document. `/jobs` passes **no-browser** (200, `__NEXT_DATA__` apolloState). `/role/r/{role}`, `/company/{slug}`, `/jobs/{id}` return DD **403** fresh-session -> existing browser DataDome solver passes them via **passive passthrough** (white-labeled tag.js at `ddm.wellfound.com/js/`, captcha iframe still `captcha-delivery`): 200 with `__NEXT_DATA__`/`JobPosting` JSON-LD. **No code change needed** -current detection (datadome cookie + `captcha-delivery` on 403) already fires. **DO NOT detect on `window.ddjskey`/`ddoptions`** as the stale TODO suggested: those scripts are embedded on EVERY wellfound page including the successful SSR `/jobs` 200, so it would false-positive into an infinite solve loop. GraphQL POST to `wellfound.com/graphql` is a separate **Cloudflare** 403 (`cf-mitigated: challenge`), but fetchaller needs only the SSR document, not the XHRs. **2026-07-27 re-verified on system Chrome 150.0.7871.182:** all three page types return 200 with `__NEXT_DATA__` -- `/role/r/*` 513KB via browser passthrough (11 cookies) in 6.5s, then `/company/*` and `/jobs` replay in 0.1s each. An earlier run in this session reported `DataDome hard block detected (IP/device flagged)` and was written up as a burned egress. **That was wrong.** A plain headed browser loaded the page from the same machine with no captcha iframe at all, and a fresh `BrowserSolver` passed it in 6.4s. The real causes were both wafer-side: the `page.goto()` budget bug that consumed the whole solve deadline (fixed), and reusing a single solver across many different sites in one batch. Never treat wafer's own hard-block log line as evidence that the network is at fault. **Headed only:** headless fails here (`ChallengeDetected`) because DataDome's tag.js fingerprints at document start and the headless fingerprint patches only land after it; other WAFs that fingerprint later do pass headless. |

### Akamai

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `www.amazon.co.uk/s?k=usb+c+cable` | Akamai bm-verify interstitial (200, 2.2KB, `server: AkamaiGHost`), otherwise AWS WAF | inline | 2026-11-03, Linux image: some cold requests get Akamai's interstitial instead of AWS WAF's 202 challenge (5 of 8 claiming Chrome 154 early in the day, 1 of 7 later, 0 of 9 claiming 157). Its script POSTs `{"bm-verify": token, "pow": i + Number(a + b)}` to `/_sec/verify?provider=interstitial` and reloads; it was returned as content. Now detected (`akamai`) and answered inline with the page's XHR shape: results page 3 of 3 (1.33-1.49MB, about 2s). The same POST with the navigation client's headers got its replay Amazon's own `503 Service Unavailable` 2 of 4. Fixture `tests/fixtures/amazon_akamai_interstitial_2026-11-03.html`. |
| `lowes.com` | Akamai (full sensor) | pass | 2026-02-21: 200 449KB via TLS |
| `expedia.com` | Akamai | pass | 2026-02-21: 200 466KB via TLS |
| `marriott.com` | Akamai | pass | 2026-02-21: 200 1.0MB via TLS |
| `southwest.com` | Akamai | pass | 2026-02-21: 200 7KB via TLS (small homepage) |
| `united.com` | Akamai | pass | 2026-02-21: 200 70KB via TLS |
| `adidas.com` | Akamai | pass | 2026-02-21: 200 893KB via TLS |
| `mouser.com` | Akamai, DataDome behind it | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→datadome cookie→200 219KB. **Reclassified from Akamai to DataDome**. 2026-11-04 (macOS): interstitial auto-resolves in about 6s (172KB). Its full-page iframe is removed at the reload, which lost a mouse move's answer and hung the solve to its timeout 2 of 16 (0.7.11 too; fixed by the driver preload's input bound). DataDome sometimes lets the browser through with no challenge (1 of 16), now kept as a solve. 2026-11-24: Akamai's explicit 403 denial ("Access to this page has been denied.", `x-reference-error`) came on request 41 of a Chrome-identity product crawl at 5 s spacing, after one behavioral solve. It is now `akamai_denied`, and the browser passed the real page through (192 KB, 10.8 s for the request; see `ref-akamai.md`). 2026-12-24: every product page was denied, in the browser too (0.8.5, macOS). The denial lifts once the page's sensor has reported mouse movement: 200, 272 KB, on macOS and as Chrome OS on Linux. Akamai refuses some browser sessions, and wears an identity out: after about 180 of them it refused Chrome OS 159 every time and let 158 through (`ref-akamai.md`). Keep one `cache_dir` between test runs, so that they come back as one visitor, and bring a new one a few times an hour at most. 2026-12-25: a visitor's pass lasts an hour, however much it is used; then it gets the check page, and a browser that comes back as it clears it in 2 s. Use `/en/ProductDetail/595-LM358P`; `/ProductDetail/Texas-Instruments/LM358P` is a 404. 2026-12-26: 18 of 18 product pages from six of GitHub's Linux servers (0.8.6). |
| `bestbuy.com` | Akamai | pass | 2026-02-21: 200 7KB via TLS (small homepage). `bazadebezolkohpepadr` + `/akam/` paths confirmed |
| `hyatt.com` | Kasada + Akamai | browser-solve | 2026-02-21: Browser-solve verified. 429→browser→kasada cookies→200 42KB. **Primary WAF is Kasada**; Akamai CDN layer only **2026-12-25**, a native Linux container without a GPU, as Chrome OS 158: 4 of 4 (6 to 14 s), with SwiftShader and without WebGL. |
| `starbucks.com` | Akamai | pass | 2026-02-21: 200 102KB via TLS |

### Imperva/Incapsula

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `realtor.ca/on/st-catharines-niagara/real-estate` | Imperva (reese84 interstitial) | browser-solve | 2026-06-06: After a few rapid requests, serves the "Pardon Our Interruption" interstitial as **HTTP 200** (~6.4KB), not a 403. Now detected via interstitial-only JS markers (`reeseSkipExpirationCheck`, `interstitial-inprogress`) since the `_Incapsula_Resource` sensor also appears on real pages, so the marker alone would false-positive after a solve. Browser-solve verified: 200 interstitial→browser→reese84→200 362KB real page (8.3s). **2026-07-27 re-verified on system Chrome 150.0.7871.182**: a single cold request passes on TLS alone (200/286KB, 3.0s, no interstitial). After a deliberate 3-6 request burst the host escalates and interstitials every request; it then still resolves to 200/346KB of real page, but via `Imperva bypassed via native-TLS (host pinned)` and taking **144.8s**. Under a 75s budget the *browser* solve timed out twice (53.4s, 69.9s) -- in both cases the solve actually completed (`cookie_count=4`) just after the caller gave up, so the path works but does not fit a short budget once the host is escalated. Re-measure from an unburst egress before treating the 8.3s figure as current. |
| `api2.realtor.ca/Location.svc/*`, `api2.realtor.ca/Listing.svc/PropertySearch_Post` | Imperva (reese84, TLS-fingerprinting) | native-TLS + browser (heavy) | 2026-06-07: This host fingerprints the **TLS stack**. Every wreq profile (Chrome/Safari/OkHttp, H1 or H2, with or without valid `visid_incap`/`nlbi`/`incap_ses` cookies) gets the reese84 challenge; a generic OpenSSL client **without** `Sec-Fetch-*` gets 200 + JSON. **Light usage -no browser:** wafer auto-falls-back to a stdlib `http.client`/OpenSSL transport (curl-byte-identical: Host first, no Accept-Encoding/Connection) on Imperva detection, pinned per-host. Full search flow verified no-browser: SubAreaSearch→LocationDescription(polygons)→PropertySearch_Post→pagination, **12/12** 200. **Heavy usage -browser:** rapid-fire revokes the free pass and demands the reese84 token even from OpenSSL; with a `browser_solver` wafer solves reese84 **once** and wreq carries the token through (verified **18/18** under a burst; browser-earned reese84 replays cross-TLS on OpenSSL -> 200). See `docs/ref-imperva.md`. |
| `support.lutron.com/us/en/product/casetawireless/article/product-selection/Diva-Smart-Dimmer` | Imperva (reese84 interstitial) | browser-solve | 2026-08-02: Serves the reese interstitial as **HTTP 200** (~6.2KB) on a cold request; native-TLS/OpenSSL gets the same interstitial, so it falls through to browser-solve. Regression site for the **embedder-vs-direct-nav** fix: this is a non-www *content* host, and the old "non-www subdomain -> `https://www.<reg>/`" heuristic sent the solve to `www.lutron.com`, which is a **different Imperva site** (`support` = 2477703 via `visid_incap_2477703`, `www` = 1555970 via `nlbi_1555970`) that never challenges. The solve logged `solved=True (20 cookies)` and the replay stayed challenged forever. Now the interstitial body short-circuits the derivation to direct navigation: `session.get()` -> 200 **110,875 bytes** of real article in ~5s (browser passthrough, 14 cookies injected). See `docs/ref-imperva.md`. **2026-10-06 v0.7.1 vs headless-hardening comparison** (system Chrome 154, one request at a time): imperva interstitial detected and solved on both versions, headed and headless (200 110KB). **2026-12-09**: cold request served the interstitial (200, 5,996 bytes), detected `imperva`; its hooks are in inline scripts and `_Incapsula_Resource` only in a CSS `url()`. Now a fixture. **2026-12-25**, a native Linux container without a GPU, as Chrome OS 158: 200 in 5.0 s. The same day on a Mac at full load, 4 of 6 solves ran out of time on the article itself: the check was over before the handler's first look (`docs/ref-imperva.md`). Fixed, 3 of 3. |
| `amadeus.com` | Imperva (reese84) | pass | 2026-02-21: 200 183KB via TLS -no challenge on homepage. Previously required browser-solve |
| `anz.com.au` | Imperva (reese84) | pass | 2026-02-21: 200 323KB via TLS |
| `www.hkbea.com/html/en/index.html` | Imperva (incap_ses) | pass | 2026-02-22: 200 162KB via TLS. Bare `hkbea.com` DNS NXDomain -only `www.hkbea.com` resolves. |
| `appdev.pwc.com` | Imperva (reese84 interstitial) | browser-solve | 2026-06-07: now serves the Incapsula JS interstitial (HTTP 200, ~3.3KB body with `_Incapsula_Resource` + visid_incap/nlbi/incap_ses cookies, `x-cdn: Imperva`); curl gets the same challenge page, not real content. Correctly detected `imperva` by the 0.2.2 200-interstitial logic. OpenSSL native fallback does NOT bypass it (curl is also challenged), so it falls through to browser-solve. Was a TLS pass in Feb before that site change / before interstitial detection existed. **2026-12-09**: still the tiny interstitial (200, 3,338 bytes), detected `imperva`. |

### AWS WAF

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `www.amazon.ca/s?k=usb+c+cable` | 503 error page to a visitor with no session | homepage warm-up + browser-solve | 2026-12-07 (macOS): a cold search got Amazon's 503 "Something Went Wrong" from wafer and from unautomated Chrome alike; after the homepage both got results. wafer now visits the homepage itself: 200, 60 results, 3.6s. An earlier try without the homepage as `Referer` stayed 503 (that run's browser also held 6 cookies, not 8). |
| `amazon.com` | AWS WAF JS challenge | browser-solve | 2026-02-21: Browser-solve verified. 202→browser→aws-waf-token→200 790KB. 2026-02-22: passed TLS-only (intermittent) **2026-10-06 v0.7.1 vs headless-hardening comparison** (system Chrome 154, one request at a time): awswaf detected and browser-solved on both versions, headed and headless (1.2-1.8MB real page). |
| `booking.com` | AWS WAF | browser-solve | 2026-02-21: Browser-solve verified. 202→browser→200 487KB. 2026-07-27 on Chrome 150: 200/1.47MB via TLS in 5.1s. A deliberate 5-request search burst also stayed clean (all 200, 1.5MB each) -- **AWS WAF never challenged**, so the solver is unexercised, not broken. |
| `shutterstock.com` | DataDome | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→datadome cookie→200 978KB. **Reclassified from AWS WAF to DataDome** |
| `stubhub.com` | AWS WAF | pass | 2026-02-21: 200 182KB via TLS |

### Kasada

Kasada solver: browser solve extracts CT token from ips.js/p.js response, cookies provide session auth. CD (proof-of-work) requires ST from /tl endpoint -not all deployments provide it. Sites with dual Akamai+Kasada (e.g. Chewy) use Kasada passthrough (browser captures page content after solve) because Akamai _abck cookies are TLS-bound and can't be replayed.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `chewy.com` | Kasada + Akamai | browser-solve | 2026-03-02: Browser-solve verified. 429→browser→kasada passthrough→200 2.1MB. Dual-WAF: Akamai behavioral on outer layer, Kasada underneath. Full CT+CD+ST flow (ST returned from /tl). Cookie replay fails (_abck TLS-bound), uses Kasada passthrough. |
| `chewy.com/s?query=dog+food` | Kasada + Akamai | browser-solve | 2026-03-06: Browser-solve verified. Kasada passthrough→200 6.1MB. Search redirects to /b/food-332. |
| `chewy.com/blue-buffalo-life-protection-formula/dp/37466` | Kasada + Akamai | browser-solve | 2026-03-06: Browser-solve verified. Akamai behavioral→browser→passthrough→200 5.0MB. Product page. **2026-10-06 v0.7.1 vs headless-hardening comparison** (system Chrome 154, one request at a time): the Akamai behavioral page (`sec-if-cpt` + `behavioral-content`, 2.4KB 200) now arrives **without `_abck`/`ak_bmsc`**, so detection missed it and returned the interstitial as the page on both versions. Fixed: both markers now detect on their own. After the fix: detected, solved, 200 1.5-3.3MB real page, headed and headless. Direct browser solves passed on both versions. **2026-10-06, later:** headless solves timed out at 60s on both v0.7.1 and the change (3 of 3). The browser does get through: the challenge page (429) reloads, then `/dp/37466` now 301s to another product and on to `/b/treats-335` (200, 3.3MB). No `_abck` is set, and the redirected document is not accepted as the target, so the Akamai handler waits out its budget. Fixed: the handler also counts a challenge document followed by a 2xx one with real content as resolved (the solve's main-frame history), so it no longer needs to have seen the stub. After: headless 2 of 2 (5.0-6.9s) and headed 1 of 1 solved, `session.get()` 200 3.1MB in 7.3s; v0.7.1 still timed out. homedepot.com (classic `_abck` flow) unchanged, both versions solved. Starts two `blob:` shared workers, one a fingerprint sensor reading `getHighEntropyValues` (see `docs/ref-headless.md`). **2026-12-25**, a native Linux container without a GPU, as Chrome OS 158: Kasada behind the check page refuses SwiftShader (0 of 5) and takes a browser without WebGL: `get()` 200 in 22.7 s, `render()` in 30.4 s. macOS 200 in 32.5 s. See `ref-kasada.md`. |
| `realestate.com.au` | Kasada (server-side) | browser-solve | 2026-02-21: Browser-solve verified. 429→browser→CT+cookies→200 626KB. CT from ips.js (no ST), cookie auth. **2026-12-25:** macOS 200, 884 KB in 26.5 s. A Linux container is refused, and so is ordinary Chrome in it (2 of 2). |
| `hyatt.com` | Kasada (server-side) | browser-solve | 2026-02-21: Browser-solve verified. 429→browser→CT+cookies→200 41KB. CT from ips.js (no ST), 43 cookies. |
| `scheels.com` | Kasada (client-side) | pass | 2026-02-21: 200 804KB via TLS. Kasada is client-side only |
| `vividseats.com` | Kasada (client-side) | pass | 2026-02-21: 200 343KB via TLS. No server-side enforcement |
| `footlocker.co.uk` | Kasada (client-side) | pass | 2026-02-21: 200 593KB via TLS. Kasada SDK in page but no server-side enforcement |
| `wizzair.com` | Kasada (unverified) | pass | 2026-02-21: 200 1.9MB via TLS (302→/en-gb→200). No Kasada markers found |
| `gql.twitch.tv/integrity` | Kasada (API, full CT+CD) | untested | 2026-02-23: Confirmed full Kasada flow (p.js from k.twitchcdn.net, /tl returns both CT+ST). Commercial solvers confirm CD required. API-style POST, not page-navigate. Listener captures CT+ST; blocked on x-kpsdk-h HMAC generation. |
| `gdx-api.costco.com/catalog/search/api/v1/search` (POST, `client_id: USBC`/`CABC`) | Kasada (signed API: CT+CD+H+V per request) | browser-passthrough | 2026-11-03: an unsigned POST answers **429, empty `text/plain`**, `x-kpsdk-ct`/`x-kpsdk-r` (US first, then Canada too the same day). Browser cookies over wreq: still 429. The page's own POST carries x-kpsdk-ct/-cd/-h/-v and answers 200; a fetch made in the page's main world is signed by the SDK the same way (200, 166KB), an isolated-world one is not. wafer used to skip detection (text/plain) and raise `RateLimited` after retries. Now classified `kasada` and replayed from the caller's `Referer` page through the SDK's fetch hook: macOS `post()` 200 JSON (201KB US, 136-142KB CA) in 4-6s each, 8 of 8. Every call goes through the browser; nothing replays over wreq. fetchaller's Linux image: with the container's UTC clock even the page's own signed POST answered 429 (0.7.11 too, 0 of 2); Toronto, Vancouver, London and Tokyo all 200, so an inherited UTC clock now launches the browser on Europe/London: signed `post()` 200 216KB in 27.7s with no `TZ` set (needs `timeout=` above the 30s default there). The signed result no longer brings the page's cookies: costco.com's consent cookie `tcm` had made `ecom-api.costco.com` answer 403 to every later request (same session or same `cache_dir`); after the fix the locator read answered 200 before and after the signed search, and from a fresh session on the same cache. 2026-11-04: the image passed 8 of 8 through 09:43 EST, then was refused (signed 429) from 11:24; stock Google Chrome 157 in the same container got the page's own signed POST refused 429 at 12:31, macOS wafer passed at 13:01. 2026-11-05, after a quiet night and with the host's load down from about 20 to 2-3: image wafer signed 200 (13.4s), macOS 200, stock Chrome in the image 200 (see `ref-kasada.md`). 2026-12-25: signed in a browser without WebGL from a native Linux container and let through to the API (400 to an incomplete query). |

### F5 Shape

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `nordstrom.com` | F5 Shape | browser-solve | 2026-02-21: 200+istlWasHere detected, browser-solve → 42 cookies, E2E 407KB real page. 2026-07-27 on Chrome 150: 200/5.37MB via TLS in 10.6s. A deliberate 5-request category burst also stayed clean (all 200, 3-6MB each) -- **no istlWasHere interstitial**, so the solver is unexercised, not broken. **2026-10-06 v0.7.1 vs headless-hardening comparison** (system Chrome 154, one request at a time): shape detected and solved on both versions, headed and headless (553-557KB real page). **2026-12-09**: a cold homepage request got the interstitial (200, 257,769 bytes, no visible text). The solve cleared it in place, without a new document, and wafer returned the interstitial itself as the page (old and new code alike); the passthrough now takes the page instead: 200, 789KB, no `istlWasHere`, 10.6s. |
| `target.com` | F5 Shape | pass | 2026-02-22: 200 342KB via TLS. Custom `ssx.mod.js`; no Shape markers found |

### Fastly Bot Management

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `metacpan.org/sitemap-authors.xml.gz`, `metacpan.org/sitemap-releases.xml.gz`, `metacpan.org/module/Moose/raw` | Fastly client challenge (200 interstitial) | browser-solve | 2026-12-10 (fetchaller, 0.7.22): a cold read got the 3 KB interstitial as HTTP 200 `text/html` and returned it as the sitemap. 2026-12-11 (macOS, headed Chrome 159): cold wreq reads still get it; now detected as `fastly`, and the browser earned `_fs_ch_cp_` (2 of 2, 7.8-8.3 s per request) and the retry over wreq with it reached the origin. Both sitemaps that `robots.txt` lists answered **404** to the browser past the challenge as well, so a real file behind the challenge (its reload would be a download) is unmeasured. `robots.txt` itself was not challenged. Later the same day, none of it run against this site: the detector became structural (running code assigns the runner's path to a `.src`, on a page with next to no visible text, served as a page type), the handler takes any token in its fresh context and returns on it, and the post-solve watch ends on a download of the URL instead of on the token; the captured body is still detected, and a loopback stand-in for the runner measured the download and document paths (`docs/ref-fastly.md`). 2026-12-11 05:52-06:12, 3 reads with a fresh `BrowserSolver` each (headed Chrome 159, macOS): all 3 challenged and detected (the sitemap twice, the HTML page `/module/Moose/raw` once), the browser held `_fs_ch_cp_` 0.6 s after the interstitial loaded in both traced solves, and its reload was not answered in time: the sitemap's reload got **504** after 66 s, the page's was still pending after the 5 s watch, and the replay of the page got **503** after 76 s, then timed out. The first read, under the default 30 s timeout and untraced, raised `ChallengeDetected("fastly")` (`browser_outcome` `"failed"`) once the solve outlived the deadline; that its watch was waiting on the unanswered reload is inferred from the traced second read (120 s timeout). The watch no longer reads the DOM while the page's navigation is unanswered (the third read ran with that change). A real file or document behind the challenge is still unmeasured on this site. |

### Discourse hosting (client challenge)

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `meta.discourse.org` (`POST /latest`, `/`) | Discourse client challenge (`discourse`): 403 interstitial on a page load, 403 `text/plain` clearance refusal otherwise | browser-solve (cookie earned in a render, POST resent by hand); intermittent | 2026-12-11 (fetchaller, 0.7.22, 12:08 UTC): a cold `POST /latest` got 403 `text/plain` "Client challenge clearance required", rotated twice, returned as a plain 403. Same day, macOS, wafer: a cold POST at 14:01 UTC reached Discourse (its own 404, no gate); at 14:29 UTC it got the refusal (all its headers: `cache-control: no-store`, `content-length`, `content-type`). At 14:30 a `session.render()` of `/` in headed Chrome 159 got the gate's 403 interstitial, its script's `POST /?__cdck_challenge=verify` (204), and the reload (200, the forum), holding `__Host-cdck-clearance`; the POST resent over wreq with it 25 s later reached Discourse (404). Not Fastly: no Fastly header or cookie on any of the gate's answers, served from Discourse's own hosting. At 14:43 UTC a cold wreq `GET /` got the interstitial (403, 5,825 bytes, a SHA-256 proof of work posted to `?__cdck_challenge=verify`), then read as `generic_js`; it is now detected as `discourse` (the captured body, token scrubbed, is the test fixture). The session's one-call paths (interstitial or refusal, solve, resend) and its handler were not run live. See `docs/ref-discourse.md`. |

## Tier 4: Interactive CAPTCHA (press-and-hold, slider)

Requires browser solver with human-like mouse input.

### PerimeterX/HUMAN (Press-and-Hold)

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `wayfair.com/v/account/authentication/login` | PX press-and-hold | pass | 2026-02-21: 200 318KB via TLS -PX not triggered on new URL. **SOLVED** 2026-02-20 on old /v/account/login. PX appId `PX3Vk96I6i`; also has DataDome. 2026-07-27 on Chrome 150: a deliberate 6-request burst across login + 5 category pages stayed clean (all 200, up to 3.9MB) -- **PX never challenged**, so the press-and-hold solver is unexercised, not broken. |
| `zillow.com` | PX press-and-hold | pass | 2026-02-21: 200 419KB via TLS -no PX challenge on homepage |
| `walmart.com/blocked` | PX press-and-hold | pass | 2026-02-21: 200 16KB via TLS -blocked page renders without PX challenge |
| `fanduel.com` | PX (very aggressive) | pass | 2026-02-21: 200 427KB via TLS -no markers on Canadian landing page |
| `goodrx.com` | PX | pass | 2026-02-21: 200 3.4MB via TLS |
| `bhphotovideo.com` | PX press-and-hold | pass | 2026-02-21: 200 159KB via TLS |
| `academy.com` | PX press-and-hold | pass | 2026-02-21: 200 855KB via TLS |
| `belk.com` | PX press-and-hold | pass | 2026-02-21: 200 1.4MB via TLS |
| `realtor.com` | Kasada | browser-solve | 2026-02-21: Browser-solve verified. 429→browser→kasada cookies→200 286KB. **Reclassified from PX to Kasada**. 2026-07-27: re-verified on system Chrome 150.0.7871.182 -- kasada detected→browser passthrough (31 cookies)→200 701KB in 7.7s; Kasada session stored (TTL 1800s). **2026-10-06 v0.7.1 vs headless-hardening comparison** (system Chrome 154, one request at a time): kasada detected and browser-solved on both versions, headed (after preflight) and headless; real page every time. **2026-12-25**, a native Linux container without a GPU, as Chrome OS 158: a search page 200 in 13.7 s. |
| `homedepot.com` | Akamai | browser-solve | 2026-02-21: Browser-solve verified. akamai challenge→browser→200 971KB. **Reclassified from PX to Akamai**. 2026-02-22: passed TLS-only (intermittent). 2026-07-27: re-verified on system Chrome 150.0.7871.182 -- `akamai behavioral` detected on body, rotations exhausted and session retired, then browser passthrough (22 cookies)→200 901KB in 6.0s. **2026-10-06 v0.7.1 vs headless-hardening comparison** (system Chrome 154, one request at a time): TLS passed with no challenge (session path untestable); direct browser solves succeeded on both versions, headed and headless (~1MB real page). **2026-10-08 (fetchaller's Linux image, Xvfb + JWM, Chrome for Testing 154):** every solve was refused because WebGL rendered on Mesa's `llvmpipe` (no GPU in the container): the sensor POST was answered within 3s by a 403 "Error Page" deny (`server: AkamaiGHost`, sets `_bman`/`bm_s`, fixture `tests/fixtures/homedepot_akamai_deny_2026-10-08.html`), 6 of 6, with or without mouse replay; no WebGL at all was refused too. SwiftShader (`--use-angle=swiftshader`) passed 4 of 4. After the fix (SwiftShader chosen when no DRI render node): `get()` 200 897KB in 18.3s (behavioral auto-resolved, passthrough), `render()` 200 919KB in 14.6s. The deny page classifies `generic_js`; a render landing on it now fails in ~2s instead of polling 30s, and keeps no cookies. macOS same day: cold transport 200 behavioral 2.5KB detected `akamai`; `render()` 200 919KB in 8.9s. | **2026-11-03 (fetchaller's Linux image again):** every solve timed out at 142s (fetchaller 4 of 4 on 0.7.10 and 0.7.11, here 2 of 2): the browser's first navigation was the 403 "Error Page" refusal before any script ran, and the handler polled it to the deadline. Cause: wafer's CDP user-agent override carried `acceptLanguage`, which makes Chrome send Accept-Language right after User-Agent instead of last. homedepot's Akamai refused that order outright from Linux 3 of 3 and Windows 1 of 1 (plain wreq, macOS host, one request each) and let macOS through; natural order got the behavioral page on all three. Languages now come from `--accept-lang=en-US,en`: image `get()` 200 842KB in 20-23s, 4 of 4 (behavioral auto-resolved, passthrough); macOS `get()` 200 842KB in 6.5s. A refusal document now gets one retried navigation and ends in about 25s instead of the whole budget. **2026-11-06:** fresh headed macOS Chrome loaded product 204279858 and its own apionline gateway returned the product. Ten minutes apart, fresh cookieless wafer sessions on macOS and the Linux/amd64 fetchaller image both returned the same product from the original www gateway (200, 0.64s / 0.45s), without invoking a browser. At 08:35 the Linux image reproduced the 206 using cookies issued by an unsolved product-page 403. Automatic recovery opened the product Referer in Chrome, cleared its 403 with one reload, imported 17 cookies and retried the original www POST to 200 with the product (about 12s). API-refusal recovery is live-verified. See `ref-akamai.md`. **2026-12-25**, a native Linux container without a GPU, as Chrome OS 158: 9 of 9, five with SwiftShader (14 to 25 s) and four without WebGL (10 to 15 s). |
| `indeed.com` | PX | pass | 2026-02-21: 200 660KB via TLS |
| `priceline.com` | PX | pass | 2026-02-21: 200 625KB via TLS |
| `lanebryant.com` | PX | pass | 2026-02-21: 200 515KB via TLS |
| `thenorthface.com` | PX | pass | 2026-02-21: 200 724KB via TLS |
| `carters.com` | PX | pass | 2026-02-21: 200 498KB via TLS |
| `ralphlauren.com.au` | PX | pass | 2026-02-21: 200 750KB via TLS |
| `bkstr.com` | PX | pass | 2026-02-21: 200 31KB via TLS |
| `hibbett.com` | PX press-and-hold | blocked | 2026-02-21: PX challenge for TLS but browser passes without challenge → no _px3 cookie → cookie replay impossible. Sneaker retailer, aggressive PX config. (The original note blamed a burned IP; that is not an accepted explanation -- retest against a real headed browser and a fresh solver before trusting the `blocked` status.) **2026-10-06:** both versions: PX detected, browser saw no challenge, replay 403. The browser itself now gets a 403 `px-hard-block` "Access Denied", and so did plain Google Chrome launched with a fresh profile and no automation from this machine. The "works in a normal browser" precondition does not hold for a fresh profile; the user's everyday profile was not tested. |

### DataDome (WASM PoW)

DataDome shifted to VM fingerprint (`plv3`) + WASM PoW in Jan 2026, which auto-resolve in a real browser. If DD escalates beyond PoW (audio captcha, puzzle slider, slide-right), we cannot solve it - DD's behavioral analysis detects CDP-dispatched input events and rejects even correct answers. See `docs/ref-datadome.md`.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `pokemoncenter.com` | DataDome | pass | 2026-02-21: 200 698KB via TLS -no DD challenge on homepage |
| `etsy.com` | DataDome | browser-solve | 2026-02-21: Browser-solve verified. 403→browser→datadome cookie→200 238KB. 2026-02-22: passed TLS-only (intermittent) |
| `soundcloud.com` | DataDome | pass | 2026-02-21: 200 47KB via TLS |
| `seatgeek.com` | DataDome | pass | 2026-02-21: 200 838KB via TLS |

### Alibaba Baxia CAPTCHA

Alibaba's proprietary CAPTCHA (internal name: **Baxia**). Loaded via `baxiaCommon.js` from `assets.alicdn.com`. Slider mode (full-width drag, behavioral only) solved with mousse replay. `nc_` CSS prefix for NoCaptcha elements. See `docs/ref-baxia.md`.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `alibaba.com` | Alibaba Baxia/TMD | pass + browser-solve | 2026-10-05: **re-verified on wreq 0.13 / Chrome154 and system Chrome 154** (macOS, headed). Search burst: 3 TLS passes with real results (0.4-1.3MB, ~2s), TMD on request 4, Baxia slider solved on the first attempt (1.04MB real results in 16.9s), then 4/4 replays at ~2s on the earned `x5sec`. fetchaller's `search_alibaba_tool` (TMD solved, 18,194 results in 19.4s) and `get_alibaba_product` (0.5s) worked on the same build. `session.render()` landed on TMD, dispatched the slider (not reCAPTCHA), solved in place and returned the 2.1MB results page in 23.5s. 2026-07-27: **live-verified end to end on system Chrome 150.0.7871.182** (macOS, headed). A search burst triggered TMD on request 1; the browser solved the Baxia slider and returned 200 / 1.43MB of real results in 19.5s, then 11 consecutive 200s at ~2s each replaying the earned `x5sec`. Re-run after the navigation-budget fix: solved again, 12/12 200s. One run logged `Baxia result remained pending after release` and still succeeded -- widget state is an intermediate signal; the authoritative `x5sec` check is what decides. A single cold request usually passes with no challenge at all, so a burst is required to exercise the solver. **Headless verified too:** an 18-query burst solved on the first challenge and returned 18/18 200s, but only after the headless fingerprint patches were made to actually apply (they register via CDP and never execute under Patchright; now re-applied on navigation). While they were inert the slider still solved and earned no `x5sec` three rounds running. **2026-10-06:** a 10-search burst passed TLS every time and the MTop token bootstrap answered `FAIL_SYS_TOKEN_EMPTY`; TMD/Baxia could not be triggered, so the comparison is untestable today. |
| `aliexpress.com` | Alibaba Baxia/TMD (MTop reCAPTCHA) | browser-solve | 2026-10-05: **live-verified on system Chrome 154.** MTop answers fresh sessions (even the `_m_h5_tk` token bootstrap) with `FAIL_SYS_USER_VALIDATE` plus a callback-less `/h5/<api>/<ver>/_____tmd_____/punish?..&action=captcharecaptcha` URL; the JSON is not challenge-checked, so callers pass that URL to `browser_solve_challenge(url, "tmd")`. The checkbox auto-passed and the solve cleared in ~7s (`acs`), 5.7s for a captured `recom-acs` dialog punishment, then MTop answered past the punishment. fetchaller's product read of item 4000085910726 escalated to 4x4 image grids and still returned the product in 59.5s (grid teardown hand-off). `session.render()` of the item page solves the in-page reCAPTCHA dialog and returns the hydrated page (~370KB) in ~20s. See `docs/ref-baxia.md`. 2026-07-27: cold search returned 200 / 704KB real results in 2.2s under a Chrome 150-pinned transport identity -- confirms the pinned UA/hints are accepted, but the Baxia solver was **not** exercised. Solver itself covered by the alibaba.com row. **2026-10-25:** current wafer source with wreq 0.13.0 passed a fresh primed product read on native macOS and in the original fetchaller linux/amd64 image using America/Toronto. Primed UTC calls were challenged despite imported cookies; the issued reCAPTCHA then solved and native signed retries returned the expected product on both platforms (36.7s native, 51.5s Docker total). Priming/timezone are not acceptance guarantees; [investigation closed](ref-baxia.md#priming-timezones-and-mtop-acceptance-closed-2026-10-25). **2026-12-11:** after a solved MTop punishment, fetchaller's signed retries answered `FAIL_SYS_TRAFFIC_LIMIT` (17:27), then `SUCCESS` with a `SITEM_BAN_NO_AVAIL_SKU` stub (18:19). A fresh wafer bootstrap drew `FAIL_SYS_USER_VALIDATE`; its issued URL had expired 127s later; `render()` of the item page and the homepage solved the `recom-acs` dialog in place, and the item page's own `pdp.pc.query` returned the full product unchallenged. With that page's cookies, wafer and the browser itself sending fetchaller's payload both got the stub; see [ref-baxia.md](ref-baxia.md#fail_sys_traffic_limit-after-a-solved-mtop-punishment-2026-12-11). |
| `taobao.com` | Alibaba Baxia | browser-solve | Same Baxia backend; login-walled; Chinese IP required |

### GeeTest v4 Slide

GeeTest solver working (CV notch detection + mousse replay). 12/12 consecutive on demo. GeeTest loads dynamically in SPAs -need browser-level testing on real sites (navigate to login, submit form, observe if slide triggers).

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `geetest.com/en/adaptive-captcha-demo` | GeeTest v4 slide | browser-solve | 2026-02-22: **SOLVED** 12/12+ consecutive. CV + mousse replay. **2026-07-27 re-verified on system Chrome 150.0.7871.182**: CV notch x=131 @ 0.940 confidence, drag replayed, `Drag puzzle solved!`, `solve_drag -> True in 10.6s`. **Trigger flow (the demo has no slide puzzle on load):** click `.tab-item` **nth(6)** = `Slide CAPTCHA`, wait ~3s, then click `.geetest_btn`. Do NOT use `text=Slide` -- it matches a nav menu entry and the click times out. **2026-10-06:** `solver.solve(url, "geetest")` fails in ~2s on both versions because the demo shows no puzzle until clicked, and `tests/live_geetest_demo.py` drives its own Playwright browser rather than wafer's, so neither exercises the solver's hardened page; untested. **2026-12-09**: HTTP-level detection still `geetest` (200, 92,678 bytes) with the script-context rule. |
| `bilibili.com` | Custom captcha | untested | 2026-02-22: **NOT GeeTest v4.** Custom captcha (`body__captcha-img_wp`). May have switched vendors. |
| `kucoin.com` | GeeTest v4 slide | pass | 2026-02-22: 200 394KB via TLS. No GeeTest triggered. SPA, may need form submission to trigger. |
| `aerlingus.com` | GeeTest v3 click | unverified | 2026-02-22: **GeeTest v3** (gt.js + fullpage.9.2.0), not v4. Click-to-verify, not slide puzzle. 84 geetest elements. |

### eBay captcha page (splashui)

The page names no provider: its widget asks eBay's `/captcha/init` which one to show. See `docs/ref-ebay.md`.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `www.ebay.com/sch/i.html?_nkw=raspberry+pi+5&LH_Sold=1&LH_Complete=1` (logged out) | eBay captcha (`ebay_captcha`): hCaptcha, `recaptcha_v2` named as fallback | no-image-solver | 2026-12-10 (fetchaller, macOS, wafer 0.7.22, browser solver configured, splash cleared in its browser about ten minutes earlier, redirects followed by fetchaller one hop at a time): 302 to `signin.ebay.com`, 307 to `/splashui/captcha`, a 200 "Security Measure" page (41 KB) returned as content. 2026-12-11 (macOS, plain client, cold): the sign-in URL gave the same 307 and page (fixture `tests/fixtures/ebay_splash_captcha_2026-12-11.html`); `/captcha/init` answered `hcaptcha`. **2026-12-11 (macOS, headed `BrowserSolver()`, Chrome 159, `get()` of the sign-in URL):** the first transport request to `signin.ebay.com` was detected as `akamai` and rotated once, then the 307 and page; the browser followed the 307 and was shown hCaptcha's checkbox, which escalated to an image round after the click (not solved). `ChallengeDetected("ebay_captcha")` named the sign-in URL with `browser_outcome` `"refused"` after one solve. **2026-12-11 06:41 (same, no rotation):** the same checkbox, the same escalation and the same error. See `docs/ref-ebay.md` |

### Other Slider/Puzzle CAPTCHAs

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `jd.com` | JD/Tencent custom slider | no-drag | Signed XHR params; distinct slider mechanics |
| `shopee.com` | Shopee custom + CF puzzle | no-drag | 3 dedicated solver services exist for its CAPTCHA |
| `binance.com` | Custom slider CAPTCHA | no-drag | Trajectory analysis; open-source solver spawned 138-upvote post |

## Tier 5: Behavioral / In-House (continuous monitoring)

Requires browser with natural request patterns, sustained sessions, or account-level strategy. Often no generic solver is possible.

### Arkose Labs / FunCaptcha (no solver)

Wafer has **no Arkose Labs solver**. Arkose presents 3D puzzle CAPTCHAs (rotate, tile match, etc.) on login/signup flows. Used by Microsoft (Outlook, Xbox), Roblox, GitHub, EA, Twitter/X. The SDK loads from `<company>-api.arkoselabs.com/v2/<PUBLIC_KEY>/api.js`. Wafer can detect its presence but cannot solve the puzzles.

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `outlook.live.com` | Arkose Labs | untested | Microsoft login; FunCaptcha on signup/recovery |
| `roblox.com` | Arkose Labs | untested | Login/signup flow; public key `9F35E182-C93C-...` |
| `github.com` | Arkose Labs | untested | Login flow; challenge on suspicious logins |
| `ea.com` | Arkose Labs | untested | EA account login |

### Brave Search first-party proof of work

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `search.brave.com/search` | Brave Argon2id + blind-token PoW | browser-solve | 2026-10-25: fresh headed/headless gates recovered to exact-query search network documents in about 31s. Native HTTP token replay, spare-token recovery without new PoW, and an unspent cached cookie accepted in a fresh process verified. Guarded fetchaller MCP recovered 20 results in 31.13s, egress 27 allowed / 0 denied. Fixed the paced-reload/CDP-read deadlock, feedback starvation, and cookie-handoff race. Cookies are consumable; spare tokens remain session-local. Trigger prevention is not established. [Protocol and verification record](ref-brave.md). |

### In-House Systems (no generic solver)

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `google.com/search` | SearchGuard (Google) | unverified | 2026-10-25: Opera Mini no longer returns results (HTTP 403); its Google live test is retired. Modern profiles received a SearchGuard JS shell. Offline execution creates `SG_SS` and a same-host `sei` handoff, but live replay redirected to `/sorry`; successful results and page 2 through this route remain unconfirmed. CAPTCHA-safe probes do not follow `/sorry`. See [SearchGuard evidence](ref-searchguard.md). The separately verified general-web search solution is the [Docs research HTTP API](ref-google-research.md), listed above; it requires neither Opera Mini nor impersonation. Historical: Opera Mini returned 18 result links on 2026-10-06, but that route had stopped working by 2026-10-25. |
| `bing.com/search` | In-house (Microsoft) | pass | 2026-02-21: 200 119KB via TLS |
| `shein.com` | In-house (proprietary) | pass | 2026-02-21: 200 1.1MB via TLS |
| `linkedin.com` | In-house (Microsoft), served through Cloudflare | pass + inline | 2026-12-24: the guest 429 is answered inline, no browser (`docs/ref-linkedin.md`). 2026-12-11: `/jobs-guest/` reads often pass over TLS (a posting, 31-42KB). LinkedIn's own guest 429 (24.6KB, a `ccookie` script plus a 1 s meta refresh to the home page) is read as `generic_js`. In one session the browser was served the page itself (200, passed through); in a later one it met the 429 on all three visits and went on to the home page by itself, which is not returned as the posting: read 1's HTTP replay with the browser's cookies got the posting (65KB), read 2's replay met the 429 again and `get()` returned it with `browser_outcome="cleared"` (`ref-linkedin.md`, `ref-passthrough.md`). 2026-02-21: 200 141KB via TLS -homepage renders without challenge |
| `instagram.com` | In-house (Meta) | pass | 2026-02-21: 200 663KB via TLS -landing page renders |
| `bet365.com` | In-house (custom) | pass | 2026-02-21: 200 40KB via TLS |
| `ssense.com` | Riskified | pass | 2026-02-21: 200 521KB via TLS |
| `tiktok.com` | In-house (custom VM) | pass | 2026-02-21: 200 306KB via TLS. Redirects to /explore. Custom VM-based anti-bot |
| `temu.com` | In-house (custom) | pass | 2026-02-21: 200 601KB via TLS. HMAC-signed headers on deeper pages |
| `reddit.com`, `old.reddit.com/*.json`, `api.reddit.com` | DataDome + in-house session gate | pass | 2026-07-26: Cold JSON requests can return a roughly 190 KiB Shreddit block page, while direct New Reddit HTML can return a small 200 verification document. Wafer recognizes both, performs the logged-out verification at `www.reddit.com` on the same client, validates response-scoped anonymous cookie evidence, persists durable cookie legs under one Reddit cache namespace, and replays the original JSON or HTML URL. Old Reddit remains available only when explicitly requested; it is never a bootstrap or fallback. **2026-07-28:** forced-inline-failure live verification recovered authoritative cookies at the fixed New Reddit root and replayed the original JSON request to 200 with zero rotations and no fingerprint pin. **2026-09-27:** verification page renamed (parser made structural); cold subreddit HTML now gets a reCAPTCHA page, fresh headed Chrome included. JSON reads moved to the Android app API (OkHttp TLS is refused, Chromium TLS served): listings, permalinks, 404 JSON, `api.reddit.com` pass; 100 reads per 10 minutes. Web route: JSON gate and cold HTML (via the root bootstrap past the reCAPTCHA) pass inline, `browser_attempts=0`, sync and async. Re-verified from PyPI v0.7.0 on 2026-09-28. |
| `facebook.com/marketplace/` | In-house (Meta) | pass | 2026-02-21: 200 1.2MB via TLS. Login-walled for most data |
| `artists.spotify.com` | In-house (Spotify) | pass | 2026-02-21: 200 336KB via TLS. Redirects to /home. Login-walled |

### Other (CDN only, no WAF confirmed)

| URL | Challenge Type | Status | Notes |
|---|---|---|---|
| `canadagoose.com` | Kasada | browser-solve | 2026-02-21: Browser-solve verified. 429→browser→kasada cookies→200 568KB. **Reclassified from Yottaa CDN to Kasada** |
| `farfetch.com` | AWS CloudFront | pass | 2026-02-21: 200 350KB via TLS |
| `skyscanner.com` | None found | pass | 2026-02-21: 200 95KB via TLS |

---

## Pages Quoting WAF Markers (negative controls)

Ordinary documents that name a vendor's markers in their text, code samples,
links or a `<script type="application/json">` data block. None is a challenge;
a detector that fires on one sends a readable page to a browser solve that can
only time out (issue #4). Re-check them after changing any body-marker rule.

| URL | Quotes | Status | Notes |
|---|---|---|---|
| `pypi.org/project/wafer-py/` | Shape and most others (the README) | pass | 2026-12-09: 200 290KB in 0.2s with a `browser_solver`. Was taken for `shape` and failed after the full timeout |
| `github.com/Averyy/wafer` | same, plus a JSON data block | pass | 2026-12-09: 200 608KB in 0.9s with a `browser_solver`; was `shape` |
| `github.com/Averyy/wafer/blob/main/docs/site-list.md` | Shape, Imperva hooks | pass | 2026-12-09: 200 751KB in 0.5s; was `shape`, then `imperva` once Shape was fixed |
| `github.com/Averyy/wafer/blob/main/docs/ref-radware.md` | Radware sensor and template markers | pass | 2026-12-09: 200 286KB; was `radware` |
| `github.com/Averyy/wafer/blob/main/docs/ref-imperva.md` | Imperva hooks | pass | 2026-12-09: 200 267KB; was `imperva` |
| `docs.geetest.com/BehaviorVerification/deploy/client/web` | GeeTest (`gt4.js`, `initGeetest4`) | pass | 2026-12-09: 200 62KB; was `geetest`. No widget on the page: text, code samples and download links only |
| `hproxy.com/blog/how-to-handle-f5-shape` | Shape | pass | 2026-12-09: 200 306KB; was `shape` |

## Coverage Summary

| WAF Vendor | Solver? | Verified Sites | What Works |
|---|---|---|---|
| **Cloudflare** (JS + Turnstile) | Yes | 17 | Browser solve with cookie replay or validated browser passthrough. |
| **Akamai** | Yes | 18 | Browser solve. Cookie replay difficult (_abck continuously validated). |
| **DataDome** | Yes (non-interactive) | 17 | WASM PoW auto-resolve + confirm button + cookie replay. Match OS. Interactive challenges (slider, audio) are not solved: DD detects CDP input events. See `docs/ref-datadome.md`. |
| **PerimeterX** (press-and-hold) | Yes | 21 | Browser solve with recorded mouse input. **SOLVED** on wayfair. |
| **AWS WAF** | Yes | 6 | Browser solve for JS challenge. |
| **Imperva** | Yes | 6 | Browser solve + cookie replay. Handles modern reese84, legacy ___utmvc, and classic incap_ses. |
| **Kasada** | Yes | 9 | Browser solve extracts CT from ips.js/p.js. Cookie auth for simple deployments. Passthrough for dual-WAF (Chewy: Akamai+Kasada). CD PoW rewritten to match spec (hash chaining). |
| **F5 Shape** | Yes | 3 | Browser solve -passive wait for istlWasHere interstitial to clear. |
| **Fastly** (client challenge) | Yes (non-interactive) | 1 | Browser solve -wait for the `_fs_ch_cp_` completion token, then pass the reloaded document through, or replay over wreq. Its CAPTCHA has never been seen: not solved, and it may not be recognized. See `docs/ref-fastly.md`. |
| **Discourse hosting** (client challenge) | Yes (non-interactive) | 1 | Its interstitial (a SHA-256 proof of work, detected by the verify call its script makes) and its plain-text clearance refusal are both `discourse`; the browser earns `__Host-cdck-clearance` on the URL (for the refusal, the caller's page on that origin first), and the request is resent once over wreq. The proof of work needs no browser, but no inline solver is built. See `docs/ref-discourse.md`. |
| **Radware Bot Manager** | Yes | 4 | Inline clearance replay, no browser. The interstitial's own 302 sets the `__uzm*` cookies on the origin; wafer replays the original URL. Detection needs sensor + captcha-template markers together -the sensor and cookies ride on real pages too. |
| **GeeTest v4** (slide) | Yes | 4 | Browser solve with CV notch detection + recorded mouse replay. **SOLVED** 12/12+ on demo. bilibili NOT GeeTest; aerlingus is GeeTest v3. |
| **eBay captcha** (splashui) | Yes (the hCaptcha checkbox or reCAPTCHA v2 it shows) | 0 | Detected as `ebay_captcha` (a 200 page, redirected to or requested directly). 2026-12-11: two headed solves on eBay were shown hCaptcha, which escalated to an image round both times (not solved). See `docs/ref-ebay.md`. |
| **hCaptcha** (checkbox) | Yes | 1 | Browser solve -checkbox click + token poll. Image escalation detected, not solved. 2026-10-06: demo escalated to images on both v0.7.1 and the headless-hardening change (identical). |
| **reCAPTCHA v2** (checkbox + image grid) | Yes | 1 | Browser solve -checkbox click, image grid via ONNX classifier (dynamic 3x3 + static 3x3). Demo: `google.com/recaptcha/api2/demo`. **2026-07-27 live-verified on system Chrome 150.0.7871.182**: solved a real `dynamic_3x3` grid (keyword `bus`) on attempt 1 in 26.1s -- classifier scored all 9 tiles (3:0.974, 7:0.860, 6:0.581), all three clicks acknowledged, one dynamic-replacement round handled, Verify returned `statuses=200 classifications=protocol_solved`, token 2,340 chars. Note HTTP detection is gated on **403/429**, so a 200 page that merely embeds a widget is correctly not a challenge -- exercising the solver requires driving `wait_for_recaptcha` directly, as the demo returns 200. reCAPTCHA **v3** minting also verified: 2,105-char token in 0.4s, browser-free. **2026-10-06:** demo escalated to an image grid and solved on both v0.7.1 (26.5s) and the headless-hardening change (20.9s), headed after preflight. |
| **Arkose Labs** (FunCaptcha) | **No** | 4 | 3D puzzle CAPTCHA on login flows. Microsoft, Roblox, GitHub, EA. |
| **Alibaba Baxia** | Yes | 2 | Browser solve with full-width drag + mousse replay. Live-tested on AliExpress. Real browser passes invisible check -interactive CAPTCHA hard to trigger externally. |
| **Chinese custom** (JD, Shopee) | **No** | 3 | Each has proprietary slider; needs per-vendor work. |
| **In-house** (Shein, LinkedIn, etc.) | No generic solver | 10 | Homepages load over TLS alone; deeper protections are specific to each site. |

---

## Fingerprint Verification

### TLS (JA3/JA4)

| URL | What It Shows |
|---|---|
| `tls.peet.ws/api/all` | JA3, JA4, Akamai H2 fingerprint, full ClientHello |
| `tls.browserleaks.com/json` | TLS fingerprint data (clean JSON) |
| `scrapfly.io/web-scraping-tools/ja3-fingerprint` | JA3, JA4, comparison vs real browsers |
| `ja4db.com` | JA4 fingerprint database lookup |

### HTTP/2

| URL | What It Shows |
|---|---|
| `scrapfly.io/web-scraping-tools/http2-fingerprint` | SETTINGS, WINDOW_UPDATE, priority, pseudo-header order |
| `browserleaks.com/http2` | H2 SETTINGS and WINDOW_UPDATE |
| `browserscan.net/tls` | H2 + Akamai fingerprint + JA3/JA4 |

### Headers

| URL | What It Shows |
|---|---|
| `httpbin.org/headers` | Echo all headers exactly |
| `httpbin.org/anything` | Full request echo incl method, URL, args |

## Bot Detection Test Suites

| URL | What It Tests |
|---|---|
| `bot.incolumitas.com` | Comprehensive behavioral + fingerprint + proxy detection |
| `deviceandbrowserinfo.com/are_you_a_bot` | Browser/device signals (by Antoine Vastel) |
| `abrahamjuliot.github.io/creepjs/` | CreepJS: lie detection, cross-browser consistency |
| `browserscan.net/bot-detection` | WebDriver leaks, automation detection |
| `pixelscan.net` | Fingerprint consistency, UA mismatch |
| `bot-detector.rebrowser.net` | CDP detection, Runtime.enable leaks |
| `bot.sannysoft.com` | Classic WebDriver/headless detection |

## CAPTCHA Demo Pages

| System | URL |
|---|---|
| reCAPTCHA v2 | `google.com/recaptcha/api2/demo` |
| reCAPTCHA v3 | `2captcha.com/demo/recaptcha-v3` |
| hCaptcha | `accounts.hcaptcha.com/demo` |
| Cloudflare Turnstile | `developers.cloudflare.com/turnstile/troubleshooting/testing/` |
| GeeTest | `geetest.com/en/adaptive-captcha` |
| Alibaba CAPTCHA 2.0 | (no public demo; triggers on `aliexpress.com` login flow) |
