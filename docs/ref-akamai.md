# Akamai Bot Manager

Akamai answers a request it distrusts in several shapes. wafer detects each in
`wafer/_challenge.py`. Its interstitials are `akamai`: one is answered inline
over the transport, the rest go to the browser (`wafer/browser/_akamai.py`,
`wait_for_akamai`). Mouser's explicit edge refusal is `akamai_denied`
(`is_akamai_denial`); its one browser attempt is the generic wait, not
`wait_for_akamai`.

## Status

| Shape | Seen on | Detection | Solving |
|---|---|---|---|
| bm-verify interstitial: 200, about 2.2 KB, posts a token and a proof of work | www.amazon.co.uk | `is_akamai_interstitial` (body, any status; the arithmetic must be a running script's code) | **Inline**, no browser (`parse_akamai_interstitial`) |
| Script refusal: small 403/429 "Error Page" that sets `bm_s`/`bm_so` and loads `/<random>?v=<uuid>` | www.ebay.ca, homedepot.com | Set-Cookie `bm_so`/`sbsd_o` on a 403/429 (header fast path) | Browser: one retried navigation after the script posts |
| Behavioral challenge (`sec-if-cpt`, `behavioral-content`) | homedepot.com, chewy.com | The markers as element ids/classes in the page's tags (not text), with or without `_abck` | Browser |
| Explicit 403 denial | www.mouser.com | AkamaiGHost, a nonempty `x-reference-error`, the English denial title, and no PerimeterX cookie or markup (its scripts' hosts or its `px-captcha` mount, not its copy; PerimeterX's block page has the same title) | A configured browser can return a subsequent real document. A persistent denial is reported to the caller. |
| Sensor global on a 403 without Akamai's cookies (`bazadebezolkohpepadr`) | no page recorded | The global in a script the page runs, not text | Browser |
| Sensor challenge (`_abck` + `bmSz` / `sensor_data`) | various (no page recorded, see "Sensor challenge markers") | Set-Cookie + `bmSz`, `sensor_data` or `_BomA` in a script the page runs (its opening tag or its code; not text or another tag's attribute), on a non-200, 5xx included | Browser |
| API refusal: 206 JSON, `Server: AkamaiGHost`, `data.GenericError` and `error` list | homedepot.com federation gateway | `is_akamai_api_refusal`, before accepting JSON | Browser on caller's page, then cookie replay; no rotations |
| API refusal: 429 JSON, `Server: AkamaiGHost`, `{"cpr_chlge":"true","t":...}` | api.bjs.com (2026-12-07, 2026-12-10) | `is_akamai_api_refusal`, before the 429 is read as a rate limit | Browser on caller's page, then cookie replay; no rotations |
| Access denial: 403 HTML "Access Denied", `Server: AkamaiGHost`, its `errors.edgesuite.net` reference, sets `bm_s` (and `bm_so` on a cold call) | www and api.shoppersdrugmart.ca | With `bm_so`, the header fast path (any server). With `bm_s` alone, `is_akamai_access_denied`: the page, the edge's server name and the cookie together. It cannot tell a Bot Manager denial from another Akamai rule's on a host Bot Manager covers | Rotations first, as for a page, then the browser: on the caller's page when the request is an API call (`_is_api_call`) and that page is on the same site, scheme and port, else on its URL. Only for this page: a behavioral or script page on an API call still runs on its own URL, whose document the solve can return |

## Explicit denial (Mouser)

Mouser's edge answers some requests with its own denial page instead of an
interstitial: HTTP 403, about 14 KB, `Server: AkamaiGHost`, an
`x-reference-error` reference, the title "Access to this page has been
denied.", an empty `m-captcha` element, and only analytics (GTM, mPulse) and
Akamai's sensor script. The Opera Mini and Dart identities get it on their
first request. Sessions with those identities skip challenge detection, so
for them it is not `akamai_denied`: Opera Mini returns the 403 at once, and
Dart takes the ordinary 403 path, one more request per rotation up to
`max_rotations`. A Chrome or Firefox identity gets it after
about 40 requests. Before 2026-11-20 it read as `generic_js`. The browser's
generic wait could still pass the next real page through, but a browser left
on the 403 was reported as solved with the denial's cookies.

Now `is_akamai_denial` makes it `akamai_denied`. With a browser, there is one
solve: the generic wait, and a later 2xx page is passed through. A solve
returns no result, so its cookies are not replayed, when its last main
document is a 403 and either the solve was `akamai_denied` or that 403 is this
denial page (any challenge type). After that, or with no browser, the session
does not rotate. It raises `ChallengeDetected("akamai_denied")`, or returns the
403 under `max_rotations=0`. `render()` does not solve the page in place; the
session's `render()` raises `ChallengeDetected("akamai_denied")`.

Live, 2026-11-24, macOS, Chrome identity with a browser solver, product pages
5 s apart:
- The first request drew the behavioral page and was solved in the browser.
  Requests 1-40 then answered 200 over plain HTTP in about 6 s each.
- Request 41, at 269 s, got the denial. It was classified `akamai_denied`, and
  the browser loaded the real product page and passed it through (192 KB,
  4.6 s in the browser, 10.8 s for the request).
- On 2026-11-20 the same denial read as `generic_js` took 59 s in the browser.
  The wait is the same generic wait, so the difference is not this change's.
- A browser that stays denied, seen in fetchaller's linux/amd64 image (Chrome for
  Testing 158) the same day: its first, cold request got the denial outright.
  The browser's main document stayed a 403, so the solve returned no result
  and the request raised in 5.8 s, with no rotation.
- The no-browser path has not been seen live; `tests/test_browser.py` covers it.

## API refusal

The API refusal bypasses the normal JSON exemption in both session paths.
Without a browser it raises `ChallengeDetected`; `max_rotations=0` preserves
the library's inspection mode and returns the marked response. With a
browser it solves once on Referer, Origin or `embed_origin` (explicit
`solve_origin` wins), then retries the original request with the earned
cookies. Failed solving or a refused replay ends there: rotating would
discard the solving identity and send more requests into the same refusal.

**2026-11-06 browser comparison, macOS:** fresh headed system Chrome
156.0.8078.80 loaded `/p/204279858`, reached the DEWALT DCD771C2 product page,
and its own `productClientOnlyProduct` POST returned 200 with the product.
The browser calls **apionline.homedepot.com**, whereas fetchaller's failing
request targets **www.homedepot.com**. Those endpoints are not interchangeable
evidence. The browser sent domain cookies, `Accept: */*`, JSON content type,
Origin `https://www.homedepot.com`, root Referer (cross-origin referrer policy),
and the full product path in `x-current-url`. This comparison alone proves
neither that cookies are required nor that wafer's recovery succeeds.

At 08:22 EST, ten minutes after that browser visit, fetchaller's original
query/headers against the **www** gateway returned 200 / the DCD771C2 product
from a fresh macOS wafer session, with no cookies or cache. A solver was
available but never invoked. Thus the hostname difference alone does not
establish the cause, and this run does **not** validate automatic recovery.

At 08:32 EST the same cold request from the existing `fetchaller-mcp:test`
Linux/amd64 image, with the wafer working tree mounted, also returned
**200 envoy / the product in 0.45 s**. No browser was invoked. The image's
installed browser was Chrome for Testing 157.0.8103.38. Both environments
passed the original endpoint; those cold passes did not exercise recovery.
They do not establish that changing the API hostname is necessary.

**Live recovery verified at 08:35 EST, same Linux image.** A bounded
challenge-triggering test used only state issued by the site:

1. A fresh wafer session (`max_rotations=0`, no browser yet) fetched
   `/p/204279858`: **403**, 2,416 bytes, classified `akamai`. Its cookie jar
   retained the response's `_abck`, `bm_s`, `bm_so`, `bm_sz` and other cookies.
2. After five seconds, the diagnostic attached the real `BrowserSolver` to
   that same session and sent fetchaller's original www gateway POST.
   **HTTP 206** was detected by `is_akamai_api_refusal`; no fabricated response
   or cookie was used.
3. The automatic solve followed the product Referer. Chrome got **403**, ran
   its script, and the existing Akamai handler retried the navigation once:
   **301 → 200**, the canonical product page.
4. The solver returned **17 cookies**, which wafer imported. The original
   gateway POST retried over wreq and returned **200 envoy**, with
   `data.product.itemId == "204279858"` and model `DCD771C2`. No API hostname,
   query or header change, and no fingerprint rotation was needed.

The complete page→five-second pause→API recovery took **17.56 s**; the API
recovery itself took about **12 s**. This verifies the real 206 detection,
caller-page browser solve and cookie replay together. The returned `_abck`
**did not contain `~0~`**: do not impose that marker as a success requirement.
The application response is the decisive evidence.

The diagnostic attached `_browser_solver` after
its intentionally unsolved navigation solely to trigger the API path;
normal applications pass `browser_solver=solver` at session construction.
The cold, cookieless failures reported on November 5 are not causally
explained by this test. Their API refusal shape now has a live-verified
recovery, and a no-browser caller gets an explicit challenge instead of an
empty success.

## bm-verify interstitial

Measured 2026-11-03 from the plain client in a Linux image (5 of 8 cold
`GET https://www.amazon.co.uk/s?k=usb+c+cable`; the others drew AWS WAF).
The response is a **200** from `server: AkamaiGHost`, setting `ak_bmsc`
(`Domain=.amazon.co.uk`, `Max-Age=7200`), with this body (tokens trimmed;
full copy in `tests/fixtures/amazon_akamai_interstitial_2026-11-03.html`):

```html
<meta http-equiv="refresh" content="5; URL='/s?k=usb+c+cable&amp;ref=nb_sb_noss&bm-verify=AAQAAAAO_____...'" />
<script> var i = 1793762341; var j = i + Number("1251" + "02029"); </script>
...
xhr.open("POST", "/_sec/verify?provider=interstitial", false);
xhr.setRequestHeader("Content-Type", "application/json");
xhr.send(JSON.stringify({"bm-verify": "AAQAAAAO/////...", "pow": j}));
```

The answer is JSON: `{"reload": true}` means reload the URL without its
`bm-verify` parameter, `{"location": ...}` means go there, and anything else
makes the script reload. No sensor script runs on the page.

**What wafer does.** `is_akamai_interstitial` keys on structure: under 20 KB,
the `/_sec/verify?provider=interstitial` endpoint, a `bm-verify` token, and
the `var i = ...; var j = i + Number("..." + "...")` arithmetic. A page that
quotes it inside a larger document is not detected. The session's inline
solver (`_try_inline_solve`, sync and async) makes the script's POST over the
transport: the JSON `{"bm-verify":token,"pow":i + int(a + b)}` as
`JSON.stringify` writes it (the script's `Number(a + b)` concatenates the
digit strings), shaped as the page's XHR: `Accept: */*`, `Content-Type`,
`Origin`, `Referer`, `Sec-Fetch-Mode: cors`, `Sec-Fetch-Dest: empty`,
`Sec-Fetch-Site`, `Priority: u=1, i`, in Chrome's captured fetch() order
(`docs/ref-sec-fetch.md`), with wreq's navigation defaults off so neither
`Upgrade-Insecure-Requests` nor `Sec-Fetch-User` rides along
(`BaseSession._page_xhr_headers`). A Firefox session sends Firefox's
`XMLHttpRequest` instead: `user-agent, accept: */*, accept-language,
accept-encoding, content-type, content-length, origin, referer, cookie,
sec-fetch-dest, sec-fetch-mode, sec-fetch-site, te`, no `Priority` (Firefox
157 running this page's own synchronous call on a local server, HTTP/2,
2026-12-10; over HTTP/1.1 `Host` first, `Connection` after `Origin`, no
`TE`). Until then a Firefox session sent it as a navigation:
`Upgrade-Insecure-Requests`, `Sec-Fetch-User: ?1` beside
`Sec-Fetch-Mode: cors`, `Priority: u=0, i`, and `Referer`, `Origin`,
`Content-Type` and `Cookie` after `te` (wreq's Firefox order appended them).
A Safari or iOS Safari session sends WebKit's synchronous `XMLHttpRequest`:
`user-agent, content-type, referer, origin, content-length, accept: */*,
accept-language, priority: u=5, i, accept-encoding, cookie`, no
`Sec-Fetch-*` at all (WebKit 26.6.2 running a synchronous XHR POST in a
WKWebView on macOS 26.6.2, over HTTP/2, HTTP/1.1 with TLS, loopback and a LAN
address, 2026-12-11; over plain http `Host` first, `gzip, deflate` and
`Connection` last). Until then it sent the navigation's `Priority: u=0, i`
with `Sec-Fetch-Dest`/`-Site`/`-Mode`. iOS's was not measured and follows
macOS WebKit's. Not live-verified against Akamai.

Chrome 159 running the same synchronous XHR (same capture) sends this order
and values except `Priority: u=0, i`: a synchronous XHR is fetched at the
highest priority, where wafer sends fetch()'s `u=1, i`. Left as it is: the
inline answer was live-verified with `u=1, i` (below) and `u=0, i` has not
been tried against Akamai. Its cookies go into the jar, and the
request is replayed: on the URL without `bm-verify`, or on a `location` the
answer names when it is on the same origin.

The shape of that POST matters. Sent with the navigation client's headers
(its `Upgrade-Insecure-Requests` and `Sec-Fetch-User`, navigation order), it
still answered `200 {"reload": true}` with a fresh `ak_bmsc` in 0.07s, but
the replay drew Amazon's own `503 Service Unavailable` page 2 of 4 (results
2 of 4). Shaped as the XHR above, the replay returned the search page 3 of 3
(1.33-1.49 MB, the whole request about 2s), 2026-11-03.

How often it appears varies: 5 of 8 cold requests early on 2026-11-03, all
claiming Chrome 154 (wafer before it presented 157); later 1 of 7 claiming
154 and 0 of 9 claiming 157, AWS WAF's challenge every other time.

## Script refusal and the claimed version

The refusal page is Akamai declining the request before any sensor runs; once
its script has posted, the same navigation can go through, which is why the
browser handler retries the navigation once, after the script's last post, and
gives up when the retry is refused and its script has gone quiet (or after 15 s).
On eBay it did in November 2026 and no longer does from Linux (below).

What draws it is the request itself, and two cases measured 2026-11-03 show
how specific that is:

- **homedepot.com refused a header order.** wafer's browser sent
  `Accept-Language` right after `User-Agent` (the CDP user-agent override's
  `acceptLanguage` does that), an order no stock Chrome has. Refused from
  Linux 3 of 3 and Windows 1 of 1, let through from macOS; the natural order
  got the solvable behavioral page on all three. Fixed by setting the
  languages with `--accept-lang` instead (see `docs/ref-headless.md`).
- **www.ebay.ca weighed an outdated Chrome from Linux.** From fetchaller's
  Linux image, alternating cold requests from the plain client minutes
  apart: claiming Chrome 154, refused 3 of 3; claiming 157, then current
  stable, results 3 of 3, with identical TLS and HTTP/2. Stock Google Chrome
  stable 157 in the image was served 3 of 3, stock Chrome for Testing 154 was
  refused. macOS was served either version. The verdict also moves with
  other state: about an hour and many requests later, both claims were
  refused (or got eBay's splash, as stock Chrome did), and after a 45-minute
  pause both were served (154 1 of 1, 157 2 of 2, stock Chrome 1 of 1). wafer
  now presents the current stable release over the newest wreq profile when
  its wire is identical (`_WIRE_IDENTICAL_RELEASES` in
  `wafer/_fingerprint.py`).

**In `render()`.** The refusal is classified with its document's own
headers, as the transport path classifies it, so render runs this handler
too; with status and body alone it read as `generic_js`, whose wait
re-navigated the page and then polled the refusal through render's 30s
post-solve window. When the retry goes on to the requested page (on eBay,
through its splash to the results), render keeps that page rather than
navigating again: a second navigation is a fresh request for a verdict, and
eBay refused it (403). From fetchaller's Linux image (amd64 under emulation,
Chrome for Testing 157), 15 renders of an eBay search on 2026-11-04 all drew
the refusal first; 10 went through to the results after the retry (17-26s),
5 were refused again and reported as the challenge at about 22s. eBay's own
splash and captcha pages are in `docs/ref-ebay.md`.

To find such a cause, capture the refused client's and stock **Google Chrome
stable**'s wire at tls.peet.ws in the same environment (Chrome for Testing is
not what users run), then change one thing at a time from the plain client:
platform, header order, claimed version.

### Rotation around a refusal the browser draws too (2026-11-24)

From fetchaller's linux/amd64 image, www.ebay.ca refused every cold Chrome
request: wafer's, and stock Google Chrome stable 158's in the same container,
on the first load and on the reload after the script posted. Firefox 152 was
served. So the browser cannot clear it there, and the page comes from the
cross-family ladder. A session created with a preflighted `browser_solver`
used to be pinned to the browser's identity for its whole life, so its
rotations never left Chrome. fetchaller's `max_rotations=2` went Chrome,
Chrome, retire, browser, and failed in 43.8 s. A preflight's pin no longer
locks rotation (`locks_rotation`): the same request now reaches Firefox at
rotation 2 and returns the results in 5.7 s. Only a browser solve's pin, whose
cookies are bound to the identity, still keeps it.


### eBay turns Linux away on sight, and mostly lets Safari in (2026-12-12)

eBay's script refusal from Linux looked like a solve that failed. It is a verdict
on the request. Cold plain requests to the same search, minutes or seconds
apart, all from one network:

| Identity | Let in |
|---|---|
| Chrome 155, 157, 158 and 159 and Firefox 152, saying Linux (Mac, container, VM) | 1 of about 25 |
| Chrome 159 on Linux, wafer's browser, first load and reloads after the script | 0 of 18 |
| Chrome 159 saying macOS | about half: all of them on 2026-12-11, fewer as the day's requests added up |
| Safari | 6 of 6, beside Linux Chrome refused by the same two edge machines within 40 s. Refused too for at least ten minutes an hour later, after about 25 new visitors from that address (`ref-ebay.md`) |

`bm_s` carries the edge machine: its base64 starts with four bytes of address
after three of header (`0a 18 21 17` is 23.33.24.10).

People on Linux desktops report the same page on eBay's community forum and
reddit from September 2026 on, and getting past it by presenting another system.

Ruled out, each with its own comparison: the container's network (a VM with a
Linux network stack is refused too), eBay's cookies (a jar that worked that
morning was refused), the HTTP/2 opening's bytes and timing (Chrome's exact bytes
were let in and refused in the same minutes as wreq's), WebGL on SwiftShader or
off, the time zone, and the whole report: a Linux browser whose script reported
Intel graphics, audio devices and an x86 processor was refused 4 of 4.

So `_advance_rotation` goes to Safari at once when `akamai_turned_away`: a 403 or
429 with `bm_so`, or with `bm_s` from AkamaiGHost, that is not the behavioral
page. homedepot.com and Shoppers Drug Mart's API refuse Linux and serve macOS the
same way (below); wafer's Safari has not been tried on them.

**Two faults in the solve, found on the way.** Neither was enough for eBay from
Linux, and both were real:

- **The reload came too early.** eBay's script (changed 2026-11-13) posts 263
  bytes, 4.9 KB 0.4 s later and 5.8 KB 1.3 s after that, the last after mouse
  movement. wafer reloaded a second after the first post. Shoppers' posts once,
  which hid it. The handler now waits for 3 s without a post.
- **The browser contradicted itself in a container.** The script reads the user
  agent, client hints, platform, WebGL and time zone twice, in the page and in a
  shared worker, and sends both. A headed Chrome for Testing said Google Chrome
  in one and Chromium in the other (see `docs/ref-headless.md`).

To see what that script reports without visiting the site: serve the captured
page, cookies and script from loopback as the real host (`--host-resolver-rules`,
`--ignore-certificate-errors`) and record `JSON.stringify`. Its text values are
shifted along a 68-character alphabet (`a-zA-Z1-90([.:{'`), by 8 for the page's
copy and 1 for the worker's.

## Linux: the claimed platform is weighed, not the container (2026-12-12)

This replaces the 2026-12-07 and 2026-12-10 reading that Akamai refuses any browser in a
Docker container. Cold wafer requests with no browser, one at a time, the platform named in
the user agent and client hints varied on both hosts (native linux/arm64 container and the
Mac, same network):

| Request | Mac, claims macOS | Container, claims macOS | Mac, claims Linux | Container, claims Linux |
|---|---|---|---|---|
| www.homedepot.com product page | 200 sensor page | 200 sensor page | 403 "Error Page" | 403 "Error Page" |
| api.shoppersdrugmart.ca product API, no cookies | 200 JSON (3 of 3) | 200 JSON | 403 "Access Denied" (5 of 5) | 403 "Access Denied" (5 of 5) |

The verdict follows the claim, not the host. (Docker Desktop re-opens a container's
connections from macOS, so the SYN is macOS's in every column. From a real Linux network stack,
a VM with its own SYN (`M1460,S,T,N,W9`, 2026-12-24), it was the same: the product API answered
the Linux claim 403 and, 15 s later, the macOS claim 200, one request each.) wafer claims the host's platform. On a Linux host
`BrowserSolver(platform="chromeos")` claims Chrome OS instead, and rotation goes to Safari,
which says macOS, after a refusal of this kind.

**A Linux refusal can be a first answer, not the last.**
- **homedepot.com recovers.** In the native container, fetchaller's product read got the
  gateway's 206, the solve on the product page got 403, and the one retried navigation went
  301 then 200. 16 cookies were imported and the POST answered 200 (2 of 2, 8.1 s and 12.3 s).
  In its emulated amd64 image the gateway answered the cold POST directly (1 of 1).
- **The earlier stock Chrome controls show less than was read into them.** Those of 2026-12-07
  and 2026-12-10 (homedepot.com, eBay) loaded the page once each. On homedepot.com and eBay a second navigation, after the refusal's script has
  posted, can go through, so a control has to navigate twice. It does not always help:
  www.shoppersdrugmart.ca refused the second one too.
- **The claimed version counts from Linux here too.** www.shoppersdrugmart.ca, same
  container and window, identical TLS and HTTP/2: claiming Chrome 158 (wafer 0.7.22) 403,
  2 of 2; claiming 159, the sensor page, 2 of 2. eBay did the same (see "Script refusal and
  the claimed version").
- **The verdict moves with time.** www.shoppersdrugmart.ca gave Linux-claiming page requests
  the sensor page 6 of 6 over ten minutes, then refused them from three minutes later on. Some
  30 requests had been sent by then. The Mac's browser was refused once in that stretch, and
  served again 16 minutes later; within a minute of that, Linux was still refused, wafer's
  browser and stock Chrome 159 alike, the latter on two navigations 12 s apart. Whether the
  volume caused it is not known.

- **The same Chrome, sending the same request, is passed and refused.** www.shoppersdrugmart.ca
  in the native container, 2026-12-12 UTC. Stock Chrome 159 with a fresh profile and no
  automation was refused on one load (01:24) and on two loads 12 s apart (01:45), and passed on
  every load at 03:46. NetLog shows the first page request header for header the same each time
  (the edge answers Chrome over HTTP/1.1), and the same as wafer's browser's at 05:46, which was
  refused. wafer's browser was refused 9 of 9 that night: 4 on the first request, before any
  script ran, and 5 after the sensor page. 0.7.22's browser had passed there on 2026-12-10, and
  offline the two versions' fingerprints are the same (145 values). Past the sensor page stock
  passed 1 of 1, too few to say wafer's browser does worse. Repeat the stock control before
  reading anything into a single result here.
- **Ruled out for that site.** wafer's browser with WebGL off was refused after the sensor page.
  It was also refused with WebGL, the user-agent override and the mouse replay all off, and again
  like that with no plain request before it (both on the first request, so they say less).
  Against stock Chrome in that container its ClientHello (trust anchor bytes included), HTTP/2
  settings and headers match.

**A behavioral page can turn into a refusal.** On www.shoppersdrugmart.ca the page was 200
with `sec-if-cpt`, and 1.4-1.7 s later, its sensor having run, the main document was a 403
"Access Denied". The handler decided what it was facing once, at the start, so it polled the
denial for the rest of the budget (81 s). It now treats the new document as a refusal: one
retried navigation, then an end after `_DENY_RETRY_GRACE` (24.7 s live). That one live retry
was refused again; retries on 2026-12-24 cleared 2 of 8 refusals on this site (below). A denial with no script in
it can neither post nor move, so it gets the retry after `_DENY_STATIC_WAIT` and no grace. A
behavioral page drawn by the retry runs for at most twice `_BEHAVIORAL_GRACE` after it.

**Shoppers' product API without a browser.** A plain page request that gets the unsolved
sensor page (200) is enough for the API call after it, claiming Linux: 200 JSON in 4 of 4
sessions that called within 27 s of it, three of them after wafer's browser had been refused on
the page. 84 s after one it was refused (1 of 1), as it was after a page request that was itself
refused (403). Whether the site's home page, which a caller's `Referer` may name, is enough was
not measured.

**The same API with rotation on, and Chrome OS in the browser (2026-12-24).** One cold
`variantProduct` call per claimed platform, from the Mac, 15 s apart: Linux 403, Chrome OS 200,
Safari 200, macOS Chrome 200. On wafer's default settings a session claiming Linux is refused
once, goes to Safari and gets the record in about 1.5 s with no browser: 6 of 6 (1 from the Mac,
5 from a native linux/arm64 container, over an hour; one of the 5 had a browser attached, which
was not asked). With `max_rotations=0` nothing rotates, so the browser is asked instead.

The product page in that container, stock Chrome 159 headed on Xvfb, `max_rotations=0`, then the
API in the same session:

| Time (UTC) | Claims | Page | API after it |
|---|---|---|---|
| 18:20 | Chrome OS | sensor page, solved | 200 |
| 18:20 | Linux | refused, retry refused | 403, its solve refused too |
| 18:23 | Linux | refused, retry refused | 403, then its solve cleared on the retry: 200 |
| 18:23 | Chrome OS | refused, retry refused | 403, its solve refused too |
| 19:10 | Chrome OS | sensor page, then refused twice | 200 at once |
| 19:15 | Linux | refused, retry cleared it | 200 |

So Chrome OS, which the API serves, does not settle the page: 1 of 3, as Linux. The 18:23 row is
the first time the browser recovery of an "Access Denied" API call was seen to work on a real site.

## A passthrough that answered another URL (www.bjs.com, 2026-12-10)

fetchaller's grocery check (Linux image, Chrome 158 under Xvfb) asked for a BJ's product URL
with no query. The Akamai behavioral page was solved and the page passed through (2,024,957
bytes, `source=network`), but its server-rendered `pdpData.pathName` was the same URL with
`?recToken=`, a recommendation token minted 14.5 minutes before the read. The same read 3.5
minutes later was clean. The cause is undetermined: a same-origin server redirect during the
solve, a page script navigating, or server state served for the plain URL all fit, and the log
named no document. wafer's browser made no navigation of its own beyond the URL and Akamai's
reload, and had no earlier state.

The rules wafer has applied since, for every challenge type (the per-document log, `resp.url`,
the redirects a request would follow, the URL in Chrome's spelling, HSTS, a main-frame
navigation still unanswered, a download of the URL), and the loopback checks behind them are in
`ref-passthrough.md`. Not reproduced on BJ's: a stale token cannot be produced on demand.

## Sensor challenge markers (2026-12-11)

The sensor row reads `bmSz`, `sensor_data` and `_BomA` only in a script the page runs
(`_runs_akamai_sensor`: a running script's opening tag, or its code with spaced string
literals emptied), with `_abck` or `ak_bmsc` set and a status other than 200. Any occurrence
used to count: with either cookie set, a 429 page quoting the names was read as `akamai`, and
so would a 5xx error page logging a sensor POST now that 5xx bodies are classified
(`ref-passthrough.md`, "A 5xx that is a challenge"), sending it to the browser instead of
the server-error retries. Another tag's attribute is not code either: a hidden input named
`sensor_data` no longer counts. The rule holds at every status the row covers, not only 5xx.
At 403 it changes nothing: the cookie alone is Akamai there (header fast path), so the row
only decides 429, 5xx and the other non-200 statuses.

Not measured: no sensor challenge page is recorded in the repo. The rule this replaced (any
of the three names anywhere in the body) dates from the initial release (2026-02-21); this
doc, with the row and its "various", from 2026-11-04. Neither names a page. That a real page
names these in running code is inferred from what they are (names from Akamai's sensor
script). A page carrying them only in text or an attribute is no longer detected by this row.
