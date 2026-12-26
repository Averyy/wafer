# Cloudflare: blocks, the JS-detections beacon, and page Turnstile

This covers what wafer reads as a Cloudflare *block* (`cloudflare_block`) as opposed to a
solvable interstitial (`cloudflare`), and the one case where a block is cleared. The
interstitial solver itself is `wafer/browser/_cloudflare.py::wait_for_cloudflare`.

## Block or challenge

Cloudflare serves its error stylesheet `/cdn-cgi/styles/cf.errors.css` on every error page.
A challenge also loads the challenge platform (`/cdn-cgi/challenge-platform/h/.../orchestrate/...`)
or carries `cf_chl` markers; a block (Error 1020, the 100x IP bans, "Sorry, you have been
blocked") has neither. That pair is the discriminator in `detect_challenge`, at 403 only
(a 429 error page is rate limiting, which a clock clears). The stylesheet counts only as one
the page loads (a `<link rel="stylesheet">` href): a page naming it in its text, a link or a
code sample is not Cloudflare's, and this verdict is terminal.

### The JS-detections beacon is not a challenge

A zone with JS detections on (Bot Fight Mode, Bot Management) injects this into every HTML
document it serves, **its own block page included**:

```
var u='/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=...'
```

It runs no challenge and clears nothing, though it does set a cookie that looks like a
clearance ("A `cf_clearance` that passed no challenge" below). Before 2026-11-24 any
`challenge-platform` string counted as "loads a challenge", so a block page carrying the
beacon fell through to `generic_js`, and callers were told a retry might help (a zone's
`/api/*`, wafer 0.7.15). The same string test made the browser
reject a real page under the 10 KB scan window as a challenge left in place.
`loads_cf_challenge_platform()` in `wafer/_challenge.py` is the one check, used by
`detect_challenge`, `_is_passthrough_challenge_html` and `_page_is_challenge`; it matches
`challenge-platform` anywhere except as `challenge-platform/scripts/jsd/`. The captured block
page is `tests/fixtures/cloudflare_waf_block_jsd_2026-11-24.html` (visitor IP replaced with
`192.0.2.1`).

### Cloudflare's injected scripts do not make a 403 a JS challenge

The generic-JS fallback (403/429, a `<script`, under 50 KB) took any script for a challenge's.
Cloudflare injects scripts into every document it proxies, whatever the origin sent: the
JS-detections loader (an inline IIFE that sets `window.__CF$cv$params` and loads the beacon
above), the Web Analytics beacon (`static.cloudflareinsights.com/beacon.min.js`), and
`/cdn-cgi/scripts/` helpers (email obfuscation, Rocket Loader). An origin answering a missing
session with Werkzeug's stock 403 (1,685 bytes) carries only the first two, and that read as
`generic_js`: a browser solve on the URL itself, rotations, a retired session, and "try again"
(fetchaller, 2026-11-24). `has_page_script()` counts only
the document's own scripts that a browser runs; an unclosed `<script`, or one wafer's markup
scan cannot read as an element, still counts. A `<script>` in a comment or a raw-text block
(a `<textarea>` holding an embed code to copy) is text, and a data block
(`type="application/json"`) never runs, so neither counts. Fixture:
`tests/fixtures/cloudflare_origin_403_2026-11-24.html`.

### A `cf_clearance` that passed no challenge

JS detections set a `cf_clearance` of their own on an ordinary page. Cloudflare
[keeps their outcome in that cookie](https://developers.cloudflare.com/cloudflare-challenges/concepts/clearance/),
beside whatever challenge clearance it holds. www.canadacomputers.com, 2026-12-25: the home
page answered 200 with no `cf-mitigated`, and Chrome held a `cf_clearance` within a second of
the page's load.

With `solve_origin`, a solve goes to a page that may be open while the request is challenged.
`wait_for_cloudflare` then took that cookie for a pass, and the retry was challenged again.
This is the likely cause of a www.digikey.com lookup refused in production on 2026-12-24 at
19:18 UTC. From 16:27 to 18:51 ten renewals in a row (`browser_prime()` on the home page) took
29.4 to 30.5 s, against 8 to 19 s before that and after 19:20: the generic wait's length on a
page with no challenge. So the home page was open, and each renewal still brought a new
`cf_clearance`. When the API then challenged, the solve reported success and the retry was
refused.

When none of a solve's main-frame documents was a challenge (`met_no_challenge`), the browser
now opens the request's own URL in a second tab and clears the challenge there
(`_clear_at_the_url`). The tab goes by the answer's headers and does not wait for the body,
which an API can take long to send. The `cf_clearance` it arrives with does not count as
earned there: a round that earns nothing would read as a refusal of it. Live on
www.digikey.com, 2026-12-25, with `solve_origin` set to `/robots.txt`, which is not
challenged, and a request to `/products/api/v5/*`, which is:

| | Before | After |
|---|---|---|
| macOS | no solve, challenge returned after 5.4 s | cleared in 7.0 s, the site answered the retry |
| Linux container, as Chrome OS 158 | not run | cleared in 6.3 s, the same |
| macOS, a worthless `cf_clearance` planted in the browser | "solved" at once, with the planted cookie | cleared in 8.5 s, with a new cookie |

If the URL shows the browser no challenge either, a `cf_clearance` goes back as before and the
retry decides. That can be enough: a site's rule may ask only for a passed JS detection
(`cf.bot_management.js_detection.passed`). With no such cookie the solve has nothing to give,
and the challenge comes back as `cleared`, or as `refused` when the URL answered the browser
403, 429 or 503. After `cleared`, `session.render()` can still read the URL. wafer does not do
that by itself after `solve_origin`: a page load has none of the API call's headers, and the
API's 401 for that, or its page for browsers, is not the answer (loopback, 2026-12-25).

A retry that is challenged again all the same logs one warning:

```
Challenged again at www.example.com/api/1 0.4s after a browser solve that met no challenge,
which replaced browser cookies 668s old (challenge_type=cloudflare status=403
browser_outcome=cleared)
```

"That met no challenge" is there when the browser opened the request's URL and saw none: the
site challenges wafer's request and not Chrome's. Without it Cloudflare refused a clearance it
had just given or, with `browser_outcome=other_page`, the browser got no answer from the URL
itself.

A generic solve of such a page, `browser_prime()` for one, ends once the page has stayed 5 s
with that cookie set (`_shown_past_cloudflare`). It waited for the network to go idle, up to
half its budget, and DigiKey's home page never does: the ten renewals above. A new cookie
starts the 5 s again, and so does a request to the page's own site that takes over 1 s, for up
to 15 s (`_SiteRequests`): the first version ended 8.4 s into a page whose own cookie came with
an answer 11 s in. What a script sets later than that, with no such request, is not waited
for. A local page that fetches something every 0.1 s, `timeout=40`, Linux container: 25.0 and
24.9 s before, 17.6 and 17.1 s after, both times with the cookie its script sets at 4 s.
DigiKey's own open home page has not been primed since; challenged, as on 2026-12-25, it took
17.8 s and 15.0 s and brought 21 and 25 cookies. www.canadacomputers.com (9.5 s),
www.discogs.com (6.8 s) and www.crunchbase.com (5.3 s) go quiet by themselves.

### A generic solve can land on a challenge

`browser_prime()`, and a body the transport could only call `generic_js`, send the browser
a generic solve. The generic wait reports success once the network goes quiet. On
www.digikey.com, which from 2026-11-25 (about 17:56 UTC) answers every request without a
clearance with `cf-mitigated: challenge` (cType `non-interactive`; stock Google Chrome 158
with a fresh profile was challenged on its first navigation too), macOS reached that point
after the challenge had cleared. fetchaller's emulated Linux image reached it in the middle,
so the prime returned True with one cookie and no `cf_clearance`. A generic solve whose
newest main-frame document carries `cf-mitigated: challenge` now dispatches
`wait_for_cloudflare` (`_landed_on_cloudflare_challenge` in `wafer/browser/_solver.py`). The
header is the only trigger; a bare 403 is not, since other WAFs' refusals use it too. After
the change the image's prime earned `cf_clearance` in 12.5 s (macOS 4.4 s), and the first
JSON call needed no solve.

### A challenge served as 429

www.metro.ca limits by request count and answers over the limit with `429` +
`cf-mitigated: challenge` and no `Retry-After`. The 11th request of a run that tightened from
12 s to 7 s spacing was challenged (2026-12-06), and the 9th read of a run at a steady 7 s
(2026-12-07). In the second, one browser solve took 3.4 s and handed back the page, and five
reads at 18 s followed.

The challenge gets that one solve. If it fails, or the retry after it is challenged again,
wafer stops: no rotation (`cloudflare_429_tried` in the request loop). The two rotated
retries it used to make, a second apart, added to the count, left the session on the Firefox
identity for every host, dropped its in-memory cookies and set up a session retirement on
the host's next request. The stop sits in the final give-up block so that
`_render_after_cleared` still runs for a solve that cleared while the HTTP retry did not.
403 challenges and other vendors' 429s rotate as before.

Not measured: whether metro.ca counts per IP. A limit kept per fingerprint or cookie could
have been reset by a rotation.

### Body markers count only as the page's own (2026-12-11)

`detect_challenge` takes `cf-mitigated: challenge` at any status, and the challenge's body
markers at 403, 429 and 503 (no other 5xx). What the request loop does with a challenge
served at 5xx, for every vendor, is in `ref-passthrough.md` ("A 5xx that is a challenge").

The body markers count only as the page's own (`_runs_cf_challenge`): `window._cf_chl_opt`
or `_cf_chl_ctx` in a script the page runs, or an element whose id is exactly `challenge-form`
(`element_ids`), read as every body detector reads a page (`ref-passthrough.md`, "A page's own
markup"). So a marker in text, a comment, a data block or another tag's attribute does not
count, nor does the id quoted inside another attribute's value, a `data-id`, a `class`, a
longer id such as `challenge-form-wrapper`, a second `id` or an end tag's attribute.

Any occurrence used to count. A 503 page quoting the challenge's markup is now a server
error, and at 403 and 429 it is no longer `cloudflare`; the other vendors' markers there count
only where the page acts on them too (same section), so wafer's README, which went from
`cloudflare` to `datadome` at 403 and 429 under the first change, reads as no challenge at 403,
429 and 503. A quoting page under 50,000 characters with a script of its own is `generic_js` at
403 and 429; one with neither another vendor's marker nor a script is None there too (a plain
403 or 429).

Not measured: no Cloudflare challenge page, at any status, is recorded in the repo
(`tests/fixtures` holds two block pages and an origin 403), and no 5xx challenge has been
seen live. That Cloudflare serves its challenge as 503 without `cf-mitigated` comes from the
detector's own comment ("older configs omit cf-mitigated"), not from a capture. That a real
challenge page carries a marker in running script code or as the form's id is inferred from
what the markers are, not checked. A page carrying them only elsewhere, without the header,
is no longer detected by its body at 403, 429 or 503. `render()` classifies a page it
captured in place with the document's served headers at its real status, so `cf-mitigated`
counts there; its 403 fallback and the handlers' DOM polls read the body alone. The tests
(`TestCloudflare` in `tests/test_challenge.py`) build the pages from `detect_challenge`'s
cases.

### A gate page whose own request is challenged (2026-12-07)

fccid.io answers a record page with its own 403 "Access temporarily blocked", whose script
POSTs `/.well-known/fcc-auto-continue-v1` and reloads with the token it gets. That POST is
answered `403` + `cf-mitigated: challenge`, which a `fetch` cannot solve, so a browser with
no clearance stays on the gate: stock Google Chrome with a fresh profile did too. Opening
the endpoint itself gets the challenge as a document; it cleared in 2.3 s, and the gate then
passed.

The generic wait (`_wait_for_generic`: `generic_js`, `vercel`, unclassified, `browser_prime`
and `render`) does this, with limits (`_challenged_gate_request`):

- The page itself was refused (403 or 429). A served page with one challenged background
  request is left alone: acting on it moved a healthy `browser_prime` off its page.
- Only a `fetch`/XHR to the page's own origin, one address, once per solve.
- At least 6 s of budget left, 3 s of it kept back. A gate that does not clear used all of
  an 8 s `render()`, which then returned no document at all instead of the gate.

The address is opened in a second tab, so a challenge that does not clear leaves the gate,
its URL and its status as they were (opened in the same tab, `render()` returned the gate's
HTML under the endpoint's URL). After clearing, the gate is loaded again and the solve
succeeds only if a 2xx document follows within 15 s.

Opening the address is not free of side effects. On the wire it was a GET (answered 307),
the GET that was challenged, and after clearing a POST by Cloudflare's page (answered 404).
The limits above are what bounds it.

The tab carries the page's own `max_size` limit. An oversize answer there is cut off and
nothing is raised: nothing in the tab is returned, so it says nothing about the size of the
caller's page, and by then the clearance may be earned. Locally Chrome stopped a 5 MB answer
after about 128 KB and the gate still passed.

Live (headed, no cache): `get()` 200 in 9.8 s and the next read over HTTP in 0.1 s;
`render()` 200 in 9.6 s. `get()` through `fcc.report`'s redirect: 200 in 12.7 s.

### Requests challenged together share one solve (2026-12-07)

Four concurrent `AsyncSession` reads of www.digikey.com with no clearance ran four browser
solves one after another on the solver's single worker, 10 to 13 s each, every one inside its
own request timeout: 13 to 49 s per request. With a smaller margin the last was cut off
mid-solve, logging "Browser solve timed out ... worker_continues=True" and then
`TargetClosedError` while the other three succeeded. Now a request waits for a solve already
running for the same challenge type and host, and if one left reusable cookies after its own
request went out it sends again with them; if it is still challenged it solves for itself
(`_browser_solve_in_turn` in `wafer/_async.py`, both solve sites of the request loop). Live
(2026-12-07): four concurrent reads, one solve, all four succeeded in 24 s (12 to 13 s in an
earlier draft's run, on a quieter machine).

- A failed solve is not shared, nor is one that left nothing to reuse: a Brave token cookie
  is spent by one search, a signed Kasada call earns nothing, and a page with no challenge
  cleared nothing.
- The wait stops where a solve's budget would (the replay reserve is kept). A request that
  queued and then has under 8 s left (`_MIN_QUEUED_SOLVE_SECONDS`) starts no solve either,
  since it would be cut off mid-solve (Kasada excepted: its solves take 4-6 s). Both
  count as a failed solve and rotate no further, which would change the session under
  whoever is solving: `ChallengeDetected`, or the challenge response under
  `max_rotations=0` (`browser_outcome="failed"` on either). A request that did not queue
  solves with whatever it has.
- The page-Turnstile recovery of a block does not take a turn.
- `SyncSession` is not thread-safe, so it has no concurrent requests to coordinate.

## Linux browsers on server addresses (2026-12-21)

From about 13:50 UTC on 2026-12-21 www.digikey.com's challenge stopped letting Linux browsers
through from server addresses. The challenge's own POST answers 200 and sets `cf_clearance`,
the page reloads, and that GET gets `403` + `cf-mitigated: challenge` again: 5 to 7 rounds, the
waits doubling, until the page says "Stuck looping?". A solve that works ends in a main-document
POST answered 200 instead.

One visit per machine, on GitHub's hosted runners unless noted:

| Browser | Address | Passed |
|---|---|---|
| Google Chrome 158, no automation, real X11 click | server, Linux | 0 of 3 |
| Firefox 161, no automation, real X11 click | server, Linux | 0 of 2 |
| Chrome for Testing 159, no automation (cleared with no click) | server, Linux | 0 of 2 |
| wafer 0.7.21 and 0.8.2, Chrome 158 and 159, Patchright 1.59.1 and 1.64.4 | server, Linux | 0 of 10 |
| wafer 0.8.2 | server, macOS and Windows | 2 of 2 |
| wafer 0.8.2 | home, macOS and a Linux container | all |
| wafer 0.8.2 saying Chrome OS | server, Linux | 5 of 5 |
| the same through `platform="chromeos"`, Chrome 158 and 159 | server, Linux | 5 of 5 |
| wafer 0.8.2 saying Chrome OS, in the service's own image | commercial VPS, Linux | 1 of 1, 10.2 s |
| wafer 0.8.2 saying Windows | server, Linux | 1 of 1 |
| wafer 0.8.2 saying macOS | server, Linux | 0 of 1 |
| wafer 0.8.2 saying Linux, beside the claims | server, Linux | 0 of 3 |

So what the browser says it runs on is weighed together with the address. Neither the versions
nor the automation decide it, and no solver change clears it while the browser says Linux.
Why macOS fails is not known: that claim contradicts `navigator.platform`, and so does Windows,
which passed.

`BrowserSolver(platform="chromeos")` is the way through. It stays opt-in. DataDome
from servers takes it better than Linux too (`ref-datadome.md`, 2026-12-24). Chrome OS has only
even Chrome versions after 152 (158 was its stable that day; there is no 159), and since 0.8.6
wafer names one it has. The 159 it named before passed here too.

After the clearance, F5 on the same site answers an API call that has no `Referer` with
`"Invalid Request."` (400, 18 bytes) every time, and the same call with `Referer:
https://www.digikey.com/` with 200 (alternating, 5 of 5). The earlier note that the first call
fails and the second passes was that rule: wafer before 0.8.0 sent the first call's URL as the
second's Referer.

### A day later (2026-12-22)

The service on the VPS began to fail again while presenting Chrome OS, but only for part of the
day. From its hourly counts, at about one solve per 30 minutes of steady use:

| When (UTC) | Refused |
|---|---|
| 12-21 19:08 to 23:00 and 12-22 06:18 to 13:00 | 0 of about 21 |
| 12-22 13:17 to 18:17 | 7 of about 16 |
| 12-22 18:23 to 19:34, 8 test solves in the service's own image included | 0 of about 10 |
| 12-22 19:54 to 23:28 | 0 of about 8 |
| 12-22 23:50 to 12-23 19:13, wafer 0.8.4 | 0 of 58, 20 of them between 13:17 and 18:17 |

The same image, address and Chrome passed 8 of 8 an hour after the last refusal, 4 with Chrome 159
and 4 with 158, so none of those is refused outright. The same hours a day later refused none, so
it does not follow the time of day alone. 0.8.4 gets no credit for that: it changes what happens
after a refusal, not whether the first try passes. The service had also begun to renew its clearance
in the background (below), and whether that helped is not known. Nor is whether other server
addresses were refused in the bad hours (GitHub's had passed 10 of 10 on 12-21 between 17:08 and
17:46). Not the cause: load (the host was 85 to 88% idle), the number of requests (728 in an hour
with no refusal, 101 in one with 8 challenges), or clicks that land before the checkbox is up
(passed solves have them too).

GitHub's Linux runners on 12-22, 18:56 to 19:30 UTC, wafer 0.8.3 (one Linux visit with a build of
0.8.4):

| Browser says | Passed |
|---|---|
| Chrome OS (`platform="chromeos"`), Chrome 159 and 158 | 13 of 13, 7 to 22 s each |
| Linux | 0 of 5 |
| Windows | 0 of 1 (it had passed the day before) |

One machine ran five of those in about 80 seconds: Linux refused twice, each in a fresh context,
then Chrome OS passed twice, then Windows refused. A refusal does not mark the address, and a
fresh context does not help a browser whose identity is refused.

Six of GitHub's Linux machines on 12-26, 17:20 to 17:23 UTC, Chrome for Testing 159 saying
Chrome OS 158 (wafer 0.8.6 from PyPI): `browser_prime()` passed 6 of 6, 4.8 to 11.4 s each, and
the API calls after it 15 of 15. 0.8.4, which says 159, passed 3 of 3 on three of them, 9.6 to
12.4 s.

A clearance belongs to the user agent that earned it, so an update that changes the version
wafer names costs one solve. On those three machines 0.8.6 started with the clearance 0.8.4 had
left in `cache_dir`. Its first API call was challenged each time, solved within the call (11.3 to
15.2 s) and answered with 200, and the ones after a new clearance took 0.2 s.

What the page does, step by step:

- **While it says "Verifying..."** (4 to 14 s) the widget takes no click: Playwright's click times
  out, or lands and does nothing. The checkbox comes after that, and one click on it is enough. A
  missed click is no sign of trouble.
- **A pass** ends in a main-document POST answered 200, 1 to 2 s after the click. No click is
  needed when Cloudflare serves the `non-interactive` type.
- **A refusal** also sets `cf_clearance`, plus a `cf_chl_rc_ni` cookie, then reloads with GET and
  gets `403` + `cf-mitigated: challenge` again, 12 to 18 s after the first document on the
  runners and sooner from home (5 s in one run). Every later round is `non-interactive` with a
  1x1 widget nobody can click, and the waits grow. No later round has been seen to pass.
- A `401` from `/pat/` and a failed lookup of a `*.challenges.cloudflare.com` name happen in every
  solve, passed ones included. Cloudflare documents both as expected.

### A refused solve starts again in a fresh context

`_refused_after_clearance` (`wafer/browser/_cloudflare.py`) reads a refusal off two challenge
documents in a row: the second was fetched with GET, and that request carried both `cf_clearance`
and a `cf_chl_rc_*` cookie. It holds for 6 of 6 refused solves recorded on 12-22 and for none of 19
that passed. Two things that look close are not refusals:

- **A next stage.** stackoverflow.com answers the challenge's form POST with a 429 and then a 403
  (3 of 7 runs that day), all POSTs with no such cookie, and passes.
- **A round that earned nothing.** The page may count a retry and reload without a clearance, and
  the next round can pass. Not seen on a real site; the cookies are read off the request, not the
  jar, so that a clearance arriving in the second round is not taken for a refused one.

When at least 25 s are left (`_FRESH_CONTEXT_SECONDS`; passes took up to 23.1 s), the solve closes
that context and tries once more in a new one, under the same deadline
(`BrowserSolver._solve_on_worker`). The second try runs to the end of the time.

Live on www.digikey.com from a home address (macOS), with only the first context made to say
`HeadlessChrome`, 2 of 2: refused after 13.4 and 12.5 s, passed in the second context, 200 after
20.2 and 22.4 s in one `get()`. With both made to say it, the call ended at 53.0 s of its 60 s. Not
measured: the second try on Linux, and how often it passes where the identity itself is only
sometimes refused. Its first 19 hours in production (12-22 23:50 to 12-23 19:13) had no refusal,
so it never ran. In the bad hours above, the service's next try, 5 to 22 minutes later, passed 4
times of 7.

The warning a stuck solve logs says which it was:

```
Browser solve gave up after 12.5s (challenge_type=cloudflare): last document HTTP 403, now at
www.digikey.com/, title 'Just a moment...'; challenge documents 2, widget seen, clicks landed 2,
missed 0, cf_clearance first set after 10.3s, refused: trying a fresh context
```

To count refusals in a log, count the lines with that ending. The second try failed if another
`Browser solve` warning follows within the call's `timeout=`; otherwise it passed, which logs no
warning. Releases up to 0.8.5 also log `Browser solve did not reach authoritative success` after
every refusal, whatever the second try does: ignore those. An Akamai solve logs a refused context
at INFO, since it expects some, and a warning only when the whole solve fails.

## Renewing a clearance before it expires

Measured on www.digikey.com, one session on one server address (2026-12-22):

- `browser_prime()` that fails leaves the old `cf_clearance` in place: the next request got 200
  with no new solve.
- Requests sent while a prime ran got 200 on the old clearance (3 of 3).
- A prime that succeeds swaps in a new one. The old one was still accepted afterwards.
- In production, renewing once the clearance was 15 minutes old: 53 of 53 passed, 11.8 to 23.1 s
  each (12-23, 04:52 to 19:13 UTC), with every lookup's request answered 2xx meanwhile.

So a session can renew in the background well before its clearance runs out, and retry a refused
attempt while requests keep flowing. A request challenged while a prime runs waits for the shared
browser and then solves again, since a prime is not counted as that request's solve.

Without renewal a clearance lasted 30 minutes: 28 of the 28 that the service's 12-22 log lets one
time. With it, 2 of about 56 were challenged again after about 11 minutes (12-23, 14:46 and about
05:49; the second is inferred from a renewal that came 11 minutes late). A new solve replaced both,
passing on the first try. The cause is not known. wafer has no timer of that length. Cloudflare
says it can cut a clearance short, before the cookie expires, when its Precursor finds a session
suspicious ([clearance](https://developers.cloudflare.com/cloudflare-challenges/concepts/clearance/));
whether DigiKey runs it is not known. Both fell in
hours with many requests queued, but two other such hours had none. So renewing early makes a
challenge during a request rare, not impossible: keep a solver on the session.

`Session health: N consecutive failures` counts challenged and refused answers in a row from one
host, and timeouts while rotations are left. Several concurrent requests that meet one dead
clearance log it too, so by itself it is no sign that a solve failed.

## A block the site's own page clears

A block is usually final, and wafer spends no retry or rotation on it. But the rule behind
it can key on state the site's own pages set: a Cloudflare zone whose own pages run Turnstile
and whose `/api/*` routes need the session cookie that sets (seen 2026-11-24):

1. `/api/*` answers every request without the site's `session` cookie with the block page.
   The site's HTML pages answer 200.
2. Those pages carry the sitekey in an inline config and a site script that, once the page
   has loaded, loads `challenges.cloudflare.com/turnstile/v0/api.js?render=explicit` and
   renders the widget with `appearance: 'interaction-only'`, `execution: 'execute'`. In a
   hardened headless browser it passes with no click.
3. The widget's callback POSTs the token to a verify route on the site, which sets `session`
   (HttpOnly, host-only). Turnstile's pre-clearance sets `cf_clearance` on the registrable
   domain as well.
4. `/api/*` then answers 200.

Replayed over plain wafer: `session` alone gets 200; the `cf_clearance` the widget sets stays
blocked; `embed="xhr"` with the page as Referer stays blocked. A browser sent to the `/api` URL
itself gets the block page and nothing to solve.

The same missing session can come back from the origin instead. fetchaller's cache held a
`cf_clearance` scoped to the registrable domain, expiring a year out, earned on another of the
site's subdomains. With it, the edge lets `/api/*` through, and the origin answers its own 403
(see above), which the site's own client code also answers by running Turnstile. A browser
carrying that cookie would send it too: this is cookie scoping working, not a stale jar.

### What wafer does

A *Turnstile refusal* is a `cloudflare_block`, or an origin's 403 behind Cloudflare (a `cf-ray`
header, an HTML or untyped body, no challenge detected: `is_cloudflare_origin_refusal`). With a
`browser_solver`, one on a request that names a page on the same registrable domain gets one
recovery (`_turnstile_recovery_page` in `wafer/_base.py`). The page is `solve_origin`, else
the request's `Referer`, else `Origin`, else `embed_origin` (`_caller_page`); never another
site's page (its cookies never reach the URL) and never the refused URL.

The page check and the solve are requests the caller did not make, to a host a
caller-controlled header named, so `_turnstile_page_target` keeps them inside the caller's
own guards: the refused URL's registrable domain, scheme and port, and with `resolve=` set
only a host the map pins. What is checked is what is sent: the URL is rebuilt from the parts
that passed, and anything a WHATWG parser (wreq's, Chrome's) could read differently from
`urlsplit` is refused: backslashes (`http://127.0.0.1:8080\@www.example.org/` is
www.example.org to `urlsplit` and 127.0.0.1:8080 to a browser), userinfo, whitespace and
control characters, non-ASCII, hosts outside `[a-z0-9.-]` (IPv6 literals included), and an
explicit port 0. An unpinned same-site name would go to system DNS, and a
`Referer: http://internal.<zone>:8080/` resolving to a private address was a blind GET from
wafer (fetchaller's review, 2026-11-24, reproduced on loopback; fetchaller pins every host it
validated and runs `follow_redirects=False`). `_turnstile_page_redirects` follows no
redirect when the session follows none, else up to three within `max_redirects`, and each hop
passes `_turnstile_page_target` or the check ends with no.

1. The page is fetched over HTTP first (`_page_runs_turnstile`, redirects as above, 2 MB,
   15 s within the request's budget, through the rate limiter, DNS pins and cookie-scope
   bookkeeping like any request). Only a 2xx page whose document names Turnstile
   (`page_runs_turnstile`: a `0x4AAAAAA` sitekey, `cf-turnstile`, or challenges.cloudflare.com
   in the body) gets the browser. The pages measured carry the sitekey inline; the api.js URL
   itself is only in a separate site script (`/static/turnstile.js`). A real ban costs this
   fetch, not a browser visit: the page is refused too.

   The CSP alone does not count. The measured zone sends the same CSP, naming
   challenges.cloudflare.com in `script-src` and `frame-src`, on every page. Its home page
   (170 KB, no sitekey, no `cf-turnstile`, no "turnstile" anywhere in the body) has no widget:
   in 0.7.17, where the CSP answered on its own, a refused `/api` call with the home page as
   Referer passed the check, spent a browser solve on it, saw no widget in 8 s, and stayed
   blocked after 11 s (fetchaller 3.8.16, 2026-11-25). The CSP still counts together with the
   word "turnstile" in the document, for a page whose widget script also holds the sitekey.
   No live page has needed that case yet: the widget pages measured carry the sitekey inline.
   The body is always read, up to 2 MB; a longer page is judged on its first 2 MB (it used
   to count as no).
2. One browser solve on the page (challenge type `cloudflare_block`, below), keyed per request
   on the URL's host for both kinds of refusal, so a request that turns from one into the other
   is not solved twice.
3. The retry. What it gets stands: a surviving block raises `RequestBlocked` (or is returned
   under `max_rotations=0`); a surviving origin 403 takes the usual 403 path.

A page that shows no Turnstile, or whose recovery did not clear the refusal (solve False, or
the retry refused again), goes into the session's `_turnstile_page_misses` and is not used
again for `_TURNSTILE_PAGE_RETRY_SECONDS` (600 s): a refusal that is the site's real answer
costs one page fetch per window.

One kind of miss is also shared on the browser solver (`_turnstile_shared_misses`): a solve
that passed while the retry was still refused. Every session sharing the solver skips that
page, so a caller that builds a session per fetch around one solver (fetchaller) pays for it
once per window too. Sessions that share a solver share its proxy, so that miss means the same
for each. The store (`_TURNSTILE_MISSES_BY_SOLVER`) is keyed by the solver's identity through
a weak reference, so it goes with the solver, and two solvers that compare equal are still
two. A solver that cannot be weakly referenced shares nothing. A page that showed no Turnstile,
or a solve that failed or timed out, stays with the session (Avery, 2026-11-25): in
fetchaller's Linux image a solve can time out under host CPU load, and a shared timeout would
have every fetch skip the right page for the rest of the window after the load dropped. A
failed solve also clears the request's record of the page, so the request's next refusal is
not read as a solve that passed. Entries past the window are dropped on the next miss. The
solve's cookies go through `defer_cache`, so a failed recovery
persists nothing to `cache_dir`. With no such page, or no browser, a block is raised on the
first response and an origin 403 is an ordinary 403.

In the solver, challenge type `cloudflare_block` dispatches to `wait_for_page_turnstile`:

- The page's main document answered >= 400: nothing to solve, return False at once.
- Wait for a `challenges.cloudflare.com` frame. The grace (`_PAGE_WIDGET_GRACE_SECONDS`, 8s)
  runs from `document.readyState == "complete"`, not from DOMContentLoaded: the measured
  widget came up 7.4s after DOMContentLoaded on a Mac, because the page loads api.js only
  after `load`. A page that never finishes loading starts the grace after
  `_PAGE_LOAD_CAP_SECONDS` (20s).
- Done when the page's own cookie for its host changes in a way only the page's answer
  explains (Cloudflare's `cf_clearance`, `__cf_bm`, `_cfuvid`, `cf_chl*` never count:
  pre-clearance sets `cf_clearance` before the page has used its token):
  - an HttpOnly cookie a response set at any point in the solve. A script cannot set one, so
    it is checked first and needs no widget sighting: a widget that passes at once can be
    removed by the page before a poll sees it. The measured site's `session` is HttpOnly.
  - with a readable token field (`cf-turnstile-response`), any change after the token, so a
    cookie another script sets meanwhile (analytics) is not taken for the answer; a token
    with no cookie of the page's own within `_PAGE_TOKEN_SETTLE_SECONDS` (8s) ends the wait
    too (a rule keyed on `cf_clearance` needs nothing more). On the measured site the field
    was **not** readable from the page's DOM.
  - without a readable field, any change since the poll *before* the widget was seen, so a
    cookie set in the same 0.5s interval the widget appeared in is not swallowed into the
    baseline.
- Every wait inside the loop (a click, a browse chunk, the settle after the answer) is clamped
  to the solve's deadline.
- An interaction-only widget has no size until it asks for a click; it is clicked (every
  5s) only once it has one.

Live, 2026-11-24, macOS, wafer working tree, against the zone described above:
- Cold `AsyncSession(browser_solver=...)`, an `/api` GET with a widget page as Referer: 200
  in 25.8 s (one browser launch, one page load, widget 7.4 s after DOMContentLoaded,
  `session` 2.2 s after the widget); 6.0 s on a later run.
- `SyncSession`, another widget page as Referer: 6.5 s; then an `/api` call with no Referer
  over plain HTTP, 200 in 0.4 s.
- A `cache_dir` holding only the other subdomain's `cf_clearance`: the origin's 403, the page
  check ("runs Turnstile"), one solve, 200 in 6.5 s and 6.4 s.
- airmatrix.ca with a same-site Referer: `RequestBlocked` in 1.9 s (measured before the page
  check existed; the page answered 403, so the solver stopped at once).
- Through fetchaller's own MCP server, empty cache: no Referer, `cloudflare_block` in 2.5 s;
  a widget page as Referer, JSON in 4.5 s; a new process on that cache, 200 in 0.9 s with no
  browser (`session`, about 24 h, persisted). A copy of its real cache (the other
  subdomain's cookie): no Referer, a plain 403 after the usual 403 handling, no browser;
  widget page as Referer, JSON in 5.0 s.

Linux, 2026-11-24, fetchaller's linux/amd64 image (Chrome for Testing 158 under Xvfb,
amd64 emulated on Apple Silicon), the same request:
- On a quiet host (load about 3), 4 of 4 passed: the candidate at 16.0, 20.3 and 21.5 s,
  and published 0.7.16 at 22.4 s. Each time the widget came up as the 1x1 interaction-only
  frame about 3 s after the solve started, and the session cookie followed about 6 s later,
  with no click.
- Two earlier image runs that timed out at about 115 s (one on 0.7.16) were made while the
  host was saturated (load average up to 116). With the image's 6 vCPUs deliberately
  saturated (24 busy loops), the solve failed the same way: widget up, no session cookie,
  `RequestBlocked` at 85 s. The page itself had given up on its verification within the first
  seconds and offered a retry, so a browser on that starved host fails too. Emulated amd64
  Chrome is several times slower than native, so a timing verdict from the image needs a
  quiet host (check `uptime` first).

### Not done

- No page is guessed for a request that names none. Which page carries the widget is the
  site's business; the caller says which page makes the call, as a browser would.
- A block whose rule keys on something a page sets other than a cookie (a header from
  localStorage, a token in the request body) cannot be carried over HTTP; the retry stays
  blocked and the block is raised.
