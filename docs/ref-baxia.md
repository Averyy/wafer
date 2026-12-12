# Baxia NoCaptcha Slider Solver

## Status

**Detection**: Done. HTTP-level (`wafer/_tmd.py::is_tmd_challenge`, from `_challenge.py` at status 200): on a TMD host (`TMD_HOSTS`: `alibaba.com`, `aliexpress.com`, `aliexpress.us`, `taobao.com`, `tmall.com`, `1688.com`, any subdomain) `/_____tmd_____/punish` anywhere in the body decides. Anywhere else, including `url=None`, the punish URL must be the document's own load target (`find_tmd_punish_target`): a meta refresh; the `src` of an `iframe` (without `srcdoc`), a `frame` in a frameset, an `embed` or a `script` of a type the browser runs, or an `object`'s `data`; an executable inline script that navigates to it (or to a variable holding it); or the document's own `Captcha Interception` title. A relative target resolves against the first `<base href>`, and an absolute one must be on a TMD host. So a page that merely quotes a punish URL - an issue tracker page, 190 KB, 2026-12-01 - is not a gate, at any size. `TMD_HOSTS` is deliberately wider than what the browser solver clears (`alibaba.com`, `aliexpress.com`): detection must not under-claim. Why the hosts keep the bare marker is under "Punishment document: what was measured" below. `_drag.py::_page_reached_baxia_target` also keeps the bare marker: it only runs after the URL gates hold the page to an Alibaba-family exact target. Browser-level: `#nc_1_n1z` handle or `#nc_1_wrapper` in DOM (`_drag.py::detect_drag_vendor`).

**Browser solve**: Implemented and live-verified. Re-verified 2026-07-27 on
**system Chrome 150.0.7871.182** (macOS, headed), i.e. newer than
wafer's `DEFAULT_EMULATION` at the time (Chrome149): an Alibaba search burst triggered TMD on the first
request, the slider solved on its first attempt, and the request returned 200 /
1.43MB of real results in 19.5s, followed by 11 consecutive ~2s 200s replaying
the earned `x5sec`. A repeat run after the navigation-budget fix solved again
for 12/12 200s. One of those runs logged `Baxia result remained pending after
release` and still succeeded, which is the intended contract: widget state is
an intermediate signal and the authoritative `x5sec` check decides. Note a
single cold request usually passes with no challenge at all, so exercising the
solver requires a burst. **Headless verified too** (2026-07-27): an
18-query burst solved on the first challenge and returned 18/18 200s. This
only works because the headless fingerprint patches are now re-applied on
navigation; while they were inert the slider still solved but earned no
target-scoped `x5sec` for three consecutive rounds. See the status note at
the top of `docs/ref-headless.md`. System Chrome uses
`--disable-blink-features=AutomationControlled`. The browser and wafer's
transport client hints must carry the same four-part Chrome version; startup
achieves that by pinning wafer's UA and hints onto the installed browser, so a
Chrome auto-update logs a warning rather than disabling every solver.

**Transport clearance vs browser content (2026-07-29)**: a new/changed
target-scoped `x5sec` is authoritative evidence that the HTTP transport can
replay the request. Exact target navigation is a separate browser-only outcome:
the DOM must no longer classify as TMD, and the validated document may be
returned for that GET without claiming future wreq requests are cleared.

This distinction fixed a false success on `alibaba.com/trade/search`. The page
could remain at the exact application URL after the slider iframe disappeared
while its main DOM was still the 119KB `Captcha Interception` punishment page.
The old predicate called that solved, imported only `arms_uid`/`tfstk`, and then
received TMD on every transport replay. Iframe disappearance is now
intermediate evidence only, and the cookie/target poll is independently bounded
by `_TMD_CLEARANCE_POLL_SECONDS`.

Live verification after the fix triggered TMD on the first Alibaba search:
the first drag minted a fresh target-scoped `x5sec`, and wreq replay returned
200 / 706,018 bytes of real results in 21.05s. `session.render()` independently
triggered and solved TMD, then returned the settled 2,563,704-byte search page
in 27.1s.

A budget already spent by such a wasted attempt makes a *later* request skip
its browser solve entirely, which is why a failing capture can show
`Challenge detected: tmd` with zero Baxia lines. That skip now logs at WARNING
rather than DEBUG, so the silence is explained in the log rather than looking
like the drag solver never engaging.

**Dispatch**: `challenge_type="tmd"` or `"baxia"` routes to `solve_baxia()` in `_solver.py`.

## Architecture

```
wafer/browser/
  _solver.py          # BrowserSolver: mouse replay, solve() dispatch for "baxia"/"tmd"
  _drag.py            # Baxia-specific: _find_baxia_frame, _get_baxia_geometry,
                      #   _attempt_baxia_drag (one punishment document),
                      #   _check_baxia_result,
                      #   _page_left_punish, solve_baxia
  _recordings/
    slide_drags/      # 16 full-width "slide to verify" drags (300px track, 42px handle)
    drags/            # 26 variable-width drags (32-301px, fallback for slide)
```

## Alibaba Baxia System

**Alibaba Baxia** -Alibaba's proprietary CAPTCHA/anti-bot platform. JS global: `window.__baxia__`. SDK from `assets.alicdn.com/g/baxia/baxiaCommon.js`. Also `window.initAliyunCaptcha` (Alibaba Cloud CAPTCHA 2.0).

### Modes

| Mode | Description | Solver Status |
|---|---|---|
| **Invisible** | No interaction. Behavioral scoring from device fingerprint. | N/A -passes automatically for real browsers |
| **Slider** | Drag horizontal bar full-width. Behavioral analysis only. | **Solved** |
| **Puzzle** | Drag jigsaw piece to notch in background image. CV needed. | Ready (same `find_notch()` as GeeTest) -not yet triggered live |
| **Image Restoration** | Reassemble shuffled image blocks. Needs DL/CNN. | **Deferred** -fall back to CAPTCHA service |
| **Visual Reasoning** | Rotate/select correct view. Deprecated Sept 2025. | **Deferred** -skip gracefully |

### TMD Challenge Flow

1. wreq HTTP client hits Alibaba/AliExpress → 200 with the punishment document, which names `/_____tmd_____/punish?x5secdata=...` (see "Punishment document: what was measured" below)
2. The alibaba.com search punishment captured 2026-12-02 is an ordinary HTML document (`<head>`, external and inline scripts) whose `window._config_` holds that URL as a `"url"` literal; it has no meta refresh and no inline navigation (an earlier description here, from before any capture, said "JS redirect")
3. Its scripts load the NoCaptcha SDK, which renders the slider widget
4. User drags slider → behavioral payload sent server-side
5. On success, the browser either mints a new/changed target-scoped `x5sec` or
   reaches a challenge-free exact application document
6. The outer solver replays HTTP only for `x5sec`; a challenge-free document
   without transferable clearance is returned as browser passthrough for that
   GET

#### Punishment document: what was measured

The redirect description in older notes predates any capture. Three real
captures are checked in (2026-12-02, below): the alibaba.com search
punishment, and a document and an iframe element of the AliExpress item-page
dialog. No raw body of the AliExpress search punishment is. What was
measured, 2026-07-29 (the TMD report resolved in `b673126`):

- `alibaba.com/trade/search`: HTTP 200, 89,630 characters (the note said
  bytes; the same length on 6 attempts, though per-request values in the page
  make byte-identical unlikely), no `<title>`. It names `punish`, `captcha`, `x5sec`,
  `_____tmd_____`, `slide` and `verify`; its markup was not kept then (a
  fresh capture of the same size is below).
- `aliexpress.com` search: HTTP 200, 2,387 bytes.
- The rendered DOM left at the application URL after a failed slide: ~119 KB,
  titled `Captcha Interception`.
- MTop answers in JSON (`application/json`, 531 bytes on 2026-12-01), which
  detection never sees: the content type exempts it. Callers read the issued
  URL from it.

Captured 2026-12-02. A cold wafer GET of an AliExpress item page (78,173 bytes,
200) and of a search page (886,353 bytes, 200) carried no marker and no
challenge. The same item page loaded once in Playwright MCP's Chrome (not
wafer's hardened browser) rendered normally (381,390 characters, product
title) and then showed the reCAPTCHA dialog, so the dialog exists only in the
rendered DOM. That session's console showed AliExpress's device-fingerprint and
risk endpoints refused (`ERR_CONNECTION_REFUSED`), so what triggered the
punishment is not established: this records the dialog's markup, not when it
appears.

Two dialog fixtures are checked in, in `tests/fixtures/`. The dialog document
(`aliexpress_tmd_dialog_document_2026-12-02.html`) is the real body with CRLF
line endings normalized to LF and these values redacted: x5secdata, uuid,
qrcode, rand and trid/asid (`SECDATA`, `NCTOKENSTR` and the tracker's `c1` are
copies of those). The iframe element (`aliexpress_tmd_dialog_iframe_tag_2026-12-02.html`)
is the dialog's iframe as the rendered DOM serialized it, x5secdata redacted,
in a `J_MIDDLEWARE_FRAME_WIDGET` div: the rest of that wrapper was not kept,
and the real DOM was not saved.

- The rendered DOM names the path exactly once, at character 380,131 of
  381,390: an absolute `<iframe src="https://recom-acs.aliexpress.com:443//h5/<api>/1.0/_____tmd_____/punish?x5secdata=..&x5step=2&action=captcharecaptcha&pureCaptcha=">`
  in a `J_MIDDLEWARE_FRAME_WIDGET` div, after a 关闭 (close) element,
  positioned absolutely at 370 by 480. The page's own title is the product's.
- The iframe's document, the dialog document, was HTTP 200 as observed in the
  session and is 6,114 bytes decoded (served `content-encoding: gzip`, CRLF
  line endings). Its response carries the header `bxpunish: 1`. It has no
  `<title>`, no meta refresh and no navigating script. It holds an inner
  iframe (`recaptcha=1&iframe=1&x5step=3`, protocol-relative, port 443, with
  uuid, qrcode and redirectURL parameters), the QR code and a "Click to
  feedback" link, and its `window._config_` holds `action: "captcharecaptcha"`
  and the inner URL as a string. The issued URL is the outer iframe's
  (`x5step=2`). A header-based signal (`bxpunish`) exists; detection does not
  use it.
- The inner `x5step=3` document is the splash itself (the AliExpress logo,
  "We need to check if you are a robot", the checkbox) and hosts the
  reCAPTCHA frame. It does not contain `/_____tmd_____/punish`; it names
  `_____tmd_____` only in a `/report` path and a regex.
- The structural rule alone, off every TMD host and with no URL, recognizes the
  dialog document (by its inner iframe) and a stand-in page built around the
  captured iframe element (about 380 KB of filler, the marker at about the
  real offset). The real 381 KB DOM itself was not run through it. Neither
  covers a search punishment, so the host exception stays.

Captured 2026-12-02, the alibaba.com search punishment
(`tests/fixtures/alibaba_tmd_search_punishment_2026-12-02.html`). The first
request of a cold wafer session to `alibaba.com/trade/search?SearchText=...`
(no browser solver, `max_retries=0`, `max_rotations=0`) was HTTP 200, 89,630
characters (90,731 bytes), the figure the 2026-07-29 note gave. Wafer's inline
TMD handling, which has its own cap, then warmed the session and, in that run,
the retry returned a short page (11,298 characters, no challenge), so the body
was recorded before the retry:

- No `<title>`, no meta refresh, no iframe, no frame, embed or object. A normal
  `<head>` (3 meta tags) and 12 scripts: 8 external (7 from `g.alicdn.com`,
  `awsc.js` among them, and 1 from `s.alicdn.com`) and 4 inline (a 79 KB
  obfuscated script, the `_config_` block, a language shim and the trace
  setup).
- The path appears once, at character 81,279 of 89,630 as served, in the config
  literal `"url":"/trade/search/_____tmd_____/punish?x5secdata=.."`: relative,
  no host, beside `"action": "captcha"`, `"FORMACTIOIN": "/trade/search/_____tmd_____/verify/"`
  and `"BXSTEP": "100"`. No inline script reads `_config_.url` or navigates:
  they read only `location.search`, `location.href`, `_config_.action` and
  `_config_.NCTOKENSTR`, and the obfuscated script's decoded string table has
  no `url`, `assign`, `open` or `write` (a name built at run time cannot be
  ruled out). The external scripts were not captured; they presumably act on
  the config.
- Response headers include `bxpunish: 1` (as on the dialog document),
  `cache-control: max-age=0, no-cache, no-store`, `edge-type: akamai` and
  `server: Tengine`. Every punishment captured since (2026-12-07 too) carries
  `bxpunish: 1`, and no ordinary page has: with the punish marker in a 200 it
  now decides on any host, so the Alibaba-group hosts below no longer depend on
  the structural rule when the header reaches wafer.
- The structural rule does not recognize it: there is no loading markup and
  no navigating script. The bare marker on a TMD host does. This is the shape
  the host exception exists for, and the fixture's test pins both halves.
- The fixture is the body with CRLF line endings normalized to LF and these
  values redacted: x5secdata (also copied into `SECDATA`), `NCTOKENSTR`
  (zeroed at both sites; it equals the `bxuuid` response header), qrcode, the
  `pp.enc` blob, `pp.t` and the nonce. `NCAPPKEY`, the config's vendor app key
  that every visitor receives, is kept.

Two more cold GETs of AliExpress search pages (905,021 and 873,133 characters,
200, no marker) did not trigger the AliExpress search punishment (2,387 bytes
in July). It remains uncaptured.

A TMD host is not held to a markup rule: there the bare marker decides, so a
real punishment is never returned as content. The captured alibaba.com
punishment is why: its only mention of the path is a config literal.
Everywhere else the rule is structural (`wafer/_tmd.py`), built from the
dialog captures and synthetic fixtures (`tests/test_tmd_detection.py`). Known
residuals, all off TMD hosts (on them the marker decides):

- **Other Alibaba-group hosts.** Lazada, Miravia, Daraz, aliexpress.ru and
  Goofish are not in `TMD_HOSTS`. A punishment there is recognised by its
  `bxpunish` header; if a proxy strips it, only the structural rule is left.
  Whether they serve this punishment at all is unverified, and the browser
  solver clears only the alibaba.com and aliexpress.com families, so elsewhere
  the likely result is a visible `ChallengeDetected`. Do not add hosts without
  a sighting.
- A punish URL held in one inline script and navigated to by an external
  (`src=`) script is not recognized; nor is navigation through
  `setAttribute`, `location["href"]`, a ternary or `document.write('<meta ...>')`.
- Variables are matched by name across a document's inline scripts, not by
  scope, and still count when the navigating script reassigns them first.
  Only the first 16 are remembered.
- A `.src` set counts when the script creates any iframe or frame, not only
  when it is that frame's.
- The script masker tells a regex literal from division by the token before
  it, and does not follow a template literal nested in `${...}`. A misread
  can hide a navigation or make one out of a string's contents, e.g.
  `var k = i++ / 2, s = "/ location.href = '/_____tmd_____/punish?x=1'"; // the "quote`,
  ``var x = `${"`"}`; var y = "location.href = '...'"; // the "quote`` or
  `if (ok) /"/.test(s); var y = "location.href = ..."`.
- html.parser ends a script at its first `</script`. A browser does not while
  a string in the script holds `<!--<script>` (the script's double-escaped
  state), so markup after it, such as `</script><iframe src=...>`, is read as
  a load the browser never makes.
- `<noscript>` content (a meta refresh, a `<script src>`) and dead code are
  read, though a browser with scripting on never acts on them.
- Comment edge cases where html.parser and browsers part ways (`<!--> -->`)
  can hide or expose markup.
- A scheme without slashes (`https:host/...`) is not a target.
- HTML inside an SVG `<foreignObject>` is not read. Outside it, SVG and
  MathML content loads nothing, except the tags that end it in a browser
  (`<meta>`, `<embed>` and the rest of the HTML standard's breakout list).
- Only the first 512,000 characters are read (`MAX_PARSE_CHARS`), and
  `wafer._base` reads the issued URL from the same head, so a longer body is
  judged on its head. A script the cap cuts is read up to the cut, as its end
  tag lies beyond. One still open at the document's real end is not: the HTML
  standard marks it already started, and a browser never runs it.

#### MTop reCAPTCHA punishments (`action=captcharecaptcha`)

AliExpress MTop (`acs.aliexpress.com/h5/<api>/<version>/`) answers a session
it distrusts with `FAIL_SYS_USER_VALIDATE` and an issued URL of the form
`/h5/<api>/<version>/_____tmd_____/punish?x5secdata=..&x5step=2&action=captcharecaptcha`
(observed 2026-10-05, including on the token-bootstrap request itself, so no
`_m_h5_tk` is minted until it is solved). Two properties of this shape matter:

- **It carries no callback.** The retry target is the endpoint its path names
  (`_baxia_punish_mtop_endpoint`) on the AliExpress host that issued it, for a
  well-formed MTop API at a numeric version. Before this, `_tmd_retry_target`
  returned None, the fresh x5sec was never looked for, and every successful
  solve was reported as a failure.
- **The checkbox usually auto-passes and TMD tears the widget down at once.**
  It consumes the token, loads `/_____tmd_____/page/third_validate_close_page`
  and navigates to `www.aliexpress.com/` about a second after the click, before
  `aria-checked` can be read. Under TMD (`protocol_completion_is_intermediate`)
  a torn-down anchor after our click hands off to the outer x5sec gate, which
  stays authoritative; generic reCAPTCHA callers never take that path. Waiting
  on for a token instead spent the whole budget (150 s) and pre-empted the
  gate. Live: solve plus clearance in ~7 s, MTop then answers `SUCCESS`.
  Measured order after the click: `reload` returns `nocaptcha`, `userverify`
  returns a token, the anchor detaches, and only then does
  `/_____tmd_____/validate` set `x5sec` (domain `.aliexpress.com`, path `/`),
  about 130 ms later. The gate's bounded poll covers that gap, so detachment
  is safe to hand off on. Google's verdict is logged at hand-off
  (`google_verdict=`) but is not required: the body read can lose the race
  with the teardown, and one in-page dialog solve below cleared with no
  accepted verdict recorded.
- **A rendered page carries it in place.** `session.render()` of an AliExpress
  item page shows the punishment as a dialog iframe
  (`recom-acs.aliexpress.com//h5/mtop.relationrecommend.aliexpressrecommend.recommend/1.0/_____tmd_____/punish?..&action=captcharecaptcha`)
  while the main frame stays on the item URL. With no issued URL to trust,
  dispatch reads the action from that child frame
  (`_tmd_recaptcha_frame_present`); a Google frame alone never counts, and an
  issued slider URL is never overridden. Before this the slider solver waited
  out the whole render budget for a widget that never exists. Live: the item
  page renders hydrated (~370 KB, `runParams`, no TMD) in ~20 s.
- **The image grid hands off the same way.** Under TMD, a widget torn down
  after a submitted Verify is a `torn_down` outcome in both post-Verify
  windows and goes to the outer gate instead of reloading a grid that no
  longer exists. Observed live (2026-10-05, fetchaller's product read of
  item 4000085910726): Google escalated to 4x4 grids, the third Verify's
  `uvresp` was `continued` (so the protocol hand-off could not fire), TMD
  tore the widget down, `torn_down` handed off, and the gate found a new
  `x5sec`; the product came back in 59.5 s.

##### Priming, timezones, and MTop acceptance (closed 2026-10-25)

`browser_prime(True)` means scoped browser state was imported. It does not
mean that an application accepted that state. AliExpress's homepage can set
`_baxia_sec_cookie_` and `_m_h5_tk` without a visible challenge, while a
subsequent signed MTop call still returns `FAIL_SYS_USER_VALIDATE`. JSON
responses are not automatically challenge-checked; callers must inspect the
MTop `ret` and validate the returned product.

The original 2026-10-08 investigation overgeneralized a small comparison:
four primed Toronto-clock calls passed and four UTC-clock calls were
challenged, but later both Toronto-clock calls in the consumer's image were
challenged. On 2026-10-09, fresh unautomated Chrome profiles also drew the
challenge while the user's established profile reportedly passed. Those
observations did not isolate which saved state mattered or establish that
every fresh profile would be challenged. Claims that a timezone guarantees
success, or that the failure was an IP-wide condition, were not established.

Current-code retest, 2026-10-25: fresh headed browser contexts, empty HTTP jars,
no cookie cache, explicit HTTP calls spaced at least six seconds apart, product
`4000085910726`, wreq 0.13.0 and Patchright 1.59.1. Docker used the original
`fetchaller-mcp:test` linux/amd64 image under Apple Silicon emulation, with
Xvfb/JWM, Chrome for Testing 154.0.8037.92, and the current wafer source mounted
read-only. Native macOS used Chrome 155.0.8059.85; wreq's newest profile was
Chrome154, so wafer logged the version mismatch. No personal browser state
was read or imported.

| Environment | Browser timezone | Prime | First signed product call |
|---|---|---|---|
| Native macOS | America/Toronto | True; Baxia and signing cookies present | `SUCCESS`, about 61 KB of data, expected product ID |
| Native macOS | UTC | True; Baxia and signing cookies present | `FAIL_SYS_USER_VALIDATE` |
| Original Docker image | America/Toronto | True; Baxia and signing cookies present | `SUCCESS`, about 61 KB of data, expected product ID |
| Original Docker image | UTC | True; Baxia and signing cookies present | `FAIL_SYS_USER_VALIDATE` |

A browser-side `Intl.DateTimeFormat` probe in the container confirmed
America/Toronto (offset 240 minutes) and UTC (offset 0). These are measured
outcomes, not acceptance rates or a guarantee about the next request. They
show that priming and the timezone option still work in the previously
reported environment, and that a fresh profile can return product data.

The native UTC recovery check then exercised the actual failure path: the
primed signed call was challenged, `browser_solve_challenge(issued_url, "tmd")`
completed the issued reCAPTCHA, the signing token remained present, and the
signed retry returned `SUCCESS` plus the expected product ID in 36.7 seconds
total. The same UTC prime/challenge/recovery flow in the original Docker image
also solved a real image grid, retained the signing token and returned the
expected product in 51.5 seconds. Both live repro processes exited zero only
after validating that result. The caller must reread the signing token after
recovery and bootstrap again if none is present; a successful state import
alone is not product success. Solving may still exhaust the caller's deadline.

`BrowserSolver(timezone=...)` sets `TZ` for the browser process. An inherited
UTC clock logs a one-time configuration warning, without claiming that UTC
must fail or that changing it must succeed. Keep the explicit issued-URL
solve-and-retry path even when priming with the intended clock.

The live repro now takes `--timezone` and optional `--recover`, uses no cookie
cache, spaces HTTP requests, and exits nonzero unless both MTop `SUCCESS` and
the expected product ID are observed. Previously it exited zero even when
its last log line reported rejection:

```bash
uv run python tests/live_mtop_recaptcha.py prime --timezone America/Toronto
uv run python tests/live_mtop_recaptcha.py prime --timezone UTC --recover
```

The timezone investigation is closed: the reported container can return
product data, and its challenged requests can recover through the existing
solver. The defects addressed here were the unconditional acceptance claims
and a live diagnostic that reported process success for rejected MTop calls.
No transport or cookie-import regression was reproduced. Persistent browser
state remains a separate proposal; it is not required for either successful
path observed above.

A TMD solve used to empty the session's jar: the client rebuilt after the
identity pin started a fresh one, so an MTop `_m_h5_tk` set over HTTP was gone
and the signed retry answered `FAIL_SYS_TOKEN_EMPTY` (fetchaller, 3 runs). The
rebuild now keeps the jar, and the browser's cookies replace same-name ones.

`browser_prime` used to return `False` here although it had imported the
cookies: the homepage shows no challenge, so the solver hands back a
passthrough document rather than a solve. It now returns `True` when the
passthrough imported cookies for the origin (`state_only` in
`_try_browser_solve`; live, `True` with `SUCCESS` after it). `True` still says
nothing about MTop's answer.

The MTop API name in a punishment path is not a family marker. An inventory
of the MTop calls live AliExpress pages make (2026-10-05) found
`mtop.ae.cookie.render` and `mtop.relationrecommend.aliexpressrecommend.recommend`
on `acs.aliexpress.com`, and the latter on `recom-acs.aliexpress.com`, which
issued the dialog punishment. The parser used to require `mtop.aliexpress.*`
on AliExpress, so a callback-less punishment for the first two returned None
(the original bug again), and the `recom-acs` one was retried verbatim as a
non-punishment URL. Now any well-formed `mtop.<a>.<b>...` name parses and only
an API naming the other family (`mtop.alibaba.*` on AliExpress, and the
reverse) is rejected. The retry target keeps the issuing host. Live: the
captured `recom-acs` dialog punishment, solved through
`browser_solve_challenge`, retried
`https://recom-acs.aliexpress.com/h5/mtop.relationrecommend.aliexpressrecommend.recommend/1.0/`
and found a new `x5sec` in 5.7 s. Callback-less Alibaba punishments still fail
closed: none has been observed.

Wafer is normally invoked with the original application URL whose response
contains the punishment redirect. That immutable URL is the exact retry
target. If it is invoked with an ACS punishment URL instead, the callback must
pass the strict same-family parser; arbitrary non-punishment ACS URLs remain
invalid. The one exception is the callback-less AliExpress MTop punishment
above, whose retry target is the endpoint its own path names on its own host.

##### `FAIL_SYS_TRAFFIC_LIMIT` after a solved MTop punishment (2026-12-11)

fetchaller's product read of item 1005012376145506 (wafer 0.7.22 with wreq
0.13.0, and the 0.8.0 candidate with wreq 0.13.1; macOS, headed, Chrome
159.0.8154.59), 17:27-17:29: a cold signed `pdp.pc.query` drew
`FAIL_SYS_USER_VALIDATE`, `browser_solve_challenge` cleared the issued
reCAPTCHA (4 and 9 cookies imported), the token bootstrap answered
`FAIL_SYS_TOKEN_EMPTY` with a token, and every signed call after it
(`pdp.pc.query`, `itemdetail.pc.asyncPCDetail`, `itemdetail.msite`) answered
`FAIL_SYS_TRAFFIC_LIMIT`. From 18:19 the same flow got `SUCCESS` from
`pdp.pc.query`, as a 17,525-byte stub: `result` holds only `GLOBAL_DATA`,
whose `globalData` has `bigBossBan: true`, `errorCode: SITEM_BAN_NO_AVAIL_SKU`
and "Sorry, this item's currently unavailable in your location.", asked in
US/USD and in CA/CAD alike. `asyncPCDetail` 77 ms later answered
`FAIL_SYS_TRAFFIC_LIMIT::流量限制`.

Measured with wafer's scratch build (wreq 0.13.1, Patchright 1.64.4, the same
Chrome headed), each request at least two minutes after the one before:

| Time | Request | Result |
|---|---|---|
| 17:44 | wafer bootstrap, empty jar | `FAIL_SYS_USER_VALIDATE` and an issued URL; Set-Cookie `x5secdata` (Max-Age 20, `Domain=aliexpress.com`) and `x5sectag` (Max-Age 60, host-only) |
| 17:46 | that issued URL, solved 127 s later | expired: the punishment document (`bxpunish: 1`) deleted `x5secdata` and went to `/_____tmd_____/undefined` ("Captcha Interception"), no reCAPTCHA |
| 17:48 | `render()` of the item, fresh context | the page's own `pdp.pc.query` answered `FAIL_SYS_TOKEN_EMPTY`, then `SUCCESS` (60,781 bytes) with no challenge; eight other `acs` APIs `SUCCESS`; `recom-acs` `recommend` drew `FAIL_SYS_USER_VALIDATE`, solved in place, retry `SUCCESS` |
| 17:51 | wafer signed `pdp.pc.query`, fetchaller's payload, that render's cookies | `SUCCESS` (its `result` was not recorded) |
| 17:54 | `render()` of the homepage, fresh context | `_baxia_sec_cookie_` on a request 0.55 s after the document, `cna` 1.86 s after; its MTop calls `SUCCESS`, `recom-acs` punished and solved in place |
| 18:24 | `render()` of the item, fresh context | the page's own `pdp.pc.query`: `SUCCESS`, 60,781 bytes, `result` with `PRICE`, `SKU`, `SHIPPING`, `PRODUCT_PROP_PC` and 23 more modules |
| 18:27 | wafer signed `pdp.pc.query`, fetchaller's US payload, that render's cookies | `SUCCESS`, 17,566 bytes: the ban stub |
| 18:29 | the browser itself, same context: fetchaller's US payload and parameters, signed with its own token | `SUCCESS`, 17,525 bytes: the same ban stub |

What this settles:

- The stub answers the request, not wafer. The browser sending fetchaller's
  payload with its own token and every cookie it held (x5sec,
  `_baxia_sec_cookie_`, `cna`, `ali_apache_id`, the `xman_*` set,
  `aep_usuc_f`) got the same stub as wafer with those cookies, while the
  page's own call five minutes earlier got the full answer.
- The page's call differs in its parameters and payload: `type` and
  `dataType` `originaljsonp` with a `callback`, `timeout=15000`, and `data`
  with `_lang` `en_CA`, `_currency` `CAD`, `country` `CA`, empty `province`,
  `city`, `channel`, `pdp_ext_f`, `pdpNPI` and `sourceType`, and more (362
  characters in all; the probe cut the tail). It is a script load: `Accept:
  */*`, `Sec-Fetch-Dest: script`, `Sec-Fetch-Mode: no-cors`, `Sec-Fetch-Site:
  same-site`, Referer `https://www.aliexpress.com/`, no Origin, no `bx-*`
  header. It carries `ali_apache_id`, `xman_us_f`, `xman_f`, `xman_t`,
  `acs_usuc_t`, `aep_usuc_f`, `_baxia_sec_cookie_` and the token pair (all
  `Domain=.aliexpress.com`), and no `cna`, `isg`, `tfstk` or x5sec. Its token
  comes from its own bootstrap 196 ms earlier, as fetchaller's does.
- `_lang` decides it (fetchaller, six variant reads, 18:42-18:43): MTop takes
  the location from `_lang`'s region, not `country`. `_lang: en_CA` with
  `_currency: CAD` and `country: CA` got the full product; the page's own
  payload with `_lang: en_US` and `country: CA` got the stub; `ext`, `province`
  and `city` made no difference. The item is not sold to the US, and the
  caller always sent `en_US`; item 1005006121923099 is, which is why the same
  payload was answered in full on 2026-12-10 and at 05:08 on 2026-12-11.
- Neither page calls `asyncPCDetail` or `msite`, so there is no browser
  answer to compare theirs with.
- `FAIL_SYS_TRAFFIC_LIMIT` on `pdp.pc.query` was seen only at 17:27-17:29;
  imports of the same size (5 and 4, 10 and 9 cookies) got the stub from
  18:19. What changed in between was not found.

Pacing does not explain the refusals. The four GETs after the 17:27 solve
(17:27:28.234 to .606) were all the caller's: its token bootstrap, then
`pdp.pc.query` 232 ms later, then the two fallbacks; `browser_solve_challenge`
sends no request of its own. The item page signed 15 MTop calls in its first
0.68 s (12 on `acs`, its own bootstrap then `pdp.pc.query` 194 ms later), the
homepage 11 in 0.30 s, and all were served but the punished `recom-acs` call.
fetchaller's bootstrap-then-product pairs were served 239 ms apart
(2026-12-10) and 161 ms apart (2026-12-11 05:08).

A first change made the solve wait for `_baxia_sec_cookie_` before reading the
browser's cookies, on the theory that the retry lacked it. It did not: the
18:19 and 18:20 reads both logged the cookie present at the clearance (the
punishment page sets it), and the change was reverted.

Also measured: the punishment document deletes `x5secdata` in the browser,
while the session's jar keeps its copy from the MTop answer until its 20 s
lapse. The refused retries came both inside and after that window (8 s and
21 s), and the 2026-12-10 success came inside it, so it is not the cause.

### Selectors

```
#nc_1_n1z      -SPAN.nc_iconfont.btn_slide (42×30px handle)
#nc_1_n1t      -DIV.nc_scale (300×34px track)
#nc_1__bg      -DIV.nc_bg (fill bar, width grows with drag)
#nc_1_wrapper  -DIV.nc_wrapper (300×34px)
#nocaptcha     -DIV.nc-container
.nc-lang-cnt   -SPAN "Please slide to verify"
```

### Triggers

- **IP frequency**: 4,000 req/hour or 10,000/day from same IP
- **Device frequency**: 150 req/hour or 400/day from same device fingerprint
- **Virtual environment**: VMware, VirtualBox, Hyper-V, Parallels detected
- **Init timing**: JS must run 2+ seconds before interaction (enforced server-side)

## Key Decisions

### Native Browser Identity and Continuous Input

Baxia NoCaptcha SDK checks `navigator.webdriver` and auto-rejects any interaction from automated browsers, regardless of mouse behavior quality.

**Fixes**: `--disable-blink-features=AutomationControlled` makes
`navigator.webdriver` return `false` via a native `[native code]` getter. The
recorded approach path joins the first hover sample rather than jumping from
the handle to it, and mousedown is emitted only after the recording's
timestamp and coordinate have been replayed. No JS stealth injection is
needed. System Chrome headful provides real plugins, WebGL, permissions, and
voices natively.

**Previous approach (removed)**: Route interception injected JS overrides into every document response. This was actively harmful -the `() => false` arrow function was detectable via `toString()`, and route interception broke WAF iframes (DataDome WASM PoW, CSP, SRI).

### Authoritative Result Detection

Widget text/classes, iframe disappearance, and an unchanged application URL are
intermediate signals only. Transport replay requires:

- a new/changed, non-empty, unexpired `x5sec` whose domain and path apply to
  the exact original application URL (or the strictly parsed callback when the
  solver was explicitly given a punishment URL).

An exact application target/callback whose main DOM no longer detects as TMD
can instead be captured as browser-only content for a GET. It is not treated as
transferable clearance. Arbitrary navigation away from the punishment page
(including login, error, captcha, or cousin-domain URLs), a missing iframe with
punishment markup still present, and a small transition shell are not success.
The outer TMD gate repeats the cookie-scope check against the original
application target, Alibaba's strict callback, or AliExpress's native MTop
endpoint as appropriate; cookies never cross those domain families.

The application target may come back with parameters added, and still counts:
same scheme, host, port and path, and every issued parameter with its value
(`_url_extends`, compared decoded). After an accepted slide Alibaba's search
lands on the issued URL plus `has4Tab` and `tab`, about 1s after release.
Demanding an exact URL logged every such accept as "pending" until the gate's
`x5sec` check caught up, and an accept that minted no new `x5sec` could not be
captured at all (2026-10-08). The strict callback still has to match exactly.

### Widget Destruction = Rejection

When Baxia rejects a drag, it can remove all `#nc_1_*` elements and expose a
short rotating SDK error code before recreating the widget. Result checks
detect that bounded error marker even when rejection happens before any handle
or movement appears; arbitrary page text and challenge URLs are never logged.

Invasive structural/event screenshots and event-contract listeners are off by
default. They require `WAFER_BAXIA_DIAGNOSTICS=1`; screenshots additionally
require an absolute `WAFER_BAXIA_DIAGNOSTIC_DIR`.

### Wall-Clock Timing

CDP `page.mouse.move()` has ~8-10ms overhead per call. With 300+ events per
recording, naive per-event sleep inflated 5s recordings to 13s+.
`_replay_path`/`_replay_drag` therefore track `time.monotonic()` from start
instead of accumulating per-event delays. A rejected punishment document is
one-use, so it receives exactly one genuine recorded drag. For a sufficiently
long request, the transport creates up to three fresh browser contexts and
fairly partitions the remaining deadline among them while reserving up to 15
seconds for authoritative native-HTTP replay. A bounded solver-level history
excludes rejected recordings across those contexts.

## Behavioral Detection Signals

7 signals Baxia's ML model analyzes during drag:

1. **Trajectory shape** -humans curve slightly (hesitation arc, approach curve). Straight-line ratio ≈ 1.0 = bot.
2. **Speed distribution** -asymmetric bell: slow start, peak middle, decelerate at end. Symmetric = bot.
3. **Overshoot + correction** -humans drag past target then correct. Absence = bot signal.
4. **Y-axis wobble** -small vertical deviations throughout. Zero variance = bot.
5. **Timing irregularity** -micro-pauses, hesitations, bursts. Fixed intervals = bot.
6. **Acceleration profile** -smooth, continuous. High-frequency noise = bot.
7. **Micro-jitter during pauses** -hand tremor at 3-25 Hz. Entirely absent in bots.

All 7 naturally present in recorded human trajectories from mousse -but only
if replay preserves them.

### Signal 3 was being replayed away (fixed 2026-07-31)

`_replay_drag` clamped **every** pressed pointer sample to the slider interval,
when only the release coordinate needs constraining. All 15 original slide recordings
overshoot the endpoint and correct back (2-11% of their pressed samples,
0.2-8.4px past at a 258px track); the clamp flattened every one, so wafer's
drag decelerated onto the endpoint and never passed it -the exact absence
signal 3 looks for. The handle pins at the track maximum either way, so the
overshoot only ever changed the pointer trace, never the result.

Alibaba began rejecting every drag with a rotating `sdk_error_code` while the
drag itself was mechanically perfect: trusted events, full 258px travel,
`max_fill=279`, correct geometry. Restoring the overshoot took live gated
`alibaba.com/trade/search` from 0/2 requests (0/6 drags accepted) to 4/5
requests. Constrain only the final release sample.

When a drag is refused with the mechanics provably correct, suspect the
replay pipeline flattening a signal this list says humans emit -not geometry.

### The slide corpus was recorded at puzzle-drag pace (fixed 2026-07-31)

A human slide captured on the live Alibaba widget and **accepted by the SDK**:

| | Human | Shipped corpus |
|---|---|---|
| Pressed duration | 0.76s | 3.07-5.42s |
| Speed | 421 px/s | 48-84 px/s |
| Release | rx 1.26 (64px past travel) | clamped to 1.0 |
| Event rate | 44/s | 34-49/s |

Event *rate* matched, so this was never sampling -the corpus is simply ~7x
too slow. `mousse/README.md` specifies slide mode as "confident and fast";
the recordings did not follow it and nothing checked. wafer was replaying
mis-recorded data faithfully.

`_replay_drag(full_track_slide=True)` (set only at the Baxia call site) compresses
the **pressed** phase into `_SLIDE_DRAG_SECONDS` and subsamples to
`_SLIDE_EVENT_RATE`. The pre-mousedown hover is untouched: it is deliberate
thinking time and the human's was a comparable ~1s. Subsampling is
load-bearing, not cosmetic -CDP move dispatch costs ~8-10ms, so a 250-event
drag cannot physically be emitted in 0.76s and the compression would silently
not happen. Live traces show `drag_scale` 0.127-0.170, `keep_every` 4-7.

Mousse now rejects a take outside 0.35-1.40s at record time. Re-recording the
corpus at true slide pace is the durable fix; compression of the old traces is
the interim one. Result after the change: a 10-query burst returned 10/10 real
result pages, TMD triggered and solved on the first request and the earned
`x5sec` replayed for the remaining nine at ~2s each.

### Both changes are scoped to full-track slides

`_replay_drag` is shared with GeeTest/PerimeterX puzzle drags, so BOTH the
speed compression and the unclamped release ride the single
`full_track_slide=True` flag set at the Baxia call site. Neither reaches
`solve_drag`.

That scoping is load-bearing, not tidiness. A placement drag aims at a
CV-computed notch offset with no physical stop, and 6 of the 26 shipped
puzzle recordings in `_recordings/drags/` release past their own target (up
to rx=1.074). An unconditional clamp removal would drop the piece past the
notch and silently regress GeeTest, whose 12/12 live result predates this
work. The pressed-pointer clamp is therefore still applied on the default
path; only a full-track slide, whose handle pins at the track maximum, is
exempt.

### Where an accepted slide lands (2026-12-07)

On an application page there is no punishment callback to wait for, so wafer has to
recognise the destination. Alibaba's search redirects `/trade/search?SearchText=...` to
`/search/page`, at one of two moments:

- before the slider: it is shown at `/search/page`, and the accept reloads that address;
- after it: it is shown at the issued URL, and the reload redirects.

Only the issued URL (plus added parameters) counted. The first case could never succeed;
the second succeeded only when a poll read the DOM between the accept and the redirect's
commit, which Patchright 1.59 allowed and 1.64 did not. Both logged "result remained
pending after release" while the browser held 1.4 MB of results. `_baxia_arrivals` now
also accepts the slider's own address and where a redirect from it or from the issued URL
lands, on the issued host, never a punishment path. The slider must still be gone and the
document free of the punishment marker.

A "pending" verdict is therefore not evidence of a refusal: read the page before saying so.

### Do not retry inside a rejected document

Lines above describe Baxia destroying and recreating the widget, which reads
as an invitation to retry in place, and `_attempt_baxia_drag` defaults to
`max_attempts=5`. `solve_baxia` deliberately passes 1.

Measured 2026-07-31 at `max_attempts=2` over 5 live gated requests: the reset
poll does find a recreated handle at `left == 0`, and **every** in-widget
attempt 2/2 was rejected. Every success came from attempt 1 in a fresh browser
context. Failure latency doubled (~67s to ~120s) because the retry spent the
deadline that pays for the fresh context. The document is spent for clearance
even though the widget looks alive.

## Test Infrastructure

- **Mock**: `tests/mocks/baxia/slide.html` -canvas-generated slider, exact Baxia dimensions
- **Demo**: `tests/demo_baxia_solve.py` -offline solve against mock
- **Live test**: `tests/live_baxia.py` -triggers TMD via wreq, solves with Patchright
- **Recordings**: 16 slide_drags in `_recordings/slide_drags/`. slide_001-015 are the
  original mis-paced takes (3-5.4s, 196-380 events); slide_016 is the live human
  reference (0.76s, 87 events). Replay compresses the former toward the latter.
