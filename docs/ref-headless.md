# Browser Fingerprint Overrides

Every override BrowserSolver applies to Patchright/Chrome, organized by mechanism. Includes research log of failed approaches at the end.

## Headless identity in every target (2026-10-05)

Measured on Chrome 154.0.8037.98, Patchright 1.59.1, macOS 26.6.2 on an Apple
M4, against a local server, by `tests/test_headless_leaks.py`. A page there
opens a cross-site iframe, an iframe nested back on the top site (A->B->A), a
worker inside the iframe, and a dedicated, a shared and a service worker. Each
reports `navigator.userAgent`, `userAgentData` with high-entropy hints,
`navigator.languages`, and per frame devicePixelRatio, screen, colorDepth and
outer size. The server records every request's `User-Agent` and `sec-ch-ua*`
headers, with high-entropy hints opted into through `Accept-CH`. Headed
Chrome with no hardening is the reference.

Released v0.7.1 leaked in both solver modes:

| Surface | Headless | Headed, after preflight or a first solve |
|---|---|---|
| Service worker `navigator.userAgent`, `sw.js` fetch, worker fetches | `HeadlessChrome/154.0.0.0` | correct |
| Shared worker `navigator.userAgent` and fetches | `HeadlessChrome/154.0.0.0` | correct |
| Cross-site iframes, nested iframes, iframe workers | `architecture: x86`, `platformVersion: 10.15.7`, in JS and in `sec-ch-ua-*` | same |
| Cross-site iframe screen / colorDepth | `800x600` / 24 under a `2560x1440` / 30 top document | correct |
| devicePixelRatio | top 2, cross-site iframe 1; an A->B->A page drops the top to 1 too | correct |
| `navigator.userActivation.hasBeenActive` | `true` on a page nobody touched | correct |

Where each came from, and what fixes it:

- **`HeadlessChrome` in workers.** Chromium builds it into its own default UA
  whenever the `--headless` switch is present
  (`components/embedder_support/user_agent_utils.cc`, `GetUserAgentInternal`).
  A context-level `user_agent=` never reaches service workers (Patchright's
  `crServiceWorker.js` applies no UA) or shared workers (Patchright detaches
  them on attach). A per-target `Network`/`Emulation.setUserAgentOverride`
  fixes a service worker's fetches but not its `navigator.userAgent`, which is
  fixed when the worker starts. Only `--user-agent` on the command line
  reaches them, so `hardened_launch_config(user_agent=...)` adds it for
  headless launches, and BrowserSolver reads the UA from a first launch and
  relaunches with it.
- **The cost of `--user-agent`.** Chromium deliberately sends only low-entropy
  client hints for a command-line UA (same file, `GetUserAgentMetadata`: "For
  users providing a valid user-agent override via the command line"). Every
  target therefore gets the full metadata from CDP: the page directly, and
  iframes, dedicated workers and service workers through auto-attach on the
  page's session (unflattened, paused until their overrides are in, nested
  iframes recursively).
- **Service and shared workers are not held by pausing them.** Patchright
  resumes every service worker the moment it attaches (`crServiceWorker.js`
  sends `Runtime.runIfWaitingForDebugger` in its constructor) and detaches
  from shared workers at once, and a worker starts on the first resume from
  any client. With wafer's handler delayed 400ms, 15 of 15 service workers
  read the launch's empty high-entropy hints. Acknowledged overrides are no
  proof either: a worker reads `navigator.userAgentData` from whatever its
  own inspector holds at that moment (`WorkerGlobalScope::GetUserAgentMetadata`),
  and its start parameters carry Chrome's default metadata
  (`service_worker_version.cc`, `shared_worker_host.cc`).
- **Service workers are held by the main-script throttle.** Chromium holds a
  new service worker's script fetch until every flattened session
  auto-attached under the registering page resumes it
  (`ThrottleServiceWorkerMainScriptFetch`); an unflattened session never gets
  one (`TargetHandler::Session::IsWaitingForDebuggerOnStart` needs a
  `devtools_session_`, set only for flattened sessions). So a second page
  session auto-attaches service workers flattened, an unflattened session
  from the browser applies the override, and detaching the flattened one
  releases the fetch. The override queues and is in place before the script
  runs: 0 of 10 wrong with the 400ms delay, and the live suite went from 2-4
  failing runs in 10 to 0 in 10. Service workers registered by a cross-site
  iframe get no throttle and are held by their script fetch instead (see
  "Partly covered" below).
- **Shared workers are held by their script fetch.** Chromium has no
  main-script throttle for them and attaches them to no page, so they are
  found through a browser session (only flattened auto-attach is allowed
  there) and overridden through an unflattened `Target.attachToTarget`. What
  holds one is its script fetch: the browser session intercepts every request
  of type `Other` (`Fetch.enable`, request stage), and Chrome reports a worker
  script's `networkId` as the worker's own target id, so each fetch is matched
  to exactly its worker and held until that worker's override is sent. Every
  other request is continued at once. Chrome announces the worker before its
  script fetch starts (every attach arrived first, measured), so the hold is
  in place when the fetch pauses. Measured on the real code path (2026-10-06,
  20 shared workers on one script URL, each reading `fullVersionList` at
  once): with wafer's override delayed 400ms, 60 of 60 read it empty without
  the hold and 0 of 60 with it, sync and async; async at normal speed went
  from 33 of 100 without it to 1 of 900 with it. Opening the unflattened session
  emits a second attach event reporting the worker paused; detaching that
  session drops its override, so repeat attaches are ignored by target id.
  With the driver preload (next bullet) the pause holds the worker by itself;
  the fetch hold stays for a driver started without it, where it still holds
  a worker whose script comes over the network.
- **Patchright's resume, and the driver preload that removes it.**
  Patchright detaches from a shared worker only after its
  `Runtime.runIfWaitingForDebugger` is answered (`crConnection.js`,
  `detach`), and Chrome queues that resume until the worker exists
  (`devtools_session.cc`, `DispatchProtocolMessageInternal` falls through to
  the agent). Patchright's session attaches first, so its resume is flushed
  ahead of wafer's override, the pause on start quits on the first resume
  (`worker_thread_debugger.cc`), and `getHighEntropyValues` copies the
  metadata synchronously when called (`navigator_ua_data.cc`). Nothing wafer
  queues overtakes it: waiting for the override's acknowledgement, a
  `Debugger.pause`, and a `beforeScriptExecution` instrumentation breakpoint
  each left the same 5 in 400 wrong, though the pause or breakpoint fired on
  85-99% of workers. And a `blob:` script is loaded through the blob URL
  loader factory directly, which DevTools interception never wraps
  (`worker_script_fetcher.cc`, `CreateScriptLoader`), so the fetch hold
  cannot reach a blob worker at all: 13 of 100 empty under async and 18-20
  of 100 under sync at normal speed, 10 of 10 with the 400ms delay. The fix
  is to keep Patchright off shared workers: `hardened_driver_env()` starts
  the driver with `NODE_OPTIONS=--require _driver_preload.js`, which adds a
  filter to the root session's `Target.setAutoAttach` excluding
  `shared_worker` (and otherwise Chromium's default: exclude `browser` and
  `tab`, `target_handler.cc`). wafer's browser session is then the only one
  that pauses them, and it resumes each through the session that carried the
  override, so the worker processes the override first. Measured
  2026-10-06 on chewy.com's real sensor worker (a `blob:` shared worker that
  calls `getHighEntropyValues` with `fullVersionList`, `platformVersion` and
  `architecture` as soon as a page connects): 17 of 100 empty under sync and
  15 of 100 under async before, 0 of 100 each after, 0 of 10 with the 400ms
  delay, and through `BrowserSolver.render` 6 of 60 before, 0 of 60 after.
  The live suite, with a `blob:` shared worker asserted strictly, passed 10
  runs in 10. BrowserSolver starts its driver this way; callers driving their
  own Playwright wrap their start in it. Without a wafer session nobody
  pauses a shared worker, so headed Google Chrome, which gets no override, and
  unhardened pages run them at once. A headed Chrome for Testing or Chromium
  does get one, and its shared and service workers are held for it as
  headless ones are. Until 2026-12-12 they were not: the page said Google
  Chrome and the worker Chromium, in every container, and Akamai's script on
  www.ebay.com asks both. `TestHardenedDriverEnv` runs the installed driver's own
  `crConnection.js` under the preload, so a Patchright upgrade that moves what
  it patches fails there rather than silently restoring the race. Dropping
  `--user-agent` instead would give full high-entropy hints natively (0 of
  300 empty) but `HeadlessChrome` in `navigator.userAgent` in 300 of 300.
- **The preload also keeps the driver alive through a detached element.**
  Patchright's `ElementHandle.evaluateExpression` (javascript.js) starts an
  element adoption into the evaluation's world and never awaits it; when the
  page navigates during the call, that `DOM.describeNode` rejects with nothing
  handling it, and Node's default for an unhandled rejection ended the whole
  driver. A dead driver ends the sync dispatcher, so the worker's pending call
  spins forever and every later solve timed out behind it (Alibaba's slider
  navigating mid-poll, 179s, 2026-10-08). The preload drops unhandled CDP
  `ProtocolError`s (a target or context that is gone) and re-throws anything
  else. If a driver still dies under a busy worker, `BrowserSolver` logs one
  ERROR and refuses later work at once instead of queuing it.
- **The preload bounds input Chrome never answers.** An `Input.dispatch*`
  command answers once the renderer has handled the event, and one in flight
  when the frame it went to is torn down is never answered. On mouser.com,
  DataDome's interstitial is a full-page iframe; when it clears, the page
  reloads and the iframe is removed at the commit, and a `mouseMoved` sent
  4-14 ms before that commit never returned (2 of 16 capped solves on macOS,
  0.7.11 and the working tree alike, 2026-11-04). Playwright waits for the
  answer with no deadline, so the solve sat in `mouse.move` until its own
  timeout and the browser was killed to recover the worker. The preload's
  `CRSession.send` wrapper takes an input command (`Input.dispatchMouseEvent`,
  `dispatchKeyEvent`, `dispatchTouchEvent`, `dispatchDragEvent`,
  `insertText`) as answered after 3s; Chrome's own answer or error still
  comes through when it arrives first, and nothing else is bounded. Measured
  acks over 1,467 events: median 11 ms, 99.9th percentile 303 ms, slowest
  354 ms. A slower renderer only means the next event is sent before the last
  was acknowledged, which Chrome queues in order, as it does a real mouse's.
  The hangs came only with a `max_response_size` set (0 of 19 solves
  uncapped, 5 of 29 capped); why the cap's extra `Network.enable` session
  moves the odds is not known.
- **Which solver sites use shared workers** (headless, 2026-10-06).
  realtor.com started one and chewy.com two, all from `blob:` URLs;
  Cloudflare, DataDome (allegro.pl, idealista.com), Imperva, AWS WAF and
  Shape started none. Kasada's worker on both reads `navigator.userAgent`,
  `platform`, `userAgentData.platform` and `languages`, which match the page
  even when the override loses (10 of 10 with the 400ms delay); chewy's
  second worker is the sensor above. Headed Chrome has no `--user-agent`, so
  its workers carry Chrome's own full metadata. v0.7.1 got every shared
  worker wrong in headless, `HeadlessChrome` in its UA included.
- **A shared worker created again resumes through wafer's session.** When a
  shared worker closes and a page creates it again (same name and URL),
  Chrome reuses its agent host while wafer's session is attached: the target
  id stays, no attach is announced, and the worker starts paused for that
  session (`shared_worker_devtools_manager.cc`, `WorkerCreated`:
  `pause_on_start = IsAttached()`). Unresumed, it never ran: the second and
  third creations hung in every run. Wafer's session receives
  `Inspector.targetReloadedAfterCrash` and resumes the worker there; the
  override survives the restart (the renderer restores the session's
  emulation state on reattach), and all rounds read the full metadata.
  Service workers are unaffected: one stopped and restarted under wafer
  answered with the full metadata, twice.
- **`x86` / `10.15.7` in iframes.** Playwright attaches its own metadata to a
  context-level `user_agent=`, guessing `architecture` and taking
  `platformVersion` from the frozen UA token. The page override hid it in the
  top document only. Contexts now carry no `user_agent`.
- **Iframe screen and colorDepth.** The window patch derived its geometry from
  `innerWidth`, which in an iframe is the iframe's. It now takes one geometry
  computed from the viewport and is injected into every iframe through
  auto-attach. In real Chrome an iframe's `outerWidth` is the window's.
- **devicePixelRatio.** Playwright's `device_scale_factor` reaches only the top
  frame. `--force-device-scale-factor=<the display's scale>` (headless macOS)
  sets every frame; with viewport emulation, pair it with the same
  `device_scale_factor`, or the top frame alone reports the context's value.
  `harden_page` warns when it is not the display's.
- **The real display, natively (2026-10-06).** Headless macOS launches now
  describe the Mac's main display to Chrome: `--screen-info` (bounds and
  work-area insets in device pixels, `colorDepth` 30 on a P3 display), read
  once per process from AppKit through `osascript` (`NSScreen.mainScreen`:
  frame, visibleFrame, backingScaleFactor, P3 gamut), and `--window-size` of
  the page plus Chrome's 87px toolbar. A context with `no_viewport=True` then
  reports what headed Chrome on that Mac does, in the top frame and every
  iframe, with no script: on this Mac screen 1710x1107, available
  1710x1018 at top 34 (menu bar) above a 55pt Dock, `colorDepth` 30,
  devicePixelRatio 2, `outerWidth == innerWidth`, `outerHeight` 87 above
  `innerHeight`, `screenX/Y` 22/56, all equal to headed Chrome. Viewport
  emulation replaces the screen with the viewport and drops the menu bar and
  Dock, which is why the window script existed; `harden_page` and the solver
  now skip it whenever the page already reports the real display
  (`_native_window`: a work area below a menu bar, an outer window taller
  than the page, a screen wider than it). BrowserSolver opens its headless
  macOS contexts that way, with one page size per solver chosen among the
  common ones that fit the display. This also ends the Kasada and Akamai
  exception: their pages used to go without the window script (their scripts
  detect its `Function.prototype.toString` wrapper) and so reported
  `colorDepth` 24 and the viewport as the screen; they now get the same
  native geometry as every other page. The live suite compares screen,
  available area, `colorDepth` and the outer-inner deltas with headed Chrome
  outright; without `--screen-info` it fails (`1710x1070@0,37` against
  `1710x1018@0,34`). Headless solves on all nine solver sites passed on it.
- **The display's colours (2026-12-26).** On a Mac mini with a 1920x1080
  monitor headed Chrome says 8-bit, sRGB and standard range to CSS, and
  `colorDepth` 24. wafer's headless one said 24 too, but 10-bit, P3 and HDR to
  CSS: `--force-color-profile=scrgb-linear` and the `color-gamut` emulation
  were sent on every Mac, and until then only one with a P3 display had been
  measured. Both now go only to a P3 display, and without them the two agree in
  every frame. The live suite compares these queries with headed Chrome's as
  well; on that Mac five of its cases failed before.
- **User activation.** The init-script fallback re-applied scripts with
  `Frame.evaluate`, which Playwright sends with `userGesture: true`. Under
  Patchright it also runs in an isolated world the page cannot see, so it
  never patched anything the page reads. It now uses CDP `Runtime.evaluate`
  with `userGesture: false`, in the page's own world.

After the fix, every configuration matches headed Chrome in all of the above:
`harden_page` sync, `harden_page_async` with a persistent profile, a caller who
still passes a context-level UA, and BrowserSolver headless and headed after
preflight. Shared workers match too when the driver was started under
`hardened_driver_env()`, as BrowserSolver's is; a caller who starts it
without leaves them racing Patchright's resume (bullets above). The live test fails
against v0.7.1 and passes after, 10 runs in 10.

**Live solves, 2026-10-06** (system Chrome 154, direct `solver.solve`, one
at a time, alternating versions):

| Target | Leaking state | Result |
|---|---|---|
| idealista.com, DataDome, headed | v0.7.1 after `preflight()` or a first solve | interactive captcha, failed 5 of 5 |
| idealista.com, DataDome, headed | v0.3.4; v0.7.1 first solve; this fix incl. second solves | passed 7 of 7 (real 231KB page) |
| allegro.pl, DataDome, headed, two solves | v0.7.1 / this fix | second solve failed / passed |
| allegro.pl, DataDome, headless | v0.7.1 / this fix | failed 2 of 2 / passed 3 of 3 |
| scrapingcourse.com Turnstile, headed and headless | v0.3.4, v0.7.1, this fix | all passed, no difference |

The headed failures isolate to the context-level UA: the same v0.7.1 code
passed without `preflight()` and failed with it, alternating. It entered in
v0.4.0, which first set the headed solver's UA (`_capture_preflight_identity`
and the first-solve UA read) and so first handed headed contexts one.

Also measured, against the same headed reference, and equal: notification
permission and its permissions-API state, `window.chrome` keys,
hardwareConcurrency, deviceMemory, WebGL vendor and renderer, media devices,
plugins and mime types, `pdfViewerEnabled`, `webdriver`, timezone, locale,
focus, visibility, storage quota, audio sample rate, font checks, and
`performance.now` resolution. The available area (`availTop`, `availHeight`)
now matches too, from the real display; it differed while it came from the
window script's fixed 37px menu bar with no Dock. One difference remains,
not a headless marker: `navigator.connection` rtt/downlink, which varies
between headed runs too.

Not covered: headless on Linux and Windows (the window patch and the forced
scale factor are macOS-only, and nothing here was measured off macOS).

Formerly partly covered, now held (measured 2026-10-06):

- **Popups (fixed 2026-10-06).** A hardened page hardens every popup it
  opens. Its first document used to run with the launch's defaults:
  Patchright resumes a new tab at the end of its own setup, sending a
  user-agent override first only when the context has a user agent or locale
  (`crPage.js`, `FrameSession._initialize`), so a browser-level hold
  released nothing (0 of 5) and wafer's channel overriding the new page on
  attach lost the race (1 of 20). The driver preload now sends the override
  `harden_page` published (`_publish_ua_override`, keyed by the browser's own
  user agent, in the private file `WAFER_UA_PARAMS` names) on every page
  session that set none, right before Patchright's
  `Runtime.runIfWaitingForDebugger`, and Chrome handles a session's commands
  in order. The popup's first script now reads the full version list,
  `arm` and the platform version (5 of 5, 0 of 3 before), and on macOS
  headless the native display covers its screen with no script. The live
  suite reads the popup's first script and checks its document request's
  client hints against headed Chrome; it fails without the injection.
- **Service workers registered by a cross-site iframe (fixed 2026-10-06).**
  They attach to the top page, not to the iframe, while Chromium's
  main-script throttle looks for sessions on the registering frame, so the
  throttle does not hold them. Their script fetch is held instead: the
  browser session that intercepts `Other` requests for shared workers also
  holds a service worker's script, matched by URL (the fetch carries no
  `networkId`), from its attach until its override is sent. With the
  override delayed 400ms while events keep flowing, 0 of 15 read the right
  high-entropy hints without the hold and 15 of 15 with it; 45 of 45 at
  normal speed. (The earlier "10 of 10 wrong" predates the interception;
  with it but no URL hold, a delay that blocks the thread looked fixed only
  because the blocked thread also delayed continuing the fetch.) The live
  suite now registers one from its cross-site iframe and checks the hints
  it reads the moment its script runs. On a busy Mac (load 43, three browsers
  at once, 2026-12-25) 1 of 63 still read empty hints, while the page's other
  workers were right 63 of 63 times. Probably its script fetch was paused
  before its attach was handled, with no hold on the URL yet; not confirmed.

Constraints the design carries:

- **Paused children wait for the Python thread.** Iframes and workers attach
  paused and only wafer's CDP session releases them. Sync Playwright delivers
  the events that do so only while the thread is inside a Playwright call, so
  a plain `time.sleep` held an iframe created mid-sleep for the rest of it
  (first script 1730ms after creation under a 2s sleep, against 18ms
  unhardened). Solver code sleeps through `wafer.browser._pump.idle`, which
  waits on the bound page instead; `test_solver_sleeps_release_late_iframes`
  covers it. It can fail on a busy Mac, where Chrome itself starts such an
  iframe late: 38 iframes each, in turns, at a load of 45 (2026-12-25), took a
  median of 36 ms and up to 1133 ms hardened, 25 ms and up to 1914 ms plain.
  Run it again alone. Callers of the sync `harden_page` must wait with
  `page.wait_for_timeout`, not `time.sleep`. Async callers are unaffected.
  In headless mode the browser session's hold works the same way: every
  request of type `Other` (worker scripts, `<object>` and `<embed>` loads)
  waits for the thread to continue it. A caller's own `page.route` stacks on
  it: with a catch-all route, shared, dedicated and service workers and an
  `<object>` all loaded, sync and async (2026-10-06).
- **Depth cap.** Each level of out-of-process iframe nests the routed message
  in one more JSON string, and escaping doubles per level, so a page nesting
  alternating cross-site iframes could make messages grow as 2^depth. Children
  are attached four levels deep (`_MAX_CHILD_DEPTH`); deeper ones keep Chrome's
  own identity and are not paused.
- **User activation is only as clean as the reads that touch the page.**
  Every Playwright evaluation, locator check and `page.content()` is sent with
  `userGesture: true` (`crExecutionContext.js`, `evaluateWithArguments`), which
  sets `navigator.userActivation.hasBeenActive` on that frame and its
  ancestors. The fallback, the post-navigation patch check, the render settle
  loop and the solver's other page reads go through CDP `Runtime.evaluate`
  instead (`_quiet_read`), and the live test asserts no frame is activated by
  them. Solver flows that inspect a challenge through Playwright locators
  before their first click still set it; most then click, which sets it
  legitimately.
- **One geometry per page, fixed at hardening time** (viewport emulation
  only). The window script's geometry comes from the viewport when
  `harden_page` runs; a later `set_viewport_size` leaves the outer size and
  screen at the old values. Nothing in wafer resizes. Native pages
  (`no_viewport=True`) have no script and follow the real window.
- **One display per process.** The main display is read once; a display
  change while the process runs is not followed. Without a window server
  (`osascript` fails) a default 1512x982 MacBook Pro is used. Only the main
  display is described, so a Mac with a second display reports
  `screen.isExtended` false where headed Chrome reports true.
- **Shared workers get the first page's override**, headed Chromium and Chrome
  for Testing included. One browser session serves the whole browser, and its
  fetch hold covers every page in it, so a browser that `harden_page` is used
  on should present one user agent in all its contexts.
- **The headless solver launches Chrome twice on first start**, once to read
  the UA and once with it; an idle relaunch reuses the UA it already has. Both
  launches share the solve deadline. The first launch gets no network
  (`_OFFLINE_ARGS`: a proxy nothing listens on, and
  `--disable-background-networking`): started without `--user-agent`, its
  background traffic carried `HeadlessChrome`, measured as a Chrome
  network-time request to `clients2.google.com` going out through the
  configured proxy (2026-10-06). v0.7.1 sent that on every headless launch.

## Patchright 1.64 and the version cap (2026-12-07)

`pyproject.toml` caps Patchright at the newest release verified with live solves
(`<1.65`). Without a cap, fresh installs and CI took 1.64.4 unverified, and two things
broke.

**The preload patched nothing.** 1.64 ships the driver as one `lib/coreBundle.js` that
exports none of `CRConnection` / `CRSession`, so hooking `require` found nothing: popups
started with empty high-entropy hints (the live leak suite failed), and the shared-worker
and unanswered-input patches were off too. The five `TestHardenedDriverEnv` tests that
should have caught it skipped ("driver files not found"). The preload now also patches the
bundle as it is compiled, and those tests fail instead of skipping. All four patches were
shown working in a live 1.64.4 driver (40 blob shared workers with empty hints: 0 with the
preload, 10 without).

**Alibaba's slider looked refused** (wafer reported success 4 of 13, against 9 of 9 on
1.59.1). It was not: the cause was wafer's own success check, a race 1.59 happened to win.
See "Where an accepted slide lands" in `ref-baxia.md`. With that fixed, 1.64.4 solved
`render()` 6 of 6 and `get()` 1 of 1, and the other live solves matched 1.59.1.

**`is_visible` can raise "value: expected boolean, got object"** while a frame's document
is being replaced: 1.64.4's fallback search answers `null`, which its own result check
rejects. Patchright's, not the preload's (identical without it), and harmless; see
`ref-datadome.md`, whose handler takes it as "not visible".

Raising the cap takes `TestHardenedDriverEnv`, the live leak suite and live solves,
Alibaba's slider included. A green CI shows none of the last two.

## CDP init scripts do not execute - re-applied on navigation (2026-07-27)

Measured against Patchright with system Chrome 150.0.7871.182 on macOS.
`Page.addScriptToEvaluateOnNewDocument` accepts the registration and returns
an identifier, and the CDP session is live (`Runtime.evaluate` works on the
same session), but the registered script never executes -- verified with a
script whose only job was to set `window.__probe`, which stayed `undefined`
across two navigations. `page.add_init_script()` and
`context.add_init_script()` are not alternatives: both break navigation
outright under Patchright.

`_install_init_script_fallback` re-applies the same scripts on
`framenavigated`, through CDP `Runtime.evaluate` with `userGesture: false`.
This lands just after document-start rather than before it, so a WAF that
fingerprints at document-start could still read pre-patch values; it is a
fallback for an injection that was otherwise doing nothing at all.

It originally used `Frame.evaluate`. Under Patchright that runs in an isolated
world the page cannot see, so the measurements below read the patch back from
the same isolated world it was applied in, and Playwright sends it with
`userGesture: true`, which left `navigator.userActivation.hasBeenActive` true
on every page (2026-10-05, see above). On Chrome 154 with Patchright 1.59.1 the
CDP registration does execute in the page's own world; each script detects its
own patch and returns, so the fallback costs one evaluation per navigation.

Effect, measured on the same page: `outerWidth/innerWidth/colorDepth/screenY`
goes from `1366/1366/24/22` (a plain headless signature) to
`1538/1536/30/56`. `_verify_headless_patches` logs a warning if the values
still look unpatched after navigation, so a future regression is loud rather
than silent.

Headless Alibaba Baxia before and after is the end-to-end proof: the slider
solved either way, but before the fallback it earned no target-scoped `x5sec`
three rounds running and ended in `ChallengeDetected`, and after it earns
clearance on the first solve and the burst completes 18/18 200s.

**Headless is not uniformly fixed.** Measured 2026-07-27, fresh solver per
target:

| WAF | headless result |
|---|---|
| Cloudflare | 200 in 11.8s |
| Kasada | 200 / 687KB in 12.7s |
| Alibaba Baxia | solves first challenge, 18/18 200s |
| **DataDome** | **fails** -- `ChallengeDetected`, and `_verify_headless_patches` reports `outerWidth=1440 innerWidth=1440 colorDepth=24` |

**2026-10-06 update:** with the headless identity fix below, headless DataDome
on allegro.pl passed 3 of 3 (v0.7.1 failed 2 of 2, alternating). The table
above is the 2026-07-27 measurement.

DataDome is the case the after-document-start limitation actually bites: its
`tag.js` fingerprints at document start, so it reads the pre-patch values
before `framenavigated` fires. The WAFs that fingerprint later see the patched
window. Use `headless=False` for DataDome; headed passes it in ~6s.

Closing that gap needs injection that genuinely runs before first script
execution, which is the thing Patchright is currently preventing.

## Launch Args

Passed to `chromium.launch(args=[...])`.

Built by `hardened_launch_config(headless=…, proxied=…, direct=…, user_agent=…)` in `wafer/browser/_solver.py`,
which `_ensure_browser` consumes and which is exported from `wafer.browser` for
callers driving their own Playwright. This table and that function must agree;
`tests/test_hardened_launch.py` asserts the solver launches with exactly what
the function returns. The per-page half is the same arrangement:
`_page_hardening_commands` and `_child_target_commands` feed both the public
`harden_page` and the solver's `_setup_headless_patches`, and
`tests/test_harden_page.py` asserts the two send the same commands. Headed
Google Chrome is the exception: the solver sends it no user-agent override
(see `Emulation.setUserAgentOverride` below).

### `MacAppCodeSignClone`, set in the driver

On macOS every Chrome start clones the whole app into
`$TMPDIR/../X/com.google.Chrome.code_sign_clone/`, so its code signature stays
valid if the app is updated under it, and only a clean exit removes the clone.
Measured on Chrome 159 (2026-12-24, headless):

| Chrome ended by | Clone left before | Clone made now |
|---|---|---|
| `BrowserSolver.close()`, the driver interrupt, the parent killed (SIGTERM, SIGINT, SIGKILL) | no | none |
| SIGTERM or SIGKILL to Chrome itself | yes | none |
| macOS force-quitting a headless Chrome about 30 s after launch | yes | none |

Doing without the clone changes nothing for a solver whose Chrome is updated under it
(a copy of Chrome 159, 2026-12-24, one run each). With the main executable, `Info.plist`
and `Current` replaced and the running version's folder left in place, as the updater
had left the installed Chrome (`159.0.8154.108` beside `.113`), new pages, a new site and a
restarted network process all worked. With the running version's folder deleted too, every
new page ended in `Target crashed`, and it did with the clone as well. The solver takes that for
a lost Chrome now and goes on in a new one ("A Chrome that goes away" below): with the running
Chrome's files moved away and another copy in use from then on, the next `render()` came back
in 3.3 s and later ones in the usual 1.4 s (2026-12-26).

224 clones were on the Mac that day. They share the installed app's disk blocks,
so each costs little until that version is replaced, then up to 1.5 GB.

`_driver_preload.js` turns the feature off by adding it to the
`--disable-features=` list Playwright builds. It cannot be an argument from
`hardened_launch_config`: Chrome keeps only the last `--disable-features`, and
Playwright appends a caller's arguments after its own, so a second list would
switch Playwright's back on. Callers driving their own Playwright get it from
`hardened_driver_env()`. Browser process only, invisible to pages.

### `-ApplePersistence`, set in the driver

macOS saves what an app has open, to open it again later: 15 s after a change, or sooner. It
asks the app for its Dock menu each time, and Chrome 159.0.8154.113 crashed on that question, on
a Mac under heavy load, 4 to 31 s after its start (three crash reports, 2026-12-22 and
2026-12-25: `_createDockMenu:` called from `_copyPublicPersistentUIInfo`, reading a freed
profile). A fourth, in which the system's question whether to open the last windows again had
stood open since the start, ended on a failed check. None of it could be brought about on
demand, also not with the saving set to every 0.4 s.

So on macOS `_driver_preload.js` adds `-ApplePersistence about:blank`, the system's own switch for
this, which holds for that one process. Measured on Chrome 159 with the saving's log on: 18
lines and nothing saved, against 257 lines, 186 noted changes and an attempt to open the windows
that were saved last, which are those of the user's own Chrome as both are the same app. What is
open in Chrome after the start is the same with and without it.

The value has to be a word of its own, and anything but a yes turns the saving off. Chrome takes
such a word for a page to open, except under `--no-startup-window`, and a headless one accepts
only one (with two it exits with code 13). Hence `about:blank`, and hence nothing is added for a
persistent context, which Playwright starts without `--no-startup-window`. Browser process only,
invisible to pages.

### A Chrome that goes away

Chrome can crash, and macOS quits a headless one 25 to 31 s after its start when the user has
Chrome switched off among the apps allowed in the background (System Settings, General, Login Items
& Extensions; `loginwindow` then logs "not allowed to run background processes"; seen on one Mac
since 2026-12-22). A solve, render or iframe capture goes on in a new Chrome, once, with the same
cookies and deadline, if 5 s are left (`_goes_on_in_a_new_chrome`). So does a start in which Chrome
goes away (`_start_browser`). Not when the caller had given up, since wafer itself then has Chrome
closed, not for a solver being closed, and not when the caller's own request, a signed Kasada call
or an Imperva replay, may have gone out and is no GET. What happened in the lost Chrome says
nothing of the site: `report["navigated"]` is False, so a returning visitor is kept
(`ref-akamai.md`).

It has to be noticed first, and three things stood in the way (2026-12-25, a Chrome killed or told
to quit at different moments, on local pages):

- The handlers of Kasada, PerimeterX and TMD took their failing reads for a page still at work and
  waited 24 to 26 s more, to their deadline. `idle()`, through which every handler waits, now raises
  when the browser is gone. The twelve handlers tried end within 0.4 s.
- A call in flight on a session that `new_cdp_session()` opened never came back. Playwright fails the
  calls on its root session and its pages' own when the connection closes, and leaves those out
  (`crConnection.js`, `_onClose`). wafer reads pages through such sessions, so a solve or render hung
  in 2 of 4 tries when Chrome was told to quit: it closes its pages first, and what is asked then
  goes unanswered.
- `new_page()` never came back when Chrome went away while the page was being set up. The driver
  waits for the page to call itself initialized, with no deadline, and a page whose context has
  closed returns without doing so (`page.js`, `_markInitialized`).

`_driver_preload.js` lets both calls fail. The driver has the two gaps in Patchright 1.59.1, 1.61.2
and 1.64.4 alike; `TestHardenedDriverEnv` runs them against a stand-in for Chrome that quits when
asked.

A Chrome told to quit has closed its pages about 0.1 s before it is gone itself, so work that ended
without a page waits up to 1 s to see whether Chrome goes too (`_end_context`).

**A crashed tab counts as a lost Chrome (2026-12-26).** Its process can die while Chrome runs on:
short of memory, or with the files of the running version gone (above). A `render()` and an
`akamai` solve then waited out their whole time (25 s of 25, the tab's process killed on a local
page), other solves ended with nothing, and a render that was solving a challenge in its page
returned that challenge as the site's answer. By the rules above the work now goes on in a new
Chrome, and the next call starts one in any case. It is noticed in three ways:

- Playwright reports the crash (`_notice_a_crash`), an iframe's too, which it takes for the page's.
  `idle()` raises from then on. It asks for that mark itself, since Patchright 1.59 waits on a
  crashed page as on any other.
- A tab that crashes as it opens is not always reported: `new_page()` fails (`_new_tab`). It
  never came back when the tab died at once, before Playwright listened for that, or when it was
  still waiting for the tab's first document. On a Mac mini, with the tab's process killed 24 to
  55 ms after the call, that was 11 of 320. With the preload listening from the start it was 0 of
  640.
- A call in flight on a session that `new_cdp_session()` opened never came back here either.
  `_driver_preload.js` lets it fail when Chrome says `Inspector.targetCrashed` on that session.
  Patchright marks only its own session as crashed. The mark fails later calls, and the ones in
  flight since 1.64 only, so the preload does that for 1.59 and 1.61 too.

**A Chrome that runs and opens no page (2026-12-26).** One that cannot start its own helper
processes keeps trying, and `new_page()` waits for the page without a limit. A copy of Chrome 159
in a folder whose name does not end in `.app` does this. A solve or render ends with its timeout
and has that Chrome closed. `preflight()` had none and never returned, nor did anything queued
behind it: it now raises `TimeoutError` after 120 s (`_PREFLIGHT_SECONDS`), and the solver can be
used again.

### The time Chrome gets to end, set in the driver

Asked to end, Chrome first finishes what its background threads have begun, and on a Mac under
heavy load (200 to 300) those got no processor time: it took 5 to 17 s (2026-12-25, nineteen
exits, shortly after the start). Twice a child of Chrome's was slower still and kept its output
open, which Playwright waits for, up to its own limit of 30 s. The next solve pays for that when
the solver has to start another Chrome, for one after `idle_timeout`.

`_driver_preload.js` gives Chrome 3 s from the command, then kills its process group, as Playwright
does after its 30 s. Closing took 3.1 to 3.6 s on that Mac since. A Chrome that ends sooner is not
touched: in a Linux VM on the same Mac it needed about 2 s. The profile is thrown away either way; a
persistent context, whose profile is kept, has Playwright's limit.

### Removed

`--disable-site-isolation-trials` and its companion
`--disable-features=IsolateOrigins,site-per-process` were dropped. They forced
all frames into one process so CDP scripts reached cross-origin iframes, but
Cloudflare detects the flag and Turnstile would not resolve while it was set
(researchgate.net, 2026-03-06 -see `docs/site-list.md`). Cross-origin frames are
now reached through auto-attach on the page's CDP session, which gives every
out-of-process iframe the page's scripts and UA override before its document
runs. The `patch_frame_headless()` / `patch_frame_screenxy()` helpers that
injected into challenge frames with `Frame.evaluate` were removed (2026-10-05):
under Patchright they landed in an isolated world the frame's scripts cannot
see, and their `userGesture: true` marked the frame as user-activated before
any click.

| Arg | Purpose | Mode |
|---|---|---|
| `--disable-blink-features=AutomationControlled` | Makes `navigator.webdriver` return `false` via native getter. | Both |
| `--enable-gpu` | Forces real GPU where there is one. Without it, WebGL exposes `"SwiftShader"` as renderer even on a GPU host. | Both |
| `--disable-updater-scheduler` | Stops branded Chrome waking Google Updater 19s after launch. The updater inherits the stdio pipes Playwright waits on, so every close after that point took 17-26s on macOS (Chromium issue 481087595; measured 2026-10-05 on Chrome 154: 17.1s without, 0.2s with). Browser-process only, invisible to pages. Honored from about M148 (commit #1605857); older builds ignore it. | Both |
| `--accept-lang=en-US,en` | The browser's languages, natively: `navigator.languages` `["en-US", "en"]` in every frame and worker and `Accept-Language: en-US,en;q=0.9`, the plain client's, whatever the host's language: a French-locale Linux image measured `fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7` without it and exactly `en-US,en;q=0.9` with it, and so did a Mac whose preferred languages were French (Chrome started with `-AppleLanguages "(fr-FR, fr)"`, 2026-11-03). It does not change Chrome's UI locale, which on macOS comes only from the system (`--lang` is ignored there), so a non-English host keeps its own `Intl` default locale, as a real Chrome whose user put English first does. Never through the CDP UA override's `acceptLanguage`: Chrome then sends Accept-Language right after User-Agent instead of last, an order no stock Chrome has. homedepot.com's Akamai denied that order outright (403 "Error Page" on the first request) from Linux 3 of 3 and Windows 1 of 1, macOS was let through, and natural order got the solvable behavioral page on all three (2026-11-03). That was why every solve in fetchaller's Linux image failed. | Both |
| `--use-gl=angle` | Uses ANGLE for GPU rendering (pairs with `--enable-gpu`). | Both |
| `--use-angle=gl` + `--ignore-gpu-blocklist` | Linux with a GPU (`gpu=True`, or by default when the process can open a `/dev/dri/renderD*` node): selects Mesa OpenGL explicitly; automatic ANGLE selection can yield `gl=none` and remove WebGL. | Linux |
| `--use-angle=swiftshader` + `--enable-unsafe-swiftshader` | Linux without a GPU (`gpu=False`, or by default with no usable render node, e.g. a container without GPU passthrough). Mesa's OpenGL driver there is its `llvmpipe` software rasterizer, and Akamai refuses that renderer outright: homedepot.com under Xvfb (fetchaller's image, Chrome for Testing 154) answered every llvmpipe launch's sensor with a 403 block page within 3s (6 of 6), with or without mouse replay, and passed every SwiftShader launch (4 of 4; then `get()` 200 897KB and `render()` 200 919KB end to end, 2026-10-08). No WebGL at all (`gl=none`, `--disable-3d-apis`) was refused too, but no longer: on 2026-12-25, as Chrome OS 158, homedepot.com let such a browser in 4 of 4 times (10 to 15 s) and one with SwiftShader 5 of 5 (14 to 25 s). `--enable-unsafe-swiftshader` because Chrome no longer falls back to SwiftShader for WebGL on its own. `BrowserSolver` also reads the launched renderer and relaunches on SwiftShader when a render node still led to llvmpipe. Not passed when `webgl=False`, which `BrowserSolver` sets for DataDome, Kasada and Mouser's denial page: DataDome and www.chewy.com's Kasada refuse SwiftShader and accept a browser with no WebGL (see `ref-datadome.md` and `ref-kasada.md`). The Akamai in front of them on Mouser and Chewy accepted it as well (`ref-akamai.md`). | Linux |
| `--disable-gpu-compositing` | With the two above: SwiftShader draws WebGL only. Without it Chrome takes SwiftShader for a GPU and paints every page through it. A page of moving cards then ran at 3 to 4 frames a second with the GPU process at 130 to 150% CPU, and `getContext('webgl')` took 3.4 to 4.6 s; with the flag it was 17 to 61 frames, 80 to 95% and 6 to 140 ms (Chrome 159, native arm64 container, 2026-12-25). On www.mouser.com's product page, which draws all the time, 35 s were enough for 3 reads of the DOM, one of them 10 s long, and a `render()` ended at its 85 s without a page; with the flag 31 reads, 2.8 s at most, and with no WebGL at all 38 to 47. The WebGL a page sees is the same with and without it: vendor, renderer, extensions, every parameter and the pixels of a test drawing. A 2D canvas now draws as in a Chrome with no GPU flags. `--use-angle=swiftshader-webgl` does the same but takes away `EXT_disjoint_timer_query`. | Linux |
| `--use-angle=metal` | Selects Metal backend on macOS. Only on `sys.platform == "darwin"`. | Both (macOS) |
| `--disable-quic` + `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` | Disables page-controlled UDP paths that would bypass the TCP-only proxy. Omitted for direct browsers so their launch fingerprint stays unchanged. A session with no `proxy=` configures its solver with the environment's HTTPS proxy (HTTPS_PROXY / ALL_PROXY, as wreq reads them), so an environment-proxied browser is proxied here too, as is a solver no session configured on macOS and Windows, which takes that proxy at launch; before 2026-12-10 it launched without these flags and followed the platform's proxy settings (ignoring the environment on macOS and Windows). | Proxied only |
| `--no-proxy-server` | `direct=True`, which `BrowserSolver` passes when it has no proxy (no `proxy=`, `configure_proxy()` or egress guard): the browser connects directly, where wafer's wreq clients go when the session has no proxy (wafer always gives them their route, so wreq never reads the OS settings; `ref-wreq.md`, Upgrading, item 9). On Linux only when the environment names no proxy by wreq's rules (`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`), or the session the solver serves goes direct (`configure_direct`: a `resolve=` session, whose wreq takes no proxy, or one whose environment names no HTTPS proxy; before 2026-12-11 a `resolve=` session's Linux solver still followed the variables). A Linux solver no session configured, with a proxy in the environment, launches with no proxy flag, and Chrome applies its own Linux proxy configuration: the desktop's settings where it finds them, else the proxy variables per scheme with `no_proxy`, read by Chrome's rules, which were not measured against wreq's. macOS and Windows Chrome read none of the variables, so there a solver no session configured first takes the environment's HTTPS proxy at launch (launched proxied, without this flag), and any other solver without a proxy gets the flag, a `resolve=` session's included; before 2026-12-11 any proxy variable left it with no flag there, following the OS settings. Without a proxy flag Chrome follows the system proxy settings (Chrome 159's framework imports `SCDynamicStoreCopyProxies`; on Windows the registry; on Linux as above), which wafer never lets wreq read, so a solve could leave from another address than its replay. Chrome lets it override `--proxy-server` in either order (Chrome 159 on loopback, 2026-12-10), so it is never combined with a proxy: `direct` with `proxied` raises, external callers get it only by asking, and the solver's offline UA probe keeps its dead proxy instead. Routing only, invisible to pages. | Direct only (opt-in) |
| `--start-maximized` | Headed browsers run under a real window manager; gives screen, outer-window and viewport geometry one coherent envelope instead of JWM's half-screen tiling. | Headed (Linux) |
| `--headless=new` | Chrome 112+ new headless mode. Uses real compositor pipeline - fixes `performance.now` timer resolution (old `--headless` clamps to 100us, detectable via timing loop). | Headless |
| `--force-color-profile=scrgb-linear` | Makes the rendering pipeline report 10-bit color (`(color: 10)` true, `(color: 8)` false) and HDR (`(dynamic-range: high)` true). Without this, headless Chrome on macOS reports 8-bit sRGB. Kasada cross-checks CSS computed styles against `screen.colorDepth` to detect headless. macOS with a P3 display only: on another one headed Chrome reports 8-bit sRGB itself (see "The display's colours"). | Headless |
| `--force-device-scale-factor=<scale>` | Every frame reports the display's devicePixelRatio (its AppKit backing scale; 2 on any Retina Mac). Playwright's `device_scale_factor` reaches only the top frame: without this a cross-site iframe reports 1 under a top document reporting 2, and an A->B->A page drags the top document to 1 (measured on Chrome 154). macOS only. | Headless |
| `--screen-info={0,0 WxH colorDepth=C workAreaTop=... workAreaBottom=... workAreaLeft=... workAreaRight=...}` | The Mac's main display, from AppKit, in device pixels: size, menu bar and Dock insets, `colorDepth` 30 on a P3 display (24 otherwise). Every frame of a `no_viewport` context then reports headed Chrome's screen, available area and `colorDepth` natively. macOS only. | Headless |
| `--window-size=W,H` | The page size (`viewport=`, default the largest common size fitting the work area) plus Chrome's 87px toolbar, so `outerWidth == innerWidth` and `outerHeight - innerHeight == 87`, as in headed Chrome. macOS only. | Headless |
| `--user-agent=<browser UA, HeadlessChrome scrubbed>` | Only when `user_agent=` is passed. Chromium puts `HeadlessChrome` in its default UA whenever `--headless` is present, and service and shared workers read that default before any CDP session can change it. Costs the default high-entropy client hints, which per-target CDP overrides restore. | Headless |
| `--user-agent=<Chrome OS's>` | `BrowserSolver(platform="chromeos")`, or a Chrome OS `user_agent=` on Linux. On the command line because service and shared workers read the launch's user agent before any override reaches them. Composed from the executable's `--version`, so no extra launch reads it. It names the newest release Chrome OS has that is no newer than the executable (`chromeos_version`), with that release's own build number. After 152 Chrome OS has only even versions, so Chrome 159 is presented as 158.0.8127.138. Up to 0.8.5 it named 159, which no Chromebook runs. `_CHROMEOS_BUILDS` holds each release's Chrome build and platform version (2026-12-25): from chromiumdash's `cros/fetch_serving_builds?deviceCategory=ChromeOS` for 144, 150, 152 and later, whose recovery images also show which versions exist, and from Google's release posts for the others. Add a row when Chrome OS moves. The client hints come from the same user agent (`_hint_platform` in `wafer/_fingerprint.py`), in the CDP override and on the requests of every session using the solver: its Chrome identities say Chrome OS before any solve, after a retirement and on each rotated Chrome profile (`FingerprintManager(chromeos=)`). Chrome OS is the only claim offered because it is the only one a Linux Chrome can hold everywhere: `navigator.platform` is `Linux x86_64` on both, and a worker's cannot be overridden (claiming Windows, workers still said `Linux x86_64`, 2026-12-21). Checked in the page, a cross-site iframe, dedicated, shared and service workers and every request. See `ref-cloudflare.md`, "Linux browsers on server addresses". | Linux (opt-in) |

### What the Chrome OS identity still lacks

`BrowserSolver(platform="chromeos")` is Chrome for Linux under another name, so what Chrome ships on Chrome OS only is missing. Read in Chromium 159.0.8154.112's `runtime_enabled_features.json5` and measured in an arm64 container (2026-12-24):

| Missing | What supplies it on Linux |
|---|---|
| `navigator.bluetooth`, `navigator.share` / `canShare`, `BarcodeDetector`, `connection.type` / `downlinkMax` | `--enable-blink-features=WebBluetooth,WebShare,BarcodeDetector,NetInfoDownlinkMax` |
| Camera, microphone and speaker in `enumerateDevices()` (a server has none) | `--use-fake-device-for-media-stream`: one of each, labels blank, as on a Mac before permission |
| WebGL, on a host without a GPU | SwiftShader, which DataDome and Kasada refuse |

Akamai's script on www.mouser.com reads all of these. Supplying the first two rows changed nothing there: 3 of 8 browser contexts got through with them and 3 of 8 without, taken in turns. wafer leaves them out. With `WebShare` on, calling `navigator.share()` after a click hangs the page.

The engine can also be newer than the version named: an installed Chrome 159 says 158, so a feature new in 159 contradicts it. No site held that against it on 2026-12-25 (native arm64 container, home address): Cloudflare on www.digikey.com 3 of 3, DataDome on Stop & Shop and Food Lion 1 of 1 each, Akamai on www.mouser.com 34 of 36 browser contexts and on www.shoppersdrugmart.ca 8 of 8 (`ref-akamai.md`), Kasada on www.chewy.com 4 of 4. DigiKey's challenge took 21, 22 and 42 s with it and 26 and 38 s with 159, on a busy machine. From six server addresses the day after, it passed Cloudflare on www.digikey.com and Akamai with DataDome behind it on www.mouser.com, 6 of 6 each (`ref-cloudflare.md`, `ref-akamai.md`).

## Stripped Patchright Defaults

Passed via `ignore_default_args=[...]`.

| Stripped Arg | Why it's stripped | Mode |
|---|---|---|
| `--enable-automation` | Primary DD detection signal. Removes `chrome.runtime`, sets internal automation state, triggers infobar. | Both |
| `--force-color-profile=srgb` | Real Chrome uses system profile (Display P3 on modern Macs). Alters canvas fingerprint hash. | Both |
| `--headless` | Replaced with `--headless=new` for better fingerprint fidelity. | Headless |

## CDP Scripts (both modes)

Registered via `Page.addScriptToEvaluateOnNewDocument` (requires `Page.enable` first), on the page and on every out-of-process iframe through auto-attach while the iframe is paused. The CDP session must NOT be detached after registration.

### screenX/screenY mouse event fix

**Chromium bug #40280325:** CDP `Input.dispatchMouseEvent` sets `screenX = clientX` and `screenY = clientY` instead of adding the window position offset. DataDome compares screenX/Y vs clientX/Y to detect CDP-dispatched events.

Applied to both `MouseEvent.prototype` and `PointerEvent.prototype`.

The replacement is authorized only by `_probe_screenxy_patch`, a real-input
probe that clicks a button and compares the observed `screenX/Y` against
`clientX/Y + window.screenX/Y + chrome height`. It is a `Function.prototype.toString`-visible
override, so it is installed only when the probe positively shows the bug.

Three outcomes: `screen == client` installs it; the additive relation holds
and it stays off; anything else leaves it off with a warning. That third case
is real, not hypothetical - headless Chrome 150 on macOS reports
`client=(100,100) screen=(122,209) window=(22,22) chrome_y=0`, where the Y
offset is unexplained by `window.screenY`/`outerHeight`. Treating that as
fatal disabled every headless solve, so it must stay non-fatal: the
coordinates are still offset from the client origin, which is the case the
patch exists to repair.

## CDP Scripts (headless only)

Self-guards with `navigator.platform === 'MacIntel'`. `harden_page` and the solver inject it with one fixed geometry computed from the viewport (`_headless_geometry`), the same in the page and every iframe, and it skips a document it has already patched. The derived form shipped in `HardenedLaunch.init_scripts` computes the geometry from its own window and also guards on `outerWidth > innerWidth` (not `!==`, because `outerWidth === 0` during early document load on cross-origin navigation); it is only meaningful in a top-level document, since an iframe's native `outerWidth` is the window's.

### Window property patches

| Property | Headless default | Patched value |
|---|---|---|
| `window.outerWidth` | `== innerWidth` | viewport width + 2, in every frame |
| `window.outerHeight` | `== innerHeight` | viewport height + 80, in every frame |
| `window.screenY` | ~22 | 56 |
| `window.screenTop` | ~22 | 56 |

### Screen dimension patches

Headless reports `screen.width == viewport width` - impossible on real hardware.

| Property | Headless default | Patched value |
|---|---|---|
| `screen.width` | Viewport width | Plausible macOS resolution |
| `screen.height` | Viewport height | Plausible macOS resolution |
| `screen.availWidth` | Viewport width | Same as `screen.width` |
| `screen.availHeight` | Viewport height | `screen.height - 37` (menu bar) |
| `screen.availTop` | 0 | 37 |
| `screen.availLeft` | 0 | 0 |

Resolution lookup table (common macOS CSS-pixel resolutions):
```
[1440, 900], [1512, 982], [1710, 1107], [1728, 1117], [2560, 1440]
```

### Color depth patches

| Property | Headless default | Patched value |
|---|---|---|
| `screen.colorDepth` | 24 | The display's: 30 with P3, else 24 |
| `screen.pixelDepth` | 24 | The same |

On a P3 display these are safe to patch because `--force-color-profile=scrgb-linear` makes the CSS media queries match (`(color: 10)` true, `(dynamic-range: high)` true), so there's no cross-check inconsistency. On another one 24 is headed Chrome's value too, and the flag is not sent. Previously left unpatched because the CSS queries couldn't be fixed.

**Kasada exception (viewport emulation only since 2026-10-06; native pages need no script, see "The real display, natively"):** The `_HEADLESS_FIX_SCRIPT` (which includes colorDepth patches) is **skipped** for Kasada challenges. Kasada's ips.js detects the `Function.prototype.toString` wrapper used for getter reflection hardening. scrgb-linear alone suffices for Kasada - the CSS media queries pass and Kasada accepts colorDepth=24 when the rendering pipeline reports 10-bit color.

**macOS only.** The script does nothing on another platform, so a headless Linux page does not get it. Up to 0.8.5 it was registered there all the same, and `_verify_headless_patches` read the 24 that Linux Chrome has anyway as a script that never ran: a false "identifiable as headless" warning for every page (arm64 container, 2026-12-25).

### Getter reflection hardening

All patched getters are hardened:

- **`Function.name`** - Set to match original (e.g. `"get outerWidth"`). DD checks this.
- **`Function.prototype.toString()`** - Map-backed override returns original native getter's toString result.
- **Setter preservation** - Window properties have setters natively. Missing setter is detectable. `orig.set` preserved.

## CDP Emulation (both modes)

### `Emulation.setUserAgentOverride` with `userAgentMetadata`

Applied in headless, and in headed Chrome for Testing and Chromium, which report brands of their own. Headed Google Chrome gets none from `BrowserSolver` (since 2026-12-12): its own values are exactly the ones the override sets (macOS and the linux/arm64 image, Chrome 159), and any override at all moves `User-Agent` from after `Referer` to right after `Accept` in a worker script's request, an order stock Chrome never sends. Headless needs the override and keeps that order. `BrowserSolver` knows the build from the executable's `--version`; `harden_page` cannot read it over CDP, so it overrides headed pages too. A Chrome that updated while a solver was running gets the override after all: a relaunch keeps the identity sessions are pinned to, and the new Chrome's own values are no longer that. The driver preload applies the override from a file the process shares, keyed by user agent, so a headed Google Chrome's driver starts without that file: with it, it took the one a headless solver had published.

Where it applies, it goes to the page and, through auto-attach on the page's CDP session, to every iframe, dedicated worker and service worker it starts (`Network.setUserAgentOverride` too, for workers), and to shared workers from a browser session. Without `userAgentMetadata`, the CDP call strips `sec-ch-ua` HTTP headers entirely.

| Field | Value | Purpose |
|---|---|---|
| `userAgent` | Native (headed) or HeadlessChrome replaced (headless) | Remove headless identifier |
| `acceptLanguage` | not sent | The launch's `--accept-lang=en-US,en` sets the languages instead. Sent here (until 2026-11-03), it moved Accept-Language up behind User-Agent, which Akamai refuses from Linux and Windows (see the launch-args table). |
| `brands` | Generated from sec-ch-ua algorithm | Ensure brand shuffling matches HTTP headers |
| `fullVersionList` | Real version from `browser.version` | See version consistency below |
| `fullVersion` | Real version from `browser.version` | Sets `getHighEntropyValues().uaFullVersion` |
| `architecture` | Real arch (e.g. `"arm"`) | High-entropy Client Hints |
| `platformVersion` | What Chrome itself reports: the macOS marketing version (e.g. `"26.3.0"`), an empty string on Linux, and on Windows the `Windows.Foundation.UniversalApiContract` version from the registry (e.g. `"15.0.0"` on Windows 11 23H2), not the build (`GetPlatformVersion` in Chromium's `user_agent_utils.cc`) | Frozen `10.15.7` is a headless tell. On Linux wafer sent the kernel's version (`7.0.0` in a container) until 2026-11-04, which no Linux Chrome sends; stock Google Chrome 157 in the same container reported `""` |

### `Emulation.setEmulatedMedia` (headless macOS, P3 display)

| Feature | Value | Status |
|---|---|---|
| `color-gamut` | `p3` | Works - fixes `matchMedia('(color-gamut: p3)')` |

`dynamic-range` was previously attempted but ineffective (rendering pipeline limitation). Now handled natively by `--force-color-profile=scrgb-linear`.

## Version consistency

Chrome's UA Reduction changes the UA string to `MAJOR.0.0.0`, but `getHighEntropyValues()` returns the real version. The `fullVersionList` in CDP metadata MUST use `browser.version` (e.g. `145.0.7632.117`), NOT the UA string.

**Before fix:** `uaFullVersion: 145.0.7632.117` vs `fullVersionList: 145.0.7632.46` (stale table lookup). This mismatch was a major DD detection signal - fixing it dropped headless from interactive captcha to WASM PoW auto-resolve.

## Context-level overrides

| Setting | Headed | Headless |
|---|---|---|
| `user_agent` | Not set | Not set (the launch's `--user-agent` and per-target CDP overrides carry it; a context-level UA adds Playwright's `x86` / `10.15.7` metadata to every cross-site iframe) |
| `viewport` | Not set (`no_viewport=True`) | macOS: not set (`no_viewport=True`; the launch's `--window-size` holds one common size per solver that fits the display). Elsewhere: random common resolution |
| `device_scale_factor` | Not set (display DPR) | macOS: not set (`--force-device-scale-factor` carries the display's scale). Elsewhere: 1 |
| `no_viewport` | `True` | `True` on macOS; not set elsewhere |

## Gotchas

- **Patchright `evaluate` is not the page** - it defaults to `isolated_context=True`, an isolated world page scripts cannot see, and Playwright sends every evaluation with `userGesture: true`. Read or patch page state through CDP `Runtime.evaluate` instead.
- **Playwright's default headless binary is chrome-headless-shell** - `headless=True` with no `channel` or `executable_path` launches it, and it ignores `--headless=new`, brands its workers `HeadlessChrome` and reports no plugins. Launch a full Chrome.
- **`Page.enable` required** - CDP `Page.addScriptToEvaluateOnNewDocument` silently fails without it.
- **Don't detach CDP session** - Removes registered scripts. GC-safe via Playwright channel registry.
- **Extensions don't load in `new_context()`** - Only in default persistent context. Use CDP injection instead.
- **`page.add_init_script()` breaks DNS** in Patchright - causes `ERR_NAME_NOT_RESOLVED`.
- **`chrome.runtime` absent** in fresh profiles (no extensions). Not a major detection vector after `--enable-automation` fix.
- **outerHeight formula** - Must be `innerHeight + 80` (title + tab + toolbar). An earlier `innerHeight - 62` produced `outerHeight < innerHeight` - impossible in real Chrome.
- **Playwright IIFE gotcha** - JS starting with `() =>` or `function` gets auto-wrapped. Use `(function(){...})()`.
- **Never use `networkidle`** with PX iframes - persistent connections, always times out.
- **Check a Linux refusal natively, in plain Chrome, before calling it wafer's or the environment's** - load the page in stock Google Chrome with no automation in that same environment, natively, and navigate to it **twice in one profile** some 12 s apart: an Akamai refusal can clear on a second navigation, and single-load controls got www.homedepot.com recorded as refusing every Linux container (`ref-akamai.md`). Then vary the claimed platform on a plain wafer request from both hosts (in a throwaway script, set `platform.system` before importing wafer, as it has no option for this), which separates what the request says from where it comes from. An amd64 image emulated on Apple Silicon is weak evidence: DataDome's Ahold sites refused it on and off in plain Chrome too while a native linux/arm64 container was served (`ref-datadome.md`).

## Research log (failed approaches)

1. **CDP `Page.addScriptToEvaluateOnNewDocument` without site isolation disable** - Only reaches main frame, not cross-origin iframes (OOPIFs are separate targets). Solved since 2026-10-05 by auto-attaching each OOPIF, paused, and registering the scripts on its own session.

2. **Chrome extension with `all_frames: true, world: MAIN`** - Extensions work in `--headless=new` since Chrome 112, but only in default persistent context, not `new_context()`. Also, `--load-extension` removed from branded Chrome 137+.

3. **`context.add_init_script()` / `page.add_init_script()`** - Breaks DNS. Patchright implements via route interception which interferes with navigation.

4. **Route interception for DD iframe HTML** - `page.route()` doesn't intercept cross-origin iframe document requests.

5. **CDP `Emulation.setDeviceMetricsOverride` with `screenColorDepth`** - Accepted but does not change `screen.colorDepth` in JS.

6. **JS `matchMedia` proxy override** - Replacing `window.matchMedia` with a Proxy that returns `{matches: true}` for `(color: 10)` and `(dynamic-range: high)`. JS-level checks pass but CSS `getComputedStyle()` on media-query-styled elements still reveals the real rendering pipeline state. Kasada creates `@media (color: 10) { .test { color: green } }` rules and checks computed styles as a cross-check.

7. **`--force-color-profile=display-p3-d65`** - Fixes `matchMedia('(color-gamut: p3)')` but NOT `(color: 10)` or `(dynamic-range: high)`. scrgb-linear fixes all three.

6. **`page.on("framenavigated")` for DD iframe** - Did not fire for cross-origin DD iframe.

7. **CDP `Target.setAutoAttach` with `waitForDebuggerOnStart`** - Detects targets but Patchright's CDP doesn't support flattened child sessions.

8. **`--window-position=-32000,-32000` (headed, hidden off-screen)** - macOS constrains to screen bounds.

9. **`--start-minimized`** - Did not minimize on macOS.

10. **CDP `Browser.setWindowBounds` with minimized state** - Works but launches visible window briefly. Not acceptable for `headless=True`.

4. **`--user-agent` alone** (2026-10-05) - removes `HeadlessChrome` from every target, but Chromium then sends only low-entropy client hints by default: `architecture`, `platformVersion` and the full version list come back empty everywhere CDP does not override them.

5. **Per-target UA override without `--user-agent`** (2026-10-05) - fixes a service worker's fetches but not its `navigator.userAgent` or the `sw.js` request, which take the browser default before the worker can be paused.

6. **Browser-level auto-attach to shared workers, unflattened** (2026-10-05) - refused: "Only flatten protocol is supported with browser level auto-attach". A flattened child cannot be messaged from Playwright's Python `CDPSession` either ("When using flat protocol, messages are routed to the target via the sessionId attribute"); hence the pause, second-session, release dance.

7. **Pausing workers on start** (2026-10-05) - `waitForDebuggerOnStart` on wafer's unflattened sessions, page-level or browser-level, holds no service or shared worker: Patchright's immediate resume or detach releases it, and waiting for the overrides to be acknowledged before resuming changes nothing. What does hold a service worker is a *flattened* page-level session, through the main-script throttle (see above). A shared worker is held by its script fetch, intercepted from the browser session, and fully once Patchright is kept off it (`hardened_driver_env`): then the pause on start is wafer's alone, and wafer resumes it after the override (see above).

8. **Matching held shared-worker fetches by URL** (2026-10-06) - a per-URL credit count released one held fetch per finished override, so with several workers on one script URL a fetch could be released by another worker's override. Chrome reports the script's `networkId` as the worker's target id, which matches each fetch to its own worker.

9. **Re-pausing a shared worker from wafer's session** (2026-10-06) - `Debugger.enable` + `Debugger.pause`, or `Debugger.setInstrumentationBreakpoint` (`beforeScriptExecution`, sent before or after the override), on the worker's unflattened session. They paused the worker in 85-99% of runs and left the residual unchanged (5 of 400 each): in the losing runs the script reads its hints before any wafer message is processed, because Patchright's queued resume is flushed first.

10. **Dropping `--user-agent` in headless** (2026-10-06) - high-entropy hints become natively full in every shared worker (0 of 300 empty), and `navigator.userAgent` says `HeadlessChrome` in 300 of 300.
