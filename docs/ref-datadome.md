# DataDome Solver

## Status

**Detection**: Done. A `datadome` cookie set on a 403/429; without it, at 403/429, `datadome` in a script the page runs or a URL it loads (its tag, `js.datadome.co/tags.js`), or a `dd.js` load (not `add.js`). A page naming DataDome in its text, a link or a code sample is content (issue #4). The `x-datadome` header is not read.

**What we solve**:

| Challenge Type | Status | How |
|---|---|---|
| WASM PoW auto-resolve (plv3) | **Works** | DD's JS runs in browser, sets `datadome` cookie automatically. No interaction needed. Most common path. |
| Confirm button | **Works** | "Confirm you are human" button in `captcha-delivery` iframe. Clicked with mousse replay path. |
| Puzzle slider (ArgoZhang jigsaw) | **Broken** | CV notch detection works, drag works, DD rejects the answer. |
| Slide-right slider | **Broken** | Drag to end works, DD rejects the answer. |
| Audio captcha (6 digits) | **Broken** | Whisper transcription works, digits entered correctly, DD rejects the answer. |

**What we don't solve** (and why):

DD's interactive challenges (slider, audio, slide-right) all fail even when the answer is correct. The issue is not accuracy - it's that DD's behavioral analysis detects CDP-dispatched input events. This happens in both headless and headful mode because the detection is on the input event pattern, not browser fingerprinting.

Specifically, when DD escalates beyond WASM PoW, it runs deeper behavioral checks on mouse/keyboard events inside the `captcha-delivery` iframe. CDP `Input.dispatchMouseEvent` and `Input.dispatchKeyEvent` produce events that DD can distinguish from real hardware input. The `_SCREENXY_FIX_SCRIPT` patches `screenX`/`screenY` on mouse events, but DD likely checks additional signals (event timing distribution, pressure, movement entropy, trusted event internals).

Evidence:
- Audio captcha: correct 6 digits transcribed and entered, verify clicked, DD rejects (cookie changes but iframe persists - "rejection, not clearance")
- Puzzle slider: correct notch position, drag replayed with mousse recording, DD rejects
- Slide-right: handle dragged to correct end position, DD rejects
- All three fail identically in both headless and headful mode
- WASM PoW (no interaction) works consistently

## Architecture

The solver (`wafer/browser/_datadome.py`) does:

1. Navigate browser to challenged URL
2. Wait for DD `captcha-delivery` iframe or WASM PoW auto-resolve
3. If confirm button visible, click it with mousse replay
4. If WASM PoW runs, detect `datadome` cookie change + iframe disappearing
5. If the iframe holds DD's captcha page (`/captcha/` in its address: audio, slider, or the blocked page), give up 5s after it came up (saves 15-30s of wasted time). The automatic check (`/interstitial/`) runs by itself and gets 30s (`_CHECK_SECONDS`)
6. If no `captcha-delivery` iframe appears within 8s, the browser met no challenge. When the displayed document is a 2xx (its own navigation timing status, not the newest response seen) and a `datadome` cookie is set for the page's host, DD let it through on the first request (that response sets the cookie, so there is no change to see); this counts as solved, the page is passed through and the session pins to the browser, as after any DD solve. Without both, it fails as before.
7. An iframe that was there and is gone is a pass too, even when the cookie changed long before, once the displayed document's own status is anything but 403 or 429 (a product that no longer exists is a 404) and DD's cookie is set for its host. A 403 or 429 is one as well once it has loaded without DD's script (`captcha-delivery`) in it: the site's own refusal, or another gate's page, which that gate's handler takes from there (Akamai's denial on mouser.com)

The bail-out was added March 2026. Previously the solver spent 15-30s on audio transcription or slider solving that always got rejected.

**Let through on the first request** (mouser.com, macOS, 2026-11-04, 1 of 16 solves): the plain client drew the 403 and the browser's navigation got the 200 page with DD's cookie. The handler reported it as a failed solve, so the page and cookie were dropped, the rotations were refused, and the request failed in 14s. The solver's return-cookies-anyway fallback for a failed handler went in July 2026, which turned this case from a replay into a failure.

**The automatic check is given its time** (mouser.com, 2026-12-24). Up to 0.8.5 the 5s of step 5 counted from the first sight of either page, and what was still there was called an interactive challenge. On a machine at a load average of 100 the check needs 8s and more: two visits were given up on that way, one of them 16s after the product page had answered 200. Now the 5s count from the captcha page only, and the check gets 30s. While the main frame's next document is on its way, neither the 30s nor the 8s of step 6 ends the solve, because the page on screen is about to be replaced. Played back on loopback against the handler and Chrome, a check that takes 15s and a page that arrives 13s after the check both failed before and pass now; a captcha still ends the solve in 8 to 9s, also when it follows a check.

**A mouse move Chrome never answers** (mouser.com): DD's interstitial is a full-page iframe, removed when the cleared page reloads; a `mouseMoved` in flight at that commit was never answered, and the solve waited in `mouse.move` until its timeout. The driver preload now bounds input (see `docs/ref-headless.md`).

**"Locator.is_visible: value: expected boolean, got object"** (fetchaller's Linux image, 2026-12-10, logged as "DD confirm check error"): Patchright's own answer while the captcha iframe's document is being replaced, harmless. When the first query finds no button, Patchright 1.64.4's `isVisibleInternal` searches again through `_retryWithoutProgress(..., "returnOnNotResolved", null)`, which returns that `null` when the frame's utility-world `document` cannot be read, its element check answers `"error:notconnected"`, or the handle belongs to a context that is gone; the driver's result check (`FrameIsVisibleResult`, `value: tBoolean`) then rejects `{value: null}`. Reproduced on loopback with Chrome 159, a page whose DataDome-like iframe (URL containing `captcha-delivery`) changed while `is_visible` polled: a same-origin frame reloading every 20 ms gave the error on 127 of 255 checks, navigating every 30 ms on 45 of 488, a cross-origin one navigating on 80 of 556; an iframe replaced outright raised "Frame was detached". The same without wafer's driver preload (69 of 202 reloading), which passes these calls through untouched. Never while the button was there, also inside a closed shadow root or a cross-origin frame (always `True`). wafer now takes both answers as "not visible", as they are, and looks again next round, without logging an error (before: 104 of 436 checks logged it on the reloading frame). `is_visible` does not wait; its `timeout=1000` only bounds a stuck call, so the old "(1s timeout)" in the debug line is gone.

## Linux Without a GPU: No SwiftShader

DataDome answers SwiftShader's WebGL renderer with its interactive captcha or its blocked page, neither of which can be solved. stopandshop.com in fetchaller's linux/amd64 image (Chrome for Testing 158, Xvfb), 2026-12-07, one load each, the Mac on the same network served throughout:

| Browser | WebGL | Result |
|---|---|---|
| wafer 0.7.21 | SwiftShader | refused (6 of 6: 5 blocked page, 1 interactive captcha) |
| Chrome, no automation, no flags | none | the page |
| Chrome, no automation, wafer's GL flags | SwiftShader | interactive captcha |
| wafer without the GL flags | none | interstitial resolved by itself, the page |

Akamai needed the opposite on homedepot.com (it refused a browser with no WebGL until October, and took both kinds on 2026-12-25, see `ref-headless.md`), so the launch follows the challenge: `solve()` for `datadome`, `kasada` (`ref-kasada.md`) and `akamai_denied` (Mouser, which puts DataDome behind it and whose Akamai takes a browser with no WebGL) launches with `webgl=False` (`_NO_SWIFTSHADER_CHALLENGES`), every other solve and `intercept_iframe()` with SwiftShader, and a running browser of the other kind is relaunched. `render()` learns the vendor only after navigating, so one that lands on one of the three starts over in a relaunched browser when 10s are left. So does a solve that meets DataDome or Kasada behind Akamai's page. The solver remembers a site that has shown any of them (by registrable domain, for its own lifetime) and opens it without SwiftShader from then on, whatever the challenge. A render that comes back with DataDome's cookie (`ref-akamai.md`) counts as such a site from the start. Hosts with a GPU, macOS and Windows are unaffected. Not measured: DataDome on llvmpipe, or on a Linux host with a GPU.

**The remaining refusals are amd64 emulation, not Linux or wafer.** On 2026-12-08 the emulated image refused the three Ahold sites 2 of 5 loads in an unautomated Chrome and 2 of 3 in wafer, and both Europe/London and America/Toronto passed and failed. On 2026-12-10 (18:04-18:43 UTC, one load at a time) the same image refused 16 of 16 loads on Stop & Shop, Food Lion, Giant Food and Hannaford, whether the browser was plain Chrome for Testing 158, plain stock Chrome 159 (no automation, outcome read from Chrome's NetLog) or wafer on either; DataDome's interstitial escalated to `/captcha/` every time. Within minutes, on the same network, a native linux/arm64 container with stock Chrome 159 was served: plain Chrome 4 of 4, wafer 4 of 5 (one Stop & Shop read escalated to the interactive challenge, and a later one passed); the browser's timezone did not separate them. The Mac was served too. On 2026-12-12 (wafer 0.8.0) the native container was served on all six reads of the same four sites, on the default Europe/London timezone, while the emulated image alternating with it passed one (Stop & Shop) and was escalated on the other (Food Lion); so emulation is refused on and off, not always. Real amd64 hosts: next section. How to check a Linux refusal: `ref-headless.md`, Gotchas.

## Linux on Server Addresses: Say Chrome OS

GitHub's hosted runners (native amd64, no GPU), 2026-12-24, wafer 0.8.5 in fetchaller's 3.9.6 image (Chrome for Testing
159), a fresh browser per read. Ahold is Stop & Shop, Food Lion, Giant Food and Hannaford, which challenge every cold
visit; London Drugs mostly serves the plain client, so there the browser was also sent on its own. The five machines
under "A captcha at once" are left out:

| Browser says | WebGL | Ahold | London Drugs |
|---|---|---|---|
| Chrome OS (`platform="chromeos"`) | none, the default for DataDome | 33 of 33 | 29 of 29 |
| Linux | none, the default for DataDome | 27 of 28 | 8 of 14 |
| Chrome OS | SwiftShader | 0 of 3 | 3 of 3 |

- **Chrome OS is the better claim here too**, as with Cloudflare (`ref-cloudflare.md`). On two machines London Drugs
  refused Linux and passed Chrome OS minutes later. The refusals came after the interstitial had run (`t=bv`).
- **`webgl=False` stays right with it.** A real Chromebook always has WebGL, but its absence was never held against the
  claim, and SwiftShader was, on Ahold. From a home address SwiftShader passed once (Hannaford, arm64), so the address
  counts too.
- **A Linux read does not spoil the next one.** 31 of 31 Chrome OS reads passed on a machine that had just read as Linux.
- **At home** (native arm64 container) both claims cleared Stop & Shop and Food Lion, one read each, 6 to 9 s.

**A captcha at once: 5 of 79 machines.** There DataDome's first answer was the interactive captcha (`/captcha/`, `t=fe`)
instead of the interstitial, on both customers or on one of them. Everything was refused for the 3 to 5 minutes four of
them were watched: wafer as Linux and as Chrome OS, and plain Google Chrome 159 with no automation (13 runs of
two loads). So neither the identity nor wafer decides it, and a second try would not help. What sets those
machines apart is not known. All five had started with a Linux request (5 of 38, against 0 of 41 that started as Chrome
OS), but the direct test found nothing: the first plain London Drugs request from 40 fresh machines, 20 per claim, was
challenged once for each and never with a captcha. fetchaller's two failures that prompted this (London Drugs, Chrome OS,
9.4 and 9.6 s, no log kept) may have been such machines. That is a guess.

**Other protections, the same day and servers** (fetchaller's reads, wafer 0.8.4, one fresh container per job; passes of
reads):

| Site | Protection | Linux | Chrome OS |
|---|---|---|---|
| digikey.com product | Cloudflare | 0 of 2 | 2 of 2 (12-14 s) |
| ca.indeed.com search | Cloudflare | 0 of 2 | 2 of 2 (15-17 s) |
| realtor.ca search | Cloudflare | 4 of 5 (16-32 s) | 5 of 5 (14-16 s) |
| staples.ca collection | Cloudflare | 2 of 2 (70-80 s) | 2 of 2 (12-15 s) |
| ebay.com search | Akamai | 0 of 2 | 2 of 2 (14-15 s) |
| homedepot.com `/c/` page | Akamai | 0 of 5 | 1 of 5 (11 s) |
| shoppersdrugmart.ca search | Akamai | 2 of 5 | 2 of 5 |
| costco.com search | Kasada | 0 of 1 | 1 of 1 (14 s) |

## Cookie Replay

DataDome cookies can be replayed via TLS. Requirements:
- OS must match (DD's `plv3` fingerprint includes OS)
- TLS fingerprint must be consistent (wreq Emulation handles this)
- IP doesn't need to match exactly (DD allows IP changes within reason)

Cookie TTL is ~4 hours. After initial browser solve, subsequent TLS requests reuse the `datadome` cookie without re-challenging.

## Verified Sites

Sites where WASM PoW auto-resolve works:
- `etsy.com` - auto-resolve, 238KB (Mar 2026)
- `allegro.pl` - auto-resolve, 1.3MB (Feb 2026)
- `tripadvisor.com` - auto-resolve (intermittent, sometimes TLS-only)
- `idealista.com` - auto-resolve, 89KB (Feb 2026)
- `mouser.com` - auto-resolve, 172KB, about 6s on macOS (Nov 2026); now and then lets the browser through with no challenge

Sites where DD escalates to interactive challenge (unsolvable):
- `neimanmarcus.com` - escalates to audio captcha, always rejected (Mar 2026)

## Future Work

To solve DD's interactive challenges, we'd need to bypass CDP input detection. Possible approaches:
- Native input injection via OS-level APIs (CGEventPost on macOS) instead of CDP
- X11/Wayland input injection on Linux
- Hardware input simulation (USB HID device emulation)

All of these are significantly more complex than CDP dispatch and would require platform-specific code.
