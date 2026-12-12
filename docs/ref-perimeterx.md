# PerimeterX Press-and-Hold Solver

## Overview

PerimeterX (HUMAN Security) uses a "press and hold" challenge: hold a button for 6-10 seconds while PX collects behavioral telemetry (80+ data points). Solver replays recorded human mouse movements via CDP `Input.dispatchMouseEvent` (`isTrusted: true`).

## Architecture

```
wafer/browser/
  _solver.py          # BrowserSolver: lifecycle, recording management, mouse replay, dispatch
  _perimeterx.py      # PX-specific: _find_px_button, progress bar monitoring, solve verification
  _extensions/screenxy/  # Chrome extension fixing CDP screenX/screenY bug
  _recordings/
    idles/             # Pre-interaction page scanning (shared across solvers)
    paths/             # Mouse paths to button (shared across solvers)
    holds/             # Micro-tremor during hold (PX-specific)
```

## Key Decisions

| Question | Answer | Why |
|---|---|---|
| Mouse input? | **Recorded human paths/holds** | Real tremor/wobble undetectable; PX samples 80+ points during hold |
| Button detection? | **DOM frame scanning** | `role="button"` in visible PX frames only (decoy frames are 0x0) |
| Pre-interaction idle? | **Required** | PX monitors all mouse events from page load; no prior movement is a flag |
| screenX/screenY? | **Browser extension** | Fixes CDP bug #40280325. Runs in separate content script world (invisible to PX integrity checks) |

## Real PX Structure

Captured from wayfair.com and zillow.com (2026-02-20). Full dumps in `tests/px_frame_dumps/ANALYSIS.md`.

### Frame Tree

```
Frame 0: main page
├── Frame 1: about:blank (empty placeholder)
├── Frame 2: about:blank (decoy button -"Press & Hold")
├── Frame 3: about:blank (decoy button -"Press & Hold")
├── Frame 4: about:blank (REAL button -has accessibility text)
├── Frame 5: about:blank (decoy button -"Press & Hold")
└── Frame 6: about:blank (decoy button -"Press & Hold")
```

PX creates 5-6 `about:blank` iframes inside `#px-captcha`. All have identical `<title>Human verification challenge</title>` and `role="button"` elements. **Only one** has elements with a visible bounding box (> 10px). The rest are decoys (0x0 invisible elements). This is the single biggest trap in PX solving.

The real frame can hold **two** `role="button"` elements: an `<a aria-label="Accessible
challenge">` icon (40x40) comes first in the DOM, then the press-and-hold button
(`aria-label="Press & Hold Human Challenge"`, 252x100). wafer took the first, in both the
click target and the progress-bar script, so on www.samsclub.com it held the icon for the
full 20 s three times and ran out of time (2026-12-07). Both now take the largest visible
button and never the accessibility one; the bar then filled in 5.4 to 9.6 s and the captcha
cleared (one attempt of four ran to the 20 s limit and the retry passed).

### Main Page DOM

```html
<div id="px-captcha-wrapper" dir="auto">
  <div class="px-captcha-container">    <!-- centered modal, 530px wide -->
    <div class="px-captcha-header">     <!-- "Before we continue..." -->
    <div class="px-captcha-message">    <!-- "Press & Hold to confirm..." -->
    <div id="px-captcha"                <!-- THE CLICK TARGET -530x100 -->
         style="display: block; min-width: 253px;">
      <iframe title="Human verification challenge" ...>
      <!-- captcha.js creates nested about:blank sub-frames -->
    </div>
  </div>
</div>
```

### Button Element (inside each iframe)

All IDs are obfuscated random strings. The real button is a 253px pill shape with a progress bar as an absolutely-positioned child at `z-index: -1`.

```html
<div role="button" tabindex="0" style="display: block; margin: auto;">
  <!-- Progress bar: position:absolute; z-index:-1; growing width -->
</div>
```

Both wayfair and zillow use identical PX structure (different app IDs only).

Recording format details in `wafer/browser/mousse/README.md`.

## Solve Flow

```
1. Wait 1.5-3.0s for challenge page to render
2. _find_px_button: scan frames for role="button" with visible bounding box
   → returns (x, y, frame) -frame reference needed for progress monitoring
3. _replay_idle: 2-4s of casual page scanning from random origin
4. _replay_path: move from idle endpoint to button (direction-matched recording)
5. Brief hover: 0.3-0.8s (human reads button text)
6. _replay_hold: mousedown + tremor replay, watching progress bar in PX frame
   → releases 300-600ms after bar reaches 100%
7. _wait_for_px_solve: poll for #px-captcha removal (success) or "try again" (fail)
8. Retry up to 3 times on failure
```

### Timing from live tests

| Phase | Duration |
|---|---|
| Idle | 2-4s |
| Path to button | 0.5-1.5s |
| Hover | 0.3-0.8s |
| Hold (PX-determined) | 6.5-9.4s observed |
| Post-solve redirect | ~2.5s |
| **Total (first attempt success)** | **~20s** |

Time scaling (+/-15%) on all recordings gives hundreds of effective variations from 79 base recordings.

## Critical Bugs Found

### 1. Decoy Frames

PX creates multiple iframes with identical `<title>Human verification challenge</title>` and `role="button"`. Only ONE has visible elements (bounding_box > 10px). Reading the progress bar from a decoy frame always returns 0% -the hold runs to max duration and PX rejects it.

**Fix**: `_find_px_button` checks `bounding_box > 10px` on each frame's button element. Returns `(x, y, frame)` -the frame reference is passed to progress monitoring.

### 2. Honeypot Fast Fill

The `#px-captcha` div itself is clickable and passes through to the iframes. But clicking the div center might hit a decoy iframe. Frame scanning ensures we target the real button's coordinates.

### 3. networkidle Trap

`page.wait_for_load_state("networkidle")` times out at 30s on every attempt because PX iframes maintain persistent WebSocket/XHR connections. They never reach "idle".

**Fix**: Poll `_find_px_button` for button visibility instead of waiting for network idle.

### 4. IIFE Double-Invocation

Progress bar JS starting with `() =>` or `function` gets auto-wrapped as a callable by Playwright's `frame.evaluate()`. The function runs once as definition, once as invocation.

**Fix**: Use `(function(){...})()` IIFE expression form.

### 5. screenX/screenY CDP Bug

Chromium bug #40280325: `Input.dispatchMouseEvent` sets `screenX = clientX` instead of adding window position offset. PX collects screenX/screenY and checks consistency.

**Fix**: Browser extension patches `MouseEvent.prototype` getters in a separate content script world (invisible to PX's native function integrity checks). Based on `CDP-bug-MouseEvent-screenX-screenY-patcher` (252 stars).

### 6. Progress Bar Reversal

PX can reject a hold mid-way -the bar fills to 17-37% then shrinks back to 0%. Normal behavior (suspected: click position too extreme, or behavioral scoring). Retry succeeds within 1-3 attempts.

### 7. Solve Detection False Positive

`page.content()` string search for "px-captcha" matched CSS class names even after the `#px-captcha` element was removed.

**Fix**: Use `page.locator("#px-captcha").count()` for exact element presence.

## Live Test Results (Feb 2026)

**wayfair.com**: PX triggered after 7 refreshes. First-attempt solve: 3.3% → 99.3% in 9.4s, released 0.48s after 100%. ~20s total from trigger to solve.

**Local mock**: `tests/px_captcha_local.html` -random delays, decoy frames, honeypot. Solver passes reliably.

## Captcha served as a 200 behind a redirect (www.samsclub.com, 2026-12-06)

A product page (`/ip/<slug>/<id>`) answers a plain client with a 307 to
`/are-you-human?url=<base64>&uuid=<uuid>&vid=&g=b`, which returns the captcha
document as HTTP 200 (16 KB, `<div id="px-captcha">`, `_pxAppId='PXsLC3j22K'`,
`/px/<appId>/captcha/captcha.js?a=c&m=0&g=b`). Two things were wrong:

- Detection read PerimeterX's body markers only on 403/429, so the 200 was
  returned as content (`challenge_type=None`). `is_px_captcha_page` now
  recognises the document at any status, and only structurally: the mount
  element, the app id and the captcha script must all be there, in a document
  under 64 KB. The sensor snippet (with the app id) is on ordinary protected
  pages, and a hidden mount for a modal can be too. The rewind to the original
  URL applies to GET and HEAD only: a POST answered with a redirect may already
  have been processed
  (`tests/test_px_captcha_page.py`, real page in `tests/fixtures`).
- The retry loop was parked on the redirect target, so a rotation or browser
  solve loaded `/are-you-human`, which shows the captcha to everyone. A stock
  Google Chrome loading the product URL was served the page directly (200, no
  captcha, `__NEXT_DATA__`, same machine and window). The loop now rewinds to
  the original request, as it already does for Radware, when the captcha was
  reached through a redirect.

Measured after the fix: with a browser solver configured, the product page came
back 200 (311,870 B, real `__NEXT_DATA__`, `product.upc` "016000401068") in
3.9 s. Before it, the solve aimed at `/are-you-human` found the press-and-hold,
held the full 20 s and timed out. Not established: whether the 3.9 s read came
from the rewound HTTP retry or from the browser solve, since the run's log
showed only the detection line before the page arrived; and whether
`/are-you-human` itself is ever solvable.

## The block hop itself (www.walmart.ca, 2026-12-09)

A caller with `follow_redirects=False` never reaches the captcha page: it gets
the 3xx. walmart.ca answered a category page's second request with
`307 Location: /blocked?url=<base64 path>&uuid=<uuid>&vid=&g=b` and the body
"blocked - redirecting", and wafer returned it unflagged, so a session with a
browser solver never solved it. `is_px_block_redirect` now flags a 3xx whose
Location path is `/blocked` or `/are-you-human` (the samsclub.com hop above)
and that carries `uuid`, `g` and a `url` decoding to a path; the solve goes to
the original URL, as for the 200 captcha. The session judges the hop by its
Location before the content-type gate, so a `text/plain` hop is flagged too.
`is_px_captcha_page` now also needs the app id and the captcha loader in the
page's running scripts and the mount element in its tags. Not re-triggered live: fetchaller's
check stopped the site at its first refusal (`tests/test_px_captcha_page.py`).

## Block-status body markers

At 403/429 a body is PerimeterX's when a script it runs or a URL it loads names
`perimeterx`, `human.security` or `px-captcha`, or one of its elements has `px-captcha` as its
whole id or one of its class names (one merely holding it, `no-px-captcha`, is the page's own;
`ref-passthrough.md`, "A page's own markup"). The "Press & Hold" copy alone does not count: the captcha page always mounts
`#px-captcha`, and a write-up quotes the copy (issue #4). Mouser's Akamai denial
(`is_akamai_denial`, `docs/ref-akamai.md`) uses the same test to leave a PerimeterX page
through Akamai's edge to PerimeterX.

## Solve time in a Linux container (www.samsclub.com, 2026-12-08)

One captcha each, first attempt both times: macOS 23.6 s, fetchaller's linux/amd64 image
(emulated on Apple Silicon) 29.6 s. The difference is spread over launch, the screen probe,
finding the button and the mouse replay, not the hold (5.7 s against 6.0 s). The bar read full
after 1.0 s in the image and 4.3 s on the Mac; both released at the 5 s floor and passed.
A 73.6 s solve reported from the image the day before was not reproduced and left no log. A
failed first attempt would account for it (up to 20 s waiting for a verdict, then a second
idle, path and hold). Two further loads drew no captcha.

## Testing

### How to Trigger PX

**Method 1: Repeat refreshes** -7-10 refreshes on `wayfair.com/v/account/authentication/login` triggers the challenge.

**Method 2: Suspicious User-Agent** -Set UA to `HeadlessChrome` or `PhantomJS` for immediate bot classification.

**Tips**: Clear cookies between attempts. If solved recently, wait 5-10 minutes or append random string to UA.

### Test Sites

| Site | URL | Reliability |
|---|---|---|
| Wayfair | `wayfair.com/v/account/authentication/login` | HIGH -confirmed + solved |
| Zillow | `zillow.com` | HIGH -captured frame dumps |
| Walmart | `walmart.com/blocked` | HIGH -has reCAPTCHA fallback |
| DigiKey | `digikey.com` | HIGH -PX + Cloudflare |
| StockX | `stockx.com` | MEDIUM -may pass without challenge |

### Local Mock

`tests/px_captcha_local.html` -realistic PX mock matching real frame structure. Random load delay, random hold duration, decoy frames, honeypot, progress bar, overshoot detection.

```bash
uv run python tests/test_px_captcha_local.py   # visual mock test
uv run python tests/test_px_live_wayfair.py    # live site test
uv run pytest tests/ -x -q                     # 459 unit tests
```

