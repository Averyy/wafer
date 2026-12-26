# Akamai Bot Manager

Akamai answers a request it distrusts in several shapes. wafer detects each in
`wafer/_challenge.py`. Its interstitials are `akamai`: one is answered inline
over the transport, the rest go to the browser (`wafer/browser/_akamai.py`,
`wait_for_akamai`). Mouser's explicit edge refusal is `akamai_denied`
(`is_akamai_denial`), and `wait_for_akamai_denial` works on it in the browser.

## Status

| Shape | Seen on | Detection | Solving |
|---|---|---|---|
| bm-verify interstitial: 200, about 2.2 KB, posts a token and a proof of work | www.amazon.co.uk | `is_akamai_interstitial` (body, any status; the arithmetic must be a running script's code) | **Inline**, no browser (`parse_akamai_interstitial`) |
| Script refusal: small 403/429 "Error Page" that sets `bm_s`/`bm_so` and loads `/<random>?v=<uuid>` | www.ebay.ca, homedepot.com | Set-Cookie `bm_so`/`sbsd_o` on a 403/429 (header fast path) | Browser: one retried navigation after the script posts |
| Behavioral challenge (`sec-if-cpt`, `behavioral-content`) | homedepot.com, chewy.com | The markers as element ids/classes in the page's tags (not text), with or without `_abck` | Browser |
| Explicit 403 denial | www.mouser.com | AkamaiGHost, a nonempty `x-reference-error`, the English denial title, and no PerimeterX cookie or markup (its scripts' hosts or its `px-captcha` mount, not its copy; PerimeterX's block page has the same title) | Browser: move the mouse until the page's sensor has reported, ask again once, then clear the DataDome or Akamai check behind it. Still denied, start over in a fresh context (four at most). A denial that stays is reported to the caller. |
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
`max_rotations`.

`is_akamai_denial` makes it `akamai_denied`. With a browser there is one solve
(below). When it fails, or with no browser, the session does not rotate: it raises
`ChallengeDetected("akamai_denied")`, or returns the 403 under `max_rotations=0`.
`render()` runs the same handler in place. A solve whose last main document is a 403
returns no result, so its cookies are never replayed, when it was for `akamai_denied`
or that 403 is this page.

Three pages come up in any order on Mouser, and the browser gets its own answer, which
need not be the session's:

| Page | What it is | What moves it |
|---|---|---|
| Check page | Akamai's behavioral page: 200, 2.7 KB, `sec-if-cpt` | Runs by itself. Sends its report and reloads after 2 to 12 s |
| Denial | 403, 14 KB | Mouse movement, the sensor's report on it, then asking again |
| DataDome's interstitial | 403, about 1 KB | Runs by itself (`ref-datadome.md`) |

After the check page the product usually follows at once, after the denial either
DataDome's interstitial or the product.

**The sensor's report on mouse movement is what moves the denial (2026-12-24, macOS,
`/en/ProductDetail/595-LM358P`).** Until then the browser waited about 3 s on the page
and gave up, and fetchaller had every product page refused. One browser, one visit:

| In the browser that was denied | Answer |
|---|---|
| 5 s without input, then the same address again | the denial |
| 5 s of mouse movement, then again | DataDome's interstitial, cleared in 4 s, then the product (200, 272 KB) |

Time alone is not enough: asking again when the sensor had posted only its opener (383
bytes) drew the denial again, and after its reports (5131 and 5920 bytes) the same browser
got through. So `wait_for_akamai_denial` replays recorded mouse paths until the sensor has
posted a report and been quiet for 2 s (5 s at least, 10 s at most), and asks again. That
request gets half of the time left, so one that is never answered still leaves a fresh
context its own; with too little left for one, a late answer is waited for. It
goes by what the browser shows, page after page, and hands the other two pages to their
own handlers. An `akamai`, `datadome` or `generic_js` solve whose browser meets the denial
ends up there too; an `akamai` one had polled it for 63 s.

**One judgement per browser context.** Akamai decides on the context's report, once. A
context still denied after its report stayed denied however often it asked again, with
mouse movement in between: 0 of 12 got through. The check page counts as the report, and
its denial is final too; behind it the denial's sensor often posts nothing. A fresh
context in the same browser, seconds later, often gets through. Its `_abck`, `bm_sz`,
`ak_bmsc` and `bm_s` are all new, so nothing of the refusal follows it. So a refused
context is given up at once and the solve starts over, up to four times while 10 s are
left (`_FRESH_CONTEXTS`, `_FRESH_CONTEXT_SECONDS`).

**A visitor Akamai has accepted is kept.** `_abck` starts with an ID that stays the same
through every reissue and is another in every fresh context. After a check page the
browser holds no DataDome clearance, so the session's next request meets DataDome, and
that request had got past Akamai with the browser's cookies 12 times of 12. The solve
for it used to start with an empty context, which Akamai judged all over again: 8 to 39 s,
and two of 12 failed. Now it starts with the jar's Akamai cookies while their ID is the
browser's (`_browser_seed_cookies`): DataDome's interstitial came up at once and the page
followed (6.5 s, macOS, one visit; the same in a Linux VM). A context that Akamai refuses
anyway is followed by an empty one. After DataDome is cleared, further products take 0.4
to 1.5 s over plain HTTP. The jar holds one visitor: a solve that brings an `_abck` first
takes the site's other Akamai cookies off it (`_adopt_akamai_visitor`), as its browser need
not have been given each of them (`bm_mi`). The same goes for the files of the site's hosts in
`cache_dir`, which a new session loads together (`_keep_one_akamai_visitor`). What Akamai
makes of two visitors' cookies at once was not measured.

**Strangers are judged, not visitors who come back.** Until 0.8.6 every render was a
stranger, and so was each DataDome solve of a new session, although its `cache_dir` held
the cookies: which visitor a browser had been let through as was known only to the session
it had solved for. Now `cache_dir` keeps that too (`"browser"` on the `_abck` entry, the time it
was let through, which survives an HTTP answer that reissues the cookie for the same visitor), and
a render or a prime starts with that visitor's Akamai cookies and DataDome's
(`_browser_seed_cookies`). One visitor on macOS, let through at 14:42 on 2026-12-25, the machine at
full load:

| It came back as | Answer |
|---|---|
| `render()`, twice, Akamai's cookies only | past Akamai at once, then DataDome's interstitial: 11.2 and 7.0 s |
| `render()`, DataDome's cookie too | the product at once, no check of either |
| `get()` in a new process on the same `cache_dir` | the product in 0.7 s |
| 46 `get()` over 5 minutes, a new session each, all on the same saved cookies | 46 of 46 in 0.6 to 1.1 s, no browser |

A Linux VM as Chrome OS 158, another visitor, 15:25 to 15:33, the machine overloaded: `get()` as
a stranger went through the check page in 22.9 s, the first `render()` met DataDome's
interstitial only, the next seven no check, and a `get()` in a new session took 0.6 s. Six of
those seven took 21 to 32 s, the page parsed 5 to 9 s after it was opened. The other, the first
of them, took 47.5 s, which is not explained and did not happen again.

Elsewhere, macOS, one visit each: homedepot.com and shoppersdrugmart.ca put up the check
page for the first render and served the second at once; ebay.com's search has no `_abck`,
and both renders went through its splash as before.

**A pass lasts one hour, and then the check page asks for it again (2026-12-25).** The hour
starts with the browser's visit, and no use of the pass makes it longer. One session per site,
asked every few minutes over HTTP on macOS: mouser.com's pass ended at 60.0 min;
homedepot.com's and shoppersdrugmart.ca's held at 56 min and were over at the next request, at
63 min. A visitor with an old pass is not refused. It gets the check page, and a browser that comes
back as it runs that page in a few seconds, stays the same visitor, and plain HTTP works again:

| Site, saved cookies | HTTP | A browser as the same visitor | HTTP after it |
|---|---|---|---|
| mouser.com, Chrome OS 158 in a VM, 47 min | the product, 0.9 s | no check | 0.6 s |
| mouser.com, macOS, 65 min | check page | cleared in 2.1 s, then the product with no DataDome check | 0.7 s |
| mouser.com, macOS, 66 min, `get()` | check page | cleared in 1.5 s; the call took 6.1 s | 0.7 s |
| mouser.com, Chrome OS 158 in a VM on an overloaded machine, 70 min, `get()` | check page | cleared; the call took 31.1 s | 3.1 s |
| homedepot.com, macOS, 91 and 100 min | check page | cleared in 1.3 and 1.2 s | 0.2 and 0.8 s |
| shoppersdrugmart.ca, macOS, 90 and 99 min | check page | cleared in 1.4 and 1.8 s | 0.8 and 0.7 s |
| homedepot.com and shoppersdrugmart.ca, macOS at full load, 196 and 195 min, `get()` | check page | cleared in 4.1 and 2.1 s; the calls took 20.4 and 8.9 s | 0.3 and 0.4 s |
| mouser.com, macOS at full load, 317, 355 and 485 min, `get()` | check page | cleared, the first and the last with no DataDome check (not looked at in the second); the calls took 12.8, 16.7 and 9.8 s | 0.9, 0.9 and 0.7 s |
| homedepot.com, macOS at full load, 406 and 445 min, `get()` | check page | cleared; the calls took 10.2 and 7.0 s | 0.5 and 0.4 s |
| shoppersdrugmart.ca, macOS at full load, 406 to 446 min, five times, `get()` | check page | cleared; the calls took 6.9 to 26.8 s, and 8.0 and 15.3 s since the page is judged as sent (`docs/ref-passthrough.md`) | 0.4 to 0.7 s |

The age is in `bm_s`. With the cookies of homedepot.com's second browser visit and one of the first
visit's among them, an old `_abck`, `bm_sz` or `bm_so` with `bm_lso` got the page, an old `bm_s`
the check page; with everything old but `bm_s` the page came. HTTP answers do reissue `bm_s`, with
the old age: a wafer that saved each reissue for the next session gained nothing by it. The number
of requests does not count (75 in a row, one every 5.5 s, all answered).

Who the visitor is stands in the cookies that live for a month or longer (`_abck`, `bm_s`,
`bm_lso`). Without the ones that expire within a day (`ak_bmsc`, `bm_mi` and `bm_sv` after 2 h,
`bm_sz` after 4 h, `bm_so` after 24 h), as a session finds them the next day, all three sites took
the browser for the same visitor: `get()` in 4.9 s (homedepot.com), 4.4 s (shoppersdrugmart.ca)
and 9.7 s (mouser.com), then 0.4 to 0.9 s over HTTP. Those passes were 73 to 116 min old. In the
oldest ones of the table the cookies of 2 and 4 hours had really expired. None older than 485 min
was tried.

So the check page goes to the browser at once when the session comes as such a visitor
(`_is_asked_for_proof`), and the browser comes as it. The session used to rotate first, as on any
check page. That empties the jar and the site's file in `cache_dir`, so it went on as a stranger,
was denied, and sent the browser as another: 30.0 s at mouser.com, against 6.1 s now. A visitor
whom Akamai knows can be past the page within a second or two, before the handler looks at it. On a
busy machine the handler then waited for the next cookie, 18 s at shoppersdrugmart.ca, and the solve
failed. `note_check_page` notes that this browser was shown the check page, so a page of the site's in
its place counts as cleared.

No other identity gets further without a browser at homedepot.com and shoppersdrugmart.ca: five in a
row (Chrome, Chrome with a new TLS session, Firefox, Safari, Edge), each a new visitor, got the
check page or a refusal. Another site may let a stranger in over HTTP. So when the browser did not get
to the page (busy, out of time, or a session that cannot send one), the request goes on as somebody new
while a fifth of its time is left (`_proof_ends_the_request`). The session leaves its visitor there
(`_leave_akamai_visitor`), and `cache_dir` keeps it for the others. If the site does answer the
stranger, the visitor goes from `cache_dir` too (`_drop_left_visitor`): with it, every new session
would be asked for its proof first.

The visitor's pass is not tied to Chrome. Half an hour after a browser had earned it, plain HTTP as
Firefox 152 and as Edge 148 got the page at mouser.com, homedepot.com and shoppersdrugmart.ca, and
so did plain HTTP as Chrome before, between and after them (2026-12-25, one request each).
DataDome's cookie behind it is. At mouser.com the browser had come back as three visitors without
trouble. One request as Firefox, and its next visit as each of them met DataDome's blocked page and
started over as somebody new: 19 to 35 s instead of 8 to 17. Requests as Chrome and as Edge did no
such harm (one visitor each).

wafer's own rotation hardly gets there: a session that has left the visitor does not load it, and
one that finds a later pass goes on with it as Chrome. Only a pass that another session earns in
the second before the rebuilt client loads its cookies is sent as Firefox. A caller's session with
`emulation=` Firefox on a `cache_dir` it shares with Chrome's sends it every time. It is left so:
without the pass each such session would need a browser visit of its own.

**All sessions on one `cache_dir` share the pass.** A program may open a session per page, several
at once, on one `cache_dir` and one browser. An hour after the last visit each of them meets the
check page, and a stranger's first visit is the same. Before it rotates or uses the browser, a
session looks for a visitor that was let through later than its own (`_later_pass`) and goes on
over HTTP as that one (`_take_over_pass`). And only one session at a time has the same browser earn
a pass for a site (`CookieCache.claim`): the others wait for that solve, no longer than they would
for the browser itself, and then find the pass, or try themselves if it failed. A pass is saved
once the retry it is for has been answered, which can take long, so until then the others are
offered it from memory (`CookieCache.let_go`). They get the browser in the order they came.

A pass can also be worth nothing over HTTP, on a site that lets only the browser itself in. There a
session that took over one fresh pass after another never got to the browser, so a request goes on
with one that was earned after it began, and with no second (`_pass_is_no_use_twice`). A request that
is to go out once (`max_rotations=0`, no browser) takes none. A `SyncSession` called on a thread that
runs an event loop does not wait for another session, which may be a task of that same loop.

Three requests at once, each in a session of its own, the machine at full load:

| | Browser visits | Answers |
|---|---|---|
| mouser.com, macOS, a run-out pass, before this | 3 | 9.3, 13.6 and 17.4 s |
| mouser.com, macOS, a run-out pass | 1 | 8.9, 9.7 and 10.3 s |
| mouser.com, Chrome OS 158 in a VM, a run-out pass | 1 | 29.6, 30.4 and 31.3 s, 11 s of them for starting the browser |
| homedepot.com, macOS, no visitor known | 1 | 11.5, 11.8 and 11.8 s, all three one new visitor |

**A returning visitor that is refused is dropped.** The browser works as that visitor on the check
page, for 10 s when 20 s or more are left, and on what stands behind Akamai (DataDome, Kasada:
`_BEHIND_AKAMAI`). Anything else in place of the page means that Akamai no longer lets it through:
the denial, another 403 or 429, or one of these after the check page. Then the next context is a
stranger, at once, while 10 s are left (`_may_come_as_a_new_visitor`); the same when the handler
fails. Working on the refusal first used up the stranger's time: in a simulation of 13 refusals,
with `timeout=30`, 7 ended without the page, and now one does, a DataDome check that never ends. A
site that has not answered yet is slow, not refusing, and is waited for as the same visitor: a
simulated one that took 15 s failed every other render while that counted as a refusal.

The session forgets a visitor whose visit brought no page, in memory and in `cache_dir`
(`_forget_akamai_visitor`); it had come back as that one in every later render. Not when the
browser never asked for the page (a shared one that is busy), nor when it was too slow to read
one the site had answered with (`report` in `BrowserSolver.render`). A `browser_prime()` goes as
the known visitor too. It succeeds on any page that goes quiet, the check page and a captcha
included, so it vouches for the visitor only if it ended on a page of the site's (`welcome` in the
`report` of `BrowserSolver.solve`). And the page read in the browser after a refused retry is asked
for by a stranger, since the retry was refused as the visitor the session has.

`cache_dir` does not say which browser, machine or address earned a visitor. What Akamai makes of
one that turns up elsewhere was not measured. If it is refused, it is dropped like any other.

A render or solve that brings DataDome's cookie runs without WebGL on a Linux host with no GPU,
as DataDome refuses SwiftShader. An `akamai` or `akamai_denied` solve for anything but the check
page starts as a stranger: Akamai has just turned down the visitor the session's cookies name.

**A render works on the denial at once.** Letting it settle first, like any other page, took
4 to 5 s of every context's time and changed nothing: on Linux a context whose first full
report went out before any mouse movement got through 5 times of 13, one whose report had
some 6 of 16.

**Linux: what the browser says it is decides, and an identity wears out.** One Chrome 159 in a
container on the same Mac, behind the same address. Only the name it gave differed:

| Browser contexts | Got past Akamai |
|---|---|
| Chrome OS, Chrome 159, 12-24 18:20 to 19:44 | 42 of 62 |
| the same, 19:44 to 22:04 | 25 of 83 |
| the same, 22:14 to 22:56 | 4 of 24 |
| the same, 12-25 03:59 to 04:34 | 0 of 16 |
| Chrome OS, Chrome 158, 12-25 04:26 to 13:18 | 34 of 36 |
| Chrome OS, Chrome 157, 12-25 04:34 to 04:42 | 4 of 4 |
| Linux, Chrome 159, both days | 0 of 14 |
| Linux, Chrome 157, 12-25 | 1 of 3 |
| Google Chrome with no automation, X11 mouse and keyboard (says Linux, 159) | 0 of 2 |
| wafer on the Mac itself (macOS, Chrome 159), 12-24 | 17 of 17 |
| the same, 12-25 04:48 to 14:41 | 6 of 10 |

Visits naming 159 and 158 in turns, 40 s apart, gave 0 of 6 and 6 of 6. "Chrome OS, Chrome 159"
had been used in about 180 contexts by then, and its rate had fallen all the way; five quiet
hours did not bring it back. Chrome OS has neither a 157 nor a 159, and 157 passed, so what
counts against 159 is its history, not only that no Chromebook has it.

Up to 0.8.5 `platform="chromeos"` named the installed Chrome's version, 159. It now names the
newest one Chrome OS has, 158 (`ref-headless.md`), which real Chromebooks send too. Not known:
whether Akamai keeps that history per address or for everyone, how long it lasts, and whether
158 wears out after as many visits. So keep one `cache_dir` between test runs, which come back
as one visitor instead of adding new ones. If the refusals come back, take turns with another
version Chrome OS has before looking for a fault elsewhere. Ordinary Chrome in the container
says Linux and is refused anyway, so it is no control.

Eight of the Mac's ten were four runs of a newly launched browser, 04:48 to 12:34, that each
went the same way: the first context refused, the second let through. Two more runs, 13:04 and
14:41, passed in their first, as the day before. On a local page the five contexts of one run
gave the same values and headers; only the first one's work took a second longer, its browser
being new. So a first lookup on a Mac took about 27 s, and 17.8 s without the refusal (30.4 s
at 14:41, the machine at full load). Whether this is the start of the same wear is not known.

Sessions of three products, `timeout=90`, 12-25 04:48 to 04:55:

| Session | First product | Second | Third |
|---|---|---|---|
| `get()`, Chrome OS 158 | 24.1 s, on the first context | 0.7 s | 0.4 s |
| `get()`, Chrome OS 158 | 27.4 s, on the first | 0.7 s | 0.8 s |
| `render()`, Chrome OS 158 | 40.4 s, on the second | 26.4 s, on the first | 21.1 s, on the first |
| `get()`, macOS | 25.8 s, on the second | 0.5 s | 0.5 s |

The same later that morning, once a Linux browser without a GPU no longer painted its pages
with SwiftShader (`--disable-gpu-compositing` in `ref-headless.md`):

| Session | First product | Second | Third |
|---|---|---|---|
| `get()`, Chrome OS 158 | 21.8 s | 9.4 s, DataDome's check | 0.8 s |
| `render()`, Chrome OS 158 | 28.1 s | 8.3 s | |
| `get()`, Chrome OS 158, 12:28 | 16.6 s | 18.4 s, DataDome's check | |
| `get()`, Chrome OS 158, fetchaller's image, 13:17 | 7.7 s | 4.3 s, a solve | 7.2 s, a solve |
| `get()`, macOS | 28.0 s, on the second context | 0.6 s | 0.7 s |
| `render()`, macOS | 50.2 s, on the second; 15 s of it launching on a busy machine | | |

What serves the later products over HTTP is having passed DataDome's check. A browser that gets
past Akamai's page without meeting that check brings cookies that DataDome still refuses from
the session, so the next product takes another solve; in fetchaller's session, a new wafer
session per product on one `cache_dir`, every product did.

From server addresses (12-26, 17:21 to 17:23 UTC): six of GitHub's Linux machines, wafer 0.8.6
from PyPI, Chrome 159 saying Chrome OS 158, visible on Xvfb, three with Chrome for Testing and
three with Google Chrome. Each was denied, let through on its first context and then past
DataDome's check:

| Product | Passed | Time |
|---|---|---|
| first, `get()` as a new visitor | 6 of 6 | 13.3 to 22.1 s |
| second, `render()` | 6 of 6 | 7.1 to 8.1 s |
| third, `get()` in a new session on the same `cache_dir` | 6 of 6 | 0.4 to 1.1 s |

With the worn identity (12-24, 21:11 to 22:51) 6 of 7 `get()` sessions still read their products,
the first in 12 to 36 s, on the third context as a rule, and `render()` one page of three. The
seventh ran on a machine so busy that two contexts took 75 s.

What changed nothing, all of it tried while naming 159:

- the 129 decoded fields of the sensor's report (one browser with identical values was
  refused on its first page and passed on the third and fifth), its size and its timing
- the first request: ordinary Chrome's and wafer's are the same on the wire, but for the
  platform they name
- WebGL: none, SwiftShader, or Mesa's software renderer under a Chromebook chip's name
  (3 of 7, `force_gl_vendor` and `force_gl_renderer`). The Mac passes without WebGL too
- the time zone, the screen size (0 of 2 on others), the features Chrome has on Chrome OS
  only (`ref-headless.md`)
- the mouse recording, leaving out mouse events that do not move the pointer, and the X
  pointer, which Xvfb leaves at the center of the screen, where every page gets a mouse
  event of its own from it (2 of 4 with it parked outside the page)
- a browser left running for 12 s first, and a rest of ten minutes between visits
- Linux's own TCP handshake (a VM with its own network stack: 3 of 11) in place of Docker
  Desktop's, which is macOS's. Both reach the same Akamai server over IPv4
- a Chromebook's chip and processor, a camera and microphone, Chrome OS's own features and
  a pointer at the edge of the screen, all at once (0 of 4; 0 of 2 without, in turns)

Read ordinary Chrome's answer from the network log: a tab that is loading shows its address as
the title, like the check page. And take the arms of a comparison in turns: two visits passing
in a row meant nothing.

Also seen:

- Ordinary Chrome 159 on macOS was denied too: twice on a fresh profile 11 s apart, and
  once more after the home page. After a real click on the home page it got through.
- `/ProductDetail/Texas-Instruments/LM358P`, the address of the first reports, is no
  product: past the checks Mouser answers it with a 404.
- From a Canadian address `www.mouser.com` can redirect to `www.mouser.ca`, a new site to
  Akamai: ordinary Chrome was denied there right after `.com` had let it through.
- On 2026-11-24 (macOS) the first request drew the check page, requests 1 to 40 answered
  200 over plain HTTP, and request 41, at 269 s, got the denial.
- The path without a browser has not been seen live; `tests/test_browser.py` covers it.
- On a Linux host without a GPU a `render()` of the product page came back empty after 85 s
  until SwiftShader was kept to WebGL: Chrome had been painting the whole page with it
  (`--disable-gpu-compositing` in `ref-headless.md`).

## What comes behind the check page

The behavioral page (`sec-if-cpt`) can hide another protection: DataDome on www.mouser.com,
Kasada on www.chewy.com. `wait_for_akamai` looks at each 403 or 429 that follows it.
DataDome's interstitial and Akamai's denial go to `wait_for_akamai_denial`. Kasada's check
page loads the site by itself, so it is only waited on. Both vendors refuse SwiftShader
there, so on a Linux host without a GPU the solve starts over in a browser without WebGL
(`ref-kasada.md`, `ref-datadome.md`).

What follows may also be the answer itself, and smaller than the check page: an API's JSON or
a short error page. A document newer than the check page that has loaded, is no challenge and
is not a 403 or 429 ends the solve, whatever its size (`_is_small_answer`). It was taken for
the check page still running, waited on to the end and lost. A small page that is there at the
first look ends it too, when a check page came before it or nothing in it can run.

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

**The page as Chrome OS 158 (2026-12-25).** Those visits named Chrome 159. The same container and
settings, one visit a minute, 158 and 159 in turns (05:32 to 05:48 EST):

| Names | Page read | How |
|---|---|---|
| Chrome 158, wafer's since 0.8.6 | 8 of 8 | the browser solved it 7 times of 7, one plain request was answered at once |
| Chrome 159 | 3 of 6 | the other three: sensor page, 403, and 403 on the retry |

So the version named counts here too, as on Mouser ("an identity wears out", above). The older
notes fit that: on 2026-12-12 Chrome 158 as Linux was refused while 159, new that week, got the
sensor page, and some 30 requests later 159 was refused as well.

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
