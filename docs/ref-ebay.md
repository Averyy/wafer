# eBay splashui interstitials

eBay sends a request it wants to check to its own `splashui` service with a
307, and both pages it serves there answer **HTTP 200**. wafer recognizes them
by structure (`wafer/_challenge.py`): the splashui logger payload in a script
the page runs, plus the page's own bundle. The splash counts its bundle
loaded as a stylesheet or script, or named in a script it runs, and reads
the first 60 KB of the body. The captcha counts its bundle loaded as a
stylesheet or script, anywhere in the body. A page quoting either marker, or
naming the bundle without running the logger, is content. Detection reads
the body, so a page is recognized whether wafer followed the 307 or was
asked for the page's URL directly. A caller that does not follow redirects
gets the 307 itself: a 3xx whose Location is either page (its path, an
http(s) `ru=`, on the registrable domain of the URL that answered) is that
page's challenge at the URL that answered it (`ebay_splashui_redirect`), as
Radware's hop to `perfdrive.com` and PerimeterX's to its block page are. The
Location seen was absolute (`https://www.ebay.com/splashui/challenge?...`).
A 3xx to another site's splashui path stays a redirect, for the caller to
vet.

| Page | Bundle | `challenge_type` | Browser handling |
|---|---|---|---|
| `/splashui/challenge`, "Pardon Our Interruption" | `/rs/c/challenge-` | `generic_js` | answered without a browser (below); if that fails, generic wait: its script answers and returns to the original URL by itself |
| `/splashui/captcha`, "Security Measure" | `/rs/c/captcha-` | `ebay_captcha` | `wait_for_ebay_captcha` (`wafer/browser/_ebay.py`) |

The splash challenge's route through Akamai's refusal is in
`docs/ref-akamai.md`.

## Reading eBay without a browser

Two things stand in front of a cold request to www.ebay.com, www.ebay.ca and
www.ebay.co.uk, and wafer can pass both over plain HTTP:

1. **Akamai refuses any browser that says Linux** (403 "Error Page"), before any
   page runs. wafer's first rotation after it is Safari, which says macOS on
   every host (`akamai_turned_away`, `_advance_rotation(turned_away=True)`; the
   measurements are in `docs/ref-akamai.md`).
2. **The splash**, when eBay asks for it, is a puzzle wafer answers itself.

From Linux on 2026-12-12 (UTC), `follow_redirects=False`, `max_rotations=2`. The
VM runs on the Mac with its own kernel and network stack (arm64); the image is
fetchaller's, linux/amd64, with a preflighted browser attached. No read that
succeeded used a browser:

| When | Where | Reads | Result |
|---|---|---|---|
| 17:24 to 18:18 | VM, a new visitor each time | 20: searches on ebay.com, .ca, .co.uk and .de, an item, a category, the home page | 20 of 20, 1.7 to 12.9 s |
| 18:24 to 18:33 | image, new visitors | 3 searches | 0 of 3; at 18:33 Chrome, Safari, Firefox and the browser were refused in turn |
| 18:34 | VM, a new visitor | 1 search | refused: Safari was let in and the splash answered, but not the request after it |
| 19:40 | image, a new visitor | the search that had failed | 200, 4.9 s |
| 20:00 | VM, a new visitor | 1 search | 200, 4.6 s |
| 20:33 to 22:10 | the same two, back with their cookies, 15 to 32 minutes apart | 6 searches | 6 of 6, 1.1 to 2.1 s: no refusal and no splash |
| 22:34 to 23:10 | VM, the reviewed code: two new visitors, each back once | 4 searches | 4 of 4: 4.9 and 5.7 s new, 1.3 and 1.5 s back |
| 00:53 to 03:05 (12-13) | fetchaller's server image with 0.8.2: one new visitor, back three times, a server start each | 4 searches | 4 of 4: 5.2 s new, 2.8 to 10.1 s back |

So Safari gets in from Linux, but not always. The refusals came after about 25
new visitors from one address in an hour and were gone after an hour without
any. That fits a limit on new visitors per address, which has not been tested on
its own. It is why a session with a `cache_dir` whose first request goes to eBay
comes back as the visitor eBay already knows: Safari, with the cookies it earned
(`_returns_as_safari`).

Which cookies those are, from recorded visits: the 307 to the splash sets
`__uzma` to `__uzmf`, `bm_s` and `bm_so`; the splash page and the answer each
set `dp1`, `nonsession`, `s`, `ds2` and `ebay`, and the answer `chlgref`; the
results page sets them again, with `ns1`. After a day only `dp1`, `nonsession`,
`ns1` and the first two groups are left. The runs above kept all of them. Since
the review of the same day wafer keeps the first two groups and `chlgref` alone
(`is_edge_cookie`): the others are the site's, and hold a login for a visitor
who is signed in. They are written only when a page answers, as a visitor eBay
turns away after its answer would otherwise follow every session that shares the
directory.

A sold-listings search still ends at eBay's sign-in (below).

### The puzzle

Read from the page and its bundle `/rs/c/challenge-3Oav2Vzb.js`, and checked
against the 30 answers Chrome 159 posted on 2026-12-12 (30 of 30 valid). It is
the same in the page of 2026-11-03.

- Hidden inputs: `_cdetail` (JSON), `_crefId` (a signed copy of the same
  parameters), `_iid`, `_appName`, `_p`, `_chlghost`, and `form#destForm`, whose
  action is the URL to go back to.
- `_cdetail.details`: `p2` passes, `p13` memory in KiB, `p12` lanes, `p7` hash
  length, `p9` salt (base64), `p6` input length, `p15` how many answers, `p11`
  the target, base64 without padding. Seen: 2 passes, 1024 KiB, 1 lane, 32
  bytes, 32 bytes, 30 answers, and `"30"`, the one byte `0xDF`.
- An answer is an input (random bytes ending in a 4-byte big-endian counter)
  whose Argon2id hash, over the target's length, is not above the target: 7 in 8
  are right. About 34 hashes at 2.3 ms each.
- The script posts JSON to `<_chlghost>/splashui/challengesvc/answer` with
  jQuery's `$.ajax` headers: `iid`, `appName`, `referenceId` (`_crefId`), `pvt`
  and `crt` (the page's and the answer's time in ms), `encodedAnswers`
  (`encodeURIComponent` of the base64 inputs joined with commas), `p` and `ru`.
  The reply is `{}` with `chlgref` and eBay's session cookies, and the original
  URL then answers.

Nothing in the answer describes the browser. `parse_ebay_splash` and
`solve_ebay_splash` (`wafer/_solvers.py`) bound what the page may ask for (16 MiB
a hash, 4 passes, 100 answers, 10 s) and leave a form that is not a GET to the
browser. The answers go to the fixed path on the origin the page came from, with
the credentials the redirect chain still carried there: neither the page's
`_chlghost` nor a Location beside the page can name another place. The
answer is sent 0.8 s after the page, as Chrome's was. Argon2id needs
`cryptography` 44.

## The splash page

Measured on www.ebay.com from macOS, 2026-12-11 (headed `BrowserSolver()`,
Chrome 159.0.8154.59), with searches for `raspberry pi 5`, with and without
`LH_Sold=1&LH_Complete=1`:

- A cold wreq GET of either search answered 307 to
  `/splashui/challenge?ap=1&appName=orch&ru=<the search>&iid=...`, and that URL
  answered the splash (200).
- The splash URL answers its page to every client that has not answered it. A wreq GET of it carrying
  all 20 cookies a browser had just earned there (same names, domains and
  paths) got the splash again, and so did the browser loading it with the
  session's cookies. Its script takes the browser to `ru` about a second after
  the page arrives.
- From there, the search without `LH_Sold` answered its results (200, 1.3 MB).
  The sold search answered 302 to
  `signin.ebay.com/ws/eBayISAPI.dll?SignIn&...&sgfl=srch`, eBay's sign-in page
  for a logged-out reader (200, about 970 KB). Neither page's network went idle
  within the generic wait's 40 s.
- After the browser's solve, wreq's GET of the sold search with the browser's
  21 cookies answered the same 302 to the sign-in URL. wreq's GET of that URL
  then answered 307 to `/splashui/captcha` (the captcha page), where the
  browser had been served the sign-in page. Not explained, and not measured in
  stock Chrome: the browser reached the sign-in URL by a navigation from
  eBay's own page, wreq by one with no Referer and `Sec-Fetch-Site: none` (a
  typed address), carrying `cid` and `totp` (set while the browser was on the
  sign-in page) but not that host's `bm_lso`.

What wafer does:

- **The request.** A GET that reached the splash through redirects goes back
  to the caller's URL, as for the captcha page: the browser loads that URL and
  follows eBay's redirects itself, the HTTP retry asks for that URL with the
  cookies earned, and an error names it. Before, the retry asked for the
  splash URL itself and met the page three times (the retry and two
  rotations), the browser read of the splash URL then ended elsewhere, and the
  request raised `ChallengeDetected` (`generic_js`, `browser_outcome`
  `"cleared"`): for the search without `LH_Sold` too, whose results the browser
  had reached. Now that search came back as the browser's page of results, and
  the sold search's retry got past the splash.
- **Without following redirects.** A `follow_redirects=False` caller
  (fetchaller, which pins each hop's host itself) got the 307 back and then
  asked for the splash URL, whose retry met the page again. Now the 307 is
  the splash's challenge at the URL that answered it: the browser loads that
  URL and follows eBay's redirects, the retry asks for it, and an error names
  it. A GET of the splash URL itself goes on to the page its `ru=` names, when
  that is on the same origin and not a splashui page
  (`ebay_splash_return_url`), as if eBay had redirected it there: the browser
  loads that page, the retry asks for it, the error names it, and `resp.url`
  is that page, with no hop in `history`.
- **The wait.** The generic wait ends at once when the page is back where the
  splash sends it: the latest main-frame document, no redirect, at the scheme,
  host, port and path of the splash's same-origin `ru=` (the query not
  compared), after a 2xx splash document, with no navigation pending and the
  parser done with it (`_back_from_ebay_splash` in
  `wafer/browser/_solver.py`). The solve then passes that page through or
  replays by the passthrough rules (`docs/ref-passthrough.md`): the search's
  own load is the URL's answer, under `follow_redirects=False` too. Before, the
  results page got the whole wait, up to half the handler's budget (40 s; 55.6
  s for fetchaller), as any page back on the requested origin still does. The
  wait also stops waiting for the network once the page has stayed 5 s, with
  no navigation and no new document, on a parsed page of another origin than
  the one its navigation went to, after a page of that origin was shown, and
  detection does not call that page a challenge (`_shown_elsewhere`). The 5 s
  is a bound, not a measured time. The sign-in page is such a page: the solve
  now replays 7.9 s after it arrives, where it waited 40 s (56 s in another
  run) before.

fetchaller's shape, `SyncSession(follow_redirects=False, timeout=120)`, the
plain search, macOS, 2026-12-11 (headed `BrowserSolver()`, Chrome
159.0.8154.59 for the reads with a browser):

| Time (EST) | Code | Request | Result |
|---|---|---|---|
| 15:42:29 | before (fetchaller) | the search, then the splash URL from its 307 | 307 returned; the splash URL's solve was on the results 1.1 s after the splash and waited 55.6 s, the retry met the splash three times (the retry and two rotations), and wafer's render reached the results and was refused: `ChallengeDetected` `generic_js` `"cleared"` after 68.6 s |
| 16:07:17 | after, no browser | the search | its 307 read as the splash: `ChallengeDetected` `generic_js` naming the search, 0.4 s, one request |
| 16:09:23 | before, `max_rotations=0` | the splash URL from the 16:07 307 | the same as fetchaller's: on the results 0.98 s after the splash, then 55.6 s of waiting, the retry met the splash, the render was refused, and the splash came back `generic_js` `"cleared"` after 66.5 s |
| 16:12:35 | after | the search | its 307 read as the splash and solved there; in the browser the 307, the splash, and the results 1.0 s later; the wait ended 1.2 s after that and the results passed through (200, 1,387,540 bytes from the network): 4.0 s, one request and one browser navigation |

The reads with wafer were 125 s apart (from the end of one to the start of
the next). A GET of the splash URL itself on the new code was run only on
loopback: real Chromium, a fake eBay whose search 307s to a page with the
splash's markers whose script polls the network and goes to `ru=` after 1 s,
and a results page that never goes idle. It went on to the search and
returned its page in 3.7 s, where the code before took 25.8 s and returned
the splash (`"cleared"`), as on eBay.

## The captcha page

Measured on www.ebay.com from macOS:

- **2026-12-10, fetchaller** (wafer 0.7.22, a browser solver configured, the
  splash cleared in its browser about ten minutes earlier): a logged-out
  sold-listings search, `/sch/i.html?_nkw=raspberry+pi+5&LH_Sold=1&LH_Complete=1`,
  answered 302 to `signin.ebay.com/ws/eBayISAPI.dll?SignIn&...&sgfl=srch`,
  which answered 307 to `/splashui/captcha?ap=1&appName=orch&ru=<the sign-in
  URL>&iid=...`: 200 `text/html`, 41,221 bytes. fetchaller followed the
  redirects itself, one session per hop, and got the page back as content.
- **2026-12-11, a cold plain client**: the same sign-in URL answered the same
  307, and the captcha URL 200 with the same page and size, its own tokens
  and the same bundle hashes. It is
  `tests/fixtures/ebay_splash_captcha_2026-12-11.html`, session tokens
  and the footer comment's per-request log id (`RlogId`) replaced.

Read from that page and its bundle (`/rs/c/captcha-6EPhH5JK.js`,
`@ebay/icaptcha-ebay` 0.0.57, fetched 2026-12-11):

- A form `captcha_form` that posts to `captcha_submit`, with hidden fields
  including `ru` (the sign-in URL) and `iid`.
- No captcha provider in the HTML. The widget POSTs JSON naming `appName`,
  `iid` and `provider` to `/captcha/init`, `provider` being the `cpt_prvd`
  value of a `cpt` cookie when one is set and otherwise null (this page's
  widget names none). It then loads the reply's `captchaJsUrl` and starts
  its `Captcha` with the reply, the form's id and the callback's name. If
  the request fails, the page shows an error and no widget.
- The page's inline script submits the form from `captchaCallback(verified)`
  when `verified` is true.

The one `/captcha/init` reply read (2026-12-11, plain client):
`provider: "hcaptcha"`, `fallback: "recaptcha_v2"`, `hCaptchaJsUrl` on
`js.hcaptcha.com`, `captchaJsUrl` `ir.ebaystatic.com/cr/v/c01/captcha_3.5.2.js`,
and an hCaptcha site key. `captcha_3.5.2.js` was not fetched.

## Live solves

Two headed solves on macOS (`BrowserSolver()`, Chrome 159.0.8154.59), each a
`SyncSession.get()` of the sign-in URL above, 2026-12-11 at 05:52 and 06:41.
Both ran on earlier revisions of the handler. It has changed since (the
bounded read and single judgement of each page, the refusal rule, and the
wait after a pass, below), and no live solve has run on the current code.
Both went the same way:

- The transport got the 307 and the captcha URL the 200 page
  (`ebay_captcha`). In the first, the transport's first request to
  `signin.ebay.com` was detected as `akamai` by its headers and the session
  rotated once before that; the second did not rotate.
- The browser loaded the sign-in URL and followed the 307 to the captcha
  page, which fetched `/captcha/init`, `captcha_3.5.2.js` and
  `js.hcaptcha.com/1/api.js` and showed hCaptcha's "I am human" checkbox
  within 1.4 and 1.7 s of its document's arrival. When the checkbox showed
  in the second, the page had fields named `h-captcha-response`,
  `g-recaptcha-response` and `s0-78-captcha-data`.
- The handler gave the checkbox to `wait_for_hcaptcha`, which clicked it, and
  hCaptcha escalated to an image round both times (a 3x3 grid, "Tap on
  things that use electricity or batteries"), which wafer does not solve.
  The handler gave up 8.5 and 9.9 s after it started.
- `get()` raised `ChallengeDetected("ebay_captcha")` naming the sign-in URL,
  `browser_outcome` `"refused"`, after that one solve: no second solve, no
  browser read, and no rotation after the captcha.

## What wafer does

- **A type of its own.** The HTML does not say which captcha will show, so a
  label of `hcaptcha` or `recaptcha` could be wrong. `wait_for_ebay_captcha`
  waits up to 15 s (less if its budget ends first) for a widget and hands the
  rest of the budget to the one it finds: hCaptcha's checkbox frame to
  `wait_for_hcaptcha` (checkbox only), reCAPTCHA's anchor frame (v2 or
  Enterprise) to `wait_for_recaptcha` (checkbox and image grid). The 15 s is a
  bound, not a measured load time.
- **The page before a widget shows.** About every 0.3 s the handler reads
  the browser's document and its `document.readyState` together. A
  document over 1,000,000 characters is not sent back by the read and counts
  as a page detection does not flag (the captcha page is 41 KB).
  - It keeps waiting while there is nothing to judge: the read fails (a
    document being replaced), the parser has not finished the document
    (`loading`; a captcha page arriving in parts may not show its markers
    yet), or the page is not on http(s) (`about:blank` before a navigation
    commits, Chrome's error page).
  - It keeps waiting on the captcha page, whatever status came with it.
  - Any other page is judged with `detect_challenge`, as the session judges a
    response: the live document, the status and headers of the latest
    main-frame document (200 and none when no document was recorded), and
    the page's address. A page read unchanged is judged once, so detection
    logs it once, not on every read.
  - A refusal (`akamai_denied`, `cloudflare_block`) ends the handler with
    failure: nothing in the browser answers it, and `render()`'s in-place
    solve declines it too.
  - Any other challenge served with an error status (400 and up: Akamai's
    refusal of eBay's search, a 403 setting `bm_so`, `docs/ref-akamai.md`)
    goes to that challenge's own handler, once, with the rest of the budget
    (none left: the handler fails): if that handler fails, the solve fails;
    otherwise the handler looks again and waits up to 15 s afresh for a
    widget. Any other challenge page is waited on, as it can move on by
    itself: eBay's splash goes back to the URL, and Akamai's bm-verify page,
    a 200, posts and reloads.
  - A page detection does not flag ends the handler with success: the
    browser was not shown a widget, and `solve()` handles that page as after
    any handler.
- **Success after the click.** The page's callback submits the form, so the
  page can navigate between two of hCaptcha's token polls (one a second). On
  this page only, the hCaptcha handler counts a main-frame document that
  arrives after its click as the pass; elsewhere it still needs the token.
  That the page navigates after a pass is read from its script, not seen on
  eBay. The reCAPTCHA handler counts its widget's teardown as the pass on
  every site.
- **After the pass.** Either handler can report the pass before the form
  submit has been answered (hCaptcha on its token). `solve()` reads the
  browser's cookies as soon as the handler returns, and the answer to the
  submit is what sets the site's cookies. So after a pass the handler waits
  until the browser has left the captcha page and settled on another
  (parsed, on http(s)), at most 10 s and the rest of its budget, and then
  reports success, also when the page never left. The 10 s is a bound, not
  a measured time. Before this wait, on a loopback page that wrote the
  hCaptcha token and submitted 1.5 s later, `solve()` read the cookies
  before the submit's answer, and the HTTP retry went out without the
  cookie that answer set. The page the browser lands on is passed through
  when it is the requested page, as after any solve; otherwise the HTTP
  retry decides.
- **After an Akamai solve.** Akamai's handler counts eBay's captcha page as
  content: Akamai let the browser through, and the captcha does not move by
  itself. With a mock solver and `max_rotations=0`, an Akamai solve that
  reported `"cleared"` was followed by the retry meeting the captcha and a
  second solve, of the captcha. Not seen on eBay.
- **The request.** For a GET that reached the page through redirects, the
  session goes back to the caller's URL, as for PerimeterX's
  `/are-you-human`: the browser loads that URL and follows eBay's redirects
  itself, and the error (or, under `max_rotations=0`, the returned
  challenge) names it. Under `follow_redirects=False` a 3xx to the page is
  the captcha at the URL that answered it, handled the same way (checked
  with a mock solver only; no live read met that 307 since). Without a
  browser it is raised at once. With one, the
  request makes one solve of it and does not rotate. If that solve got past
  the page and the HTTP retry meets it again, the request ends there with
  `browser_outcome` `"cleared"`. A request that has had a browser attempt at
  the captcha does not read the URL in the browser afterwards, whichever
  challenge its retry meets: `render()` solves whatever challenge its page
  lands on and would run the captcha a second time.
- **`render()`.** A render that lands on the page solves it in place. The
  page can show reCAPTCHA v2, whose image rounds outrun the session's 30 s
  default (`docs/ref-recaptcha.md`), so a render without `timeout=` may run
  to 150 s, as for `recaptcha`.

Checked against a loopback server (2026-12-11, macOS,
`BrowserSolver(headless=True)`, sync and async each), on an earlier revision
of the handler (before the bounded read, the single judgement of each page,
the refusal rule and the wait after a pass; not repeated since): the
302/307 chain to a page with eBay's markers, padded past 10 KB as the real
page is, a fake widget frame whose click makes the page submit its form, and
no token ever written.

- The submit returns the browser to the search, now served: the hCaptcha
  handler saw a document arrive after its click, and `get()` returned the
  search after one solve.
- A widget that never passes: the solve ran out of the request's time, and
  `ChallengeDetected("ebay_captcha")` named the caller's URL
  (`browser_outcome` `"failed"`), after three HTTP requests and no rotation.
- The submit sends the browser back to the captcha: one solve (one form
  submit), the HTTP retry met the page again, and the error named the
  caller's URL with `"cleared"`. No browser read followed.
- The caller asks for the captcha URL itself and the submit lands on another
  host: one solve, the HTTP retry met the form again, and the error named the
  captcha URL with `"cleared"`.
- The browser's load of the search meets a splash page (the splashui logger
  and a `/rs/c/challenge-` stylesheet) that sets a cookie and goes back to
  the URL a second later, and the captcha page then arrives in two parts
  0.5 or 1 s apart: the handler waited through the splash and the half-read
  captcha page (`loading`), then solved the widget, and `get()` returned
  the search (8 runs; the 0.5 s pause sync only).
- It meets Akamai's bm-verify page instead (the recorded page, its post
  delayed 1.5 s so that the page outlasts the navigation): the handler
  waited on it, then solved the widget, and `get()` returned the search.
- It meets a 403 "Error Page" that sets `bm_so` and whose script posts:
  the handler gave it to Akamai's handler, which retried the navigation
  after 8 s (the script had posted before it started), landed on the
  captcha, and the handler solved the widget; `get()` returned the search.
  When the search stayed refused, Akamai's handler gave up 15 s after its
  retry and the error named the caller's URL with `"refused"`.
- The server closes the browser's connection for the search: the browser
  showed Chrome's error page (`chrome-error://chromewebdata/`), the handler
  waited out its 15 s, and the error named the caller's URL with
  `"refused"` (the solve's word for a handler that failed with no cookies).

## Not measured

- Whether the hCaptcha checkbox alone ever passes on eBay (both live solves
  escalated to an image round), whether eBay ever serves the reCAPTCHA
  fallback, and whether a `cpt` cookie changes the provider.
- `captcha_3.5.2.js`: when the callback is called (whether the token is
  written before the form is submitted, and how long before), and whether
  the page navigates after a pass on eBay as its script reads.
- After a pass: the form's `ru` is the sign-in URL on `signin.ebay.com`,
  another origin than the search, so that landing is not passed through and
  the HTTP retry of the caller's URL decides, with the cookies the browser
  holds once it has left the captcha page. From `ru`, the page behind the
  captcha for a logged-out sold-listings search would be the sign-in page
  (inferred).
- The reporter's flow. A caller that follows redirects itself (fetchaller,
  one session per hop) now gets the sign-in URL's 307 handled as the captcha
  there, above. One that still asks wafer for the captcha URL has no
  redirect to go back through, and the browser loads that URL, `iid`
  included. Whether eBay takes a solve on an `iid` it served earlier, and
  what the HTTP retry of the captcha URL gets after a pass, are unknown. If
  it is the form again (inferred), the request ends after its one solve with
  `browser_outcome` `"cleared"`, as checked on loopback and with a mock solver.
- Whether a browser loading the search URL itself is shown the captcha (the
  live solve loaded the sign-in URL).
- Whether a browser meets eBay's splash, Akamai's refusal or any other
  challenge on its way to the captcha. The splash and the refusal were
  served to eBay searches (2026-11-03, 2026-11-24); that the handler can
  land on them is inferred, and eBay was never seen serving bm-verify.
- How often eBay's pages arrive in parts slowly enough for a read to catch
  one half-parsed.
- Linux, Windows, and how long the widget takes to appear beyond the two
  live solves.
