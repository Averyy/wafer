# Changelog

All notable changes to wafer. Versions come from git tags (`hatch-vcs`); each
release is on [PyPI](https://pypi.org/project/wafer-py/) and
[GitHub Releases](https://github.com/Averyy/wafer/releases).

## 0.8.6 - 2026-12-26

### Fixed

- A page Akamai answers with "Access to this page has been denied."
  (`akamai_denied`, seen on www.mouser.com) is usually read now. The browser moves
  the mouse until Akamai's script has reported it, asks again and clears the
  DataDome or Akamai check behind it. When Akamai refuses that browser session, the
  solve starts over in a fresh one, up to four times within its timeout. It used to
  wait about 3 s on the page and give up.
- `render()` does the same instead of raising `akamai_denied` at once.
- `BrowserSolver(platform="chromeos")` and its sessions name a Chrome version that Chrome
  OS has. They named the installed Chrome's, 159, and Chrome OS has only even versions
  after 152. From one address www.mouser.com had come to refuse that identity every time
  and www.shoppersdrugmart.ca about half the time. Both let the new one, 158, through.
- DataDome's automatic check gets up to 30 s. It was taken for a captcha and given up
  on after 5 s, too soon on a busy machine, even with the page already loading.
- `render()` returns the page it read under that page's own status. A refusal page went
  out as a 200 when the solve failed just as the server answered 200, or when the answer
  was a file, which Chrome saves without showing it.
- `render()` of a URL that is a file or a PDF raises `ConnectionFailed`. It returned
  Chrome's blank page, or its PDF viewer's, as a 200. `get()` fetches such a URL. A 204 is
  returned as one, with an empty body.
- `render()` raises `ResponseTooLarge` when a page grows past `max_response_size` after a
  challenge was solved. It returned the challenge page from before the solve.
- A site whose Akamai has let a browser through is visited as that visitor again, by every
  session that shares the `cache_dir`: a `render()` or `browser_prime()` brings its Akamai and
  DataDome cookies, a DataDome solve behind Akamai the Akamai ones. Each browser used to
  arrive as a new visitor, which Akamai judged again and sometimes refused (www.mouser.com, 7
  to 50 s a page). One that Akamai refuses is forgotten, and the browser starts over as a new
  visitor.
- An hour after that visit, however much the session was used, Akamai asks the visitor for its
  check page again. The browser goes there at once and clears it as the same visitor
  (www.mouser.com, 6 s in all). The session used to rotate, which threw the visitor away: the
  next one was denied, and the page took 30 s. If no browser gets to the page, the request goes
  on as a new visitor, and the known one is kept for the next session.
- Sessions that share a `cache_dir` share that pass. When several with one `browser_solver` meet
  Akamai at the same moment, one has the browser clear the check, and the others wait and go on
  over HTTP as the same visitor. Each used to send the browser as a visitor of its own, one
  after the other, and the last ones ran out of time.
- A solve's Akamai cookies replace all the ones the session and its `cache_dir` held for
  that site. Those of an earlier solve that the new one did not bring stayed, and Akamai was
  sent two visitors' at once.
- An `akamai` or `datadome` solve whose browser meets that denial works on it too.
  An `akamai` one used to wait on it until its time was up (63 s once).
- On a Linux host without a GPU, a solve that meets DataDome behind Akamai's page
  starts over in a browser without SwiftShader, which DataDome refuses. Later solves
  and renders on that site start in one.
- Kasada gets such a browser too, also behind Akamai's page, as on www.chewy.com. There
  it kept every browser with SwiftShader's WebGL on its check page.
- On such a host Chrome uses SwiftShader for WebGL only. It painted whole pages with it
  as well, which took all the time of a `render()` on a heavy page, and none came back
  (www.mouser.com, 85 s).
- A small page behind Akamai's check page, an API's JSON for example, ends the solve. It
  was waited on until the time was up and then lost.
- A solve returns a page that grows large in the browser as the server sent it, at once. It read
  the whole page out of Chrome first, 14 MB at www.shoppersdrugmart.ca for the 125 KB sent, up to
  15 s on a busy machine. Past `max_response_size` it waited 5 s and did without the page.
- An `imperva` solve sees that the site's own page has come. When the check was over before its
  first look at the cookies, it waited for them to change until its time was up and raised
  `ChallengeDetected` (support.lutron.com, 4 of 6 on a busy machine).
- A page that comes in slowly after a solve no longer costs the solve its cookies and Chrome when
  the time runs out first.
- With `solve_origin`, a Cloudflare challenge that this page does not show is cleared at the
  request's own URL. Cloudflare's background check gives any page's visitor a `cf_clearance`,
  and the solve took it for a passed challenge, so the retry was challenged again (seen on
  www.digikey.com's API). Without that cookie the solve just failed. `browser_outcome` now
  tells how it went at the URL; `"other_page"` stays for a browser that never got there.
- `browser_prime()` of a page that Cloudflare shows without a challenge ends a few seconds
  after the page has its cookies and waits for nothing more from its site. When the page's
  network never went idle it took half of the `timeout=` (www.digikey.com, 30 s).
- `query=` reaches the browser. It loaded the URL without it, and that page came back as the
  answer. `resp.url` and the history now show the query too.
- A GET with a body, an `Authorization`, or another header that a page load does not send
  (`X-Api-Key`) is no longer answered with the browser's page, which is the one for a visitor
  without them. The browser's cookies go into another HTTP request with the caller's own
  headers, and that page's size no longer counts against `max_response_size=`. Kasada's
  signed calls now send `auth=`, `bearer_auth=` and `basic_auth=` too.
- `render()` in a session with `profile=Profile.OPERA_MINI` returns a page that was behind a
  challenge. It solved the challenge and then raised `AttributeError`.
- Two sessions in one process no longer lose each other's cookies when both write to the same
  `cache_dir` at the same moment.
- When Chrome crashes or is quit in the middle of a solve or `render()`, or only its tab
  crashes, the work goes on in a new Chrome, once, within the same timeout. The request used to
  fail, and often late: some challenge handlers, and any call that was never answered, waited on
  until the time was up.
- `BrowserSolver.preflight()` raises `TimeoutError` when Chrome is not ready within two
  minutes. With a Chrome that started but could not open a page it never returned.
- On a Mac without a P3 display, a headless browser reports the display's own colours. Its
  pages' CSS said 10-bit, P3 and HDR next to a `screen.colorDepth` of 24, unlike the same Mac's
  visible Chrome.
- Closing Chrome takes about 3 s at most. On a busy machine one that was slow to end held up
  `BrowserSolver.close()`, and the first solve after `idle_timeout`, for up to 30 s.
- On macOS, Chrome started by wafer takes no part in the system's saving of open windows.
  Chrome 159 crashed three times while macOS asked it for that.
- A browser solve that works, followed by a retry the site challenges again, logs one
  warning. With `max_rotations=0` the challenge came back with nothing in the log above INFO.
- Quieter logs: a browser session that Akamai refuses is logged at INFO while the solve
  goes on in a fresh one, and a solve that fails logs one warning, not two. On Linux a
  headless solver no longer warns that its fingerprint patches did not apply: they are for
  macOS only.

## 0.8.5 - 2026-12-24

### Added

- LinkedIn's guest 429 (`/jobs-guest/...`) is answered inline, without a browser.
  One answer usually covers the reads after it too.

### Changed

- A Reddit JSON read that the app API's rate limit cannot serve within its
  `timeout=` raises `RateLimited`, with `retry_after` set to the seconds until
  the reset. It used to go to the web route, which refuses logged-out JSON, and
  end as `RequestBlocked`. With `max_rotations=0` a 429 is returned, but a
  budget that is already spent raises there too, since nothing is sent.
- A Reddit JSON read that cannot get the app's token for now raises by the
  cause, as a GraphQL request does: `RateLimited` for a 429, `TokenMintFailed`
  for a 5xx that `max_retries` did not clear. It used to go to the web route for a
  minute. wafer asks for a token again after the answer's `Retry-After` (a minute
  without one), and requests until then raise the same at once.
- **Callers that catch only `RequestBlocked` or `ChallengeDetected` around Reddit
  JSON reads** must now catch `RateLimited`, `TokenMintFailed` and
  `ConnectionFailed` too. All three can be raised with `max_rotations=0` and
  `.bulk()`, where these reads used to return the web route's 403.
  `reddit_bootstrap_state()["app_fallbacks"]` no longer counts them.

### Fixed

- On macOS, Chrome no longer leaves a 1.5 GB copy of itself in the temporary
  folder when it is killed or force-quit: it is started without making one.
- A Reddit JSON read, or a token request, whose connection drops is sent again
  on the app route, then raises `ConnectionFailed`. It used to send that read and
  every other one for the next minute to the web route, which refuses them all.
- A Reddit JSON read on the web route no longer starts the browser when the
  session already holds Reddit's anonymous cookies. The home page Reddit then
  serves was taken for an oversized verification page
  (`verification_too_large`).
- The `RateLimited` a Reddit GraphQL request raises carries the 429 and its
  `Retry-After`.
- On `AsyncSession`, a failed connection no longer stops the event loop while the
  resolver is asked why, and the question ends after 3 s or the request's
  `timeout=`, whichever comes first.
- An `AsyncSession` request dropped with its event loop can no longer end the turn
  of a request waiting on another loop.

## 0.8.4 - 2026-12-22

### Changed

- When Cloudflare refuses a browser right after its challenge was solved (it
  sets `cf_clearance`, then challenges the page's own reload), the solve stops
  there and tries once more in a fresh context, inside the same `timeout=`, if
  25 seconds or more are left. It used to wait out the time on rounds that never
  passed. Challenges that come in stages are solved through as before.
- The warning for an unsolved Cloudflare challenge also says how many challenge
  documents came, whether the widget was seen, how many clicks landed and missed,
  and when `cf_clearance` was first set.

### Fixed

- A Cloudflare solve that ran out of time could overrun its own limit by a few
  seconds. The browser was then closed under it, and the next solve had to
  launch another.
- `render()` gave a challenge's solver all the time it had left. On a challenge
  that never cleared, the browser was closed under it and the call raised
  `ConnectionFailed`. It now raises `ChallengeDetected`, as documented.

## 0.8.3 - 2026-12-21

### Added

- `BrowserSolver(platform="chromeos")` presents a Linux host's Chrome as Chrome on
  Chrome OS, and so do the sessions that use it, from their first request. For a
  site that refuses Linux browsers on server addresses: since 2026-12-21 one
  site's Cloudflare challenge loops for them, plain Google Chrome and Firefox
  included.
- `SolveResult.page_url`: the address the browser's page ended on.

### Fixed

- The page `browser_prime()` opens is the Referer of the session's next request
  to its host, at the address it ended on, and so is `solve_origin` after a solve
  there. The next API call went out with none, and since 0.8.0 stopped using the
  previous API call's URL, so did every one after it: a site whose API wants one
  refused them all.
- A browser wafer gives an identity to reports the `Desktop` form factor in
  `navigator.userAgentData`, as Chrome does. Headless reported none anywhere,
  and headed Chrome for Testing and Chromium none in workers.

## 0.8.2 - 2026-12-12

### Added

- eBay's "Pardon Our Interruption" page (`/splashui/challenge`) is answered
  without a browser: wafer solves the Argon2id puzzle it names and posts the
  answers, then resends your request. The browser solver is used only if that
  fails. Needs `cryptography` 44 or newer, now the minimum.

### Changed

- When Akamai turns an identity away before any page runs (a 403 or 429 that
  sets `bm_so` or `bm_s`, not its behavioral page), the first rotation goes to
  Safari instead of a fresh session of the identity just refused. wafer's Safari
  says macOS on every host, and eBay refuses browsers that say Linux. Firefox
  and the rest of the ladder follow as before. A session or request with its own
  `User-Agent` keeps the old order.
- With `cache_dir`, the next session is the same visitor: Akamai's own cookies
  from a page read that way, and what eBay sets for a right answer to its
  splash, are kept once the page answers. Where Safari earned them, a session
  whose first request goes to that host sends it as Safari, not as the identity
  that was refused, unless it was told who to be (`profile=`, `emulation=`,
  `fingerprint_pool=`, a `User-Agent`).

### Fixed

- A headed Chrome for Testing or Chromium, the usual browser in a container, is
  presented as Google Chrome in its shared and service workers too. They went on
  naming Chromium, and Akamai's script on eBay asks the page and a shared
  worker. Headless was already consistent.
- Akamai's script refusal of a session that already has its cookies (only `bm_s`
  set) is `akamai`. It read as `generic_js`, whose wait never reloads the page.
- A browser solve of that refusal reloads once the page's script has finished
  posting, not one second after its first post, and gives up sooner when the
  reload is refused.
- A cookie whose name only ends in a challenge cookie's (`shop_bm_s` for `bm_s`)
  no longer counts as that cookie.
- A request for eBay's splash URL itself went on to the page its `ru=` names
  with a host that `urllib.parse` reads as eBay's and wreq as another's, past
  `resolve=` pins. Such a URL is no longer followed.
- A HEAD that eBay sends to its splash is answered for the page that was asked
  for, not with the splash's own 200.
- The password, query and fragment of a request's URL are no longer written to
  `cache_dir` beside the cookies of a solve, and go from existing files when
  they are next written.
- A POST that the site took and answered with a redirect was sent a second time
  when the page after it met Radware's captcha. Only that page is asked for
  again now. Where Radware stood in front of the POST itself, the replay keeps a
  `multipart=` upload, which it had lost.
- A page with a numeric character reference of thousands of digits in a script's
  attributes made `get()` raise `ValueError`, and one with a long run of spaces
  in a `<link rel=` could hold a request, and an async session's event loop, for
  seconds.
- eBay's captcha page inside a text or JSON resource is content, not a challenge.
- A challenge whose markup writes a class name's space as a character reference,
  or puts a run of spaces before the `=` that loads Fastly's script, is found.
- A browser that had failed to load the page was taken to have cleared Fastly's
  challenge.
- On Linux a browser that `preflight()` started on the environment's proxy went on
  serving a `resolve=` session, whose requests go direct. It is restarted without
  the proxy.
- A proxy URL with a `?` or `#` right after its host (`http://a:80?x=@b:81`) is
  refused: wreq read one proxy and the other transports another, which was sent
  the password. One in an environment variable stops requests, as any value wafer
  cannot read.
- The error for a host a `resolve=` session refuses no longer shows a password
  from the URL.
- A HEAD is no longer the next request's Referer.
- `body=memoryview(...)` is written by the native-TLS and browser transports as
  wreq writes it.
- A captcha checkbox that shows as a solve's time runs out is no longer clicked
  past the deadline.
- `render()` no longer returns an HTTP error with an empty body for a page that
  went on to a URL which failed at the network.
- A relative redirect from a URL with dot segments (`/a/b/..`) is resolved
  against the path that was requested (`/a/`).
- A certificate issuer behind a proxy wafer cannot use is no longer a verdict on
  the origin for the whole session, and an issuer's redirect to a host with a
  proxy of its own is refused without looking it up.

## 0.8.1 - 2026-12-12

### Changed

- Akamai's "Access Denied" 403 to a session that already has Akamai's cookies
  (it sets only `bm_s`) is now an `akamai` challenge. It came back as an
  ordinary 403; now it gets a browser solve if there is a solver, and if that
  does not clear it `get()` raises `ChallengeDetected`. `max_rotations=0` still
  returns it, with `challenge_type` set. A page the site really forbids can
  look the same.

### Fixed

- An API call refused with that page is cleared in the browser on the page the
  call comes from (`Referer`, `Origin` or `embed_origin`, on the same site), not
  by opening the API URL.
- A browser solve that Akamai challenges and then refuses with a 403 reloads the
  page once and gives up about 15 s later. It used to wait out the whole solve
  budget (81 s in one case). A short answer to that reload, such as an API's
  JSON, now counts as cleared.
- `BrowserSolver` no longer overrides the user agent of headed Google Chrome. It
  set the values Chrome already had, and put `User-Agent` in a place Chrome does
  not in a worker script's request. Headless, Chrome for Testing and Chromium
  keep the override, as does a Chrome that updated while the solver was running.
  `harden_page` still sends it.
- A `Referer` or `Origin` with a backslash in its host is never opened in the
  browser: Chrome reads another host in it than Python does.
- Two IPv4 addresses that share their last two numbers no longer count as one
  site.
- Kasada's log lines leave out the calling page's query string.

## 0.8.0 - 2026-12-11

Behaviour changes callers can see; check the Changed list before upgrading.

### Added

- Challenge types `fastly`, `discourse` and `ebay_captcha`. `discourse` and
  `ebay_captcha` get one browser attempt and no rotation.
- `resp.browser_outcome` on challenge responses; `render()` fills
  `resp.history` with the browser's redirects.
- Streamed `body=` (iterator or async generator); it is never sent twice.
- `BrowserSolver.configure_direct()` and `hardened_launch_config(direct=True)`.
- Chrome 159 presented over the Chrome154 profile; Safari profile rebuilt to
  26.6.2. Python 3.14 supported.
- wreq 0.13.1 (0.13.0 still allowed).

### Changed

- `[browser]` no longer installs `faster-whisper` (unused), which drops PyAV,
  ctranslate2 and tokenizers and the duplicate FFmpeg warning on macOS.

- Unknown request kwargs, and `headers=` (session too), credential,
  `local_address=`, `json=`/`form=`/`query=` or `max_response_size` (browser
  calls too) values of the wrong type, raise `TypeError` before sending.
- Challenge markers count only where the page acts on them (scripts it runs,
  resources it loads, its own element ids and classes); pages that quote them
  are content (#4). Challenges served at 5xx are handled as challenges.
- A browser page is returned only when it answers the requested URL, never a
  sign-in or home page the browser went to by itself.
- Proxies: `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` are read once, at session
  creation, as wreq reads them, and every transport follows them; a browser
  with no proxy launches with `--no-proxy-server`. A browser solve on another
  route than the request's is skipped; an unreadable proxy raises.
- Redirects change the method as browsers do (HEAD stays HEAD); credentials
  are dropped on any cross-origin or scheme change.
- Headers: navigation POSTs carry `Origin`; https HTTP/1.1 requests carry
  `Connection: keep-alive`; cross-origin embed Referers are trimmed to the
  origin; only pages become the next Referer.
- `resolve=` sessions refuse hosts IDNA 2003 and UTS 46 spell differently
  (ß, ς, joiners). IDN hosts use UTS 46 everywhere.

### Fixed

- Hosts with a trailing dot (`example.com.`) failed TLS after three retries.
- Requests wreq cannot build were retried; they now fail at once.
- wreq sent every `Authorization` it was given (request and session
  headers, `auth=`/`bearer_auth=`/`basic_auth=`, a URL's `user:password@`),
  an empty `auth=` as `""`; one goes now, chosen as the other transports do.
- Native TLS and Opera Mini wrote a `""` header as an empty line. Over
  HTTP/1.1 an `Authorization` from an option or the URL went as
  `authorization` (after `Connection` for Safari); now as a header's.
- Native TLS ignored a request's `Cookie` header and sent the session's and
  `cookies=` beside the jar's cookies; they replace them now, as on wreq.
- A `Cookie` header with `cookies=`, or several `cookies=`, went as several
  `Cookie` lines over HTTP/1.1, and a header or `cookies=` string of several
  cookies as one HTTP/2 field; now one line and one field per cookie, as Chrome sends them.
- Akamai's 429 API refusal was returned as a rate limit; it is now `akamai`.
- PerimeterX's 3xx to its block page was missed with `follow_redirects=False`.
- eBay's splash page: the retry after a solve asked for the splash page
  itself, and under `follow_redirects=False` its 3xx came back as a plain
  redirect. A request for the splash URL now answers with the page it guards.
- Browser solves waited up to a minute on a page that had already settled on
  another site.
- Credentials, proxies and pins leaked across hosts or transports in several
  redirect and sub-request paths.

### Security

- The emSign ECC Root CA - G3 and AAA Certificate Services roots are
  distrusted (RUSTSEC-2026-0383).
- No transport reads the OS proxy settings behind wafer's back, and URL
  credentials never reach logs or error messages.

## 0.7.22 - 2026-12-08

### Fixed

- DataDome refused the browser on Linux without a GPU. Its solves now run
  without SwiftShader's WebGL; other challenges keep it, and the browser
  relaunches to switch.
- Amazon answered a cold `get()` of a search with its 503 error page. wafer now
  visits the homepage once and resends (a `browser_solver` clears the AWS WAF
  check there).
- Closing the browser could log a traceback for an iframe or worker that had
  already gone.

### Changed

- `hardened_launch_config` takes `webgl=` (Linux without a GPU).
- The Google document pool in `docs/` lists 25 documents; on a 500, use another.

## 0.7.21 - 2026-12-07

### Fixed

- PerimeterX press-and-hold held the accessibility icon instead of the button.
- An accepted Alibaba slider was reported as failed after a redirect.
- wafer's browser patches did nothing on Patchright 1.64 (now capped below 1.65).
- Concurrent async requests ran one browser solve each; they now share one.
- New challenge handling: PerimeterX captchas served as 200, fccid.io's gate,
  and Alibaba punishments on other hosts.
- A Cloudflare 429 challenge is no longer retried with new identities.

### Changed

- A long `Retry-After` now raises `RateLimited` at once, not `WaferTimeout`.
- Browser solve timeouts and certificate errors are easier to diagnose.

## 0.7.20 - 2026-12-02

### Fixed

- A page that only quotes an Alibaba TMD punish URL is no longer taken for a
  TMD gate. Any HTTP 200 HTML page naming `/_____tmd_____/punish` (an issue
  tracker page, a README, a blog post) was classified as TMD, sent through the
  homepage warm-up and a browser solve with nothing to solve, and ended in
  `ChallengeDetected` after spending the caller's whole timeout. Fetching a
  190 KB issue page that quotes one took 59 s and two browser launches, and
  now returns the page in about a second.
- On `alibaba.com`, `aliexpress.com`, `aliexpress.us`, `taobao.com`,
  `tmall.com` and `1688.com` (any subdomain) the path alone still decides, as
  before. On any other host, including a call with no URL, the punish URL has
  to be what the document itself loads: a meta refresh, a frame, script,
  embed or object source, a script that navigates to it, or the page's own
  "Captcha Interception" title. Only the first 512,000 characters of a body
  are examined. Other Alibaba-group hosts (Lazada, Miravia, Daraz,
  `aliexpress.ru`) are judged by that rule too until one is seen serving a
  punishment; `docs/ref-baxia.md` lists the residuals.
- The pattern that reads an issued punish URL out of a response body took
  quadratic time: 2.7 s for a redirect followed by 20,000 slashes, run on the
  event loop of an async session, where a request timeout cannot interrupt
  it. It is a bounded search now, a URL on a host outside that list is no
  longer returned, and the query fields it parses are capped.

## 0.7.19 - 2026-11-25

### Fixed

- A generic browser solve that lands on a Cloudflare challenge now runs
  Cloudflare's handler, which waits for `cf_clearance`, instead of the generic
  wait. `browser_prime()` is the usual caller. The generic wait reports
  success once the network goes quiet. A fast machine gets there after the
  challenge has cleared, a slow one in the middle of it. In a Linux container,
  `browser_prime("https://www.digikey.com/")` returned True with one cookie
  and no clearance, and the next request paid for the real solve (10 s).
  Only Cloudflare's own `cf-mitigated: challenge` header reroutes the solve;
  a bare 403 keeps the generic wait.

## 0.7.18 - 2026-11-25

### Fixed

- The Turnstile page check before a Cloudflare refusal recovery no longer
  takes a `Content-Security-Policy` that allows challenges.cloudflare.com as
  proof on its own. A site that sends the same CSP on every page had every
  page it named pass the check. A page without a widget then cost a browser
  solve, an 8 s wait for a widget that never came, and the same block. The
  page's own document has to name Turnstile now: a sitekey, `cf-turnstile`,
  or challenges.cloudflare.com in the body, or the CSP together with the word
  "turnstile" in the body.
- That check judges a page longer than its 2 MB read limit on the first 2 MB.
  Before, such a page counted as having no Turnstile.
- When the browser got past a challenge at the URL but handed back only
  cookies (its page under 1 KB, a redirect to another site, a slow load) and
  the HTTP retry with them was refused, `get()` raised, although a render
  could read the page. A plain GET now reads it in the browser once and
  returns that page if the browser ended on the request's origin (with
  `follow_redirects=False`, on the URL itself); a render that settles on the
  challenge raises with `browser_outcome="refused"`, and one that ends on
  another origin with `"cleared"`. Its cookies are not written to
  `cache_dir`, since the HTTP retry was refused with them.

### Added

- `ChallengeDetected.browser_outcome` (also on `RequestBlocked`): how the
  request's browser attempt for the URL ended. `"refused"`: the browser loaded
  the URL and the site refused it, so a `render()` repeats that. `"cleared"`:
  it got past the challenge but the HTTP retry was refused and wafer could not
  read the page in the browser either. `"other_page"`: it ran on another page
  (`solve_origin`, an embedder, the caller's page). `"failed"`: no verdict
  (busy, no time, launch failure, crash). `None`: no attempt, or a custom
  `browser_solver` that does not report. `BrowserSolver.solve()` takes an
  optional `report` dict for this; it is sent only to a solver that names
  the keyword.

### Changed

- A page whose Turnstile recovery solve passed but left the request refused
  is now skipped for 10 minutes by every session that shares the
  `browser_solver`, not only by the session that tried it. A caller that
  builds a session per fetch around one solver paid a browser solve on every
  such refused fetch. A page that showed no Turnstile, and a solve that failed
  or timed out, are still remembered per session: a solve timed out by host
  CPU load must not make every session skip the right page.
- The session's log line after a browser solve now reads `Browser solve
  applied challenge_type=... (N cookies injected)`. It used to repeat the
  solver's own `Browser solved challenge_type=... (cookie_count=N)` line, so
  one solve logged twice.

## 0.7.17 - 2026-11-24

### Fixed

- A `Referer` that does not parse as a URL (an unclosed `[` host such as
  `http://[bad/x`, a port that is not a number or is out of range) no longer
  makes the request raise `ValueError` before anything is sent. It is sent as
  given, with `Sec-Fetch-Site: cross-site` (what a Referer naming no host
  already got) and a WARNING that quotes at most 200 characters of it.
- The page an Akamai or Kasada API refusal is solved on skips a `Referer` or
  `Origin` the browser would refuse: one that does not parse, or one with
  whitespace (a raw space in a query), userinfo or port 0. The next of
  `Referer`, `Origin` and `embed_origin` is used instead of a solve that could
  not navigate. The Imperva embedder skips one whose host does not parse; it
  uses only the host, so a bad port does not matter there.
- An `embed_origin` that does not parse, or that contains a control character
  (CR, LF, NUL) and so cannot be sent as a header, used to make every request
  of the session fail. It now raises `ValueError` when the session is built.
  An opaque one such as `"null"` is still allowed.
- `solve_origin` is checked at construction against the same rule the browser
  applies before it navigates: http(s), a host, and no userinfo, port 0 or
  whitespace. Before, a bad one only made every solve of the session fail.
  `""` is still unset.
- `resolve=` is validated before a shared `browser_solver` is touched. A
  session refused for `resolve=` with `proxy=`, or for a bad pin, no longer
  leaves the solver's proxy changed.
- A 3xx whose `Location` is not a URL (`http://[bad/x`, a port out of range)
  raised a bare `ValueError`, even with `follow_redirects=False`. Following
  it now raises `ConnectionFailed` at once, which is how Fetch treats it; with
  `follow_redirects=False` the 3xx is returned.
- An Amazon captcha page whose "Continue shopping" link or form action does
  not parse no longer raises; that target is skipped.
- `mint_recaptcha_v3` raises `TokenMintFailed` (`stage="anchor"`), not
  `ValueError`, for an `origin` or `referer` that does not parse. It now also
  checks `referer` when `origin` is given: such a referer was sent to Google as
  it was.
- Akamai's explicit 403 denial page (`Server: AkamaiGHost`,
  `x-reference-error`, "Access to this page has been denied.", served by
  www.mouser.com) is now `akamai_denied`, not `generic_js`.
  - With a browser, the solve still gets the real page when the browser is let
    through. A browser left on the denial no longer counts as solved, so its
    cookies are not replayed.
  - Without a browser, or after the one solve fails, the session does not
    rotate. It raises `ChallengeDetected` (or returns the 403 under
    `max_rotations=0`).
  - A PerimeterX page with the same title is still `perimeterx`.
  - Live, 2026-11-24: the denial on request 41 of a product crawl was passed
    through from the browser, 192 KB in 10.8 s.

- After the cross-family ladder (Firefox, Safari, Edge), Chrome version
  cycling skipped Chrome 153: it went 154, then 152. It now steps 154, 153,
  152, ... in order.
- On the native-TLS fallback (Imperva), a desktop Edge or Firefox session sent
  a Chrome User-Agent. It now sends its own browser's, the one its cookies were
  earned under.
- A POST or HEAD that met a challenge could get the browser's GET page back as
  its response: the browser loads the URL with a GET, and that page was passed
  through. Only a GET gets the browser's page now; anything else is retried
  over HTTP with the earned cookies.
- A browser solve that saw no document response took the page's status from
  `goto()` only for `akamai_denied`. It now does so for every challenge type.
  A page with no status at all is no longer passed through as a made-up 200.

- A session created with a preflighted `browser_solver` never rotated to
  another browser family. The preflight aligns the first request to the
  browser's UA and client hints with a pin, and rotation kept every pinned
  identity. So `max_rotations=2` went Chrome, Chrome, retire, browser, and
  never reached Firefox. On www.ebay.ca from fetchaller's Linux image, Chrome
  (stock Google Chrome too) was refused and Firefox served: the search failed
  in 43.8 s and now returns in 5.7 s. Only a browser solve's own pin, whose
  cookies are bound to the identity, stops rotation now. Rotation 1, which
  keeps the identity, still keeps the cookies a shared `cache_dir` holds for
  it. A caller who set the browser's exact User-Agent asserted that identity,
  and it is still kept.
- A session started on another family (`emulation=Firefox152`, `Edge148`) with
  a preflighted solver was pinned to the browser's Chrome identity. It sent
  Chrome TLS, UA and client hints with Firefox's Accept-Language. It now keeps
  the family its caller chose.
- When the identity went back to Chrome, the Firefox header set stayed. That
  happened on retirement after the Firefox rung (reachable with the defaults:
  `max_rotations=2`, `max_failures=3`) and on a browser solve's pin. Chrome's
  TLS, UA and client hints then went out with Firefox's Accept and
  `Accept-Language: ...;q=0.5`. The headers now follow the identity.
- A session refused for an explicit User-Agent that doesn't match the
  preflighted browser no longer leaves a shared solver's proxy configured.
- A request URL that does not parse at all (`https://[bad/x`) raises
  `ValueError` ("... is not a URL") before anything is sent. It used to fail
  wherever its host was first read. One that parses but has a port out of
  range goes to the transport, which refuses it with `ConnectionFailed`.
- A browser page whose path changed in place after a non-2xx document was
  passed through as a 200. It is now replayed over HTTP for the real status.

### Changed

- The default identity presents Chrome 158 (`158.0.8127.88`), the current
  stable release, over the Chrome154 profile. Google Chrome 158 on macOS sends
  the same ClientHello (JA4, peetprint), HTTP/2 settings and frames,
  navigation header order and `Accept` as 154-157 (measured 2026-11-24).

## 0.7.16 - 2026-11-24

### Fixed

- A Cloudflare block page carrying Cloudflare's JS-detections beacon
  (`/cdn-cgi/challenge-platform/scripts/jsd/main.js`, injected into every page
  of a zone with JS detections on, its block page included) is
  `cloudflare_block` again, not `generic_js`. The beacon also no longer makes
  the browser reject a short real page as a challenge.
- A 403 whose only scripts are the ones Cloudflare injects (the JS-detections
  loader, the Web Analytics beacon, `/cdn-cgi/scripts/` helpers) is no longer
  read as a `generic_js` challenge: it is the origin refusing, and is handled
  as a plain 403.

### Added

- A refusal the site's own page clears gets one recovery when a
  `browser_solver` is set and the request names a page on the same site
  (`solve_origin`, `Referer`, `Origin` or `embed_origin`): Cloudflare's block
  page, or the origin's own 403 behind Cloudflare. wafer fetches the page over
  HTTP, and only if it runs Turnstile does the browser run the page's widget,
  wait for the page's own cookie, and the request get retried over HTTP with
  the cookies it earned. The page must share the refused URL's site, scheme
  and port, and with `resolve=` set its host must be pinned; the page fetch
  follows no redirect under `follow_redirects=False`. A page that shows no
  Turnstile, or whose recovery did not clear the refusal, is left alone by the
  session for 10 minutes. A block
  that survives is raised as `RequestBlocked` (or returned under
  `max_rotations=0`); with no such page or no browser it is raised on the first
  response, as before.

## 0.7.15 - 2026-11-16

### Fixed

- TMD punishments with `action=captcharecaptcha` route to the reCAPTCHA solver
  whatever the action's case, so a `captchaRecaptcha` spelling no longer falls
  to the slider solver for its whole budget.

## 0.7.14 - 2026-11-06

### Fixed

- Recognize Akamai's HTTP 206 JSON API refusal (`AkamaiGHost`,
  `data.GenericError`, `error` list) as an `akamai` challenge instead of an
  empty success. A browser solver visits the caller's page (Referer, Origin,
  or `embed_origin`; explicit `solve_origin` takes precedence), then retries
  the original request with its cookies. A failed solve or refused replay
  stops without fingerprint rotations. Without a browser, raise
  `ChallengeDetected` immediately. As elsewhere, `max_rotations=0` returns
  the response marked `challenge_type="akamai"` instead of raising.

## 0.7.13 - 2026-11-05

### Fixed

- **`Sec-CH-UA-Platform-Version` and `navigator.userAgentData`'s
  `platformVersion` are what Chrome reports on Linux and Windows.** On Linux
  wafer sent the kernel's version (`"7.0.0"` in a container), and Chrome
  reports none there: `GetPlatformVersion()` returns an empty string on Linux
  (Chromium's `user_agent_utils.cc`), and stock Google Chrome 157 in the same
  container reported `""`. On Windows it sent the build (`"10.0.22631"`),
  where Chrome reports the `Windows.Foundation.UniversalApiContract` version
  (`"15.0.0"` on Windows 11 23H2), read from the same registry value. Both the
  plain client and the browser's client-hint override carry it. With the fix,
  wafer's browser in a Linux container reads the same as stock Google Chrome
  157 there on every surface measured (user agent, client hints, WebGL,
  canvas, audio, fonts, screen, time zone, header order) except the window
  size.

## 0.7.12 - 2026-11-04

### Changed

- **The default identity presents Chrome 157, the current stable release,
  over the Chrome154 TLS profile.** wreq's newest Chrome profile is 154, and
  real Chrome 154 through 157 send the same ClientHello and HTTP/2 settings
  (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`, measured on Chrome 156 for
  macOS and 157 for Linux). The UA, `sec-ch-ua`, the high-entropy full
  version (`157.0.8103.38`) and the navigation `Accept`, which names
  `image/jxl` from Chrome 156, now follow 157; `chrome_full_version(
  Emulation.Chrome154)` returns `157.0.8103.38`. A rotation to an older
  Chrome profile presents its own version and Accept, and a session pinned to
  a solving browser presents the browser's. A browser of 155-157 now pins to
  Chrome154 as an exact match, without the "TLS shape may diverge" warning.
  Why: in one window from a Linux image, www.ebay.ca's Akamai refused
  alternating cold requests claiming Chrome 154 (403 "Error Page", 3 of 3) and
  served the same requests claiming 157 (200, 3 of 3), while stock Google
  Chrome stable 157 there was served 3 of 3 and Chrome for Testing 154 was
  refused. eBay's verdict also moves with other state: later the same day
  both claims were refused (and stock Chrome got eBay's splash), and after a
  pause both were served. So the version is one input a WAF reads, and an
  outdated one costs requests when it does.
- **A browser that would inherit UTC runs on Europe/London.** With no
  `timezone=` and no `TZ`, a container's browser ran on UTC, and Kasada
  refused every signed call from it (costco.com's own page call, 0 of 2)
  while accepting every named zone tried from the same Canadian IP
  (America/Toronto, America/Vancouver, Europe/London, Asia/Tokyo). London
  keeps UTC's offset in winter; `timezone=` or `TZ` still choose the real
  zone, and an explicit `TZ=UTC` is kept (with the existing warning).

### Fixed

- **Akamai's bm-verify interstitial is answered inline**
  (www.amazon.co.uk). It is a 200, 2.2 KB page whose script posts a token
  and a trivial proof of work to `/_sec/verify?provider=interstitial` and
  reloads, and it was returned as the page (5 of 8 cold requests claiming
  Chrome 154 from a Linux image, at times; none in 9 claiming 157). It is now
  classified `akamai`, and the session makes the script's POST over the
  transport, shaped as Chrome's XHR (fetch metadata, Chrome's captured
  fetch() header order, no navigation-only headers), and replays: the
  results page 3 of 3 (1.3-1.5 MB, about 2s in all). The same POST sent with
  the navigation client's headers got `{"reload": true}` too, but its replay
  drew Amazon's own "503 Service Unavailable" page 2 of 4.
- **Akamai sites solve again in a Linux container** (homedepot.com, every solve
  timed out at about 142s). The browser's user-agent override set its
  languages, which made Chrome send Accept-Language right after User-Agent
  instead of last, an order no stock Chrome has. homedepot.com's Akamai
  refused that order outright from Linux and Windows (403 "Error Page" on the
  first request, before any sensor ran) and let macOS through. The languages
  now come from `--accept-lang=en-US,en` in `hardened_launch_config()`, so
  Chrome places the header itself. `navigator.languages` and the header value
  stay exactly `en-US,en` whatever the host's language (measured on French
  Linux and macOS hosts).
- **Akamai's refusal page gets one retried navigation instead of the whole
  solve budget.** A cold navigation Akamai distrusts can get a small 403/429
  "Error Page" that loads its script; once that script has posted, the same
  navigation goes through (www.ebay.ca from Chrome for Testing 154 on
  Linux). The handler
  polled it to the deadline. Now it waits for the script, retries once, and
  gives up about 15s after a refusal that survives the retry. A 403/429 that
  sets Akamai's `bm_so` cookie is classified `akamai`; it read as
  `generic_js`.
- **eBay's own splash challenge is detected.** eBay redirects a request it
  wants to check to `/splashui/challenge`, a 200 "Pardon Our Interruption"
  page that a browser clears in about a second. wafer returned it as the
  page. It is now `generic_js`, solved in the browser, and never returned as
  a browser passthrough.
- **Cloudflare challenges that come in stages are solved through to the
  page** (stackoverflow.com). The first stage sets `cf_clearance`, and
  Cloudflare can then answer the form POST carrying it with another
  challenge (a 429 with Turnstile, sometimes a 403 after that). The solve
  returned on the first stage's clearance, the replay got the 429, and the
  session retired. A clearance now counts only once the page's newest
  document is not a challenge. The "no Turnstile iframe after 3s, so the
  browser passed through" shortcut no longer fires while a challenge
  document is still in the page (a slow first stage outlasted it), and a
  challenge with no iframe that does not move for 20s fails the solve. A
  challenge after a redirect to another origin is that origin's, not a next
  stage: it is left to the replay as before (www.glassdoor.com 301s to
  www.glassdoor.ca, and Cloudflare challenges both).
- `render()` classified that 429 stage as `generic_js` and never ran the
  Turnstile handler. Cloudflare's body markers now count on a 429 as on a
  403/503, and a render's in-place solve gets the page's documents as the
  solve path does. A render whose page cleared a Cloudflare challenge while
  it loaded now reports `challenge_absent=False`, so the session pins to the
  browser and its next request is not challenged under its own identity.
- **Kasada-signed APIs** (costco.com's search API). Such an API refuses a call
  without the per-request `x-kpsdk-ct/-cd/-h/-v` headers the site's script
  adds, with a bare 403/429 in its own content type (429, empty
  `text/plain`), and cookies do not help. That response skipped detection as
  non-HTML and was retried and raised as `RateLimited`. It is now classified
  `kasada` whatever its content type. With a `browser_solver`, the browser
  opens the page the call comes from (the request's `Referer`, else its
  `Origin`, else `embed_origin`; `solve_origin` overrides) and makes the
  request there through the site's own script, and its response is returned,
  without the page's cookies: the site's own page calls these APIs without
  cookies, and costco.com's consent cookie gets its location API refused.
  Its redirects count against `max_redirects` (past it, `TooManyRedirects`).
  A `multipart=` request is not made in the page, since its body cannot be
  read back, and keeps the usual solve.
  Each refused call goes through the browser. Kasada scores the browser that
  signs; see the UTC change above.
- **Imperva's in-page replay no longer sends a `multipart=` request without
  its upload.** wreq's multipart body cannot be read back, so the XHR went
  out empty and its 2xx was returned as the answer. It now falls back to
  cookie replay over wreq, which still has the body.
- **A browser solve that times out no longer leaves a dead browser for the
  next one.** Recovering the stuck worker makes Playwright's driver close
  Chrome, but the browser keeps reporting itself connected until a later call
  happens to deliver the disconnect. When the cut-off call returned without
  delivering it, the next solve started on the closed browser and failed at
  once with `TargetClosedError`, whatever its timeout. A Kasada-signed
  costco.com call cut off in its SDK wait did this 3 of 3 in a Linux image,
  and the next call returned the unsigned 429 in 0.1-0.4s. The solver now
  relaunches after any interrupted operation, and does not report itself
  ready in the meantime: the next call was signed (200 in about 20s).
- **`render()` no longer reports "no document" when the page moves on by
  itself.** eBay's splash (`/splashui/challenge`) settles and then navigates
  to the search a second later; in a slow Linux image, the DOM read raced
  that commit, failed, and render raised `ConnectionFailed` ("browser render
  produced no document") about 7s in with most of its budget left, 10 of 22
  eBay renders over 0.7.11 and the working tree. A read that comes back empty
  now waits for the new document, lets it settle and reads again (up to three
  times); a document over the size cap still raises `ResponseTooLarge`.
  Live in the same image: 6 of 6 renders returned the results, and 2 of them
  had hit the race and read again.
- **`render()` classifies an interstitial with its real headers.** It
  classified the document by its status and body alone, so Akamai's refusal
  page (a 403 whose `Set-Cookie` names `bm_so`) read as `generic_js` in
  render while the transport path called it `akamai`. The generic wait
  re-navigated it and then polled it for render's 30s post-solve window. It
  now gets the Akamai handler, as a `get()` solve does: from fetchaller's
  Linux image, 10 of 15 eBay renders went on to the results after the one
  retried navigation, and the 5 refused again were reported as the challenge
  in about 22s instead of 37s.
- **`render()` keeps the page a solve left in place.** After an in-place
  solve, render navigated to the URL again to capture it. When the solve
  had already ended on the requested page, that second navigation only asked
  the WAF again, and eBay's Akamai refused it (403), so render polled the
  refusal and returned it with the results already in hand. A page that is
  the requested URL, a 2xx document, past 10 KB and no challenge is now kept;
  anything else (TMD's small transition shell) is still replayed.
- **A browser solve no longer hangs on a mouse move Chrome never answers.**
  Chrome answers an input event once the page has handled it, and drops the
  answer when the frame it went to is torn down mid-dispatch. On mouser.com,
  DataDome's full-page iframe is removed when the cleared page reloads, and
  a move sent a few milliseconds before that reload committed never
  returned: the solve waited in `mouse.move` until its timeout (about 85s
  at `timeout=90`), the browser was killed to recover, and the request
  failed with the challenge (2 of 16 capped solves on macOS, 0.7.11 and this
  tree alike). Under `hardened_driver_env()`, which `BrowserSolver` always
  uses, an input command still unanswered after 3s is taken as answered;
  measured answers take 11 ms at the median and 354 ms at the slowest.
  Live, with the fix: 16 capped solves, 3 of them lost an answer and went on
  to the page (200 in 8.5-9.0s).
- **A DataDome solve where DataDome let the browser through is kept.** When
  DataDome trusts the browser's request it serves the page and sets its
  `datadome` cookie on that first response, so no challenge appears and no
  cookie changes. The handler counted that as a failed solve and the
  solver dropped the page and the cookie, so the request failed with the
  challenge (mouser.com, 1 of 16, in 14s). When the displayed document is a
  2xx and a `datadome` cookie is set for its host, it now counts as solved:
  the page is passed through and the session pins to the browser, as after
  any DataDome solve.

## 0.7.11 - 2026-11-02

### Fixed

- **Cookies set with `add_cookie()` now reach the browser.** `render()`,
  `browser_prime()`, `browser_solve_challenge()` and automatic browser solves
  each run in a fresh browser context, and that context never saw the
  caller's cookies. A page loaded with the site's defaults for the egress IP,
  and the site's value then replaced the caller's in the jar. With an
  AliExpress currency pin to GBP on a Canadian IP, `get()` was priced in GBP,
  `render()` in CAD, and every `get()` after the render in CAD. Now the
  browser starts with the session's `add_cookie()` cookies for the site being
  navigated, at their current jar value and scope. The same run stays in GBP
  throughout. Only cookies the caller added are carried; cookies the session
  earned from responses or solves are not, so a solve's context is otherwise
  as fresh as before. WAF clearance and sensor cookies (`cf_clearance`,
  `datadome`, `_abck`, `aws-waf-token`, `_px*`, `reese84`, `x5sec`, ...) are
  never carried in, even when the caller added them. Several solvers take one
  of those cookies being present as a finished solve.
- A seeded cookie the browser hands back unchanged is no longer counted as
  earned state. It is not written to `cache_dir` as solver state, and a
  `browser_prime()` that got nothing else returns False. A value the page
  changed still replaces the jar's, as a `Set-Cookie` on `get()` would.
- `BrowserSolver.solve()`, `asolve()`, `render()` and `arender()` take an
  optional `cookies=` (Playwright `add_cookies` entries) to seed the context.
  A custom `browser_solver` without it keeps working and is not passed any.
- Completing a certificate chain through AIA, an AIA intermediate expiring,
  and `mint_recaptcha_v3()` in an embed session no longer empty the session's
  cookie jar. Each rebuilt the client with a fresh jar, which dropped every
  in-memory cookie, the caller's included, and kept only what `cache_dir`
  held. Fingerprint rotation, `rotate_every` and session retirement still
  start an empty jar, as before.

## 0.7.10 - 2026-10-31

Reddit changed what it serves to logged-out clients on 2026-10-20. These
changes follow it and make wafer's Reddit requests match the official Android
app's.

### Changed

- **Reddit reads that Reddit refuses to every logged-out client fail fast.**
  This covers threads and their comments (`/comments/<id>`,
  `/r/<sub>/comments/<id>/...`), the comment streams (`/r/<sub>/comments`),
  `/api/info`, `/api/morechildren`, `/user/<name>/about`, `r/all` in any
  form, and `/by_id` with more than one id. Reddit refuses them to the app's anonymous token, to an anonymous web
  session and to a fresh browser alike. They raise `RequestBlocked`
  (`challenge_type="reddit"`, the 403 page in `e.response`), or return that
  response under `max_rotations=0`, in well under a second. The same data is
  available over GraphQL (see Added).
- **A gate on one Reddit read ends only that read.** It no longer sends every
  Reddit read to the web path for 15 minutes. Reddit's rules are per path, so
  other reads keep using the app route. Only a token mint Reddit refuses still
  holds reads for 15 minutes.
- **On the web path, a Reddit 403 that survives a solved bootstrap is
  `RequestBlocked` instead of a rotation.** The session then ends later
  anonymous Reddit JSON reads at their gate for 15 minutes, with no new
  bootstrap and no browser. HTML pages and requests made for an account are
  not affected.
- An HTML 429 from Reddit's app API is handled as rate limiting, not as a
  gate.
- **The Reddit app route matches the official Android app (release
  2026.44.0)** from its decompiled HTTP stack and captures of the real app on
  Android 16:
  - Header sets and order for each kind of request.
  - The token request's scopes.
  - The app's own signed `x-reddit-session`; the server's value is no longer
    echoed.
  - A logged-out id (loid) kept by the install and sent on later mints.
  - A modelled phone (device name, display metrics, video decoders).
  - Network quality reported per request.
  - Releases 2026.42 to 2026.44 on Android 13 to 16.
- **Reddit app route TLS:**
  - Token mints and REST reads send the app's OkHttp ClientHello on Android's
    Conscrypt (JA4 `t13d1514h2_8daaf6152771_43ade6aba3df`) with OkHttp's
    HTTP/2 settings, instead of Chromium's.
  - GraphQL sends the ClientHello of the app's Cronet 143, which is Chrome
    143's.
- With `resolve=`, GraphQL takes the app route only when `gql-fed.reddit.com`
  and `www.reddit.com` are pinned; otherwise an anonymous GraphQL POST raises
  `ConnectionFailed` instead of going out unauthenticated.

### Added

- **Reddit GraphQL.** `POST https://gql-fed.reddit.com/` with `json=` or
  `body=` goes out as the app: its token and headers, plus
  `X-APOLLO-OPERATION-NAME` / `-ID` taken from the payload. Send the app's
  persisted operations, for example `PostComments` for a thread and
  `UserProfileDetails` for a profile. The response is Reddit's GraphQL JSON,
  returned as is with `resp.emulation == "reddit_app"`.
  - A GraphQL POST is never sent without the app's token. When the route
    cannot send it, it raises according to the cause: `TokenMintFailed`
    (`stage="reddit_app"`) when the token endpoint answered without a grant,
    `ConnectionFailed` when it could not be reached or `resolve=` leaves a
    needed host unpinned, `RateLimited`, or `WaferTimeout`.
  - A redirect or a 401 comes back as Reddit's answer.
- `reddit_bootstrap_state()["app_last_outcome"]` can be `"refused"`.

### Fixed

- A single gated Reddit read no longer turns every later read into a web
  bootstrap. With `browser_solver` set, each of those bootstraps opened a
  browser.
- `reddit-app.state` files written by earlier versions keep their install id
  and loid.
- A cold session's first `/svc/shreddit/` partial read (such as the related
  posts rail) returned Reddit's "Prove your humanity" page as an ordinary 200.
  The page's form posts to `...?render-mode=partial&amp;captcha=1`, and only
  `?captcha=1` was recognized. It now runs the browser-free bootstrap and
  replays the read.

## 0.7.9 - 2026-10-25

- Brave Search proof-of-work gate solved in headed and headless browsers,
  including its large HTTP 429 interstitial, with spare tokens kept for the
  session.

## 0.7.8 - 2026-10-25

- Experimental Google SearchGuard detection, solved without launching a
  browser. A successful Google `/search` result through it is still
  unverified.
- Stricter AliExpress MTop live diagnostic.
- GitHub Releases are created after each PyPI publish.

## 0.7.7 - 2026-10-08

- The browser driver survives detached-element errors, and a dead driver
  fails fast.
- A browser solve keeps the session's cookie jar.
- New `BrowserSolver(timezone=)` option.

## 0.7.6 - 2026-10-08

- Akamai solves on GPU-less Linux.
- Cookies a site rejected are kept out of `cache_dir`.
- Hardened reCAPTCHA rounds.

## 0.7.5 - 2026-10-08

- A Chrome version mismatch within the same major is logged at DEBUG.

## 0.7.4 - 2026-10-07

- Rejected Akamai behavioral challenges give up early.

## 0.7.3 - 2026-10-07

- Fixed a DOM leak in browser passthrough, Opera Mini redirects and an Akamai
  false positive.

## 0.7.2 - 2026-10-07

- Headless Chrome matches headed Chrome in every frame and worker.
- reCAPTCHA success detection fixed.

## 0.7.1 - 2026-10-05

- AliExpress MTop reCAPTCHA solved.
- Moved to wreq 0.13.

## 0.7.0 - 2026-09-28

- Reddit JSON reads go through Reddit's Android app API by default
  (`reddit_app=`).
- Reddit's verification page is parsed by its structure, and its "Prove your
  humanity" page is detected.
- A navigation with a Referer sends the matching `Sec-Fetch-Site`.
- Client Hints are sent the way Chrome sends them.

## 0.6.x - 2026-09-07 to 2026-09-26

- Inline solvers for proof-of-work gates (redflagdeals) and site-owned cookie
  gates.
- wafer's own User-Agent for desktop Chrome, Edge and Firefox.

## 0.5.0 - 2026-09-03

- Incomplete TLS certificate chains are completed by following the leaf's AIA
  URL, with every hop verified by signature.

## 0.4.x - 2026-07-27 to 2026-08-10

- iOS Safari profile.
- Browser-rendered fetch.
- `RequestBlocked` for terminal WAF blocks.
- DNS sinkhole diagnosis.
- Solvers for Radware Bot Manager, Imperva in place, Baxia and Alibaba TMD.
- Exported hardened browser launch configuration.

## 0.3.x - 2026-07-03 to 2026-07-26

- `timeout=` is a total budget, plus a new `attempt_timeout`.
- Cross-family fingerprint rotation.
- Browser-free reCAPTCHA v3 tokens.
- Embed mode.
- `max_response_size`.
- SSRF-safe `resolve=` DNS pinning.
- Reddit anonymous-session bootstrap.

## 0.2.x - 2026-04-05 to 2026-06-07

- Moved from rnet to wreq.
- Dart 3.11 profile.
- Native-TLS fallback for Imperva.

## 0.1.x - 2026-02-23 to 2026-03-06

- First releases: TLS fingerprinting on rnet, cookie caching, retries and
  rotation.
- Challenge detection and solvers for Cloudflare, DataDome, Kasada, Akamai,
  PerimeterX, F5 Shape, reCAPTCHA and hCaptcha.
- Safari 26 profile.
- The Mousse labeling tool.
