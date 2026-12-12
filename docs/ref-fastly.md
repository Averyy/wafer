# Fastly Client Challenge

Fastly Bot Management's interstitial, titled "Client Challenge". Seen on
`metacpan.org` only, whose `robots.txt` names Signal Sciences (Fastly's Next-Gen
WAF): first reported 2026-12-10, reproduced and solved 2026-12-11. Fastly's edge
served it as HTTP 200 `text/html` in place of two gzip sitemap URLs,
`/sitemap-authors.xml.gz` and `/sitemap-releases.xml.gz`, and of an HTML page,
`/module/Moose/raw`, on each cold read of them. The same site's `robots.txt` was
not challenged. Whether it is ever served at another status has not been seen.

Not Fastly's: the 403 `text/plain` "Client challenge clearance required" that
`meta.discourse.org` answered a POST with (2026-12-11). Its wording echoes this
interstitial, but it came from Discourse's own hosting with no Fastly header or
cookie, and its interstitial earns another cookie from another endpoint
(`docs/ref-discourse.md`). What Fastly answers a non-GET request without
clearance has not been seen.

What the browser did, traced twice (2026-12-11 05:54 and 06:12, Chrome 159,
headed, macOS): the interstitial's response sets `_fs_ch_st_<id>`
(`Max-Age=10`, `HttpOnly`). The runner then sent `POST /_fs-ch-<id>/pat?token=...`
(answered 401) and two `POST /_fs-ch-<id>/fst-post-back` (200), the browser held
`_fs_ch_cp_<id>` under another id, and the runner reloaded the page, 0.3 s after
the interstitial loaded. Cookie names were recorded for 4 solves, each in a
fresh session and browser (03:46, 03:47, 05:54, 06:12), and each held those two
Fastly cookies; at 03:47 the browser also held three Google Analytics cookies
(`_ga`, `_ga_6B2JCQSHJE`, `_ga_E82Q2V8LVD`). At 05:52 only the count was
recorded (2). Not measured: the token's lifetime and host scope.
Fastly's documentation (not checked against the site) calls `_fs_ch_cp_` the
completion token and describes a "dynamic" mode that may try a Private Access
Token first and serve an interactive CAPTCHA. That the `pat` request is the
Private Access Token step is inferred from its name; the CAPTCHA has not been
seen.

## Status

**Detection**: `is_fastly_challenge` in `wafer/_challenge.py`
(`ChallengeType.FASTLY`, `"fastly"`). `detect_challenge` matches it at any
status, though only 200 has been seen: at 403 or 429 the generic-JS fallback
would take it otherwise, and that wait reports success on a page that has merely
gone quiet. Which answers the session runs detection on is its own rule ("When
wafer raises vs returns" in `llms.txt`). Structural, and both must hold:

- code the page runs assigns the runner's path as a whole string literal to a
  `.src`, as the captured page does (`script.src = '...'`): the literal, its
  query set aside, is `/_fs-ch-<id>/script.js`, `<id>` one path segment and the
  rest in lower case as captured. `src_assignments` in `wafer/_markup.py` reads
  the running scripts with a JS tokenizer, so the `.src =` must be code, not
  text inside another string, and only whitespace or a comment may stand between
  the `=` and the literal (not a comparison such as `s.src === '...'`, nor a
  variable named `src`);
- it shows next to no text: under 1,000 characters (`visible_text_length`). The
  interstitial shows 226, its title and a load-error notice that stays hidden
  unless a script fails. The bound is a margin: the nearest negative control
  (the document loading the runner, below) shows 2,699. A bound of 3,000 fails
  that test; any bound from 227 to 2,699 passes every test.

Where there are headers (`detect_challenge`), only in a body whose content type
the session classifies as a page (`_is_challengeable_content_type` in
`wafer/_base.py`). The session never classifies a JSON or text body, but
`render()` checks the non-HTML resource it returns by its own bytes.

The `<id>` is not matched literally: one deployment has been seen. Content, not
the challenge, with a negative control for each in `tests/test_fastly.py` (the
captured interstitial is the fixture):

- a page quoting the loader in its text, or carrying the interstitial in a data
  block;
- a page whose running code holds the runner's path as data: a Nuxt payload, an
  RSC push, a config object, a template literal, a `data-src` attribute, the
  loader's own code inside another string, a comparison with a `src`, a
  variable named `src`. All on short pages, which only the loading condition
  separates;
- a page that loads other files from the same path: another script,
  `script.js.map`, a `script.js` deeper in it (`/_fs-ch-<id>/assets/script.js`);
- a document that loads the runner among its own text, here behind 13 KB of
  inline CSS: the browser's passthrough check reads the whole page for this, not
  its first 10 KB;
- a JSON or plain-text resource carrying the interstitial, as `render()`
  returns one.

Deliberately not keyed on the title or the "A required part of this site
couldn't load" copy (words), nor on the `_fs_ch_st_` cookie: the handler's poll
and the post-solve passthrough check read the page's DOM, which has no headers,
and one detector serves them all. (`render()`'s in-place classification does
pass the document's served headers, Set-Cookie included.)

Gap, inferred and not seen: an interstitial that loads the runner another way
is not recognized and would come back as content. For example through its own
`loadScript()` helper (which the captured page uses for `errors.js`), as a
`<script src>` in the markup, from an absolute URL, or with `setAttribute`.

**Solving**: browser, `wait_for_fastly` in `wafer/browser/_fastly.py`. Fastly is in
`JS_ONLY_CHALLENGES`: without a browser solver the first answer raises
`ChallengeDetected("fastly")`, with no fingerprint rotation.

| Case | Status | How |
|---|---|---|
| Interstitial | **Works** | The browser runs the page's scripts (what the runner computes has not been examined). Cleared once the browser holds a `_fs_ch_cp_` token, or once the page is no longer the interstitial. 5 solves on metacpan.org: 2 at 03:46-03:47 (7.8-8.3 s per request, the origin's 404 included) and the 2 traced at 05:54 and 06:12 held the token (the handler returned 0.6 s after the interstitial loaded); the untraced one at 05:52 held two cookies when it ended. |
| Token replayed over wreq | **Works** at 03:46 | The retry with the token got the origin's own 404, no interstitial (2 of 2). At 06:12 the replay of `/module/Moose/raw` got a 503 after 76 s (body not recorded) and the next retry timed out. |
| Reload the server is slow to answer | **Works** (loopback); seen live | The watch does not read the DOM while the page's navigation is unanswered, so the solve returns with the token after its 5 s, and the replay waits on the server within the caller's timeout. Before, the read waited for the reload: 65.7 s at 05:54, until the sitemap's reload was answered 504 (`text/html`). At 05:52, under the default 30 s timeout, the solve outlived the session's deadline: the session dropped what the browser held, rotated, and raised `ChallengeDetected("fastly")` with `browser_outcome` `"failed"` (no trace; that the read was waiting is inferred from 05:54). At 06:12, with the change, the solve returned 5.0 s after the token. |
| Document URL | Not measured on Fastly | The handler returns on the token, and the post-solve watch then waits up to 5 s for the runner's reload and passes the document through. At 06:12 the reload of `/module/Moose/raw` was not answered within the 5 s (the row above). Measured on loopback (below). |
| File URL (gzip sitemap) | Not measured on Fastly | The reload becomes a download of the URL and leaves the interstitial on screen; that download ends the watch, and the retry over wreq fetches the file with the token. Measured on loopback (below). On metacpan.org both sitemaps answered 404 to the browser past the challenge at 03:46-03:47, and at 05:54 the sitemap's reload got Fastly's 504 after 66 s. |
| File URL through `render()` | **Fails** (loopback) | Solved in place, but the reload and render's own navigation after it both become downloads of the URL, whose body render cannot read. Render stops waiting once it sees that download and returns the interstitial left on screen, which the session reports: `ChallengeDetected("fastly")` after 5.1 s (33.6 s before render watched for downloads), never the interstitial as the file. It keeps none of the solve's cookies. `get()` fetches the file (the row above). That run predates render's navigation check (next row); the reload and render's own navigation are each answered (the download's 200) before the download, so the check is inferred not to change it. |
| Document URL through `render()` | Not measured, on Fastly or loopback | Render reads the DOM only once the page's main-frame navigation is answered (unit tests with a faked page). Before its first read it waits for the runner's reload within the caller's timeout; if the reload is still out then, render has no document (`ConnectionFailed`). After the handler returns on the token with the reload out, it waits for the reload within the 30 s post-solve window and keeps the document if it is the page. Otherwise it navigates again, and if that is not answered within the window either, it returns the interstitial, which the session reports as `ChallengeDetected("fastly")`. Before, any of those reads would have waited for the navigation past the timeout (inferred from the code and the solve's 65.7 s read at 05:54). |
| Interactive CAPTCHA | **Unknown**, never seen | Its markup is unknown. If it does not load the runner as above, wafer does not detect it and returns it as content. If the runner navigates to it, the handler takes the page for cleared, and the passthrough or the replay may return the CAPTCHA as the page. |
| CAPTCHA or other content drawn into the interstitial's own document | **Unknown**, never seen | Inferred from the code: once the document shows 1,000 characters or more, the detector no longer takes it for the interstitial, so the handler reports it cleared, and the solve's post-solve watch can pass that DOM through as the page (cleared in place) though the server's bytes were the interstitial. `render()` keeps a page left in place only past 10,000 characters; below that it navigates again. |
| Linux | Not measured | The metacpan.org solves ran headed Chrome on macOS, the loopback runs headless and headed Chrome on macOS. |

Not established: why metacpan.org answered the sitemap's reload in the browser
with a 504 after 66 s (05:54) and the replay of `/module/Moose/raw` with a 503
after 76 s (06:12). Inferred: its origin was not answering Fastly then. No stock
browser was tried.

## The exchanges

```
GET https://metacpan.org/sitemap-authors.xml.gz          (wreq, cold)
  -> 200  text/html; charset=utf-8, 3,038 bytes, cache-control: private, no-store
     set-cookie: _fs_ch_st_FSBmUei20MqUiJb9=<token>; Max-Age=10; HttpOnly; Path=/
     <title>Client Challenge</title>
     <link href="/_fs-ch-1T1wmsGaOgGaSxcX/assets/styles.css" rel="stylesheet" />
     one inline script: loadScript('/_fs-ch-1T1wmsGaOgGaSxcX/errors.js'),
       then script.src = '/_fs-ch-1T1wmsGaOgGaSxcX/script.js?reload=true'

Chrome 159 (headed, macOS), same URL, 03:46
  -> 200  the interstitial; the runner sets _fs_ch_cp_79UUvfpJ5mWYtLQv
          (not the start cookie's id) and reloads
  -> 404  metacpan.org's own "Not Found" page, 4.7 s after the interstitial

GET https://metacpan.org/sitemap-authors.xml.gz          (wreq, with the token)
  -> 404  15,282 bytes, the origin's page (x-runtime, its own CSP)
```

`sitemap-releases.xml.gz` went the same way at 03:47 (the reload's 404 arrived
0.4 s after the interstitial loaded, 404 from both). Traced at 05:54 (sitemap)
and 06:12 (`/module/Moose/raw`), seconds after the interstitial's document, as
the listeners logged them (both runs within 0.02 s):

```
+0.06  GET  /_fs-ch-<id>/script.js?reload=true             200 text/javascript
+0.06  POST /_fs-ch-<id>/pat?token=...                     401
+0.06  POST /_fs-ch-<id>/fst-post-back                     200
+0.28  POST /_fs-ch-<id>/fst-post-back                     200 application/json
+0.28  GET  the page again (the reload)
+0.6   the handler returns: _fs_ch_cp_ and _fs_ch_st_ held
05:54  the reload answered 504 text/html after 66 s
06:12  the reload unanswered when the solve returned, 5.0 s later
```

## Loopback check (2026-12-11)

Not a Fastly site. A local server answered any request without a `_fs_ch_cp_`
cookie with the captured interstitial, byte for byte, and served a stand-in
runner that set `_fs_ch_cp_LOOP` 1.5 s in, then reloaded. With the cookie,
`/file.xml.gz` answered `application/x-gzip`, `/doc` an HTML document after 2 s
(8 s or 20 s for the slow cases), `/docdl` an HTML document whose script clicks
an `<a download>` link to another file, and `/fail` closed the connection with
no answer. Chrome 159 on macOS, headless unless noted, through `SyncSession`
with a `BrowserSolver`, one run each. The rows marked "current" ran with the
code as it is now; the others ran before the download check compared URLs and
before `requestfailed` was watched, which their paths do not reach (inferred).

| Case | Result |
|---|---|
| File (current) | The reload became a download: Playwright reported the request, a 200 main-frame document response, `requestfailed` (`net::ERR_ABORTED`), then a `download` of the same URL. The watch's first read saw the interstitial and the download, and ended; the retry over wreq returned the gzip file: 3.6 s end to end. Headed, earlier: 2.8 s. |
| Document, token and reload in one task (current) | No DOM read while the reload was unanswered; the document was passed through 0.1 s after its response: 5.4 s end to end, no request beyond the browser's. |
| Document offering another file (current) | The click's `download` of `/other.bin` came with no main-frame document request. The watch passed the document through: 3.4 s, no request beyond the browser's. When any download ended the watch, the same case replayed `/docdl` over wreq instead. |
| Reload failing at the network (current) | `requestfailed` (`net::ERR_EMPTY_RESPONSE`; the server saw three attempts from the browser); the first read saw Chrome's error page at `chrome-error://chromewebdata/` and the replay followed at once: 3.4 s to the replay's own connection error. Without the `requestfailed` listener the watch held its 5 s: 8.7 s. |
| Document 8 s slow (current) | The solve returned 5.0 s after the handler; the replay over wreq got the document: 16.4 s end to end. Without the unanswered-navigation check the watch's read waited 7.9 s for the reload and then failed ("Unable to retrieve content because the page is navigating"), and the replay followed: 20.3 s. |
| Document, reload 2 s after the token | Passed through: 8.6 s end to end, no request beyond the browser's. |
| Document 20 s slow | The solve returned 5 s after the token; the replay over wreq got the document: 28.9 s end to end. Without the unanswered-navigation check the read waited for the reload, then failed ("navigating"): 44.6 s. |
| File through `render()` (current) | `ChallengeDetected("fastly")` after 5.1 s ("Render: the browser downloaded ...; not waiting for the page", then "Could not read non-HTML render body"); see the table above. |

In both slow cases the watch without the check passed nothing through either:
its blocked read failed once the document committed. Whether such a read can
instead return the new document (Patchright's `_content` waits for the frame's
utility world and then evaluates) is not established; if it can, a document
answered after the 5 s window but within the caller's timeout went through the
browser before and goes to the replay now.

Rejected: ending the watch whenever the token is held with the interstitial on
screen, taken for a download. With the reload 2 s after the token it read the
interstitial with the token held and replayed over wreq instead (7.4 s; the
solve closed the page before the browser's own reload went out). That costs the
passthrough whenever the reload starts more than a moment after the token, and
relies on the token replaying over wreq.

## Browser interplay

- The handler counts a `_fs_ch_cp_` cookie only among those the browser would
  send to the page's URL (`context.cookies(page.url)`), so a token for another
  host is not this page's clearance, and the `_fs_ch_st_` cookie the
  interstitial's own response sets never is. Without the token, the handler
  reads the DOM only while no main-frame navigation is unanswered, since the
  runner's reload can start between the token check and the read (a window of
  milliseconds at 05:54: the post-back answered at 54.929, the reload asked for
  at 54.931). A DOM read that fails while the page navigates keeps it polling
  (Playwright: "Unable to retrieve content because the page is navigating").
- `_fs_ch_` is a WAF cookie prefix (`wafer/_cookies.py`), so the session never
  seeds a caller's Fastly cookie into the browser, and every solve and render
  runs in a fresh context: a token there was earned in it, and holding one is the
  clearance. Rejected: snapshotting the tokens when the handler starts and
  accepting only new ones. A token earned before that first read was then never
  accepted, and with the interstitial left on screen (the file case) the solve
  waited out its budget and discarded the token (shown with a mock).
- The handler returns as soon as the token is held; the reload is for the
  post-solve watch that every challenge type shares. It passes the reloaded
  document through, holds off reading the DOM while the reload is unanswered,
  and ends on a download of the requested URL so that the replay fetches the
  file. Those rules, and why each is there, are in the list for all challenge
  types under "The page a solve passes through" in `docs/ref-passthrough.md`.
  The interstitial itself is never passed through (`_is_passthrough_challenge_html`
  refuses it), so a solve whose reload is not seen in time replays.
