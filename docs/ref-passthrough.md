# Browser passthrough: which page is the request's answer

When a browser solve ends on a page, or a get() whose retry was refused after a solve reads the
URL in the browser, wafer decides whether that page is the answer to the request. These rules are
the post-solve passthrough's, for a GET whose browser navigated to the URL itself, and the
fallback's. They do not cover TMD (`_capture_tmd_browser_passthrough`) or Brave (`finish_brave`),
which have their own, nor the passthrough of a page with no Cloudflare challenge at all
(`_capture_navigation_passthrough`), which refuses any redirect behind the document. The code: the
post-solve passthrough in `BrowserSolver._solve_once`
with `_redirect_arrival`, `_redirect_hops`, `_follows_browser_redirects` and `_at_requested_page`
(`wafer/browser/_solver.py`); `render()`'s `_render_redirects`, which applies the same helpers and
reports its verdict as `CapturedResponse._another_page` (same file); and the get() fallback's
`_render_landing_allowed` (`wafer/_base.py`).

The sites that shaped them keep their own facts: www.bjs.com in `ref-akamai.md` ("A passthrough
that answered another URL"), www.linkedin.com in `ref-linkedin.md`.

Before any browser, the request loop decides whether a 5xx is the answer or a challenge, for every
vendor alike: "A 5xx that is a challenge", at the end.

## The page a solve passes through

- A DEBUG line per main-frame document: status, method, host and path, the query's keys (never
  values), and "(redirect target)" for a document reached by a server redirect. An INFO line when
  the page returned answered another URL than the one requested.
- `CapturedResponse.url`, and so `resp.url`, is the URL the returned bytes answered: the
  document's own for the server's bytes. A serialized DOM keeps the page's address, and so does a
  document that answered a non-GET (a challenge's form POST, whose URL carries its token). The
  next automatic Referer is the page's address either way, as Chrome's next navigation sends it:
  the server's bytes of `?recToken=` whose script then took the query off went on to send the
  token URL as the Referer until the page's address was carried beside them (internally; loopback
  with Chrome 159, 2026-12-10: wafer's next get() now sends `/product`, as Chrome's own link click
  did).
- The document judged is the latest one at the page's address (scheme, host, port and path, any
  query), else the last one served (the page changed its path with the History API). "The URL"
  below is the URL Chrome reports requesting first, in its own spelling.
- How the page got to that document's path (`_redirect_arrival`): walking back from the document
  over the documents at its path (scheme, host, port and path, any query), the first one that is
  either the URL itself, query included, or the target of a server redirect decides. The URL
  itself (its own load, or a challenge's round trip: a 3xx from its token URL back to the URL)
  makes the page the URL's own, with no hop, whatever redirect came before it. A redirect's target
  makes the page that redirect's. A document at the path with another query and no redirect of its
  own (a reload, a `location.search` assignment, a meta refresh) is passed over: it is a reload of
  whatever brought the page to that path before it. A document whose URL cannot be parsed is
  passed over too.
- The query rule is the same at the URL's path and at a redirect target's path: a reload there
  with any query keeps the page what it was. The one difference is the URL itself: its own load is
  a fixed point (its bytes are the server's answer to the URL), while a reload of a redirect's
  target at exactly its URL is still that redirect's page.
- A page a redirect brought is passed through only when the request would follow that redirect
  itself: its replay says `follow_redirects=True`, the hops fit `redirects_left`, and the chain
  began with a GET of the URL. Its hops then go into `resp.history` after the transport's.
  Otherwise (`follow_redirects=False`, too many hops, or a chain the request never made, such as
  the challenge's own form POST redirected to `URL?x=1`) the solve logs "<type> solve was
  redirected to ...; replaying instead of passing the page through", and the cookies go to the
  replay, which meets the redirect as any request does. Requested and redirected URLs are compared
  in Chrome's percent-encoded form, so a round trip on a non-ASCII path still passes.
- A page no redirect brought must be at the URL's own path (scheme, host, port and path; the
  query is not compared, as a challenge's `location.reload()`, its `location.search` assignment
  or a meta refresh back to the URL can add one). A document at any other path is one the page
  sent the browser to by itself, by a script's navigation or a meta refresh: the solve logs
  "<type> solve left the requested page for ...; replaying instead of passing that page
  through", keeps its cookies, and the replay meets the server's own answer.
- When the judged document's URL or the URL Chrome reports requesting cannot be parsed, no
  redirect is known, the path check reads the same URL again and fails, and the page is not
  passed through. A document between them that cannot be parsed is passed over and does not hide
  a redirect behind it. Chrome reporting such a URL was never seen; that it never does is not
  measured. The tests use a port out of range.
- The watch judges what the server sent before it reads the DOM (`_served_page`): the document at
  the page's address, if it was answered 2xx, is over 1 KB and passes `detect_challenge` and
  `_is_passthrough_challenge_html`, is the page, as it would be over HTTP. The DOM is read when
  that document is a challenge (one can clear in place), smaller, or no longer readable. All
  recorded challenge pages, and 30 captured ones answered 200, still go to the DOM. A page's
  scripts can make far more of it: www.shoppersdrugmart.ca sends 125 KB, and its DOM came to
  13.9 MB. Reading that out of Chrome and searching it took 14 and 15 s on a Mac at full load
  (2026-12-25), to return the server's 125 KB in the end; a solve that got there before the
  scripts ran took 0.1 s. Past `max_response_size` the DOM reads as nothing, so the watch ran out
  its 5 s without a page. On loopback, with 126 KB that grow to 13.9 MB: 11.8 s after the page was
  sent before, 1.2 s now; with a limit of 5 MB, 6.6 s and no page before, 1.3 s and the page now.
- The watch does not read the DOM while the page's main-frame navigation is unanswered: a
  document request from the main frame with neither a response nor a `requestfailed` yet
  (`_MainNavigation`). Playwright's DOM read waits for that navigation to commit, past any
  deadline (measured behind Fastly's interstitial; `docs/ref-fastly.md`). If the 5 s window
  ends with the navigation still out, the replay asks the server instead, within the
  caller's timeout. The latest navigation counts, as one supersedes the one before it. The
  page's other requests (a script's fetch, an image, a beacon), answered or failed, do not
  count. A navigation that fails at the network gets `requestfailed` and no response; the
  next read then sees Chrome's error page, on another origin, and the replay follows at once
  (loopback; with only responses watched, that page waited out the 5 s first). `render()`
  follows the same rule (unit tests only): it waits for the navigation within its deadline
  before its first read and before keeping a page a solve left in place, and skips reads
  under one in its post-solve wait.
- A document still coming in is waited for as well (`_MainNavigation.arriving`, until
  `requestfinished` or `requestfailed`): Playwright's read of its body waits for the end of it,
  past any deadline, and the caller's timeout then took the browser and the cookies with it
  (loopback, 3,000 bytes at once and the rest after 14 s, timeout 10 s: nothing after 10 s, also
  in 0.8.5). The watch goes on for up to half the time that is left, as the replay would ask for
  the same slow document again. After that the replay gets the cookies.
- A Chrome that goes away during the watch ends it, and the cookies earned stay.
- A download of the requested URL ends the watch: the navigation to it became a download (a
  file behind a challenge whose solve ends in a reload), the page keeps showing what was there
  before, and the replay fetches the file. Chrome reports that navigation as a main-frame
  document whose body cannot be read, so a capture would fall back to the page on screen. The
  check comes after each DOM read and before anything is captured: with a challenge page the
  passthrough check does not refuse, a check after the capture returned that page as the file
  (Imperva's interstitial, with a mock; not seen on a site). The requested URL is compared as
  Chrome writes it, against the download's URL as Chrome reports it (`_download_of`). A
  download of any other URL does not end the watch: a document whose `<a download>` link to
  another file was clicked passed through (loopback), where ending on any download replayed
  it. Nor, inferred from the code and not measured, does a file the requested URL redirects
  to. The watch then ends on the redirect: the page stays at the requested URL, the latest
  document recorded there is the 3xx, and a document there that is not 2xx ends the watch
  for the replay, whatever the page on screen. `render()`
  ends its post-solve wait on the same condition, and on a file the URL redirects to. The
  loopback runs, with Fastly's interstitial in front of a file and documents, are in
  `docs/ref-fastly.md`.
- The document answered last need not be the one on screen. `render()` pairs the DOM with the
  document it came from (`_ShownDocument`): one counts as shown once `framenavigated` reports
  it, and an answer that became a download is dropped. Before that, Mouser's denial left on
  screen went out under the 200 of the file behind it, so the caller took it for the page.
  What Chrome 159 reports, in order (loopback, 2026-12-25):

  | Answer | Events |
  |---|---|
  | A page or a PDF | response, `framenavigated`, `requestfinished` |
  | A file | response (200), `requestfailed` (`net::ERR_ABORTED`), `download` some 10 ms later. The page stays |
  | A redirect to a file | the 302's response, then the same as for a file. The download's URL is the file's |
  | 204 | response, `requestfinished`. The page stays |
  | An HTTP error with an empty body | response, `requestfailed`, `framenavigated` to `chrome-error://chromewebdata/` |
  | `history.pushState` | `framenavigated` alone |
  | A click on `<a download>` for the page's own URL | `download` alone |

- So a URL that is a file leaves a context's first page blank, and a PDF's `body()` is Chrome's
  viewer page (601 bytes of HTML), never the file. `render()` returned both as a 200 page; it
  now gives no document for them (`ConnectionFailed`), and a 204 as itself with no body.

## The page the get() fallback returns

- `render()` reports the page's address as the URL, as its script left it, and the server
  redirects on the way in `resp.history`, as the passthrough does for a serialized DOM. It judges
  the main-frame document the page grew from (the last one recorded) by the rules above
  (`_render_redirects`): `history` gets the hops only of a redirect of the request, and the page
  is marked another page (`_another_page`) when it is at another path with no redirect behind it,
  when a redirect the request never made led to it (a challenge's form POST redirected to
  `URL?x=1`, whose script then put the URL back in the address), or when no document was recorded
  or its URL cannot be read.
- `_render_landing_allowed` never returns a page marked another page. Otherwise it returns the
  page only when its address is on the request's origin (under `follow_redirects=False`, the URL
  itself, query included) and its hops fit (none under `follow_redirects=False`, at most what
  `max_redirects` leaves). A render that marks nothing (a custom solver's) is judged by address
  and hops alone.
- So under `follow_redirects=False` the fallback returns only a page whose address is the URL
  itself, query included, and whose document no redirect led to but a challenge's round trip back
  to the URL (a reload at the URL's path with another query, its address then put back, counts as
  no redirect). A script that took a redirect's query back off the address (`?recToken=`) cannot
  hide the redirect: a request's redirect is a hop, and a redirect of the challenge's own request
  marks the page. A first version labelled the `?recToken=` page with the redirect's target
  instead; the serialized DOM's links resolve against the address, and wafer then sent
  `?recToken=` as the next Referer, a value Chrome never sends from that page (loopback,
  2026-12-10).
- Under `follow_redirects=False` the fallback does not return a reload of the URL with another
  query that left that query in the address, which the solve's own passthrough returns (its
  `resp.url` then shows the query): the fallback also compares the page's address with the URL.
- The solve and the fallback can judge different documents. The solve judges the latest document
  at the page's address, else the last one served; render judges the last one recorded. When the
  browser went to another path by itself and that page's script then put the URL back in the
  address with the History API, the solve judges the URL's own earlier document and passes the
  page through: the other path's serialized DOM, with `resp.url` the URL. Render judges the other
  path's document and marks the page another page, so the fallback refuses it. Shown with mocks
  only (the URL a 200 challenge page, then `/` with `replaceState` back to the URL); not seen on a
  site, and no test pins either side. An SPA shell doing this may be the URL's answer, so which
  side is right is not decided.
- The fallback refuses only a page `render()` read as a challenge, an HTTP error with an empty
  body, and what `_render_landing_allowed` rejects. The solve's other checks on its page (size,
  status, load time) do not apply: a 200 under 1 KB or a 404 with a body is returned.
- The fallback's render puts its cookies in the session's jar before its page is judged, so they
  stay there when the page is not returned (loopback: "Render passthrough (2 cookies injected,
  ...)" and then "Browser read of ... ended on another page"). By the code, a read refused for
  another origin or an empty HTTP error does the same. Kept, as a solve whose page is declined
  keeps its cookies; they are not written to `cache_dir`. A render that ended on a challenge
  wafer does not answer inline keeps none of its cookies and marks the attempt `"refused"`.

## A request that a page load does not make

The browser opens the URL as a page load: a GET without a body, with the cookies in its context
and none of the caller's own headers. So its page is not the answer to a GET with a body, nor to
a request with a login (`Authorization`, `auth=`, `bearer_auth=`, `basic_auth=`) or any other
caller's header, from the request or the session's `headers=`, that is not in
`_PAGE_LOAD_HEADERS` (`X-Api-Key`, `X-Requested-With`). `_page_load_sends` decides that when the
solve starts (`page_load` in the replay descriptor and in the attempt). The solve's page is then
dropped, its cookies go into the jar and the HTTP retry asks with the caller's headers; if that is
refused, there is no browser read and the challenge comes back as `"cleared"`. On loopback
(2026-12-25) a request with an `X-Api-Key` had come back as the API's 401 for a missing key, with
no `challenge_type`; 0.8.5 did the same.

Exempt are Kasada's signed call, which sends the caller's headers from the page, and Brave's
search. Imperva's in-page request sends none of them and is not made for such a request. After
`solve_origin` there is no browser read at all, whatever the headers: it is set for an API, which
a page load rarely asks for.

Cookies are the gap that is left. The browser starts with those of `add_cookie()` only, so for a
login held in `cookies=`, a `Cookie` header or the jar its page is the one for a visitor without
it. Refusing the page to a request with `cookies=` was tried and taken back: such cookies replace
the jar's on the request, the clearance with them, so the retry is challenged again and the page
is all it can get. Nor does an `embed=` mode count as a header of the caller's.

`query=` is part of the address before any of this, so the browser opens the URL with it. Up to
0.8.5 only the HTTP request had it, and the browser's page was the one without the query.

## A History API change is not a navigation

A `pushState` or `replaceState` change of the address keeps the URL's document and still passes
in the solve, and in the fallback under `follow_redirects=True` (under `False` the fallback's
address must be the URL itself). A script's navigation (a `location` assignment) or a meta
refresh to another path is a new document and does not. Chrome reports a meta refresh as a new
main-frame document with no `redirected_from` (loopback, Chrome 159), so `_redirect_arrival` finds
no redirect behind it.

## `"cleared"` when the page is not the URL's answer

A solve whose page is declined by these rules (another path, a redirect the request would not
follow, another origin) still counts as solved: its cookies are kept, the session is pinned to the
browser as after any solve (`_try_browser_solve` pins none for Imperva or Reddit, nor a Safari
session), and a request whose retry fails (and, for a plain GET, whose browser read is not
returned either) reports `browser_outcome="cleared"`. In this case `"cleared"` means the solve
reported success, the browser ended on a page that is not the URL's answer, and neither the retry
nor the browser read returned the URL's own page; a `render()` of the URL may end on that other
page again. It did on loopback (below) and on www.linkedin.com (`ref-linkedin.md`): the
fallback's render landed on `/` again. Whether `"refused"` fits better is not decided; the value
is unchanged.

## Known risk: a challenge that ends on another path of the same site

By the code, the batch code before these rules and 0.7.22 returned a same-origin page at any
path. Now a challenge whose success script or meta refresh moves the browser to another path on
the same site is refused by the solve and by the fallback alike: a locale prefix (`/p` to
`/en/p`) or an added trailing slash (`/p` to `/p/`) is another path. The solve then relies on the
cookie replay; if the replay is refused, the fallback's render ends on that path again (inferred)
and is refused, and the request reports `"cleared"`. A server redirect to such a path is a hop
and is not affected. Reading the code found no shipped handler that ends on another path. Of the
real WAF flows, only eBay's splash was re-run live after the change (www.ebay.com, 2026-12-11):
reached through the search's 307, its script returns to the search, the URL's own load, which
passed through. Asked for directly (fetchaller), its `ru=` is another path, and the request met
this risk: `"cleared"` after 66 to 69 s. That request now goes on to the `ru=` page first
(`ref-ebay.md`). The others (Cloudflare's POST round trip, Amazon's render revisit, BJ's
`?recToken=`, Radware's perfdrive) were not re-run: a risk, not a seen regression.

## Checks

On loopback with real Chromium: a 302 to `?recToken=` whose page then took the query off its
address (cookies only without a replay that follows; passed through with the 302 in `history`
when `redirects_left` allows it, refused at 0), a Cloudflare-style POST round trip back to the URL,
a non-ASCII path round trip, and a script navigation to `?ref=` (passed through, labelled with that
URL). Also `render()` and a DOM passthrough of a 302 whose page then called `pushState` or
`replaceState`: `resp.url` the page's address, the 302 in `history`, and the next get()'s Referer
the address without the token (2026-12-10).

A page sent elsewhere by a meta refresh, on loopback with Chrome 159 (headless,
`SyncSession(max_retries=0, max_rotations=0)` with a `BrowserSolver`), 2026-12-11, on the code
before the document rules above ("before") and with their first version ("after"; of these, only
the first case was run again on the current code, below). The server is synthetic: a
429 with a 1 s refresh to `/` and an onload script that throws, and `/` a 200 sign-in page
setting a cookie.

- The URL answers that 429. Before: `get()` returned `/` as a 200 with `history=[]` and no
  `challenge_type`. After: the solve kept its 2 cookies and declined the page, the retry met the
  429, the fallback's render landed on `/` again and was refused, and `get()` returned the 429
  with `challenge_type="generic_js"` and `browser_outcome="cleared"`.
- The URL answers the plain reads with that 429 and the browser with a 302 to `/moved/`, which
  serves the same 429 (Chrome marks it the redirect target), and the refresh then loads `/`.
  Before: `/` came back as a 200 with `history=[]`. After: as above, the solve and the fallback
  both refusing `/`.
- The URL answers the browser with a 302 straight to `/` instead. After: the solve passed `/`
  through, with `resp.url` at `/` and `history=[(302, <url>)]`: a server redirect, not a page
  the browser went to by itself.

A redirect's target that reloads itself with a query of its own, the same way and day: the plain
reads answered 429, the browser's reads a 302 to `/moved/`, whose 429 page assigns
`location.search` and reloads as `/moved/?original_referer=`, a 200 setting a cookie.

- `follow_redirects=True`. Before: `get()` returned the reloaded page with `history=[]`. After:
  the same page with `history=[(302, <url>)]`.
- `follow_redirects=False`. Before: `get()` returned the reloaded page with `history=[]`, behind a
  redirect the request does not follow. After: the solve logged "was redirected to", the
  fallback's render refused the page, and `get()` returned the 429 with
  `browser_outcome="cleared"`.

The same way, later on 2026-12-11, on the batch code before any document rule ("snapshot"), the
first version of the rules above ("first"), which tied a load of the URL itself to an earlier
redirect at its path and judged the fallback's document by its path alone, and the current code
("now"). Each case ran under `follow_redirects=True` and `False`.

- The meta refresh case above (`True` only). Snapshot: `/` came back as a 200 ("passthrough is
  the page at .../, not the URL requested"). First and now: the 429 with `"cleared"`.
- The URL answers a 429 whose script submits a form POST to `?tk=1`, answered 302 to `?x=1`, a
  200 whose script puts the URL back in the address. Chrome reported the POST's 302 as a
  main-frame document and `?x=1` as its redirect target. All three: the solve logged "was
  redirected to" (a chain that began with the POST is not the request's). Snapshot and first:
  the fallback's render returned `?x=1`'s page as a 200 at the URL with `history=[]`, under both
  settings. Now: the render marked it another page, the fallback refused it, and `get()`
  returned the 429 with `"cleared"`, under both settings.
- The browser's GET of the URL is redirected 302 to `?step=1`, a 429 whose script loads the URL
  itself, which then answers 200 (Chrome reported that load with no redirect mark). Snapshot and
  now: the solve passed the page through with `history=[]`, under both settings. First: under
  `True` it passed with `history=[(302, <url>)]`, a hop for a document no redirect led to; under
  `False` it logged "was redirected to" and the request ended on the 429.

chewy.com's post-solve chain (`/dp/37466` 301 to another product and on to `/b/treats-335`,
2026-10-06 in `site-list.md`) is still passed through under the default `follow_redirects=True`,
now with its hops in `resp.history`; under `follow_redirects=False` it goes to the replay. Not
re-verified live.

## The requested URL in Chrome's spelling, and HSTS (2026-12-10)

Three checks compared the caller's URL as typed with the URL Chrome reported: the
Cloudflare-absent passthrough (`_capture_navigation_passthrough`), the post-solve
passthrough's same-origin check, and the get() fallback's `_render_landing_allowed`. Chrome
writes a URL its own way, so a page reached at exactly the requested URL was taken for another
and failed closed (cookies only, or no page). Measured with Chrome 159 on loopback, before the
fix: `/crème/?q=é` (Chrome: `/cr%C3%A8me/?q=%C3%A9`) and an IDN host (`bücher.test`, Chrome:
`xn--bcher-kva.test`) were refused by the Cloudflare-absent passthrough, the IDN host also by
the post-solve one ("landed on another origin"), and under `follow_redirects=False` the
fallback refused those two, `HTTP://127.0.0.1:PORT/a`, `http://plain.test:80/a` and
`http://PLAIN.TEST:PORT/a`. All pass now, and a redirect is still refused wherever it was.

Both sides now go through `_chrome_url` (in `wafer/_base.py`): scheme and host lowercase, an
IDN in punycode, no default port or credentials or fragment, dot segments resolved (`%2e`
too), and the path and query percent-encoded as Chrome does. The sets were measured with every
printable ASCII character: the path escapes `` "<>^`{|} `` (and keeps `'` and `[]`), the query
escapes `"'<>` (and keeps `` ^`{|}\ ``), a `\` before the query is a `/`, controls, space and
non-ASCII (UTF-8) are escaped in both, and an escape already present (lowercase hex, `%zz`, a
lone `%`) is kept as written. On the 12 forms measured it gives Chrome's exact string and
leaves Chrome's own output unchanged. An IDN host is spelled by UTS 46, as Chrome spells it
(`_urls.ascii_host`): `faß.test` is `xn--fa-hia.test`, where Python's IDNA 2003 codec made it
`fass.test` and the check failed closed.

Two holes closed with it. The Cloudflare-absent passthrough refused a navigation that ended at
another URL but passed one that went `/a` 302 `/a?s=1` 302 `/a`: now any redirect behind the
document refuses it. And `urlparse` moves `;params` out of the path, so `/shop` and
`/shop;jsessionid=...` were one URL to the redirect checks and a hop between them passed under
`follow_redirects=False`; the path now keeps them.

Chrome upgrades an HSTS host itself (the whole of `.dev` is preloaded): `http://x.dev:PORT/next`
with `x.dev` mapped to a loopback TLS server never reached the server over http. Playwright
reports the upgrade as a main-frame response, `307 Internal Redirect` with `Location` and
`Non-Authoritative-Reason: HSTS`, and the https request's `redirected_from` is the http one, so
`_redirect_hops` records it like any 3xx (`[(307, 'http://x.dev:PORT/next')]`, followed by
`(302, ...)` when the server redirects after it). Playwright's network manager emits a response
for every redirect of a request it tracks, so no hop was missing. Decided and kept as measured
through a real `BrowserSolver`: get() never passes the upgraded page through (it is another
origin), so the cookies are replayed and wreq, which does no HSTS, asks for the http URL and
meets the server's own answer; under `follow_redirects=True` that is normally the server's
redirect to https. `render()` returns the https page with the `307` first in `resp.history`,
as Chrome reported it. wafer's browser has Chrome's HTTPS-Upgrades off (a Playwright default
launch switch), so an ordinary http URL is not upgraded; HSTS is.

## A 5xx that is a challenge (2026-12-11)

The request loop (`wafer/_sync.py`, `wafer/_async.py`) retried every 5xx and returned it before
`detect_challenge` ran, so a challenge served at 5xx reached the caller as content with
`challenge_type` None. A 5xx is now classified before the retry decision, under the same
conditions as any other status: its body is text, its content type can be a page, and the profile
is neither Opera Mini nor Dart. A challenge then takes the same path as one at 403: browser solve,
rotation, then `ChallengeDetected`, or the response with its `challenge_type` under
`max_rotations=0`. It counts toward `max_failures`, and returned unsolved it is not the next
Referer (`ref-sec-fetch.md`). A browser clearance whose retry meets a challenge at 5xx is not
written to `cache_dir`; it was, when that answer went back as a server error. Any other 5xx keeps
the server-error retries and is returned after them.

Which of `detect_challenge`'s rules apply at 5xx, by its code and by a run of each case at 500,
502, 503 and 504 (`detect_challenge` alone, no requests):

- At any 5xx: the headers `cf-mitigated: challenge`, `x-vercel-mitigated: challenge` and
  `x-amzn-waf-action` (`captcha` or `challenge`); the body rules that ignore the status
  (SearchGuard, Brave, Alibaba's ACW, the PoW gate, the cookie gate, Google's sorry page, Akamai's
  bm-verify interstitial, Shape's interstitial, eBay's splash as `generic_js` and its captcha
  page, Fastly, Discourse's interstitial, Radware, PerimeterX's captcha page); and Akamai's
  sensor markers in running code
  with `_abck` or `ak_bmsc` set, which apply at any status but 200 (`ref-akamai.md`).
- At 503 only: Cloudflare's body markers (`ref-cloudflare.md`).
- Never at 5xx: the cookie and header rules kept to 403 and 429 (DataDome, PerimeterX, Imperva,
  Kasada, Akamai's `bm_so` and `sbsd_o`, Shape's headers) or to 403 (Akamai's `_abck` and
  `ak_bmsc` with no sensor markers, and its denial page), the AWS WAF cookie (202, 403, 405,
  429) and its 202 body, the 403/429 body block (vendor markers the page acts on, and
  `generic_js`), Akamai's behavioral page (200, 403, 429), Reddit (200, 403), and the rules kept
  to 200 (TMD, Amazon, Imperva's interstitial, Arkose, GeeTest).

No challenge has been seen at 5xx on a site, and no page in `tests/fixtures` was captured at
5xx. Of the 25 HTML fixtures, run without a URL, the 8 read as a challenge at 500, 502, 503 and
504 (with no cookie, with `_abck` set, and with Cloudflare's headers) are challenge pages
captured at another status: Amazon's bm-verify interstitial, Discourse's interstitial, eBay's
splash and captcha pages, Fastly's interstitial, the fccid.io cookie gate, Radware's captcha and
samsclub.com's PerimeterX page, each the same type as at 200 (recounted 2026-12-11). Brave's, captured at 429, is read only with its
URL, and with it is `brave` at 5xx too.

Inferred from the code, not measured: the rules that ignore the status now decide 5xx error pages
too. A short error page (under 1,000 visible characters) on a site behind F5 Shape that loads a
script from `/_imp_apg_r_/` would read as `shape`, and go to rotations, the browser and
`ChallengeDetected` where it was retried and returned. Whether Shape's sites load that script on
their 5xx pages is not known. Any other such rule whose markers an error page carries in running
code would do the same.

The tests: `tests/test_5xx_challenge.py` (browser solve, `ChallengeDetected` without a browser,
`cache_dir`, Referer), with the page built from `detect_challenge`'s Cloudflare case; which pages
are challenges is `tests/test_challenge.py`, and a real 5xx being retried `tests/test_retry.py`.

## A page's own markup: what the body detectors read (2026-12-11)

`detect_challenge`'s body rules count a vendor's marker only where the page uses it, never where
it only names it: a forum thread, a code host's rendering of a document, or wafer's own README
quotes the same markers in text, links, comments and data blocks (issue #4's class). The readers
are in `wafer/_markup.py`; each vendor's doc says which markers and statuses are its own.

- **Scripts the page runs** (`executable_scripts`): the opening-tag attributes and code of each
  `<script>` a browser runs, with comments dropped and string literals holding whitespace
  emptied (`code_without_quoted_text`), so a hydration payload's prose is not code. A data block
  such as `<script type="application/json">` never runs.
- **URLs the page loads** (`loaded_resources`): a script, frame, image or embed `src`, an
  object's `data`, a stylesheet's or preload's `href`; not an `<a href>` or a canonical link.
- **The page's own tags** (`markup_tags`): the tags outside comments and raw-text blocks. The
  comments include bogus ones, which run from `<!`, `<?` or a `</` not followed by a letter to
  the next `>`. The raw-text blocks are the content of `<textarea>`, `<template>`, `<title>`,
  `<noscript>`, `<style>`, `<xmp>`, `<noembed>`, `<noframes>`, `<iframe>` (its own opening tag
  counts) and `<script>`, and everything after `<plaintext>`. A CDATA section is read as a bogus
  comment, as the HTML standard reads one outside SVG and MathML. Inside them the standard reads
  it to `]]>`, so there a tag quoted after a `>` in the section still counts (no page seen with
  one). These follow the standard's tokenizer; the bogus comments, `<noembed>`, `<noframes>`,
  `<iframe>` content and `<plaintext>` were not checked in Chrome. `markup_tags` ends a tag at
  the next `<` or `>`, even inside a quoted value. Imperva's `id="interstitial-inprogress"`
  hook, Akamai's behavioral page (`sec-if-cpt` and `behavioral-content` in an id or class),
  Amazon's captcha form and Google's sorry form are read from it.
- **Element ids and class names** (`element_ids`, `element_classes`): the same tags, each read
  to its real end. A value in double or single quotes runs to its closing quote, `<` and `>`
  included (to the end of the body when that quote never comes), and an unquoted one to
  whitespace or `>`. An element's id is its first `id` attribute, a valueless one included; its
  class names are its first `class` attribute split on HTML whitespace. Both are compared
  lowercased, so `ID="CHALLENGE-FORM"` counts. So a name quoted inside another attribute's value,
  a `<` before it included (`<meta content="Fix <form id=challenge-form> loops">`), a `data-id`,
  a second `id` or an end tag's attribute is not an element's, and a `>` inside a quoted value
  before the id does not hide it (`<form action="/x?a>b" id="challenge-form">`).

Each tag is read in one forward pass. A first version matched a tag's attributes with one regex,
which backtracked exponentially: an unquoted value holding `/` could end at any `/` and leave the
rest as attributes of their own, so a 237-character 503 body with one tag of 26 `x=/a/b`
attributes took 17 s, each one more doubling it. `tests/test_challenge.py` reads a tag of 5,000
such attributes.

**Vendor markers at 403 and 429** (`_page_acts_on` in `wafer/_challenge.py`): Akamai's sensor
global (403 only), DataDome, PerimeterX, Imperva, Kasada, AWS WAF, Arkose, hCaptcha and
reCAPTCHA count a marker in a script the page runs or in a URL it loads, and a file named in
full (DataDome's `dd.js`, Kasada's `ips.js` and `p.js`) in either. A widget's mount
(`px-captcha`, `funcaptcha`, `h-captcha`, `g-recaptcha`, `g-recaptcha-response`) also counts as
the whole id or class name of one of the page's own elements; an id or class merely holding it
(`no-h-captcha`) is the page's own. Until 2026-12-11 these were plain substrings of the body:
wafer's README as a code host renders it (escaped text and a JSON data block) read as
`datadome` at 403 and 429. The README served raw, and a local rebuild of that rendering, now
read as no challenge at 403, 429 and 503 (2026-12-11). A quoting page under 50,000 characters
with a script of its own is still `generic_js` at 403 and 429.
