# LinkedIn (www.linkedin.com)

LinkedIn answers through Cloudflare (`server: cloudflare`, `x-li-pop: cf-prod-...`), with its own
`x-li-fabric` and `x-li-uuid` on every response recorded on 2026-12-11, its guest 429 included.
The challenge on the guest endpoints (`/jobs-guest/...`, no login) is LinkedIn's own page, which
wafer reads as `generic_js`; it is not Cloudflare's. Which page wafer returns after a browser
solve, for this site as for every other, is in `ref-passthrough.md`.

## Answered without a browser (2026-12-24)

wafer answers the guest 429 itself: it extends the `ccookie` the page was served with as the page's
script does, and replays the read (`solve_linkedin_gate`). With no `ccookie` in the jar the script
writes nothing, so the read is only replayed. It is only replayed, too, when the `ccookie` there is
an answer already: an overlapping read on the same session wrote it, or it is from before a 429 that
set none. After three tries the challenge goes on to the browser as before. The page is recognised by host,
size (under 50 KB) and two strings of its script, `'ccookie='` and `'original_referer'`.

The formula was checked against the page's own script, run in quickjs with a stub document: the
cookie it writes is identical, and expires in 20 minutes. Without a `ccookie` it throws at
`substring`, as read earlier. The 429 is one static page (the same bytes on every capture), kept as
`tests/fixtures/linkedin_guest_429_2026-12-24.html`.

Live, macOS, no browser, reads about 6 s apart on `seeMoreJobPostings/search` and `jobPosting/<id>`:

| Session | Reads that met the 429 | What cleared it |
|---|---|---|
| Two sessions, never answered | 6 of 10 | a plain retry 1.5 s later, 6 of 6 |
| One session, answered at its 4th read | 0 of 6 after the answer | the answer |
| Two sessions on the finished code | 1 of 11 | the answer, 0.93 s for the whole read |

So a plain retry clears the read it is made for, and the answer also covers the ones after it: the
200 that follows an answer sets a new `ccookie` (`Max-Age=60`), which a plain retry's 200 does not.
A first request often gets a 429 that sets no `ccookie` (3 of 5 sessions).

## A solve that returned the guest home page as a job posting (2026-12-10)

fetchaller's LinkedIn session (wafer 0.7.22, headed Chrome 159, macOS, `max_retries=0`,
`max_rotations=0`) read a guest job posting, `/jobs-guest/jobs/api/jobPosting/<id>`. The plain
answer was classified `generic_js` (the bare "Challenge detected: generic_js" line is the 403/429
fallback's), and the solve passed through a 455,171-byte 200 as the posting: LinkedIn's guest home
page (canonical `https://www.linkedin.com/`, `<title>Log In or Sign Up | LinkedIn</title>`), with
`https://www.linkedin.com/` as fetchaller's final URL. 0.7.22 logged no documents and the plain
answer was not kept, so the browser's path was not recorded.

## The guest 429 (2026-12-11)

Measured on macOS with headed Chrome 159, three reads at least 13 s apart. A cold read of the same
posting was a plain 200 with the posting fragment (31,338 bytes): the posting is not gated for
guests. In a second session a `seeMoreJobPostings` read answered 429, 24,633 bytes of
`text/html`, setting only `__cf_bm`: a head with
`<meta http-equiv="refresh" content="1;url=https://www.linkedin.com" />` and one obfuscated inline
script, set as `window.onload`. A script of its own in under 50 KB at 429 is the generic
fallback's `generic_js`, rightly: it is a JS challenge. wafer's browser was served the page itself
(200, 29,809 bytes, passed through), and the posting then read plain in the same session (31,339
bytes). The browser never met the 429. None of the four responses set a `ccookie`.

The script, decoded offline the same day (its string table rebuilt and rotated in Python; no JS
was run, so this is read from the code, not observed): it splits `document.cookie` on `"; "` and
takes the value of an existing `ccookie` cookie. On `http:` with an `sl=` cookie it first moves the
page to https. It then appends `|` and the base64 of the SHA-256 of that value's characters 4 to
128 plus `LinkedIn`, writes the result back as `ccookie` (expiring in 20 minutes, `path=/`), sets
`original_referer` (the first 200 characters of `document.referrer`) in the page's query, and
assigns that query to `location.search`, which reloads the requested path. With no `ccookie` the
value is undefined and the script throws at `.substring` before writing anything, which leaves
only the refresh.

## Which way fetchaller's browser went

fetchaller's record of 2026-12-10 (final URL `/`, no history) fits what wafer's browser was seen
doing the next day (below): from the 429 it went on to `/` by itself, about 1.3 s after the 429
document, sometimes through a 307 at `/`. That fetchaller's browser took the same path is
inferred, not measured: 0.7.22 logged no documents and tracked no redirects, so its record reads
the same for any path to `/`. Which of these paths wafer now returns follows the rules in
`ref-passthrough.md`.

## Reads after the first version of the document rule (2026-12-11)

Two reads of `/jobs-guest/jobs/api/jobPosting/4494695092` from macOS, 32 s apart, with a
`SyncSession(max_retries=0, max_rotations=0)` and a headed `BrowserSolver` (Chrome
159.0.8154.59):

- `get()`: a plain 200 over TLS, 42,409 bytes, the posting fragment ("Software Development
  Engineer II, AWS Identity - IAM Identity Center"), no challenge, so no browser.
- `render()`: one main-frame document, a 200 GET at the URL with no redirect, serialized as 76,398
  bytes with the same posting, 6 cookies.

Neither met the 429 or its refresh, so the document rule was not exercised on LinkedIn.

## The browser meets the 429 (2026-12-11, later)

Before the inline answer; the browser is now asked only when that fails.

Two `get()`s of the same posting in one new `SyncSession(max_retries=0, max_rotations=0)` with a
headed `BrowserSolver` (Chrome 159.0.8154.59, macOS), 35 s apart, on the current rules:

- Read 1: the plain answer was the guest 429 (byte-identical to the one recorded earlier that
  day, setting only `__cf_bm`), read as `generic_js`. The browser was served the 429 too, then
  1.3 s later a GET of `/` answered 307 and its target, `/` again, answered 200. The solve logged
  "generic_js solve was redirected to www.linkedin.com/; replaying instead of passing the page
  through" (the 307's chain began at `/`, not at the posting) and kept its cookies (9 went into
  the session). The HTTP replay with them got the posting: 200, 65,112 bytes, `history=[]`.
- Read 2: the plain answer was the same 429 body, now also setting `ccookie` (a 184-character
  value, `Max-Age=5`, `Path=/`), read as `generic_js` again after read 1's solve. The browser
  took the same path (429, 307 at `/`, 200 at `/`) and the solve declined `/` the same way. The
  replay got the 429 again, so the fallback read the posting in the browser: the 429, then 1.3 s
  later `/` answered 200 with no redirect mark. The render (156,615 bytes, LinkedIn's guest home
  page: canonical `https://www.linkedin.com/`, pageKey `d_homepage-guest-home`) was marked
  another page, the fallback logged "Browser read of /jobs-guest/jobs/api/jobPosting/4494695092
  ended on another page; not returning it", and `get()` returned the 429 with
  `challenge_type="generic_js"` and `browser_outcome="cleared"`.

So the browser left the 429 for the home page by itself on all three of its visits, and never
reloaded the posting with `?original_referer=`. Inferred to be the refresh, not observed: the
timing fits its 1 s, and the decoded script (read, not run) navigates only to the requested path.
By the code (not run), the batch code before the document rules would have refused read 2's solve
the same way but returned the fallback's home page as the posting, a 200; 0.7.22, which tracked no
redirects, would have passed the solve's `/` through.

## Not measured

Why the browser went to `/` (the refresh or the script), whether the browser's own 429s set a
`ccookie` (only the plain reads' headers were recorded), what the 307 at `/` was for (its
`Location` was not logged; the target had the same path and no query), what the decoded script
does when run, and why a read after a solve met the 429 again (read 2 above, and fetchaller's
reads after its first solve; in the first 2026-12-11 session the read after the solve passed
plain).
