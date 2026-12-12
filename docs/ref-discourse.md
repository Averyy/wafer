# Discourse hosting's client challenge

A gate Discourse's own hosting puts in front of a site it hosts, at times. Seen
on `meta.discourse.org` only, on 2026-12-11: reported by fetchaller at 12:08
UTC, reproduced at 14:29. The site resolves to `meta.hosted-by-discourse.com`
(Hurricane Electric addresses, no CDN in front). Discourse's answers name the
proxies they passed in `cdck-proxy-id` (`cdck` is Civilized Discourse
Construction Kit, Discourse's company), an `app-router-...` and then an
`app-balancer-...`; the gate's interstitial named only the balancer
(`app-balancer-tieinterceptor1b.sea3`), and its refusal had no such header.

Not Fastly, though the refusal's wording echoes Fastly's "Client Challenge"
interstitial (`docs/ref-fastly.md`): none of the gate's answers carried a
Fastly header (`via`, `x-served-by`, `x-cache`) or a `_fs_ch_` cookie, and its
script posts to `/?__cdck_challenge=verify`, not to `/_fs-ch-<id>/`.

Intermittent: a cold POST at 14:01 UTC reached Discourse with no gate, one at
14:29 was refused, and a cold GET at 14:43 got the interstitial.

## The exchanges

2026-12-11, macOS, wafer with `Profile.Chrome154` emulation, a fresh
`cache_dir` each time, one request at a time.

```
14:01:00 POST https://meta.discourse.org/latest, body {}        (wreq, cold)
  -> 404 text/html, 52,296 bytes: Discourse's own "Page Not Found"
     server: nginx, cdck-proxy-id: app-router-tieadvanced03.sea3;
     app-balancer-tieinterceptor1b.sea3, no Set-Cookie

14:29:23 POST https://meta.discourse.org/latest, body {}        (wreq, cold)
  -> 403 text/plain; charset=utf-8, 35 bytes:
       Client challenge clearance required
     every header it had: cache-control: no-store, content-length: 35,
     content-type: text/plain; charset=utf-8
     (no server, date, cdck-proxy-id or Set-Cookie)

14:30:39 session.render("https://meta.discourse.org/")
         (wafer's BrowserSolver, headed Chrome 159, macOS)
  +0.00  GET  /                          document  403 text/html, 5,825 bytes
         cache-control: no-store, cdck-proxy-id: app-balancer-tieinterceptor1b.sea3,
         content-security-policy: default-src 'none'; script-src 'unsafe-inline';
           style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none';
           form-action 'none'; frame-ancestors 'none',
         referrer-policy: no-referrer, x-frame-options: DENY,
         x-content-type-options: nosniff (no server or date)
  +0.07  POST /?__cdck_challenge=verify  fetch     204, no-store, empty
  +0.20  GET  /                          document  200, the forum
  the browser then held one cookie for the site: __Host-cdck-clearance
  (host-only, HttpOnly, a 106-character value, expiring 12 h after it was
  earned)

14:31:10 POST https://meta.discourse.org/latest, body {}
         (wreq, the session the render filled: that cookie, no identity pin)
  -> 404, Discourse's own "Page Not Found": the refusal was gone

14:43:39 GET https://meta.discourse.org/   (wreq, cold, max_rotations=0)
  -> 403 text/html; charset=utf-8, 5,825 bytes: the interstitial, its headers
     those the browser got at 14:30 (no Set-Cookie), read as generic_js
     before is_discourse_challenge; the body is
     tests/fixtures/discourse_client_challenge_2026-12-11.html
```

Not recorded: which response set the cookie (the browser's `Set-Cookie` headers
were not logged; the verify's 204 is the likely one), and the headers of
fetchaller's refusal.

## The interstitial

Titled "Checking your browser...", 86 characters of visible text (title,
heading, a status line). A data block, `<script type="application/json"
id="challenge-data">`, holds `{"token": ..., "difficulty": 3}`. The token is
signed, a base64url `v1|<unix time>|<host>|<client IP>|<difficulty>|<nonce>`
then `.` and a signature; the time read about two minutes after the request.
The fixture's token reads `SCRUBBED`, the rest is byte for byte as served.

Its one script, after a 5 ms pause:

1. counts up from 0 until SHA-256 of `<token>.<counter>` starts with
   `difficulty` zero hex digits (3: about 4,096 hashes on average);
2. builds the verify URL from the page's own: `new URL(location.href)`,
   `searchParams.set("__cdck_challenge", "verify")`, hash dropped;
3. POSTs `token=<token>&counter=<counter>` there
   (`application/x-www-form-urlencoded`, `credentials: "same-origin"`,
   `redirect: "error"`);
4. reloads on a 204, else shows "The check could not be completed".

Nothing in it needs a browser: it is a proof of work over HTTP. Not built:
solving it inline (the session's `pow` gate does this for another site) would
clear the gate without a `browser_solver`, but whether the 204 sets the cookie,
and whether a wreq client's answer is accepted, has not been tried.

## Status

**Detection**: both answers are `ChallengeType.DISCOURSE` (`"discourse"`), in
`wafer/_challenge.py`.

The interstitial, `is_discourse_challenge`, in `detect_challenge` at any status
(seen as a 403), ahead of the 403 generic-JS fallback that took it before, and
only in a body the session classifies as a page. Structural, and both must
hold:

- a script the page runs calls `.searchParams.set` with `"__cdck_challenge"`
  and `"verify"` as string literals, as code: not inside a string, a template
  literal or a comment (the position is checked with the same tokenizer
  `executable_scripts` uses, `code_without_quoted_text`);
- it shows next to no text: under 1,000 characters (`visible_text_length`; the
  interstitial shows 86).

Not keyed on its title or copy, nor on its headers or the `challenge-data`
block. Content, not the challenge, with a negative control for each in
`tests/test_discourse.py`: the call quoted in a page's text with the
interstitial in a data block; in the page's running code as a string, as a
config object's values, in a line comment, in a block comment; and run by a
document among its own text. Gap, inferred and not seen: an interstitial that
builds the verify URL another way (a string, `URLSearchParams`) is not
recognized and reads as `generic_js` again.

The refusal, `is_discourse_clearance_refusal`, checked by the session beside
Akamai's API refusals, not in `detect_challenge`: the session classifies no
`text/plain` body there. All of:

- status 403;
- content type `text/plain`;
- the whole body, whitespace aside, `Client challenge clearance required`;
- `Cache-Control` naming `no-store`.

The refusal carries no header or cookie of the gate's own, so that is all there
is to key on. The origin's own answers, with a negative control for each: the
words in an HTML page, in a longer message, in a JSON error, the exact words
without `no-store`, and at 200.

**Solving**: browser. `discourse` is in `JS_ONLY_CHALLENGES`: without a browser
solver the first interstitial or refusal raises `ChallengeDetected("discourse")`
(under `max_rotations=0` it comes back with that `challenge_type`), with no
rotation. With one, the browser loads a page of the site, `wait_for_discourse`
in `wafer/browser/_discourse.py` returns once the browser holds
`__Host-cdck-clearance` for the page's URL (or once the site answered the page
2xx: the gate let the browser through), and the request is resent over wreq
once with the cookie, method and body unchanged. A resend that meets the gate
again raises: the gate is never rotated into (a new identity has no clearance
either, and a rotation drops the cookie). The interstitial is never passed
through as a page (`_is_passthrough_challenge_html`).

Which page: for the interstitial, its URL. For the refusal, `solve_origin`,
else the first of the caller's pages (`Referer`, then `Origin`, then
`embed_origin`) that names a page the browser would load on the refused URL's
origin, else the URL itself, loaded with a GET (the gate answered the browser's
GET of `/` before Discourse did). A candidate on another origin is passed over
for the next: until 2026-12-11 a `Referer` on another origin hid a same-origin
`Origin` or `embed_origin`, and the browser loaded the URL. The cookie is
`__Host-`: one earned on another host would not go with the resend.

| Case | Status | How |
|---|---|---|
| Refused POST, clearance earned in the browser, POST resent over wreq | **Works** by hand (14:30-14:31) | `render()` of `/`, then the POST from the same session 25 s later: Discourse's 404 instead of the refusal. |
| The session's own path (refusal, solve, resend in one call) | Not run live | Unit tests with a mocked browser only; the live budget was spent on the exchanges above. |
| `wait_for_discourse` | Not run live | Keyed on the cookie the render saw: its script's verify answered 0.07 s after the interstitial loaded. |
| Interstitial on a wreq GET | **Detected** (14:43); its solve not run live | `discourse` now, `generic_js` before. The session sends the browser to the URL with `"discourse"`, and the resend follows (unit tests with a mocked browser). As `generic_js` it got the generic wait: network idle up to half the handler's budget, which a forum page with Discourse's long-polling message bus may never reach (inferred). |
| Clearance lifetime | 12 h by its `Expires` | Not tested against the gate. |
| Linux | Not measured | |
| An interactive challenge | Never seen | |

A Discourse write still needs Discourse's own CSRF token: past the gate, a POST
without one is Discourse's refusal, not the gate's.
