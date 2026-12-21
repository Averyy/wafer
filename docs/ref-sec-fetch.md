# Sec-Fetch Reference

Reference for `Sec-Fetch-*` headers, embed mode header behavior, and WAF detection strategies for embedded requests.

## Exact Headers by Request Type (Chrome)

| Scenario | Sec-Fetch-Dest | Sec-Fetch-Mode | Sec-Fetch-Site | Sec-Fetch-User | Origin | X-Requested-With |
|---|---|---|---|---|---|---|
| Address bar / bookmark | `document` | `navigate` | `none` | `?1` | absent | absent |
| Same-origin link click | `document` | `navigate` | `same-origin` | `?1` | absent | absent |
| Cross-site link click | `document` | `navigate` | `cross-site` | `?1` | absent | absent |
| Script-submitted form / `location=` (no user activation) | `document` | `navigate` | relation to the page | absent | absent (GET) | absent |
| Form POST (clicked) | `document` | `navigate` | relation to the page | `?1` | the page's origin (`null` if no-referrer, https to http, or after a cross-origin 307) | absent |
| iframe (cross-origin) | `iframe` | `navigate` | `cross-site` | absent | absent | absent |
| iframe (same-origin) | `iframe` | `navigate` | `same-origin` | absent | absent | absent |
| Script tag (CDN) | `script` | `no-cors` | `cross-site` | absent | absent | absent |
| XHR same-origin | `empty` | `same-origin` | `same-origin` | absent | absent | only if explicitly set |
| XHR cross-origin CORS | `empty` | `cors` | `cross-site` | absent | present | only if explicitly set |
| fetch() cross-origin | `empty` | `cors` | `cross-site` | absent | present | absent |
| fetch() same-origin | `empty` | `same-origin` | `same-origin` | absent | absent | absent |
| embed element | `embed` | `navigate` | varies | absent | absent | absent |

## Invalid Combinations (instant bot flags)

| Combination | Why It's Impossible |
|---|---|
| `Dest: empty` + `Mode: cors` + `User: ?1` | User is only sent on navigate mode |
| `Dest: document` + `Mode: cors` | Document destination implies navigate mode |
| `Dest: empty` + `Mode: navigate` | Navigate implies document/iframe/frame/embed/object dest |
| `Dest: script` + `Mode: navigate` | Scripts don't navigate |
| `Dest: iframe` + `Mode: cors` | iframes use navigate mode |
| `Site: none` + a `Referer` | `none` means no page started the navigation (typed URL, bookmark), and such a navigation has no referrer |

## Accept Header by Request Type

| Request Type | Correct Accept Header |
|---|---|
| Top-level navigation | `text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7` |
| XHR/fetch for JSON | `*/*` or `application/json` (never the full navigation Accept) |
| Image subresource | `image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8` |
| Script subresource | `*/*` |

## Chrome Header Order (top-level navigation)

```
[Host, Connection], Content-Length, Cache-Control, sec-ch-ua, sec-ch-ua-mobile,
[sec-ch-ua-full-version, sec-ch-ua-arch], sec-ch-ua-platform,
[sec-ch-ua-platform-version, sec-ch-ua-model, sec-ch-ua-bitness,
sec-ch-ua-full-version-list], Upgrade-Insecure-Requests, Content-Type,
User-Agent, Origin, Accept, Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-User,
Sec-Fetch-Dest, Referer, Accept-Encoding, Accept-Language, Cookie, Priority
```

Captured 2026-09-27 from Google Chrome 153 (`_fingerprint._CHROMIUM_NAVIGATION_ORDER`,
which wafer applies to Chrome and Edge navigations). `Content-Length`,
`Cache-Control: max-age=0`, `Content-Type` and `Origin` appear only on a form
POST. The bracketed high-entropy hints appear only after the origin asked for
them with `Accept-CH`, and only those it asked for; a `Critical-CH` response
makes Chrome resend once with them. A plain navigation sends no
`Cache-Control`. `Host` and `Connection: keep-alive` lead only over HTTP/1.1
(Chrome 159, 2026-12-10), where Chrome sends no `Priority`; Chrome 159's
form POST has this same order over HTTP/2 and HTTP/1.1.

## Form POST navigations: Origin

Measured 2026-12-10 on loopback with Google Chrome 159.0.8154.59
(`--headless=new`, a clicked submit button, so `Sec-Fetch-User: ?1`) and
Playwright's Firefox 157 (clicked through Marionette), over HTTP/2 (a local TLS
server decoding the frames) and HTTP/1.1 (https with ALPN `http/1.1`, and plain
http). Both browsers send `Origin` on every form POST:

| From | To | Origin | Referer | Sec-Fetch-Site |
|---|---|---|---|---|
| `https://capture.test:8443/start` | same origin | `https://capture.test:8443` | full URL | `same-origin` |
| `https://cross.test:8443/start` | `https://capture.test:8443` | `https://cross.test:8443` | `https://cross.test:8443/` | `cross-site` |
| page served with `Referrer-Policy: no-referrer` | same origin | `null` | absent | `same-origin` |
| same, posting cross-site | `https://capture.test:8443` | `null` | absent | `cross-site` |
| `http://plain.test:8080/start` | `https://capture.test:8443` | `http://plain.test:8080` | `http://plain.test:8080/` | `cross-site` |
| `https://down.test:8443/start` | `http://plain.test:8080` | `null` | absent | (not a secure context) |
| `http://plain.test` POST to `/r307x`, 307 to `https://capture.test` | the hop | Chrome `null`, Firefox `http://plain.test:8080` | `http://plain.test:8080/` | `cross-site` |

Rows 1 to 3 were measured in both browsers with the same values, the 307 row
in both, rows 4 to 6 in Chrome. A same-origin 307 keeps the Origin and the
first Referer (Chrome). The https-to-http row went through Chrome's
insecure-form warning ("Send anyway"), whose resent POST also moved `Origin`
before `Content-Type`; the value is the Fetch spec's. Chrome's 307 rule is
Chromium's `RedirectUtil::UpdateHttpRequest`
(`net/url_request/redirect_util.cc`, main branch: any hop to another origin
sets `Origin: null`, which then stays; a redirect that turns the POST into a
GET removes `Origin`). Firefox follows Fetch's tainted-origin flag: a POST
from page A to A that redirects to B keeps `A`. Firefox's redirected POST also
puts `Referer` before `Origin` (`firefox_navigation_order(redirected_post=True)`).

Slots: Chrome's is the one above (between `User-Agent` and `Accept`). Firefox
over HTTP/2: `user-agent, accept, accept-language, accept-encoding,
content-type, content-length, origin, referer, cookie,
upgrade-insecure-requests, sec-fetch-dest, sec-fetch-mode, sec-fetch-site,
sec-fetch-user, priority, te`; over HTTP/1.1 `Host` first, `Connection` after
`Origin`, no `TE` (`_fingerprint._FIREFOX_NAVIGATION_ORDER`, which wafer now
gives Firefox navigations at the client level: wreq's own Firefox order covered
only its defaults and put `Referer`, `Cookie`, `Content-Type`,
`Content-Length` and `Origin` after `te`, measured on wafer 2026-12-10).

wafer (`BaseSession._add_navigation_origin`): a non-embed request with any
method but GET and HEAD (POST, PUT, PATCH, DELETE, OPTIONS, ...; Fetch sends
Origin on every such request) from a Chrome, Edge or Firefox session, or from
a Safari or iOS Safari session, carries `Origin` in that slot (Safari's
slots are in "Secure contexts only": the macOS identity's over https are
WebKit's, third on a form POST, since 2026-12-11; the iOS identity's https
set puts it after `Referer`, with the other per-request headers):
the origin of the page it comes from (the caller's `Referer`, else the
session's, else the automatic one, before the policy trims it), `null` from
https to http or when that page has no origin, and on 307/308 hops each
browser's rule (`_redirect_origin`; the Safari identities take Chrome's). Amazon's captcha answer, when its form is
a POST, gets it the same way. Embed mode and Akamai's verify XHR set their own
`Origin`; the verify XHR's and Amazon's answer name their page as the browser
writes it (no credentials, host case, default port or fragment of the URL it
was asked for as; until 2026-12-10 both copied that URL). A caller's or
session's `Origin` (or `""`) wins.
Until 2026-12-10 no navigation POST carried one, and until 2026-12-11 a
Safari session's https POST and the https hop of its http POST carried none.

WebKit (the engine of wafer's Safari identities): WebKit 26.6.2 on macOS
26.6.2, driven in a WKWebView on a local server, 2026-12-11 (see "Secure
contexts only" for how it was checked against Safari), sends `Origin` on every
form POST, https too, and sends `Origin: null` on a 307 hop that changes
origin even when the POST went to its own page's origin first: a LAN host to
another LAN name, http to https, and two https origins. That is Chrome's rule,
not Fetch's tainted-origin one. On a 307 that stays on the origin the hop
keeps the page's origin. Its https form POST, over HTTP/2:
`accept, content-type, origin, sec-fetch-site, sec-fetch-mode, user-agent,
referer, sec-fetch-dest, content-length, accept-language, priority,
accept-encoding, cookie`.

**A POST with no page.** No browser makes a POST navigation without a page that
submits it, so there is no `Sec-Fetch-Site: none` POST to copy. The only POSTs
without a Referer that browsers send are the no-referrer and https-to-http rows
above, all with `Origin: null` and a page relation. wafer leaves a POST that
has no Referer of any kind (none automatic, none given, or `"Referer": ""`)
without `Origin` and with `Sec-Fetch-Site: none`, as before: sending `null`
would be refused by servers that check Origin (Rails
`forgery_protection_origin_check`, Spring's CORS filter reject `null`), and the
target's own origin would claim a page wafer never loaded. A caller who knows
the form's page passes it as `Referer` and gets the matching `Origin` and
`Sec-Fetch-Site`; one copying a no-referrer page's POST passes `"Referer": ""`
with `Origin: null` and the page's `Sec-Fetch-Site`, which `Profile.SAFARI`
sends in WebKit's order for it (WebKit 26.6.2, run K `/k61`; see "WebKit over
https").

## wafer's navigations

- The first request to a host is an address-bar navigation (`none`, `?1`, no
  Referer).
- Later requests carry the automatic Referer (the last HTML page fetched or
  rendered on that host, or opened there by `browser_prime()` or a
  `solve_origin` solve, at the address it ended on) with `Sec-Fetch-Site: same-origin` (a link click). It
  is keyed by the canonical host (lowercase, no trailing dot, an IDN in
  punycode), so a page `render()` reports in punycode is found by a `get()` of
  the Unicode form, and `Example.com.` by `example.com`; it is stored as a
  browser writes the URL (lowercase, punycode, no default port, `/` for an
  empty path, dot segments resolved, the path and query percent-encoded with
  the browser's escapes, an empty `?` kept; `_chrome_url`). A page wafer
  requested at `example.com.` is stored as `example.com`, where Chrome keeps
  the dot: wafer requests that host without it (from 2026-12-11; "A host
  with a trailing dot" in `docs/ref-wreq.md`), so the Referer names the host
  the request did. Chrome 159's Referer after `/a b?c d` is `/a%20b?c%20d`,
  after `/crème?q=é'` it is `/cr%C3%A8me?q=%C3%A9%27`, and after `/x?` it is
  `/x?` (loopback, 2026-12-10). Until 2026-12-10 each spelling had its own entry, a Unicode
  host went out as raw UTF-8, and the path and query went as given. The IDN
  form is UTS 46's, as wreq and Chrome connect: `straße.test` is
  `xn--strae-oqa.test`. Python's IDNA 2003 codec, used until then, made it
  `strasse.test`, another host, which then got the page's full URL as its
  Referer. A hostname is not an origin, so it goes through
  the default policy
  (strict-origin-when-cross-origin): only the origin to another port or scheme
  on that host (`same-site` or `cross-site`), and nothing from https to http,
  where the request then goes as a typed navigation (with no Fetch Metadata at
  all unless the host is loopback, see "Secure contexts only"). Until
  2026-12-10 it went in full, query included, even over plain http. A caller's Referer
  sets the relation the same way (PSL-lite aware); a caller's
  `Sec-Fetch-Site` is kept. A caller's Referer that does not parse (an
  unclosed `[` host, a bad port) names no page, which Fetch treats as an
  opaque origin: `cross-site`, the same as one naming no host (2026-11-24; it
  used to raise ValueError). Profiles without Fetch Metadata (Dart, OkHttp,
  Safari before 16.4) get none. Before 2026-09-27 wafer sent the Referer beside
  `none`, an impossible combination.
- Two answers are not that page (loopback, Chrome 159, 2026-12-10). A 4xx/5xx
  with an empty body: Chrome commits its own error page
  (`net::ERR_HTTP_RESPONSE_CODE_FAILURE`, `chrome-error://chromewebdata/`),
  which has nothing to follow, so the previous page stays the Referer; a body
  of one space is the site's page (the favicon request carried it as Referer),
  as is a 503 page with a body (a link clicked on it sent it as Referer).
  wafer kept the page before a 5xx, or a plain 403 or 429, that it returned
  after its retries until 2026-12-10. A 403, 429 or 5xx carrying a challenge
  that wafer returns unsolved (`max_rotations=0`) is not recorded: the page
  before it stays the Referer. That is wafer's rule, not compared with Chrome,
  where the challenge runs and the page replaces it. A 5xx challenge was
  recorded as an error page until 2026-12-11, when a 5xx body began to be
  classified.
  And a page the browser passed through or rendered counts at its address,
  not at `resp.url`: after `/start` 302 to `/product?token=abc123`, whose
  script ran `history.replaceState(null, '', location.pathname)`, Chrome's
  next link click sent `Referer: .../product`. Until then wafer sent the
  token URL its bytes answered, and the empty error's URL.
- Reddit's verification form goes out as its script submits it: `same-origin`,
  `Referer: https://www.reddit.com/`, no `Sec-Fetch-User` (Chrome 153 capture;
  see `docs/ref-reddit.md`).
- Google's SearchGuard `sei` handoff is also a script navigation. Chromium
  retries carry the shell URL as Referer and `Sec-Fetch-Site: same-origin`, and
  omit `Sec-Fetch-User`. The latter requires per-request
  `default_headers=False` with a complete header set.
- Amazon's captcha answer is the "Continue shopping" click: the captcha page
  as Referer and the `Sec-Fetch-Site` that follows from it, and its `Origin`
  when the form is a POST. Until 2026-12-10 it went beside the client-level
  `Sec-Fetch-Site: none`, and a POST form's answer without `Origin`.
- A form POST carries `Origin` (previous section).
- A URL outside a secure context gets no Fetch Metadata or client hints at
  all, decided per redirect hop (next section).

## Secure contexts only

Chrome and Firefox send Fetch Metadata (`Sec-Fetch-Site`, `-Mode`, `-User`,
`-Dest`, `-Storage-Access`) and UA Client Hints only to a potentially
trustworthy URL, and offer br and zstd only there; anywhere else
`Accept-Encoding` is `gzip, deflate`. Both count https, `localhost`, any name
under `.localhost` and 127.0.0.0/8 as trustworthy (`[::1]` too per spec, not
measured). `Upgrade-Insecure-Requests: 1` goes either way. Every redirect hop is
decided again.

Measured 2026-12-10, loopback only, all HTTP/1.1. Google Chrome 159.0.8154.59
(`--headless=new`, `--host-resolver-rules` mapping `plain.test` to 127.0.0.1
and every other name to NOTFOUND, HTTPS-Upgrades off with
`--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable`), with a
self-signed https server on 127.0.0.1 (`--ignore-certificate-errors`, HTTP/1.1
ALPN) for the https hops. Playwright's Firefox 157 build
(`network.dns.localDomains`, a dead proxy for every other host, HTTPS-First
off).

Chrome, typed navigation to `http://plain.test` (a second page adds the bracketed
ones):

```
Host, Connection: keep-alive, Upgrade-Insecure-Requests, User-Agent, Accept,
[Referer], Accept-Encoding: gzip, deflate, Accept-Language, [Cookie]
```

No `sec-ch-ua*`, no `Sec-Fetch-*`, no `Priority` (Chrome sends none over
HTTP/1.1, not even to https). To `http://127.0.0.1` and `http://foo.localhost`
it sends its full https set with `gzip, deflate, br, zstd`.

Chrome's redirect hops: https -> http and 127.0.0.1 -> plain.test drop all of it
and fall back to `gzip, deflate`. On every hop in a secure context the
`sec-ch-ua` block comes after `Sec-Fetch-Dest`, whether or not the chain went
through an insecure URL:

```
Upgrade-Insecure-Requests, User-Agent, Accept, Sec-Fetch-Site, Sec-Fetch-Mode,
Sec-Fetch-User, Sec-Fetch-Dest, sec-ch-ua, sec-ch-ua-mobile,
sec-ch-ua-platform, [Referer], Accept-Encoding: gzip, deflate, br, zstd,
Accept-Language
```

Measured first on chains through plain http (http -> https -> https, https ->
http -> https -> https), then on all-secure ones on loopback HTTP/1.1 (a
typed GET's same-origin 302, a 302 to another port and a 302 to a 302; form
POSTs answered 307 to the same and another port, and 301, 302 and 303, one of
them to localhost) and over HTTP/2 (an https -> https 302, and the GET after
a form POST's 302), Chrome 159.0.8154.59, 2026-12-10. The first request of
each has the hints first. Over HTTP/2 the hop ends with
`priority: u=0, i`. `Sec-Fetch-Site` stays `none` for a typed navigation
throughout.

A form POST that a 301, 302 or 303 turns into a GET keeps its
`Cache-Control: max-age=0` on that GET hop (in its slot, right after
`Connection`), same-origin and cross-site (127.0.0.1 -> localhost) alike, with
no Origin (loopback HTTP/1.1 and HTTP/2, 2026-12-10). Firefox's GET hop has
none.

Firefox 157 to `http://plain.test`:

```
Host, User-Agent, Accept, Accept-Language, Accept-Encoding: gzip, deflate,
Connection, [Referer], [Cookie], Upgrade-Insecure-Requests, Priority: u=0, i
```

No `Sec-Fetch-*` and no `TE` (Firefox sends `TE: trailers` only over HTTP/2).
To `localhost` and `127.0.0.1` it adds `Sec-Fetch-Dest`/`-Mode`/`-Site` and br,
zstd. Its redirect hops are decided again in its normal order. Playwright's
Firefox prefs are not stock (its Accept-Language was `q=0.9`), so only its
gating and order are used. Its form POST (measured later that day) puts
`Content-Type, Content-Length, Origin` after `Accept-Encoding`, and
`Connection` after `Origin` (see "Form POST navigations: Origin").

Safari to a plain `http://` URL that is not loopback (a LAN address,
2026-12-10; Safari 26.6.2 on macOS 26.6.2, two runs with the same result, and
the iOS Simulator's Safari 26.5): no `Sec-Fetch-*`,
`Accept-Encoding: gzip, deflate`, and `Priority: u=0, i`,
`Upgrade-Insecure-Requests: 1` and `Connection: keep-alive` over HTTP/1.1,
with `Host` first and `Connection` last in every shape:

| Request | Order |
|---|---|
| typed load (both) | `Host, User-Agent, Upgrade-Insecure-Requests, Accept, Accept-Language, Priority, Accept-Encoding, [Cookie], Connection` |
| navigation from a page (`location.href`), macOS | `Host, User-Agent, Accept, Upgrade-Insecure-Requests, Referer, Accept-Language, Priority, Accept-Encoding, Cookie, Connection` |
| navigation from a page, iOS | `Host, User-Agent, Upgrade-Insecure-Requests, Accept, Referer, Accept-Language, Priority, Accept-Encoding, Cookie, Connection` |
| target of a 302 (both) | as the iOS navigation |
| form POST (both, script-submitted) | `Host, Accept, Origin, Content-Type, Upgrade-Insecure-Requests, User-Agent, Referer, Content-Length, Accept-Language, Priority, Accept-Encoding, Cookie, Connection` |

`Origin` is the page's origin. The favicon request has `Priority: u=3, i`:
`Host, Referer, Accept, User-Agent, Accept-Language, Priority, Accept-Encoding,
Cookie, Connection` (macOS; iOS puts `User-Agent` before `Accept`). Safari's
https navigations (26.2/26.3, the set in `wafer/_safari.py`) carry no
`Upgrade-Insecure-Requests`.

WebKit 26.6.2 (macOS 26.6.2) in a WKWebView, 2026-12-11: the engine Safari
26.6.2 runs on, driven from a local Swift program (custom UA set to Safari's,
non-persistent data store) through scripted pages on a local recorder, with
`Origin` handling and CORS answered by the server. Its typed load, navigation
from a page, 302 target and form POST to the LAN address above matched
Safari's captures name, case, value and order, twice; over https (HTTP/2) its
typed navigation matched wafer's Safari set (Safari 26.2/26.3) and its
cross-origin `fetch()` with `cache: 'no-store'` matched Safari 26.6.2's own
fetch to pingly.us.kg header for header. Its HTTP/1.1 order over TLS was its
HTTP/2 order with `Host` first and `Connection` last, request for request. So
the rest is taken from it, macOS only:

- Loopback (`127.0.0.1` and `localhost`, the same): `Sec-Fetch-*` (a secure
  context) and `Upgrade-Insecure-Requests: 1` (any http URL) together,
  `Accept-Encoding: gzip, deflate` (no br or zstd over plain http, loopback
  included), `Priority` as below, each kind in its own order
  (`_fingerprint._SAFARI_HTTP1_ORDERS[True]`).
- A 307 form POST hop (LAN): `Host, Accept, Content-Type, Origin, Priority,
  Upgrade-Insecure-Requests, Accept-Language, Referer, Content-Length,
  User-Agent, Accept-Encoding, Cookie, Connection`; one that changed origin
  puts `User-Agent, Content-Length` before `Accept-Language, Referer`.
- A synchronous XHR POST (Akamai's verify call): no `Sec-Fetch-*` in any
  context, https included, `Priority: u=5, i`, `Host, User-Agent,
  Content-Type, Referer, Origin, Content-Length, Accept, Accept-Language,
  Priority, Accept-Encoding, Cookie, Connection`.
- An asynchronous XHR or `fetch()` GET to its own origin: the favicon's
  order, `Priority: u=3, i`. A cross-origin `fetch()`: GET `Host, User-Agent,
  Accept, Referer, Origin, Accept-Language, Priority, Accept-Encoding,
  Connection`; POST adds `Content-Type` after `Accept` and `Content-Length`
  after `Origin`.
- A cross-origin iframe: `Host, User-Agent, Accept,
  Upgrade-Insecure-Requests, Referer, Accept-Language, Priority: u=0, i,
  Accept-Encoding, Connection`.
- A redirect from http to https, GET or 307 POST: the https request keeps
  `Upgrade-Insecure-Requests: 1` and gets `Sec-Fetch-*` and br, zstd, in an
  order of its own (HTTP/2: `accept, sec-fetch-site,
  upgrade-insecure-requests, sec-fetch-mode, user-agent, accept-language,
  sec-fetch-dest, priority, accept-encoding` for a typed http URL that 301s).
- Over https, see "WebKit over https" below.

**WebKit over https.** The same WKWebView over HTTP/2 to a local TLS server,
2026-12-11: five runs of scripted pages (typed loads with and without a
cookie, navigations from a page within and across sites, redirects within and
across origins and chains of them, form POSTs and 307 chains of up to four
hops, chains through plain http (a LAN address) into https, `fetch()` and a
jQuery-style `XMLHttpRequest` (`X-Requested-With`, jQuery's `Accept`) GET and
POST to the page's own origin and another, each with and without a `Referer`
(`referrerPolicy: 'no-referrer'`, a page served `Referrer-Policy:
no-referrer`), and frames), then review runs (K, Q, V, Z, f1, f2) and two runs
with a fresh view per chain (R1, R2: 307 chains of up to five hops through
three origins, `fetch()`, XHR and frame redirect hops). Over HTTP/1.1 with TLS
every request was its HTTP/2 order with `Host` first and `Connection:
keep-alive` last (56 of 56 in run K). Its order is not one list per kind: it
follows from the names on the request (a `Referer`, an `Origin` or
`X-Requested-With` each reorder the rest) and from how the request got there.
`Cookie` is always last but for `Connection`, after every other header.

The view's history changes redirect hops, so a fresh view (one chain per
WKWebView) is the reference, and what wafer's Safari identity sends. A view
that had earlier shown a page on a site the chain passes through sent some hops
otherwise: from a page on A, a chain to B and back to A sent `same-origin` on
the hop back (on the view's existing connection to A) where a fresh view, and
wafer, send `cross-site` (on a new one), and
hops to an origin already shown went in the "into another site" order with
`Sec-Fetch-Site` unchanged (f1 `/c4`, A to A to B to C, in 1 of 4 loads; the
second of two identical loads in run Z3). Identical chains in one view gave
different answers. Likely which WebContent process takes the
redirect; not traced. The typed http URL that 301s to https (`/c3t`) put
`accept-language` before `user-agent` after a page-initiated upgrade in the
same view, `user-agent` first in a fresh one. All of the following is a fresh
view's, in `_fingerprint._SAFARI_HTTPS_ORDERS`:

- A typed load, a navigation from a page (same-origin or cross-site) and a
  frame's first request: `sec-fetch-dest, user-agent, accept, [referer],
  sec-fetch-site, sec-fetch-mode, accept-language, priority,
  accept-encoding`.
- `Sec-Fetch-Site` on a navigation's or frame's hop is the worst relation
  between the page and every URL of the chain, the first included (as
  Chrome): from a page on A, A to B to A sends `cross-site` on the last hop
  (f1 `/e3` 5 of 5, Q1, C3, V1).
- A navigation's GET a redirect sent on: `accept, sec-fetch-site, priority,
  sec-fetch-mode, user-agent, accept-language, sec-fetch-dest, referer,
  accept-encoding` where the hop left `Sec-Fetch-Site` as it was, with
  `referer` before `sec-fetch-dest` where it rose (same-origin to cross-site),
  whether or not the hop changed origin: A to B to C and A to B to A go in
  the first order on the last hop. With no `Referer` (a typed URL that
  redirects) one order for both: `accept, sec-fetch-site, sec-fetch-mode,
  user-agent, accept-language, sec-fetch-dest, priority, accept-encoding`.
  The GET a 302 makes of a form POST is the same.
- A frame's hop: the first order in a frame that started on its page's origin
  (wherever the hop goes), the second in one that started on another, and
  `accept, sec-fetch-site, accept-language, sec-fetch-mode, user-agent,
  referer, sec-fetch-dest, priority, accept-encoding` when such a frame is sent
  to the page's origin (11 hops in runs K, f2, R1 and R2).
- A form POST, same-origin or cross-site: `accept, content-type, origin,
  sec-fetch-site, sec-fetch-mode, user-agent, referer, sec-fetch-dest,
  content-length, accept-language, priority, accept-encoding`; with no
  `Referer` (a page served `Referrer-Policy: no-referrer`, `Origin: null`)
  `accept, content-type, origin, sec-fetch-site, sec-fetch-mode, user-agent,
  content-length, sec-fetch-dest, accept-language, priority, accept-encoding`
  (run K `/k61`).
- Its 307 hops: WebKit copies the headers at every hop, so each hop's order
  follows from the order before it and from the hop: within its origin, into
  a site further from the page (`Sec-Fetch-Site` rose; `Origin` becomes
  `null`), or across to another origin with `Sec-Fetch-Site` as it was (back
  to the page's origin or on to a third, the same order). Eleven orders,
  `_SAFARI_HTTPS_HOPS` gives each one's successor for each kind of hop, every
  transition measured but "into" from an order reached only at cross-site
  (from same-site, the one way it can still rise), which takes the order every
  measured "into" went to. A same-origin `fetch()` POST's hops go the same way
  with `Priority: u=3, i`.
- `fetch()` and jQuery's `XMLHttpRequest`: `Priority: u=3, i`, an order for
  each of GET and POST, to its own origin or another, with a `Referer` or
  without. A same-origin `fetch()` GET goes in the navigation's order and a
  same-origin `fetch()` POST in the form POST's; the rest differ.
- Their redirect hops: within the page's origin, a `fetch()` GET goes in the
  navigation hop's order above and an XHR in `accept, sec-fetch-site,
  priority, x-requested-with, sec-fetch-mode, user-agent, referer,
  sec-fetch-dest, accept-language, accept-encoding` (its POST `content-type,
  accept, x-requested-with, sec-fetch-site, priority, accept-language,
  sec-fetch-mode, origin, referer, user-agent, content-length, sec-fetch-dest,
  accept-encoding`), the same on every later hop. A hop out of the page's
  origin sends no Fetch Metadata (`user-agent, accept, referer, origin,
  accept-language, priority, accept-encoding`; no `Referer`: `origin, accept,
  user-agent, accept-language, priority, accept-encoding`; an XHR adds
  `x-requested-with` after `accept`). One from another origin sends neither
  `Accept-Language` nor `Priority` (a GET `accept, sec-fetch-site, origin,
  sec-fetch-mode, user-agent, referer, sec-fetch-dest, accept-encoding`, an
  XHR with `x-requested-with` before `accept-encoding`; a POST no
  `Content-Length` either, its body sent without one). One back to the page's
  origin sends none of them and `Origin: null` (`user-agent, accept, referer,
  origin, accept-encoding`). A redirect of a cross-origin XHR is preflighted
  again.
- A `fetch()` carrying a name of the page's own (a caller's header): on a
  first request in the slot the XHR's order gives `X-Requested-With`, the
  rest in that XHR's order (`X-Custom` on a GET and a POST); on a hop the rest
  keeps its order and the name goes after `priority`, `X-Requested-With`'s
  slot there. `X-Other` on a GET went after `sec-fetch-mode` instead: the slot
  depends on the name. A page cannot add a header to a navigation.
- After a hop through plain http, where WebKit adds `Upgrade-Insecure-Requests`
  and never removes it, every later https request of the chain carries it: a
  GET with no `Referer` (a typed http URL that 301s to https, and https to
  http to https) `accept, sec-fetch-site, upgrade-insecure-requests,
  sec-fetch-mode, user-agent, accept-language, sec-fetch-dest, priority,
  accept-encoding`; with one, `accept, sec-fetch-site, priority,
  upgrade-insecure-requests, sec-fetch-mode, user-agent, accept-language,
  referer, sec-fetch-dest, accept-encoding` where `Sec-Fetch-Site` rose (from
  the page's relation to the plain-http URL) and `sec-fetch-dest` before
  `referer` where it did not; a POST's 307 hop `content-type, accept,
  sec-fetch-site, priority, accept-language, sec-fetch-mode, origin,
  user-agent, referer, upgrade-insecure-requests, content-length,
  sec-fetch-dest, accept-encoding` on every hop. A page on plain http that
  navigates straight to an https URL sends none.

wafer's macOS Safari identity sends every https request this way since
2026-12-11 (`BaseSession._safari_https_headers`,
`_fingerprint.safari_https_order`): the whole set, wreq's own off, classed by
kind from its Fetch Metadata, `Referer`, `X-Requested-With`, body and the
redirect chain so far (its URLs, how `Sec-Fetch-Site` and the origin moved at
each hop, whether one was plain http), what WebKit leaves off a `fetch()` hop
left off (`_fingerprint.safari_https_drops`), the caller's own names before
`Cookie` (on a `fetch()` where WebKit put `X-Custom`), and `Connection:
keep-alive` last, which HTTP/2 drops (every name is in the request's
`orig_headers`, so its removal moves nothing; checked on the wire). Replayed
through wafer, the first request of every chain those runs made, as its page
sent it (`fetch()` and frame chains in embed mode), went name, value and order
as WebKit's on 203 of 206 requests over HTTP/2 and over HTTP/1.1 (`Host`
first and `Connection` last on all 206), sync and async sessions alike (local
TLS server, 2026-12-11), where the tree from earlier that day matched 116.
The three: `X-Other` (its slot), and the `Content-Length` wreq writes on a
cross-origin `fetch()` or XHR POST's 307 hop, where WebKit sends none. Not
measured, and sent in the nearest measured order: a `fetch()` or XHR POST
leaving or returning to the page's origin (the GET's, its body's names before
`Cookie`), an XHR hop with no `Referer`, a frame's form POST (the form
POST's), and a caller's header on an XHR or after any other name than those
above. The iOS identity keeps its https set as it was (its https orders were
never measured): its client-level set (`User-Agent, Accept, Accept-Language,
Priority: u=0, i, Accept-Encoding` and the navigation's `Sec-Fetch-*`) in one
order, the names a request adds after it (an embed `fetch()` sends `Accept:
*/*` with `Sec-Fetch-Site`, `Origin`, `Sec-Fetch-Mode: cors` and
`Sec-Fetch-Dest: empty` after `Accept-Encoding`, keeping `Priority: u=0, i`),
no `Upgrade-Insecure-Requests` after a redirect from http, no `Connection`
over HTTP/1.1.

Apple's network stack through an HTTP proxy (CFNetwork 3860.700.1 through
URLSession, macOS 26.6.2, 2026-12-11; neither Safari nor WebKit, which cannot
be pointed at an absolute-form proxy without changing the system's settings):
`Host, Proxy-Connection: keep-alive, ..., Connection: keep-alive`.

Not measured: Safari itself on loopback, through a proxy, in a hop, an XHR or
a frame (WebKit's are above); iOS for anything but the LAN navigations and
favicon; 26.6.2's own https navigation headers beyond WebKit's.

wafer (`BaseSession._request_headers`, `_urls.is_potentially_trustworthy`)
sends a request outside a secure context with wreq's header set off
(`default_headers=False`, see `docs/ref-wreq.md`) and the whole set built
itself: no `Sec-Fetch-*` or `sec-ch-ua*`, `Accept-Encoding: gzip, deflate`, no
`Priority` for Chrome and Edge, Firefox's `Priority` without `TE`, in the
orders above (`chromium_navigation_order()`, `firefox_navigation_order()`;
embed mode keeps its captured shape minus those headers). Every redirect hop
is decided again, and every hop of a Chrome or Edge navigation sends its hints
after `Sec-Fetch-Dest` (`chromium_navigation_order(hints_after_fetch=True)`, a
per-request `orig_headers` with the usual headers) and, after a navigation
POST was redirected, `Cache-Control: max-age=0`. Until 2026-12-10 wafer moved
the hints only once a chain had been through an insecure URL, and dropped the
`Cache-Control` with the POST. wafer's own requests follow the same
rule: Amazon's homepage and captcha answer, a TMD homepage, the Turnstile page
check, Reddit's bootstrap legs, Akamai's verify XHR and SearchGuard's handoff.
A caller's own `Sec-Fetch-*`, `sec-ch-ua*` or `Accept-Encoding`, per request or
in the session's `headers=`, is sent as given. `Accept-CH` is honoured, and
high-entropy hints sent, in the same secure contexts (until 2026-12-10 only
`localhost`, 127.0.0.1 and `[::1]` among http hosts). Every http:// URL,
loopback included, also gets the browser's HTTP/1.1 shape: `Host` first,
`Connection: keep-alive` in its slot (Chrome's `Proxy-Connection` through an
HTTP proxy, `docs/ref-wreq.md`), no `Priority` for Chrome and Edge and no
`TE` for Firefox (to loopback, with the Fetch Metadata and hints of a secure
context; matched against Chrome 159 and Firefox 157 on `http://127.0.0.1`,
GET and form POST, 2026-12-10). An https server that answers only HTTP/1.1
gets `Host` first but no `Connection` (but from the macOS Safari identity,
above), and the emulation's `Priority`/`TE` (`docs/ref-wreq.md`,
"HTTP/1.1"). Until 2026-12-10 wafer sent its https set to
every URL, and wreq's HTTP/1.1 shape (lowercase `host` last, no
`Connection`) to all of them.

Covered: desktop Chrome, Edge and Firefox emulations, and wafer's Safari and
iOS Safari identities, embed mode included (`BaseSession._safari_http1_headers`,
`_fingerprint.safari_http1_order`). Those send every http:// URL, loopback
included, Safari's or WebKit's shape above as a whole set (wreq's set off):
the request is classed as a typed load, a navigation from a page (a
`Referer`), a GET redirect target, a form POST, a 307/308 hop (within the
origin or out of it, by its tainted `Origin`), a `fetch()` (embed `xhr` and
`xhr-jquery`: to its own origin, cross-origin, or with a body) or a frame
(embed `iframe`), and sent in that kind's order for loopback or not, with the
caller's own names before `Cookie` and `Connection`. wafer's requests matched
Safari's captures name, case, value and order (macOS) and name, case and
order (iOS, whose UA is wafer's device capture, 26.5.2, not the Simulator's
26.5), local recorder, 2026-12-10; `tests/test_safari.py` holds wafer's
loopback navigations, embed fetches and frame, and 307 hop to WebKit's orders
on the wire. Akamai's verify XHR from a Safari session
is WebKit's synchronous XHR on every URL (`BaseSession._page_xhr_headers`).
Over https only `Origin` (form POSTs and their 307/308 hops), the verify XHR
and the HTTP/1.1 frame changed in that round: every other HEADERS frame was
byte-identical before and after on a local TLS server (typed, Referer, 302
target, a caller's header, embed fetch GET and POST, iframe; 2026-12-11).
Until 2026-12-10 they sent their https set to every URL, as wreq writes it
over HTTP/1.1 (lowercase, `host` after the client's headers, no
`Connection`); until 2026-12-11 loopback, embed requests, 307 hops and the
verify XHR kept it. Later on 2026-12-11 the macOS identity's https requests
took WebKit's orders, `Priority` and `Upgrade-Insecure-Requests` ("WebKit
over https" above); the iOS identity's https set is still its one navigation
set. Also unchanged: wreq's Opera,
Safari, mobile and OkHttp emulations, whose UA and hints wafer cannot rebuild
with wreq's set off (the reason embed mode refuses them). Dart and Opera Mini
send none of these headers anyway.

Chrome's default HTTPS-Upgrades tries https first for an `http://` navigation
on the default port, so a real user often never sends the plain-http request.
The shape matters for http-only hosts, IP addresses, other ports and fallbacks,
and for any `http://` URL wafer is handed.

## Embed Mode Header Details

In every embed mode wafer supplies the whole header set and its order itself, with wreq's per-profile headers turned off (`Emulation(..., headers=False)` + `orig_headers`). Those defaults are a top-level navigation, and since wreq 0.12.2 they carry `Sec-Fetch-User: ?1` and `Upgrade-Insecure-Requests: 1`, which wreq cannot drop individually. Left on, XHR mode sent the first row of the invalid-combination table above. The shapes below apply to desktop Chrome, Edge and Firefox emulations. wafer's Safari and iOS Safari identities already send only wafer's headers: their https set, and to an http:// URL WebKit's fetch() and frame shapes ("Secure contexts only"). Dart refuses embed mode. Any other `Emulation`, including a `fingerprint_pool` entry, is refused with `ValueError`, since wreq cannot drop its navigation headers.

**XHR mode** (`embed="xhr"`) sets: `Sec-Fetch-Mode: cors`, `Sec-Fetch-Dest: empty`, `Accept: */*`, and `Origin` except on a same-origin GET/HEAD (Fetch spec; Chrome's same-origin `fetch()` GET has none). Computes `Sec-Fetch-Site` from `embed_origin` vs request URL (`same-origin`, `same-site`, or `cross-site`). No navigation headers (`Cache-Control`, `Upgrade-Insecure-Requests`, `Sec-Fetch-User`). `Priority: u=1, i` (Chrome) / `u=4` (Firefox). Referer is one of `embed_referers` as the page's browser sends its URL under the default policy (strict-origin-when-cross-origin): in full to that page's own origin, the origin alone to another, none from https to http (`BaseSession._embed_referer`), in every embed mode. Until 2026-12-11 the full URL went to every origin, which Chrome and Firefox never send cross-origin. No `X-Requested-With` (modern `fetch()` doesn't send it). A cross-site request adds `Sec-Fetch-Storage-Access`: `active` for Chrome/Edge, `none` for Firefox. wafer's jar cookies go with every embed request, which is a `fetch()` with `credentials: "include"`, and both browsers send the header on every such cross-site request, with or without a cookie, and never same-site or same-origin. A `fetch()` with its default `"same-origin"` credentials sends neither cookies nor the header cross-site, so cookies without the header is a pairing no browser produces. Measured 2026-10-05 (Chrome 154.0.8037.98, Firefox 151 and 153 with stock cookie behavior; GET, POST, PUT, PATCH, DELETE); it matches Chromium's `SetSecFetchStorageAccessHeader` and Gecko's `AddStorageAccessHeadersToRequest`.

**jQuery XHR mode** (`embed="xhr-jquery"`) is identical to XHR mode plus the two markers a legacy jQuery `$.ajax` / `XMLHttpRequest` call adds: `X-Requested-With: XMLHttpRequest` and `Accept: application/json, text/javascript, */*; q=0.01` (the jQuery Accept, replacing `*/*`). Both are set at the client level (no HTTP/2 header duplication). Use this when an older `/ajax`, `getData`, tile, or autocomplete endpoint requires `X-Requested-With`; use plain `"xhr"` for modern `fetch()` endpoints. Firefox sends no `Priority` header on an `XMLHttpRequest`.

**Iframe mode** (`embed="iframe"`) sets: `Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: iframe`. Computes `Sec-Fetch-Site` (same as XHR). No `Origin` (GET navigations don't send it; POST/PUT/PATCH/DELETE navigations do). Keeps navigation `Accept` and `Upgrade-Insecure-Requests`; Chrome adds `Cache-Control: max-age=0` only on a form POST. It is an embed loaded with the page, so no `Sec-Fetch-User` (that needs user activation). A cross-site load adds `Sec-Fetch-Storage-Access`: `active` for Chrome (third-party cookies allowed by default), `none` for Firefox (Total Cookie Protection). `Priority: u=0, i` (Chrome) / `u=4` (Firefox).

### Embed header order (captured)

Captured 2026-09-24 from Google Chrome 153.0.8010.53 and Firefox 153, each running a real `fetch()`, jQuery-style `XMLHttpRequest` and script-inserted iframe, GET and POST, with a cookie set (`_fingerprint._EMBED_HEADER_ORDER`). Absent headers are skipped. wafer's high-entropy client hints follow at the end.

| Mode | Chrome / Edge | Firefox |
|---|---|---|
| `xhr` | content-length, sec-ch-ua-platform, user-agent, sec-ch-ua, content-type, sec-ch-ua-mobile, accept, origin, sec-fetch-site, sec-fetch-mode, sec-fetch-dest, sec-fetch-storage-access, referer, accept-encoding, accept-language, cookie, priority | user-agent, accept, accept-language, accept-encoding, referer, content-type, content-length, origin, sec-fetch-storage-access, cookie, sec-fetch-dest, sec-fetch-mode, sec-fetch-site, priority, te |
| `xhr-jquery` | content-length, sec-ch-ua-platform, x-requested-with, user-agent, accept, sec-ch-ua, content-type, sec-ch-ua-mobile, origin, sec-fetch-site, sec-fetch-mode, sec-fetch-dest, sec-fetch-storage-access, referer, accept-encoding, accept-language, cookie, priority | user-agent, accept, accept-language, accept-encoding, content-type, x-requested-with, content-length, origin, sec-fetch-storage-access, referer, cookie, sec-fetch-dest, sec-fetch-mode, sec-fetch-site, te |
| `iframe` | content-length, cache-control, sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform, upgrade-insecure-requests, content-type, user-agent, origin, accept, sec-fetch-site, sec-fetch-mode, sec-fetch-dest, sec-fetch-storage-access, referer, accept-encoding, accept-language, cookie, priority | user-agent, accept, accept-language, accept-encoding, sec-fetch-storage-access, content-type, content-length, origin, referer, cookie, upgrade-insecure-requests, sec-fetch-dest, sec-fetch-mode, sec-fetch-site, priority, te |

Over HTTP/1.1 both browsers also send `Host` first and `Connection: keep-alive`: Chrome right after `Host`, Firefox after `Origin` and `Sec-Fetch-Storage-Access` (before `Referer` and `Cookie`), and neither Chrome's `Priority` nor Firefox's `TE` (Chrome 159 and Firefox 157 on loopback HTTP/1.1, every shape, same-origin and credentialed cross-site, 2026-12-10). wafer's orders carry both names; wreq adds `Host` and wafer `Connection` only where HTTP/1.1 goes (`docs/ref-wreq.md`). A page script's `XMLHttpRequest` that sets only `Content-Type` (Akamai's verify call) has Firefox's `xhr-jquery` order without `X-Requested-With` and no `Priority` (measured the same day, HTTP/2 and HTTP/1.1).

Chrome orders a script's own request headers by the set present, not by the order the script set them (reversing the `setRequestHeader` calls changed nothing). Outside a secure context, with no client hints, a jQuery-style GET (no `Content-Type`) sends `User-Agent, Accept, X-Requested-With`, while the POST keeps `Content-Length, X-Requested-With, User-Agent, Accept, Content-Type, Origin` and a `fetch()` POST `Content-Length, User-Agent, Content-Type, Accept, Origin` (Chrome 159 on `http://plain.test`, loopback, 2026-12-10). wafer's xhr-jquery order moves `X-Requested-With` after `Accept` for that case only (`embed_header_order(hints=False, body=False)`); until 2026-12-10 it led there too.

The Firefox captures used Playwright's Firefox 153 build, whose TLS and Accept-Language prefs are not stock, so only its order is used; values come from wafer's Firefox envelope. The `sec-fetch-storage-access` slots in the `xhr` rows come from credentialed cross-site requests with a third-party cookie present (2026-10-05); the 2026-09-24 rows used `fetch()`'s default credentials, which never carry it. wafer's wire for all eight shapes (two browsers, two modes, GET and POST) was compared with those captures and matches.

Capture pitfalls that produced wrong readings while measuring this (2026-10-05):

- **HTTP/3.** Firefox moves to HTTP/3 after the echo's `Alt-Svc`, and the pingly echo then reports headers under `http3.headers.headers`, not `http2.sent_frames`. Reading only HTTP/2 made every HTTP/3 request look headerless, which looked like a GET/POST split. Read both, or set `network.http.http3.enable=false` (wreq speaks HTTP/2).
- **`page.evaluate`** runs in a privileged context: Firefox then sends `Priority: u=0` on `fetch()` and adds `Priority` to an `XMLHttpRequest`, where a page's own script sends `u=4` and none. Take Priority from page-native script.
- **Request interception** (`page.route`) makes both browsers add `Pragma: no-cache` / `Cache-Control: no-cache` and reorders Firefox's headers. Take order from runs without routing.
- **Playwright's Firefox** sets `network.cookie.cookieBehavior=4`; stock Firefox uses `5` (Total Cookie Protection). Override it to stock for anything cookie-related.
- In Playwright's sync API, `time.sleep()` starves event delivery (frames, route callbacks); wait with `page.wait_for_timeout()`.

### Same-site computation (PSL-lite)

`Sec-Fetch-Site: same-site` is computed by comparing the **registrable domain** of `embed_origin` against the request URL's host, using a curated public-suffix list (`wafer/_psl.py`) rather than a naive "last two labels" (TLD+1) heuristic. So two unrelated siblings under a multi-label public suffix -`a.co.uk` vs `b.co.uk`, `alice.github.io` vs `bob.github.io`, `x.com.au` vs `y.com.au` -are correctly classified **cross-site**, not same-site. The list is a hand-picked subset (country second-levels and popular hosting suffixes), intentionally incomplete: an *unlisted* multi-label suffix degrades gracefully to the old TLD+1 behavior (it never raises). The same PSL-lite backs cookie-domain matching (`get_cookie`/`add_cookie`). Override per-request if needed: `headers={"Sec-Fetch-Site": "cross-site"}`. Expand `wafer/_psl._MULTI_LABEL_SUFFIXES` to close a specific gap.

## WAF Detection Layers for Embed Requests

1. **Header consistency** -Cross-validate Sec-Fetch-* combinations, sec-ch-ua vs TLS fingerprint, header order vs claimed browser.
2. **TLS fingerprint correlation** -JA4+ fingerprinting. Headers claim Chrome but TLS matches Python/OpenSSL = instant detection.
3. **Session sequence analysis** -WAFs expect navigation -> subresources -> XHR. XHR without prior navigation is anomalous.
4. **Cookie state** -Legitimate embed requests arrive with cookies from prior navigation. XHR without session cookies is suspicious.
5. **CORS preflight expectation** -Cross-origin POST with custom headers must be preceded by OPTIONS. Missing preflight = non-browser.
6. **Origin validation** -Some WAFs maintain allowlists of known embed partners.
7. **Frame-ancestors/CSP cross-reference** -If site sends `frame-ancestors 'none'` but WAF sees `Sec-Fetch-Dest: iframe`, those aren't legitimate iframes.

## WebView Evasion (potential future technique)

Android/iOS WebViews often omit all Sec-Fetch-* and Client Hints headers. WAFs can't flag "missing Sec-Fetch = bot" because legitimate WebView traffic looks identical. Trades desktop Chrome impersonation for mobile WebView impersonation.

This "omit Sec-Fetch to look like a non-browser client" insight is **already realized** for Imperva: TLS-fingerprinting sites (e.g. `api2.realtor.ca`) challenge every BoringSSL browser-emulation but free-pass a plain OpenSSL client that sends no `Sec-Fetch-*`. wafer's native-TLS fallback (`wafer/_native_tls.py`, `docs/ref-imperva.md`) does exactly that -OpenSSL TLS + minimal headers, no `Sec-Fetch-*`/`Sec-Ch-Ua`. The flip side of layer 2 above: it works precisely *because* the request no longer claims to be Chrome, so the Chrome-vs-OpenSSL TLS mismatch isn't a contradiction.
