# Imperva / Incapsula

Imperva (formerly Incapsula) shows up two different ways, and wafer handles
each differently. Detection is shared; the solve path is not.

## Detection (`wafer/_challenge.py`)

`ChallengeType.IMPERVA` is raised for any of:

- **403/429** with a `reese84` or `___utmvc` cookie, OR `x-cdn: incapsula|imperva`
  (header fast path).
- **403/429** body markers: `incapsula` / `imperva` in a script the page runs or
  a URL its tags load (the block page's `_Incapsula_Resource` iframe or script),
  or the interstitial's hooks running (below). A page with them only in its
  text ("Request unsuccessful. Incapsula incident ID", "Powered by Imperva"), a
  link or a code sample is content (issue #4).
- **HTTP 200 interstitial** (the "Pardon Our Interruption" page): body contains
  `_incapsula_resource` AND either a tiny body (<5KB) or an interstitial-only JS
  hook (`reeseskipexpirationcheck`, `__imperva_interstitial_started__`,
  `id="interstitial-inprogress"`, `x-spa-interstitial`). The extra hook gate
  matters: the `_Incapsula_Resource` loader also appears on real protected pages
  (they embed the reese84 sensor via the same path), so matching it alone would
  re-detect a challenge after a successful solve and loop forever. Never relax
  this to "marker present" -see the same false-positive class on wellfound's
  `ddjskey` (`docs/site-list.md`).

  The hook must be in a script the page runs (`executable_scripts` in
  `wafer/_markup.py`). support.lutron.com's interstitial (2026-12-09,
  `tests/fixtures/lutron_imperva_interstitial_2026-12-09.html`) sets three hooks
  in inline scripts and names `_Incapsula_Resource` only in a CSS `url()`, so
  the loader itself cannot be required in a script. A page that quotes a hook,
  such as GitHub's rendering of `docs/site-list.md`, has it only in text and in
  a `<script type="application/json">` data block, and is content (issue #4).
  `id="interstitial-inprogress"` counts as an element's id in the page's own
  tags. The under-5 KB branch needs `_Incapsula_Resource` in a `src`/`href` or
  a running script, not in text. Long or spaced strings inside running
  scripts (hydration payloads) are emptied before any hook is looked for.

## Two solve paths

### 1. reese84 JS challenge -> browser solve (`wafer/browser/_imperva.py`)

The classic case: the site serves a JS challenge that a real browser passes by
running the reese84 sensor, which sets/updates a solve cookie. `wait_for_imperva`
drives a real browser, replays human-like movement, and polls for the solve
cookie (`reese84` / `___utmvc` / `incap_ses_*`) to appear or change, then the
request is replayed. Live: amadeus, hkbea, appdev.pwc.com, realtor.**ca** (the
www site), support.lutron.com (a non-www content host -verified 2026-08-02:
`session.get()` returns the real 110KB article after an in-place solve).

A change is measured against the cookies at the first look, and the check can be over by
then: support.lutron.com's sets its cookie and loads the article 0.5 to 0.9 s after it was
shown, which on a Mac at full load was before the first mouse movement had ended. The cookie
had its last value at the first look (seen in the handler, 2026-12-25), so the solve waited
out its time on the article: 4 of 6 runs, 54 s and `ChallengeDetected`. So the site's own answer
ends the wait too (`_is_the_sites`): the newest main document has come in and is no challenge
to `detect_challenge`. It is judged as the server sent it. Hookless check pages are known by
their size, and their scripts can grow the DOM past that. A file, which Chrome saves and does not
show, is such an answer as well. Every run since then got the page (7 of 7). Looks come every
0.5 s (were 2 s).

The page alone is not enough. Imperva can let the browser straight in, and the sensor on that
page then earns `reese84`, which plain HTTP needs. So the handler goes on until the cookie is
there (or `___utmvc`), for 5 s at most (`_SENSOR_SECONDS`), counted anew for each document, as
such a page can still go on to the check. A first version did not wait:
against a local stand-in whose sensor took 0.9 s, 12 requests took three browser solves instead
of one, and three POSTs all failed.

**API hosts -> solve on the origin page, not the API URL (`imperva_embedder`).**
A top-level navigation to an *API* host (e.g. `api2.realtor.ca/Location.svc/...`)
is something no real browser does, and Imperva answers it with its interactive
"Error 15" block ("Access Denied / Error 15 / I'm not a robot", Incapsula
`edet=15`) - for the deep path *and* the host root. A real browser only ever
touches an API host via same-site XHR from the site's main page. So before
navigating, the solve calls `imperva_embedder(url, headers, body)`:

- **First: if the challenge body we received is the reese sensor interstitial
  (`is_imperva_interstitial`), return `None` and solve on the challenged URL.**
  See "Sibling hosts are different Imperva sites" below.
- If the request carried a `Referer`/`Origin` that is same-site but a different
  host than the target (i.e. it was a cross-host XHR), navigate that origin - the
  actual embedder the consuming app uses.
- Else, for a non-www subdomain (an API host), fall back to `https://www.<reg>/`.
- Else (the target is already a normal page like www.realtor.ca / amadeus /
  hkbea) return `None`, keeping the legacy direct-navigation behaviour.

**Sibling hosts are different Imperva sites -only guess one when there is no
sensor to run.** Both derivation rules pick a *sibling host*, which is sound
only when the target itself cannot be navigated. Imperva sites are provisioned
per host: `support.lutron.com` is site 2477703 while `www.lutron.com` is site
1555970 and never challenges at all. Solving on the sibling therefore earned
cookies for the wrong site, reported `solved=True` (the origin page sets
`incap_ses_*`/`nlbi_*` whether or not anything was challenged), and the replay
stayed on the interstitial forever - the request failed with `ChallengeDetected`
while every log line claimed success.

The discriminator is the challenge body, which the request loop already has and
now passes through `_imperva_embedder(..., body)`. Measured on both live sites:

| | `support.lutron.com` | `api2.realtor.ca` |
|---|---|---|
| status | 200 | 403 |
| body | ~6.2KB reese interstitial | ~960B `edet=15` block |
| interstitial hooks | present | absent |
| solvable by navigating the URL | yes | no |

Imperva serving the interstitial *is* the invitation to run the sensor on that
host, so direct navigation both works and earns cookies for the right site. The
hookless block (`edet=15`) carries no sensor, so the embedder guess remains the
only option there. Never widen the guess back to "any non-www subdomain": normal
content hosts (`support.`, `help.`, `docs.`, `shop.`) are the common case, not
API hosts.

**`is_imperva_interstitial` is deliberately narrower than detection.** Detection
also treats a tiny (<5KB) hookless body as `IMPERVA`; the predicate requires a
hook. Do not "unify" them. Detection is asking *is this a challenge*, where a
false positive merely costs a solve attempt. The predicate is asking *will
navigating this URL produce a sensor I can run*, where a false positive sends
the solve at a page with nothing to solve. `api2.realtor.ca` is exactly that
case: ~860B, `_Incapsula_Resource` present, no hook - and it stays hookless
under burst escalation too (verified 2026-08-02, 8 rapid requests, `edet=15`
every time), so the embedder path it depends on is unaffected.

`solve_imperva_embedder` then loads that origin (which passes the WAF as a normal
navigation) and earns the `.<registrable>` reese84/incap cookies. From there the
original request is satisfied two ways, strongest first:

1. **In-page same-site XHR passthrough (`imperva_xhr_replay`).** While still on
   the embedder page, the solve replays the original request (GET *or* POST, via
   the `replay={method,body,content_type}` descriptor) as a `fetch(..., {
   credentials:'include'})` - a real-browser same-site XHR. A 2xx is the exact
   bytes a browser would get, returned to the caller as a passthrough response.
   Verified live: SubAreaSearch GET -> 200, PropertySearch_Post POST -> 200 with
   the full result set. The fetch goes without the caller's headers, so it is not
   made for a request with a login or a header of its own (`X-Api-Key`), nor for a
   GET with a body (`page_load` in the descriptor, `docs/ref-passthrough.md`): those
   go on to step 2.
2. **Cookie replay (fallback).** If the XHR can't be captured, the earned cookies
   - injected into wreq's jar and seeded into the native jar - carry the request
   on the normal retry. They replay cross-host and cross-TLS (verified live: 200
   over native-TLS and wreq).

Either way a GET or POST to the API host succeeds, and the harvested cookies keep
the rest of the session working.

> Historical note: this "Error 15" page was once misfiled as an unsolved
> *interactive checkbox* needing a clicker. It is not a challenge real users see -
> it only appeared because wafer's own solve navigated top-level to the API host.
> Building a checkbox solver would have automated defeating a self-inflicted
> block. The fix is to stop producing the non-browser request shape.

**Generalized as `solve_origin=` (any challenge type).** This origin-page solve
is no longer Imperva-only. The session-level `solve_origin=` parameter exposes
the same mechanism for **every** WAF: set it to the site's real page and the
auto-solve navigates there to earn the token, then replays the cookies to the
API host. When `solve_origin` is set it is used as the navigation target for any
challenge; the Imperva-specific `imperva_embedder` heuristic above still runs as
the fallback when `solve_origin` is None. An explicit `solve_origin` therefore
**overrides** the Imperva auto-derivation. Use it for any JSON/XHR API that can't
be top-navigated (see the README "Browser Solving" section and `llms.txt`).

### 2. TLS-stack fingerprinting -> native-TLS bypass (`wafer/_native_tls.py`)

Some Imperva deployments fingerprint the **TLS stack itself** and challenge
*every* BoringSSL client -which is what wreq is, for all Chrome/Safari/Edge
emulations. Rotating fingerprints cannot help (same TLS library), and the WAF
cookies are not the proof it wants. A generic OpenSSL client (curl, Python
stdlib) sending the bare "API client" header set (UA + Origin + Referer +
Accept, **no `Sec-Fetch-*`**) is waved through. Live: `api2.realtor.ca`.

`NativeTLSTransport` drives stdlib `http.client` over system OpenSSL to send a
**curl-byte-identical** request: `Host` first, no `Accept-Encoding: identity`,
no `Connection: close`, no `Sec-Fetch-*`/`Sec-Ch-Ua`/`Accept-Language`. (urllib
was rejected because it emits exactly those urllib tells; under WAF rate
pressure Imperva flags them, especially on POSTs.)

Wiring in the request loop (`_async.py` / `_sync.py`):

- **Trigger:** on `IMPERVA` detection (and only when `_native_tls_usable(url)`
  - the URL's route, `_egress_for(url)`, is direct or an `http://` proxy: the
  session's `proxy=`, else the environment's proxy as wreq applies it to that
  URL, NO_PROXY included - and the request has no `proxy=` of its own), probe
  the native transport once. If it
  returns a non-challenge response, **pin** the host (`_native_tls_domains`) and
  return. If it is also challenged and a `browser_solver` is set, exhaust the
  rotation budget so the next wreq attempt goes straight to the last-resort
  browser solve - fingerprint rotation can never help an Imperva TLS-stack
  challenge (Safari is BoringSSL too, and re-challenged).
- **Sticky:** a pinned host routes straight to native (wreq stays challenged in
  the free-pass state, and the WAF cookies live in the native jar). A challenge
  on a pinned host is first treated as transient rate-limiting: back off and
  retry native up to `NATIVE_MAX_RETRIES`. If it persists (the heavy reese84
  state) and a `browser_solver` is set, un-pin, exhaust rotations, and fall
  through to the wreq path -> browser solve (below). With no `browser_solver`
  (and `max_rotations>0`) the exhausted native path raises `ChallengeDetected`.
- **Rate limit:** the session's `rate_limit` paces every native hop as it paces
  wreq's (`HopPacer`, passed as `pace=` to `NativeTLSTransport.request`): the
  wait for the hop's host before it goes out, the record once its response is
  in. The first native attempt after wreq's challenged request, its redirect
  hops and its retries all wait. Before 2026-12-10 none of them waited and only
  a returned response was recorded, so with `rate_limit=6` a retry came 2-3 s
  after the attempt before it (the backoff alone).

### Heavy state: reese84 token, earned once, reused

Under heavy load the WAF revokes the OpenSSL free pass and demands the
`reese84` JS token from everyone. The browser DataDome-style escalation handles
it: `_try_browser_solve` runs a real browser - solving on the **origin page**
(`imperva_embedder`, above), never the API host directly - earns the `reese84`
token, and injects it into wreq's jar; wreq then carries the token through the
rest of the session (the token is accepted cross-TLS, verified live: a
browser-earned `reese84` replays on a plain OpenSSL connection -> 200). This is
exactly how a real browser survives heavy usage (earn the token once on the
site, replay it on every XHR). So: light usage is no-browser (the free pass or
wreq's own 302-cookie dance); heavy usage browser-solves `reese84` once and then
reuses it. Both the unpinned-trigger and pinned-sticky paths reach this same
escalation.

The earned cookies are also seeded into the native jar (`add_cookies`) so a later
native probe carries the token, but the host is **not** re-pinned to native right
after the solve: the solve only fires under escalation, where native itself is
challenged and wreq carries the token. Re-pinning would just burn the native
retry budget before falling back to wreq. The existing per-request native probe
re-pins later if/when the free pass returns. (Aside: the escalation here is
largely per-session-jar, not purely per-IP - a fresh session free-passes even
while another from the same IP is throttled, so the browser path is rarely hit.)

Properties: per-host sticky, per-session cookie jar, follows redirects (changing
the method as the wreq path does, `ref-wreq.md`, "No automatic redirect
following"), any method with a `form`/`json`/`body` body. Proxy handling: each hop resolves its own
route (`NativeTLSTransport(proxy_for=session._egress_for)`), so it leaves the
way wreq would send that URL, environment proxies and NO_PROXY included (before
2026-12-10 an environment proxy was ignored and the native request went direct
from the address the proxy hid). With no proxy or an `http://` proxy the native
path is used, and it reaches the proxy as wreq 0.13 does (measured on loopback,
2026-12-10): an https URL through a CONNECT tunnel (`Host`, then
`Proxy-Authorization`), a plain-http URL as an absolute-form request
(`GET http://host/path`) with `proxy-authorization` as its last header. Before
2026-12-10 it tunnelled plain-http URLs with CONNECT too. An IDN host goes in
punycode everywhere, as wreq sends it (`_urls.ascii_host`, UTS 46): the CONNECT
line, its `Host`, the absolute-form line, the request's `Host`, SNI and the
DNS lookup. http.client wrote the CONNECT `Host` and the request's `Host` as
raw latin-1, refused an absolute-form line past ASCII (a bare
`UnicodeEncodeError`), and encoded the rest by IDNA 2003, which made
`straße.test` `strasse.test`. The path and query go as the browser writes them
(`docs/ref-wreq.md`, "The request target"); one past ASCII used to fail the
same way. Credentials are sent
for any userinfo in the proxy URL, as wreq sends them (`user@` as `user:`,
`_proxy.proxy_authorization`), on this path, Opera Mini's and the AIA chase;
urllib's own rule sent none without a password. With a `socks://`/`https://`
proxy (which `http.client` can't tunnel without leaking the real IP), or a
route wafer cannot read, `_native_tls_usable(url)` returns False, so the
trigger skips native entirely and the challenge is handled on the proxy-aware
wreq path. A redirect hop whose route is one of those raises `ConnectionFailed`
rather than connecting directly, and so does a redirect to a scheme other than
http(s), which wreq refuses to build (`BadScheme`): until 2026-12-11 this path
sent a `ws://` or `ftp://` hop as plain HTTP, past the environment proxy (which
has no slot for the scheme) and, on the same host and port, with the
`Authorization` of an https request (loopback). A hop off https to any other
scheme drops the credentials on every transport
(`BaseSession._redirect_drops_credentials`).

A URL's own `user:password@` goes as wreq sends it: `Authorization: Basic` with
both parts percent-decoded, none when the user name is empty, and none when the
request carries an `Authorization` of its own (`_urls.split_userinfo`, shared
with Opera Mini; wreq 0.13.0 and 0.13.1 on loopback, 2026-12-11). wreq itself
sends every `Authorization` it is given (the URL's, the session's and the
request's headers, each of `auth=`, `bearer_auth=` and `basic_auth=`, an
empty option as `""` or `Bearer `; same measurement), so wafer hands it only
the one this transport sends: the request's header, else the last option
given, else the session's header, else the URL's
(`_base._one_wreq_authorization`). One wreq writes from an option or the URL
went out over HTTP/1.1 as `authorization`, past the order wafer gives (after
`Connection` for Safari and iOS Safari), where a header-given one goes as
`Authorization` in the profile's slot; the header builder now places it as a
header-given one and leaves the value to wreq, which writes it as sensitive
(HPACK never-indexed, so HTTP/2 blocks are byte-identical to before;
`BaseSession._wreq_written_authorization`, loopback captures of Chrome, Edge,
Firefox, Safari and iOS Safari over http, https HTTP/1.1 and h2, 2026-12-11).
On this path a header the caller gives as `""` is never written (an empty
`Name:` line went out, here and on Opera Mini): it keeps this path's own value
of that name off too, and an `Authorization` one keeps a URL's credentials
off, while a `Content-Type` one leaves a body's type and a `Cookie` one the
jar's cookies, as on the wreq path. The credential takes the slot the
session's own credentials take, after `User-Agent` and `Accept`, and never
goes in the
request line (absolute form included), `Host` or the cookie
jar's reading of the host. A hop to a relative `Location` keeps it, as on the
wreq path, which joins the URL the same way. Until 2026-12-11 this path sent no
credentials for it, and its jar read the host of `http://user:pw@host/` as
`user:pw@host`, so a cookie the host held (a seeded `reese84` included) never
went to such a URL.

## Gotchas

- `Emulation` profiles cannot escape this: every wreq profile is BoringSSL.
- Replaying the WAF cookies through wreq does **not** help -verified: curl's
  freshly-earned `visid_incap`/`nlbi`/`incap_ses` cookies still 403 on wreq.
- The native bypass depends on the WAF giving non-browser clients a free pass.
  When it doesn't (e.g. appdev.pwc.com serves the reese84 interstitial to curl
  too), the probe is correctly *not* pinned and the browser solver takes over.
- Do not rapid-fire: api2 escalates to a rate-based reese84 page that challenges
  even OpenSSL; it recovers after a cooldown, and the sticky path backs off.
