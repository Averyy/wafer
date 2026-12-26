# Generic solves wait up to half their budget for network idle on a page back on the requested origin

Deferred 2026-12-11 (Avery: go with the recommendation; not for 0.8.0).

When a `generic_js` solve ends on a page of the requested origin, `_wait_for_generic` still waits for network
idle, up to half the handler's budget (about 40 s), before the passthrough rules run. Pages with endless
trackers (eBay's results page) never go idle, so the solve takes the whole wait though the page is ready.
0.8.0 ends the wait early in two cases only: a page settled on another origin (5 s) and eBay's splash landing
on its `ru=` page.

Why deferred: shortening it changes the timing of every generic solve; some challenges run their script on the
same page and reload it, and the wait is what lets them finish. A change needs live solves on each WAF that
reaches the generic path (old vs new), within per-site budgets.

Idea to measure: end the wait once the main frame's document is the requested URL, `readyState` complete,
no navigation pending, `detect_challenge` clean on the DOM, and nothing new for a few seconds.

Done for one case on 2026-12-25: a page Cloudflare shows without a challenge, once it has a `cf_clearance`
(`docs/ref-cloudflare.md`, "A `cf_clearance` that passed no challenge").
