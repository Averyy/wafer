# Make `""` headers follow one rule on every header-building path

Deferred 2026-12-11 (not for 0.8.0).

wafer builds headers two ways: it writes the whole request (any http:// URL except `DART`, `SAFARI`, Opera Mini,
native TLS), or it lays the request's headers over wreq's client-level set (Chrome, Edge and Firefox over https,
`IOS_SAFARI` over https, embed mode over https, `DART`). A request's `""` removes profile and session headers on
the first path but not the second, so llms.txt needs six lines to state it (measured on 1008 loopback captures,
breakdown in docs/ref-wreq.md, Cookie Jar section).

Why deferred: the second path is the main wire path; removing one default there means per-request
`default_headers=False` and re-adding the rest in the profile's order, which touches every Chrome https request's
HTTP/2 header block. It needs byte-for-byte HTTP/2 captures per profile before and after, and live checks.

Goal: a request's `""` removes that header whatever set it (profile, session, caller), on every path, so the rule is
one line.
