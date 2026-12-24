# Wafer

Anti-detection HTTP client for Python. Wraps wreq with opinionated defaults for TLS fingerprinting, challenge detection/solving, cookie caching, retry, and rate limiting.

## Commands

```bash
uv venv && uv pip install -e ".[dev]"
uv run ruff check wafer/ tests/          # --fix to repair
uv run pytest tests/ -x -q
uv run python -m wafer.browser.mousse    # mouse recorder / labeler
```

**Run ruff and the tests before every commit.**

## Debugging and testing

- **Never blame IP blocks, rate limits or network bans.** If a site works in a normal browser it must work in wafer: the bug is in wafer's fingerprinting, solver or request handling.
- Test wafer behavior (links, WAF challenges, solvers) with wafer itself, never with fetchaller.
- Never rapid-fire a real site: one request at a time, 5+ seconds apart, stop when blocked. Exception: deliberately triggering a challenge to verify a solver.
- A manual smoke test passes only if the behavior was observed on the real site. A challenge that does not trigger is untestable, not passed. Mocks don't count.
- Test sites and their upkeep rules: `docs/site-list.md`.

## Conventions

- No `from __future__ import annotations`
- Log via `logging.getLogger("wafer")`, never `print()`
- wreq's `Emulation` enum is the source of truth for browser fingerprints. Default to the newest Chrome profile, presented as the newest release measured wire-identical to it (`_WIRE_IDENTICAL_RELEASES` in `wafer/_fingerprint.py`)
- Since wreq 0.13.1 an unknown kwarg to a client, a request, `TlsOptions`, `Http1Options`/`Http2Options` or a `Proxy` factory raises `TypeError` (0.13.0 dropped it silently), but an accepted kwarg can still do nothing on the wire: verify options there. wafer refuses request kwargs outside `_WREQ_REQUEST_KWARGS` itself
- Every wreq client wafer builds gets `proxies=` or `no_proxy=True` (`BaseSession._wreq_proxy_kwargs`): given neither, wreq reads the OS proxy settings, which no other transport follows
- **Before upgrading wreq, or when Chrome stable moves past the presented version**, follow "Upgrading" in `docs/ref-wreq.md`
- Solver docs are `docs/ref-*.md`, one per WAF. Read `docs/ref-tls-chain.md` before touching `wafer/_aia.py`: several checks look redundant and are not, and it records the "hardening" ideas reverted for breaking real sites
- Mousse changes update both `wafer/browser/mousse/README.md` and `README.md`
- Reddit JSON reads use the Android app API (`wafer/_reddit_app.py`, `docs/ref-reddit.md`). Refresh `_APP_RELEASES` (real Play releases) as it ages. Never name third-party projects the recipe was learned from

## Browser hardening

- Chromium launch flags live only in `hardened_launch_config()` (except the one feature `_driver_preload.js` adds to Playwright's own list, `docs/ref-headless.md`), and per-page CDP commands only in `_page_hardening_commands` / `_child_target_commands`. `BrowserSolver` and external callers share them; never re-inline a copy, since a drifted browser gets different answers that then look like facts about the site
- Flag changes update the tables in `docs/ref-headless.md`
- After touching either, run `tests/test_headless_leaks.py` (`WAFER_LIVE=1`, macOS)
- `wafer/browser/_driver_preload.js` patches Patchright internals. Patchright is capped in `pyproject.toml`: raising it needs `tests/test_hardened_launch.py::TestHardenedDriverEnv`, that live suite and live solves including Alibaba's slider (see "Patchright 1.64 and the version cap" in `docs/ref-headless.md`)

## llms.txt

The guide for LLMs writing code that **uses** wafer. Update it when public API, session params, response fields, errors, challenge types, profiles or solver features change.

- **Include:** types and defaults, concurrency safety, lifecycle, what raises what and when, feature interactions, scoping (session, hostname, domain), silent-bug gotchas
- **Exclude:** marketing, release history, dates, measurements and evidence (those go in `docs/ref-*.md`), why something was built, internals, contributor workflows, file layout. State each fact once

## Dependencies

Exactly two install modes: `wafer-py` and `wafer-py[browser]`. **Never add another extra.** Anything needed for browser or model-based solving goes in `[browser]`. Core stays `wreq` and `cryptography` (the latter for AIA chasing).

## What NOT to build

- Proxy rotation or pooling: just accept a proxy URL
- HTML parsing: wafer is an HTTP client, not a scraper
- A CLI: library only
- Batch or parallel request helpers, or adaptive concurrency: callers manage that

## Releasing

The version comes from git tags (`hatch-vcs`); never hardcode it. Add the `CHANGELOG.md` entry, then tag the next sequential version: `git tag vX.Y.Z && git push origin vX.Y.Z`. `publish.yml` tests, builds, publishes to PyPI and publishes the GitHub Release (a prepared draft's notes are preserved). Documentation-only changes do not get a release.
