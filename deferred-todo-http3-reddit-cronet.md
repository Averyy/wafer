# TODO: HTTP/3 for the Reddit app route, contributed to wreq (rnet)

**Owner:** wafer, with the work done upstream in `0x676e67/wreq`, `wreq-util`
and `wreq-python`.
**Status:** OPEN, not started. Research done 2026-10-31. Decision: contribute
HTTP/3 to wreq instead of building a QUIC transport of our own, and scope it
to what the Reddit app sends.

## Why

The Reddit Android app's GraphQL client is its embedded Cronet
(`libcronet.143.0.7445.0.so`, app 2026.44.0). Cronet adds the GraphQL host to
its QUIC hints, so the app reaches `gql-fed.reddit.com` over HTTP/3 from the
first request. The hint list is in decompiled `defpackage/die.java`, which
adds the host of the GraphQL URI.

wafer sends the same request over TCP with an exact Cronet 143 ClientHello and
Cronet's HTTP/2 header layout. That is what the app sends when UDP is blocked.
It is served today, and nothing shows Reddit or Fastly scoring it. The goal
here is fidelity: send what the app sends on a normal network.

## What the app sends (the target)

The capture was taken on 2026-10-31: app 2026.44.0 on an Android 16 emulator,
read with `tshark`. Its frames 14267 and 14268 are the two QUIC Initials to
`gql-fed.reddit.com` (Fastly, 151.101.65.140). The capture file is a session
scratchpad that may be gone:

```
/private/tmp/claude-501/-Users-avery-Code-wafer/7e991ba8-4cff-4e99-9d4e-1806484b0726/scratchpad/cap/boot36.pcap
```

Re-capture with the recipe in `docs/ref-reddit.md` (Maintenance); the AVD
`reddit36` and SDK are installed. Facts:

- **Packets.**
  - Two Initial datagrams, each a 1250-byte UDP payload, padded.
  - Packet numbers 1 and 2 (not 0), packet-number length 2.
  - QUIC version 1, DCID 8 bytes, SCID 0 bytes.
- **CRYPTO layout.**
  - The ClientHello (1699 bytes, mostly the ML-KEM key share) is split into
    23 CRYPTO frames at out-of-order offsets across both datagrams.
  - PING and PADDING frames of varied lengths are interleaved between them.
  - A stock QUIC stack sends one in-order CRYPTO frame. This is the hardest
    part to reproduce.
- **TLS inside QUIC.**
  - Cipher suites: `1301, 1302, 1303`. Only TLS 1.3 offered, and no TLS
    GREASE.
  - Extensions in wire order:
    1. `supported_groups` (X25519MLKEM768, x25519, secp256r1, secp384r1)
    2. `server_name`
    3. `application_settings` 17613 (new ALPS codepoint, `h3`)
    4. `psk_key_exchange_modes`
    5. `compress_certificate` (brotli only)
    6. `supported_versions` (TLS 1.3)
    7. `encrypted_client_hello` 65037: GREASE, HKDF-SHA256/AES-128-GCM,
       config id 208, 186 bytes
    8. `quic_transport_parameters` (57)
    9. `key_share` (X25519MLKEM768 1216 bytes plus x25519 32 bytes)
    10. ALPN `h3`
    11. `signature_algorithms`: `0403, 0804, 0401, 0503, 0805, 0501, 0806,
        0601, 0201`
  - JA4 `q13d0311h3_55b375c5d22e_653d80c3fe9d`; JA4_r
    `q13d0311h3_1301,1302,1303_000a,000d,001b,002b,002d,0033,0039,44cd,fe0d_0403,0804,0401,0503,0805,0501,0806,0601,0201`.
- **QUIC transport parameters,** in wire order:
  1. `google_quic_version` (0x4752) = 1
  2. `max_udp_payload_size` 1472
  3. `initial_max_stream_data_bidi_local` 6291456
  4. `max_idle_timeout` 30000
  5. `initial_max_data` 15728640
  6. `initial_max_stream_data_uni` 6291456
  7. GREASE id (here `0x6994fa0c8945487`) with a 7-byte random value
  8. `initial_max_stream_data_bidi_remote` 6291456
  9. `initial_max_streams_bidi` 100
  10. `initial_source_connection_id` (empty)
  11. `version_information`: chosen 1, available `0xda7a7a4a` (GREASE) and 1
  12. `initial_max_streams_uni` 103
  13. `max_datagram_frame_size` 65536

  No `google_connection_options` ("ORIG") and no `initial_rtt`. This is NOT
  desktop Chrome, which carries ORIG and no `google_quic_version`. No existing
  Chrome QUIC profile we found matches it, so we need our own Cronet 143
  profile.
- **Unknown,** because it's encrypted or only one sample was captured:
  - HTTP/3 SETTINGS, QPACK settings, control/QPACK stream order, and the
    request header block.
  - Whether the extension order and transport-parameter order are shuffled
    per connection.

  Read the first from Chromium 143's `//net/quic` and quiche source. That's
  the same approach that settled `content-length` and `priority` for HTTP/2.
  Note that Chromium sends request priority on QUIC differently from HTTP/2.
  Settle the second by capturing several connections (`pm clear` and relaunch).

## State of wreq (verified 2026-10-31)

- **Python.** `wreq-python` 0.13.0 is the latest release. It binds Rust wreq
  0.16.1 without HTTP/3; Python only has the enum values (`Version.HTTP_3`,
  `AlpnProtocol.HTTP3`, `AlpsProtocol.HTTP3`).
- **Rust.** wreq 0.16.3 (2026-10-30) has no HTTP/3 on main.
- **The `http3` branch of `0x676e67/wreq`** is the starting point.
  - Contributor `tahmid-23` merged PR #1130 "http3 support" into it on
    2026-04-02, not into main. Its last commit is 2026-05-22, and it is about
    176 commits behind main.
  - It is built on the maintainer's forks `0x676e67/quinn`, `0x676e67/h3`
    (commits 2026-10-13 "pseudo-header order", 2026-10-27 "settings order and
    experimental settings") and `0x676e67/quinn-btls` (BoringSSL).
  - `Http3Options` exposes:
    - HTTP/3 SETTINGS and their order, and pseudo-header order;
    - the transport-parameter list with order, custom parameters, GREASE and
      shuffle;
    - connection-id lengths;
    - a QUIC ClientHello (curves, sigalgs, extension permutation, cert
      compression, ALPS new codepoint, ECH GREASE);
    - a connection pool.
  - Code: `src/client/core/proto/http3.rs`, `src/client/h3_client/connect.rs`.
- **wreq-util** PR #80, on its own `http3` branch, has a desktop Chrome QUIC
  profile (`chrome/http3.rs`): ORIG (0x3128), no `google_quic_version`,
  SETTINGS `1:65536;6:262144;7:100;51:1` plus GREASE.
- **Maintainer statements, both old:**
  - wreq #676 (2025-06-04): "the http3 plan is not supported yet."
  - wreq-python #174 (2025-03-29): a big project, unlikely soon without
    donations.
- **Not yet checked:** whether the quinn fork can start packet numbers at 1,
  pad Initials to 1250, use DCID 8 / SCID 0, and split CRYPTO frames out of
  order with PING/PADDING interleaved. Read its packet packer first; that
  decides how much of the work is ours.

## Plan

1. **Ask upstream first.** Open an issue on `0x676e67/wreq`: is the `http3`
   branch headed for main, and would the maintainer take help? Offer:
   - rebasing it onto main;
   - packet-layout options;
   - a Python binding;
   - a Cronet/Android profile.

   The maintainer has asked for sponsorship for HTTP/3 before, so consider
   offering it.
2. **Gap list.** Compare the branch's Initial with the target above, field by
   field. Expected gaps:
   - packet number starting at 1;
   - 1250-byte Initial padding;
   - DCID 8 / SCID 0;
   - CRYPTO splitting and order, with interleaved PING/PADDING;
   - `google_quic_version` as a transport parameter;
   - `version_information` with GREASE;
   - a GREASE transport parameter with a random-length value.
3. **Upstream PRs.**
   - The packet-layout pieces go to the quinn fork.
   - The options that drive them go to wreq's `Http3Options`.
   - The `Http3Options` binding goes to wreq-python, along with a client or
     request option to use HTTP/3 directly. Cronet's QUIC hint means
     HTTP/3-first, with no Alt-Svc discovery.
   - A Cronet 143 Android profile goes either into wreq-util or into wafer
     (`cronet_emulation()` next to the existing one) if the binding lets
     wafer pass `Http3Options` itself.
4. **wafer.**
   - The Reddit GraphQL client tries HTTP/3 and falls back to the current
     HTTP/2 request when UDP fails, as Cronet does.
   - Keep HTTP/2 when a proxy is set: an HTTP CONNECT proxy cannot carry UDP.
     SOCKS5 UDP ASSOCIATE or MASQUE are later work.
   - Honor `resolve=` pins and the timeouts.
   - Update `docs/ref-reddit.md` and `CLAUDE.md`'s wreq-upgrade checklist.
5. **Milestone (proof).** Send one request to `gql-fed.reddit.com`. Its
   Initial pair, decrypted with `tshark`, must match the target:
   - the JA4;
   - the 13 transport parameters and their order;
   - DCID 8 / SCID 0;
   - packet numbers 1 and 2;
   - two 1250-byte datagrams;
   - a comparable CRYPTO layout.

   Then the request header block, and `PostComments` must return 200.

## Optional check before investing

Send the same GraphQL request over HTTP/3 with an existing client and compare
the result with today's HTTP/2: status, payload and refusals. koon or
curl_cffi in an isolated `uv` environment would do; installing either needs
approval.

If the results are the same, HTTP/3 buys fidelity only, and this todo can
wait for wreq to ship it. If HTTP/3 changes what Reddit serves, it moves up.

## Alternatives considered and set aside

- **Our own Rust crate plus Python binding.** koon shows it is feasible, but
  it took one maintainer about 8 months, needs a three-OS wheel matrix, and
  risks a second BoringSSL in the process.
- **koon** (`scrape-hub/koon`, MIT, Python wheels). It claims full Chrome,
  Firefox and Safari QUIC fidelity, but has no proxy support on HTTP/3 and no
  Cronet profile.
- **curl_cffi / curl-impersonate.** Mature HTTP/3 fingerprints, but it pads
  Initials to 1200 instead of 1250, used 20-byte CIDs, and cannot split the
  ClientHello. It is also a second TLS stack next to wreq's.
- **uquic** (Go). The finest control over Initial layout, but Go only, so it
  would need a sidecar.
- **aioquic.** No ML-KEM, ECH or ALPS, and fixed transport parameters.
- Any of these would add a dependency. `CLAUDE.md` allows only `wreq` and
  `cryptography` in core plus the `[browser]` extra, and HTTP/3 needs no
  browser. Going through wreq keeps the dependency list unchanged.

## Evidence on value

- No primary source shows a WAF or CDN penalizing a client for missing
  HTTP/3. Browsers make their first request over HTTP/2.
- Cloudflare publishes an aggregate `h2h3_ratio_1h` JA4 signal per
  fingerprint, not a per-client rule.
- Vendor claims that "a client that never upgrades stands out" come with no
  demonstrated blocks.
- The residual risk is narrow: impersonating an app whose real client
  speaks HTTP/3 on its first request (exactly the Reddit case), and long
  sessions where Alt-Svc is already known.

## Sources

- wreq PR #1130 (http3 branch): https://github.com/0x676e67/wreq/pull/1130
- wreq-python #174: https://github.com/0x676e67/wreq-python/issues/174
- wreq #676 (2025-06-04): https://github.com/0x676e67/wreq/issues/676
- Forks: https://github.com/0x676e67/quinn, https://github.com/0x676e67/h3,
  https://github.com/0x676e67/quinn-btls
- koon: https://github.com/scrape-hub/koon
- curl-impersonate QUIC gaps (padding 1200 vs 1250, ORIG on desktop Chrome
  156): lexiforest/curl-impersonate issues #298, #303, #366
- uquic: https://github.com/refraction-networking/uquic
- Cloudflare JA4 signals: https://blog.cloudflare.com/ja4-signals
- `docs/ref-reddit.md`: the HTTP/2 Cronet match, the QUIC non-reproduction
  note, and the capture recipe.
