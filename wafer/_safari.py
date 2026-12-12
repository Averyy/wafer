"""Safari 26.6.2 identity: TLS options, H2 options, and header profile.

TLS from Safari 26.6.2 on an M4 MacBook (macOS 26.6.2) as the pingly.us.kg
echo saw it over the public internet, 2026-12-10, cold connection: JA4
t13d2014h2_a09f3c656075_f87c85e88c23. Twenty cipher suites in Safari's order
(the 3DES ones included), ML-DSA signature algorithms first,
X25519MLKEM768/X25519/P-256/P-384 with X25519MLKEM768 and X25519 key shares,
session ticket, OCSP, SCT and zlib certificate compression, no padding, ECH or
ALPS. GREASE is the first and last extension and the others are permuted per
connection, as BoringSSL's ``permute_extensions`` does, so JA3 changes from
one connection to the next and JA4 does not. pingly.us.kg on port 443 saw
this one. A later connection to a server resumes the session it gave and adds
pre_shared_key after the closing GREASE (t13d2015h2_a09f3c656075_de2ff5557b0e,
Safari's own resumed connection to pingly.us.kg, 2026-12-10). On 2026-12-11
a wreq client built from this identity's TLS and HTTP/2 options and headers
(not a wafer session) matched both at pingly.us.kg, and a wafer session's
cold and resumed connections matched both on a local TLS server. Until then
this identity kept no session and every connection went out cold. The
same Safari sent a different, fixed classic shape to a private LAN
address on a port other than 443 (which of the two selects it was not
separated), and real iPhone Safari 26.5.2 sends that classic shape to the
public tls.peet.ws (docs/ref-ios.md), so it is not LAN-only.

H2 akamai_fingerprint 2:0;3:100;4:6291456;9:1|8290305|0|m,s,a,p, unchanged
from Safari 26.2/26.3 (2026-02-23) and matched again on 26.6.2. The header
set below is the typed navigation's, from 26.2/26.3, which WebKit 26.6.2
sends the same (WKWebView, 2026-12-11); every other kind of https request goes
as WebKit 26.6.2 sent it from a fresh view (``BaseSession._safari_https_headers``,
docs/ref-sec-fetch.md), and plain http in Safari's measured HTTP/1.1 shape
(``BaseSession``).

Uses wreq with custom TlsOptions (not Emulation). TlsOptions overrides
Emulation entirely; they cannot be combined.
"""

import logging
import random

import wreq
from wreq import http2
from wreq.tls import (
    AlpnProtocol,
    CertificateCompressionAlgorithm,
    KeyShare,
    TlsOptions,
    TlsVersion,
)

logger = logging.getLogger("wafer")

# The Safari version presented, the one the TLS shape below was measured on.
_VERSIONS = ["26.6.2"]
_VERSION_WEIGHTS = [1]

# Wire order, Safari 26.6.2 (BoringSSL names).
_CIPHER_SUITES = (
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES256-SHA",
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-RSA-AES256-SHA",
    "ECDHE-RSA-AES128-SHA",
    "AES256-GCM-SHA384",
    "AES128-GCM-SHA256",
    "AES256-SHA",
    "AES128-SHA",
    "ECDHE-ECDSA-DES-CBC3-SHA",
    "ECDHE-RSA-DES-CBC3-SHA",
    "DES-CBC3-SHA",
)

_SIGNATURE_ALGORITHMS = (
    "mldsa44",
    "mldsa65",
    "mldsa87",
    "ecdsa_secp256r1_sha256",
    "rsa_pss_rsae_sha256",
    "rsa_pkcs1_sha256",
    "ecdsa_secp384r1_sha384",
    "rsa_pss_rsae_sha384",
    "rsa_pkcs1_sha384",
    "rsa_pss_rsae_sha512",
    "rsa_pkcs1_sha512",
)


class SafariIdentity:
    """Safari 26.6.2 (macOS, Apple silicon) identity: TLS, H2, and headers.

    Constructed once per session. Version and locale are fixed for the
    session lifetime (like a real browser instance).
    """

    def __init__(self, locale: str = "us"):
        self._locale = locale
        self._version = random.choices(
            _VERSIONS, weights=_VERSION_WEIGHTS, k=1
        )[0]
        logger.debug(
            "Safari identity: version=%s, locale=%s",
            self._version, self._locale,
        )

    @property
    def user_agent(self) -> str:
        return (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) "
            f"Version/{self._version} Safari/605.1.15"
        )

    def tls_options(self) -> TlsOptions:
        """Safari 26.6.2's ClientHello (module docstring)."""
        return TlsOptions(
            cipher_list=":".join(_CIPHER_SUITES),
            # Otherwise BoringSSL sends its own TLS 1.3 list, in an order that
            # depends on the CPU's AES support.
            preserve_tls13_cipher_list=True,
            sigalgs_list=":".join(_SIGNATURE_ALGORITHMS),
            min_tls_version=TlsVersion.TLS_1_2,
            max_tls_version=TlsVersion.TLS_1_3,
            alpn_protocols=[AlpnProtocol.HTTP2, AlpnProtocol.HTTP1],
            certificate_compression_algorithms=[
                CertificateCompressionAlgorithm.ZLIB,
            ],
            enable_ocsp_stapling=True,
            enable_signed_cert_timestamps=True,
            grease_enabled=True,
            # No extension_permutation: that fixes one order, and Safari
            # 26.6.2 draws a new one per connection (GREASE stays first and
            # last), which is what BoringSSL does without it.
            permute_extensions=True,
            curves_list="X25519MLKEM768:X25519:P-256:P-384",
            key_shares=[KeyShare.X25519_MLKEM768, KeyShare.X25519],
            # The client's TLS session cache (despite the stub's "PSK cipher
            # suites"): the next connection to a server resumes the session it
            # gave, with pre_shared_key after the closing GREASE, as Safari's
            # does. Without it every connection went out cold.
            pre_shared_key=True,
        )

    def http2_options(self) -> wreq.Http2Options:
        """Safari 26.6.2's HTTP/2 settings (module docstring)."""
        so = wreq.SettingsOrder(
            wreq.SettingId.ENABLE_PUSH,
            wreq.SettingId.MAX_CONCURRENT_STREAMS,
            wreq.SettingId.INITIAL_WINDOW_SIZE,
            wreq.SettingId.NO_RFC7540_PRIORITIES,
        )
        po = http2.PseudoOrder(
            http2.PseudoId.METHOD,
            http2.PseudoId.SCHEME,
            http2.PseudoId.AUTHORITY,
            http2.PseudoId.PATH,
        )
        return wreq.Http2Options(
            enable_push=False,
            max_concurrent_streams=100,
            initial_window_size=6291456,
            initial_connection_window_size=8355840,  # 8290305 + 65535
            no_rfc7540_priorities=True,
            settings_order=so,
            headers_pseudo_order=po,
        )

    def client_headers(self) -> dict[str, str]:
        """Safari's typed https navigation, in its order: the session's set,
        from which BaseSession builds each request's whole set.

        Safari omits: sec-ch-ua (all variants), Sec-Fetch-User,
        Cache-Control, and over https Upgrade-Insecure-Requests (unless a
        redirect from plain http led there). Each kind of request has its own
        order, and a plain http:// request its own set (BaseSession).
        """
        if self._locale == "ca":
            accept_language = "en-CA,en-US;q=0.9,en;q=0.8"
        else:
            accept_language = "en-US,en;q=0.9"

        # Safari 26.6.2 offers zstd over https (its CORS fetch, 2026-12-10).
        accept_encoding = "gzip, deflate, br, zstd"

        return {
            "Sec-Fetch-Dest": "document",
            "User-Agent": self.user_agent,
            "Accept": (
                "text/html,application/xhtml+xml,"
                "application/xml;q=0.9,*/*;q=0.8"
            ),
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-Mode": "navigate",
            "Accept-Language": accept_language,
            "Priority": "u=0, i",
            "Accept-Encoding": accept_encoding,
        }
