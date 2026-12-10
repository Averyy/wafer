"""Roots wafer leaves out of the system trust store it hands to wreq.

emSign ECC Root CA - G3 still ships in macOS 26.6's system roots, but
intermediates under it had their private keys published, and wreq checks no
revocation (RUSTSEC-2026-0383). The fixture is that public root as macOS
ships it.
"""

import hashlib
import pathlib
import subprocess
import sys

import pytest

from wafer._base import _DISTRUSTED_ROOT_KEYS, _without_distrusted_roots

_EMSIGN_G3 = (
    pathlib.Path(__file__).parent / "fixtures" / "emsign_ecc_root_ca_g3.pem"
).read_bytes()


def test_the_key_is_the_one_the_advisory_names():
    assert [hashlib.sha256(k).hexdigest() for k in _DISTRUSTED_ROOT_KEYS] == [
        "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782"
    ]


@pytest.mark.skipif(sys.platform != "darwin", reason="needs the macOS roots")
def test_distrusted_root_is_dropped_and_the_rest_kept():
    system = subprocess.run(
        [
            "security",
            "find-certificate",
            "-a",
            "-p",
            "/System/Library/Keychains/SystemRootCertificates.keychain",
        ],
        capture_output=True,
        check=True,
    ).stdout
    end = b"-----END CERTIFICATE-----"
    other = system.split(end, 1)[0] + end + b"\n"
    assert _EMSIGN_G3 not in other
    filtered = _without_distrusted_roots(other + _EMSIGN_G3)
    assert filtered.count(b"BEGIN CERTIFICATE") == 1
    assert other.strip() in filtered
    assert _without_distrusted_roots(other) is other


@pytest.mark.skipif(sys.platform != "darwin", reason="needs the macOS roots")
def test_the_openssl_transports_trust_the_same_filtered_roots():
    # Native TLS and Opera Mini read OpenSSL's own bundle before, which
    # still carried the root.
    from wafer._native_tls import NativeTLSTransport
    from wafer._opera_mini import OperaMiniIdentity

    for context in (NativeTLSTransport()._ctx, OperaMiniIdentity()._ssl_ctx):
        subjects = [str(cert.get("subject")) for cert in context.get_ca_certs()]
        assert subjects
        assert not any("emSign ECC Root CA - G3" in s for s in subjects)


def test_a_bundle_with_non_ascii_comments_still_loads(monkeypatch):
    # Fedora/RHEL bundles carry non-ASCII in comments; the context build
    # raised TypeError on them.
    import wafer._base as base

    monkeypatch.setattr(
        base, "_SYSTEM_CERT_PEMS", b"# Autorit\xc3\xa9 \xff\n" + _EMSIGN_G3
    )
    context = base._system_ssl_context()
    assert len(context.get_ca_certs()) == 1
