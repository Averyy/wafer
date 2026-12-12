"""Roots wafer leaves out of the system trust store it hands to wreq.

emSign ECC Root CA - G3 still ships in macOS 26.6's system roots, but
intermediates under it had their private keys published, and wreq checks no
revocation (RUSTSEC-2026-0383). AAA Certificate Services cross-certified
those intermediates and also ships there. The fixtures are those public roots
as macOS ships them.
"""

import hashlib
import pathlib
import subprocess
import sys

import pytest

from wafer._base import _DISTRUSTED_ROOT_KEYS, _without_distrusted_roots

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_EMSIGN_G3 = (_FIXTURES / "emsign_ecc_root_ca_g3.pem").read_bytes()
_AAA = (_FIXTURES / "aaa_certificate_services.pem").read_bytes()


def test_the_keys_are_the_compromised_roots():
    assert [hashlib.sha256(k).hexdigest() for k in _DISTRUSTED_ROOT_KEYS] == [
        # emSign ECC Root CA - G3, the advisory's root
        "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782",
        # AAA Certificate Services, which cross-certified its intermediates
        "bd153ed7b0434f6886b17bce8bbe84ed340c7132d702a8f4fa318f756ecbd6f3",
    ]


@pytest.mark.skipif(sys.platform != "darwin", reason="needs the macOS roots")
@pytest.mark.parametrize("root", [_EMSIGN_G3, _AAA], ids=["emsign-g3", "aaa"])
def test_distrusted_root_is_dropped_and_the_rest_kept(root):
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
    assert root not in other
    filtered = _without_distrusted_roots(other + root)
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
        assert not any("AAA Certificate Services" in s for s in subjects)


def test_a_bundle_with_non_ascii_comments_still_loads(monkeypatch):
    # Fedora/RHEL bundles carry non-ASCII in comments; the context build
    # raised TypeError on them.
    import wafer._base as base

    monkeypatch.setattr(
        base, "_SYSTEM_CERT_PEMS", b"# Autorit\xc3\xa9 \xff\n" + _EMSIGN_G3
    )
    context = base._system_ssl_context()
    assert len(context.get_ca_certs()) == 1


def _self_signed(name: str) -> bytes:
    """A throwaway self-signed certificate, DER."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_windows_without_certifi_reads_its_root_store_filtered(monkeypatch):
    # With no stack to filter, native TLS and Opera Mini took Python's
    # default context, which reads this store unfiltered, and wreq 0.13.0
    # its bundled roots, which still hold emSign ECC Root CA - G3. Not
    # measured on Windows: the store is a fake of ssl.enum_certificates.
    import ssl

    import wafer._base as base

    trusted, email_only, disallowed = (
        _self_signed(n) for n in ("trusted", "email only", "disallowed")
    )
    store = {
        "ROOT": [
            (trusted, "x509_asn", True),
            (ssl.PEM_cert_to_DER_cert(_EMSIGN_G3.decode()), "x509_asn", True),
            (email_only, "x509_asn", {"1.3.6.1.5.5.7.3.4"}),
            (disallowed, "x509_asn", True),
        ],
        "Disallowed": [(disallowed, "x509_asn", True)],
    }
    monkeypatch.setattr(base.platform, "system", lambda: "Windows")
    monkeypatch.setitem(sys.modules, "certifi", None)  # not installed
    monkeypatch.setattr(ssl, "enum_certificates", store.__getitem__, raising=False)
    stack = base._without_distrusted_roots(base._load_system_cert_pems())
    assert stack is not None
    assert stack.count(b"BEGIN CERTIFICATE") == 1
    assert ssl.DER_cert_to_PEM_cert(trusted).encode() in stack
