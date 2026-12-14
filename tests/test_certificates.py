"""HTTPS certificate validation and rollback boundaries."""
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException

from dns_security_api import certificates


def pair(*, expires_in=30):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "panel.example")])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=10))
        .not_valid_after(datetime.now(UTC) + timedelta(days=expires_in))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("panel.example")]), critical=False)
        .sign(key, hashes.SHA256()))
    return (certificate.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode())


class CertificateTests(unittest.TestCase):
    def test_pair_metadata_and_mismatch_or_expiry_are_rejected(self):
        pem, key = pair()
        bundle, private, info = certificates.prepare(certificates.CertificateInput(certificate_pem=pem, private_key_pem=key))
        self.assertEqual(info["dns_names"], ["panel.example"])
        self.assertGreater(info["days_remaining"], 0)
        self.assertIn(b"BEGIN PRIVATE KEY", private)
        self.assertIn(b"BEGIN CERTIFICATE", bundle)
        other = pair()[1]
        with self.assertRaises(HTTPException) as mismatch:
            certificates.prepare(certificates.CertificateInput(certificate_pem=pem, private_key_pem=other))
        self.assertEqual(mismatch.exception.detail, "tls_key_mismatch")
        expired, expired_key = pair(expires_in=-1)
        with self.assertRaises(HTTPException) as expiry:
            certificates.prepare(certificates.CertificateInput(certificate_pem=expired, private_key_pem=expired_key))
        self.assertEqual(expiry.exception.detail, "tls_certificate_expired")

    def test_bridge_state_never_returns_private_key_and_does_not_follow_new_revision(self):
        pem, key = pair()
        with TemporaryDirectory() as root:
            status = Path(root)
            (status / "status.json").write_text(__import__("json").dumps({
                "state": "active", "active_revision": "abc",
                "certificate_pem": "Bag Attributes\n    friendlyName: panel.example\n" + pem,
                "private_key_pem": key, "updated_at": datetime.now(UTC).isoformat()}))
            with patch.object(certificates, "STATUS_DIR", status):
                result = certificates.state()
            self.assertEqual(result["revision"], "abc")
            self.assertNotIn("private_key_pem", str(result))
            self.assertEqual(result["certificate"]["dns_names"], ["panel.example"])


if __name__ == "__main__":
    unittest.main()
