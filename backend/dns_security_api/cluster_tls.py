"""Private PKI for the cluster. Only public keys cross the enrollment boundary."""
import ssl
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage
from cryptography.x509.oid import NameOID

LEAF_DAYS = 90
RENEW_DAYS = 30


def keypair():
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()


def public(key):
    return ser.load_pem_private_key(key.encode(), None).public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()


def cert(pem):
    return x509.load_pem_x509_certificate(pem.encode())


def expiry(pem):
    return int(cert(pem).not_valid_after_utc.timestamp())


def due(pem, days=RENEW_DAYS):
    return cert(pem).not_valid_after_utc <= datetime.now(UTC) + timedelta(days=days)


def issue(authority, name, pem, address=None, *, root=False):
    now = datetime.now(UTC)
    key = ser.load_pem_private_key(authority["key"].encode(), None)
    pk = ser.load_pem_public_key(pem.encode())
    if not isinstance(pk, ec.EllipticCurvePublicKey) or not isinstance(pk.curve, ec.SECP256R1):
        raise TypeError("invalid cluster public key")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer = subject if root else cert(authority["cert"]).subject
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
               .public_key(pk).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5))
               .not_valid_after(now + timedelta(days=3650 if root else LEAF_DAYS))
               .add_extension(x509.BasicConstraints(ca=root, path_length=0 if root else None), True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(pk), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
               .add_extension(x509.KeyUsage(not root, False, False, False, False, root, root, False, False), True))
    if not root:
        builder = builder.add_extension(x509.ExtendedKeyUsage(
            [Usage.SERVER_AUTH if address else Usage.CLIENT_AUTH]), False)
        if address:
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(IPv4Address(address))]), False)
    return builder.sign(key, hashes.SHA256()).public_bytes(ser.Encoding.PEM).decode()


def authority(name):
    ca = {"key": keypair()}
    ca["cert"] = issue(ca, name, public(ca["key"]), root=True)
    return ca


def context(ca, identity=None, server=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=ca)
    if server:
        # Only enrollment accepts an anonymous client. All other calls pin its registered key.
        ctx.verify_mode = ssl.CERT_OPTIONAL
        ctx.num_tickets = 0
    if identity:
        with TemporaryDirectory() as path:
            bundle = Path(path) / "identity.pem"
            bundle.touch(mode=0o600)
            bundle.write_text(identity["key"] + identity["cert"])
            ctx.load_cert_chain(bundle)
    return ctx


def peer_key(der):
    return x509.load_der_x509_certificate(der).public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
