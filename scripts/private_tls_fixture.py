"""Create disposable TLS identities for isolated protocol peers."""
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import re


def _directory(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("an existing private directory is required")


def write_private(path: Path, data: bytes) -> None:
    _directory(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= os.O_BINARY if os.name == "nt" else os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as output:
        if os.name != "nt":
            os.fchmod(output.fileno(), 0o600)
        output.write(data)


def _validate_targets(paths, algorithm):
    if algorithm not in ("rsa2048", "p256"):
        raise ValueError("unsupported key algorithm")
    seen = set()
    for path in paths:
        _directory(path.parent)
        identity = (path.parent.resolve(), path.name.casefold())
        if identity in seen:
            raise ValueError("duplicate certificate output")
        seen.add(identity)
        if path.exists() or path.is_symlink():
            raise FileExistsError(path)


def _leaf(path, cn, dns, ips):
    if isinstance(dns, str) or isinstance(ips, str):
        raise ValueError("SANs must be sequences of names or addresses")
    names = tuple(dns)
    addresses = tuple(ipaddress.ip_address(ip) for ip in ips)
    if not names and not addresses:
        raise ValueError("at least one DNS or IP SAN is required")
    for name in names:
        if not isinstance(name, str) or len(name) > 253 or any(
            not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in name.split(".")
        ):
            raise ValueError("invalid DNS SAN")
    return path, cn, names, addresses


def issue_ephemeral_ca_bundle(
    root: Path, *, leaf_dns=("localhost",), leaf_ips=(), extra_leaves=(),
    ca_cn="Isolated private test CA", leaf_cn="localhost", key_algorithm="rsa2048",
    write_ca_der=False, ca_pem_name="ca.pem", ca_der_name="ca.der",
    leaf_cert_name="server.pem", leaf_key_name="server.key",
) -> dict:
    def target(name):
        if (not isinstance(name, str) or not name or name in (".", "..")
                or any(c in name for c in "/\\:\0") or name.endswith((" ", "."))):
            raise ValueError("expected a plain output filename")
        return root / name

    ca_files = [target(ca_pem_name)]
    if write_ca_der:
        ca_files.append(target(ca_der_name))
    leaves = [_leaf(target(leaf_cert_name), leaf_cn, leaf_dns, leaf_ips)]
    for extra in extra_leaves:
        if not isinstance(extra, dict):
            raise ValueError("expected an extra leaf with a common name")
        leaves.append(_leaf(target(extra.get("filename")), extra.get("cn"),
                            extra.get("leaf_dns", ()), extra.get("leaf_ips", ())))
    return _issue(leaves, target(leaf_key_name), key_algorithm, ca_files, ca_cn)


def issue_self_signed_leaf(
    cert_path: Path, key_path: Path, *, cn="synthetic loopback peer",
    leaf_dns=(), leaf_ips=("127.0.0.1",), key_algorithm="rsa2048",
) -> dict:
    return _issue([_leaf(cert_path, cn, leaf_dns, leaf_ips)], key_path, key_algorithm)


def _issue(leaves, key_path, algorithm, ca_files=(), ca_cn=None):
    _validate_targets([key_path, *ca_files, *(leaf[0] for leaf in leaves)], algorithm)
    common_names = [cn for _, cn, _, _ in leaves]
    if ca_files:
        common_names.append(ca_cn)
    for cn in common_names:
        if not isinstance(cn, str) or not 1 <= len(cn) <= 64:
            raise ValueError("common name must be a string of 1 to 64 characters")

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def new_key():
        if algorithm == "p256":
            return ec.generate_private_key(ec.SECP256R1())
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def subject(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    now = datetime.now(timezone.utc)
    before = now - (timedelta(days=1) if ca_files else timedelta(minutes=1))
    after = now + timedelta(days=2 if ca_files else 1)
    key = new_key()
    signer = new_key() if ca_files else key
    issuer = subject(ca_cn if ca_files else leaves[0][1])
    authority = x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key())

    def builder(name, public_key, is_ca):
        return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
                .public_key(public_key).serial_number(x509.random_serial_number())
                .not_valid_before(before).not_valid_after(after)
                .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None),
                               critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
                .add_extension(authority, critical=False))

    pem = serialization.Encoding.PEM
    outputs = []
    fingerprints = {}
    if ca_files:
        usage = x509.KeyUsage(digital_signature=True, content_commitment=False,
                              key_encipherment=False, data_encipherment=False,
                              key_agreement=False, key_cert_sign=True, crl_sign=True,
                              encipher_only=None, decipher_only=None)
        ca = (builder(issuer, signer.public_key(), True)
              .add_extension(usage, critical=True).sign(signer, hashes.SHA256()))
        for path in ca_files:
            encoding = pem if path == ca_files[0] else serialization.Encoding.DER
            outputs.append((path, ca.public_bytes(encoding)))
            fingerprints[str(path)] = ca.fingerprint(hashes.SHA256()).hex()

    for path, cn, names, addresses in leaves:
        sans = [x509.DNSName(name) for name in names]
        sans.extend(x509.IPAddress(ip) for ip in addresses)
        leaf = (builder(subject(cn), key.public_key(), False)
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(signer, hashes.SHA256()))
        outputs.append((path, leaf.public_bytes(pem)))
        fingerprints[str(path)] = leaf.fingerprint(hashes.SHA256()).hex()
    key_bytes = key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    outputs.append((key_path, key_bytes))
    for path, data in outputs:
        write_private(path, data)
    return {"key_path": str(key_path), "sha256": fingerprints}
