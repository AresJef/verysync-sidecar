"""Explicit, test-only public-CA loopback fixture; never changes system trust."""
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import urllib.request
import urllib.parse
import zipfile
import stat
import csv
import unicodedata
from datetime import datetime, timezone
from private_tls_fixture import write_private

SCOPE = "synthetic loopback development only; never publish keys"
README_HOSTS = {"raw.githubusercontent.com"}
BUNDLE_HOSTS = {"get.localhost.direct", "aka.re"}

HOSTNAME = "ldap.localhost.direct"
SOURCE = "https://github.com/Upinel/localhost.direct"
README_URL = "https://raw.githubusercontent.com/Upinel/localhost.direct/master/README.md"
# Canonical destination of the publisher's documented short download link.
BUNDLE_URL = "https://get.localhost.direct/localhost.direct.OP.zip"
FILES = {"certificate-chain.pem", "private-key.pem", "manifest.json"}


def linked(path):
    return path.is_symlink() or bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)


def read_bounded(path, limit):
    path = Path(path)
    if linked(path) or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("bounded regular private fixture file required")
    with path.open("rb") as source:
        value = source.read(limit + 1)
    if len(value) > limit:
        raise ValueError("fixture grew beyond its bound")
    return value


def require_loopback(addresses):
    if not addresses or any(not ipaddress.ip_address(value).is_loopback for value in addresses):
        raise ValueError("every LDAP fixture DNS result must be loopback; no host or router changes are made")


def check_dns():
    # Name resolution can block in OS code. Bound the exact child, not a thread.
    code = ("import json,socket;print(json.dumps(sorted({x[4][0] for x in "
            "socket.getaddrinfo('ldap.localhost.direct',0,type=socket.SOCK_STREAM)})))")
    result = subprocess.run([sys.executable, "-c", code], capture_output=True,
                            check=True, timeout=8)
    if len(result.stdout) > 4096:
        raise ValueError("bounded DNS response required")
    addresses = json.loads(result.stdout)
    require_loopback(addresses)
    # The controlled peer listens on IPv4 only; do not rely on IPv6 fallback.
    if "127.0.0.1" not in addresses:
        raise ValueError("the controlled LDAP peer requires IPv4 loopback resolution")


class DownloadPolicy(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts):
        super().__init__()
        self.hosts = hosts

    def validate(self, url):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname not in self.hosts or parsed.username is not None:
            raise ValueError("unexpected development-fixture URL")

    def redirect_request(self, request, response, code, message, headers, new_url):
        self.validate(new_url)
        return super().redirect_request(request, response, code, message, headers, new_url)


def download(url, limit, allowed_hosts):
    policy = DownloadPolicy(allowed_hosts)
    policy.validate(url)
    opener = urllib.request.build_opener(policy)
    request = urllib.request.Request(url, headers={"User-Agent": "verysync-sidecar-ci-fixture/1.0"})
    with opener.open(request, timeout=20) as response:
        value = response.read(limit + 1)
    if len(value) > limit:
        raise ValueError("oversize development fixture")
    return value, hashlib.sha256(value).hexdigest()


def digest(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("expected lowercase SHA-256")
    return value


def select_pair(bundle, password, expected_leaf_sha256=None):
    if expected_leaf_sha256 is not None:
        digest(expected_leaf_sha256)
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    certificates, keys = [], []
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        entries = archive.infolist()
        if len(entries) > 16 or sum(entry.file_size for entry in entries) > 262144:
            raise ValueError("bounded development fixture archive required")
        for entry in entries:
            if entry.is_dir() or entry.file_size > 65536:
                raise ValueError("unexpected archive entry")
            content = archive.read(entry, pwd=password)
            if entry.filename.endswith(".crt"):
                certificates.append(x509.load_pem_x509_certificates(content))
            elif entry.filename.endswith(".key"):
                keys.append(serialization.load_pem_private_key(content, password=None))
            else:
                raise ValueError("unexpected development fixture format")
    public = lambda key: key.public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
    now = datetime.now(timezone.utc)
    for chain in certificates:
        for leaf in chain:
            fingerprint = leaf.fingerprint(hashes.SHA256()).hex()
            if expected_leaf_sha256 is not None and fingerprint != expected_leaf_sha256:
                continue
            if leaf.issuer == leaf.subject or not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc:
                continue
            extensions = {type(ext.value): ext.value for ext in leaf.extensions}
            names = extensions.get(x509.SubjectAlternativeName)
            if not names or not set(names.get_values_for_type(x509.DNSName)) & {HOSTNAME, "*.localhost.direct"}:
                continue
            constraints = extensions.get(x509.BasicConstraints)
            usage = extensions.get(x509.ExtendedKeyUsage)
            if (constraints and constraints.ca) or (usage is not None and ExtendedKeyUsageOID.SERVER_AUTH not in usage):
                continue
            for key in keys:
                if public(key.public_key()) == public(leaf.public_key()):
                    # The bundle contains leaf-only and chain-only files too.
                    # Assemble verified issuers across entries, not by filename.
                    ordered = [leaf]
                    pool = [item for group in certificates for item in group]
                    while ordered[-1].issuer != ordered[-1].subject:
                        candidates = [item for item in pool if item.subject == ordered[-1].issuer]
                        if not candidates:
                            break  # The platform must supply the root trust anchor.
                        issuer = candidates[0]
                        ordered[-1].verify_directly_issued_by(issuer)
                        if issuer in ordered or len(ordered) >= 6:
                            raise ValueError("unexpected development certificate chain")
                        if not issuer.not_valid_before_utc <= now < issuer.not_valid_after_utc:
                            raise ValueError("issuer outside validity interval")
                        for ext in issuer.extensions:
                            if isinstance(ext.value, x509.BasicConstraints) and not ext.value.ca:
                                raise ValueError("issuer is not a CA")
                        ordered.append(issuer)
                    if len(ordered) < 2:
                        raise ValueError("public CA intermediate chain is absent")
                    return (b"".join(item.public_bytes(serialization.Encoding.PEM) for item in ordered),
                            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()), fingerprint, leaf.not_valid_after_utc.isoformat())
    raise ValueError("valid certificate and matching private key were not found")


def receipt(path):
    if not path.is_absolute() or path.name != "manifest.json" or linked(path.parent):
        raise ValueError("explicit absolute private TLS manifest required")
    value = json.loads(read_bounded(path, 4096))
    expected = {"hostname": HOSTNAME, "certificate": "certificate-chain.pem",
                "private_key": "private-key.pem", "source": SOURCE, "scope": SCOPE}
    if not isinstance(value, dict) or any(value.get(key) != item for key, item in expected.items()):
        raise ValueError("private TLS fixture manifest identity differs")
    for key in ("leaf_sha256", "bundle_sha256"):
        digest(value.get(key))
    if datetime.fromisoformat(str(value.get("not_after"))).tzinfo is None:
        raise ValueError("expected explicit certificate expiry")
    return value


def load_manifest(path, *, expected_leaf_sha256=None):
    path = Path(path)
    value = receipt(path)
    certificate = read_bounded(path.parent / value["certificate"], 65536)
    private_key = read_bounded(path.parent / value["private_key"], 16384)
    # Recheck the exact leaf, validity and key match on every peer launch.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    leaf = x509.load_pem_x509_certificate(certificate)
    if (leaf.fingerprint(hashes.SHA256()).hex() != value["leaf_sha256"]
            or leaf.not_valid_after_utc.isoformat() != value["not_after"]
            or (expected_leaf_sha256 is not None and digest(expected_leaf_sha256) != value["leaf_sha256"])):
        raise ValueError("private TLS certificate identity differs")
    if not leaf.not_valid_before_utc <= datetime.now(timezone.utc) < leaf.not_valid_after_utc:
        raise ValueError("private TLS fixture is outside its validity interval")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path.parent / value["certificate"], path.parent / value["private_key"])
    return value, certificate, private_key


def publisher_password(readme):
    section = re.search(r"(?ms)^### [^\n]*B\. Public CA Certificate[^\n]*\n(.*?)(?=^### |\Z)", readme)
    if section is None:
        raise ValueError("publisher's explicit public-CA section is absent")
    match = re.search(r"^Password: *(.+)$", section[1], re.MULTILINE)
    if match is None:
        raise ValueError("publisher's explicit development password is absent")
    raw = match[1].strip(" ").strip("*`\"'")
    if not 1 <= len(raw.encode()) <= 128 or any(unicodedata.category(c) == "Cc" for c in raw):
        raise ValueError("invalid development password")
    return raw.encode()


def prepare(parent, *, expected_leaf_sha256=None):
    if expected_leaf_sha256 is not None:
        digest(expected_leaf_sha256)
    print("private_ldap_tls_preparation_stage=dns", flush=True)
    check_dns()
    print("private_ldap_tls_preparation_stage=publisher_metadata", flush=True)
    readme = download(README_URL, 32768, README_HOSTS)[0].decode("utf-8")
    password = publisher_password(readme)
    print("private_ldap_tls_preparation_stage=certificate_bundle", flush=True)
    bundle, bundle_hash = download(BUNDLE_URL, 1048576, BUNDLE_HOSTS)
    certificate, private_key, leaf_hash, expiry = select_pair(bundle, password, expected_leaf_sha256)
    print("private_ldap_tls_preparation_stage=validated_certificate_and_key", flush=True)
    root = Path(tempfile.mkdtemp(prefix="vs-public-ldap-tls-", dir=Path(parent).resolve(strict=True)))
    try:
        sid = protect(root)
        write_private(root / "certificate-chain.pem", certificate)
        write_private(root / "private-key.pem", private_key)
        if sid:
            verify_acl(root / "private-key.pem", sid, False)
        manifest = {"hostname": HOSTNAME, "certificate": "certificate-chain.pem", "private_key": "private-key.pem",
                    "leaf_sha256": leaf_hash, "bundle_sha256": bundle_hash, "source": SOURCE,
                    "not_after": expiry, "scope": SCOPE}
        write_private(root / "manifest.json", (json.dumps(manifest) + "\n").encode())
        load_manifest(root / "manifest.json")
    except BaseException:
        if not linked(root):
            for name in FILES:
                (root / name).unlink(missing_ok=True)
            root.rmdir()
        raise
    return root / "manifest.json"


def cleanup(manifest, parent):
    manifest = Path(manifest)
    root = manifest.parent
    if (not manifest.is_absolute() or manifest.name != "manifest.json" or linked(root)
            or root.parent.resolve(strict=True) != Path(parent).resolve(strict=True)
            or not root.name.startswith("vs-public-ldap-tls-")):
        raise ValueError("cleanup is restricted to an exact prepared private fixture directory")
    receipt(manifest)
    if {item.name for item in root.iterdir()} != FILES:
        raise ValueError("unexpected private fixture content; refusing cleanup")
    if any(linked(item) or not item.is_file() for item in root.iterdir()):
        raise ValueError("unexpected private fixture member")
    for name in FILES:
        (root / name).unlink()
    root.rmdir()


def protect(root):
    if linked(root) or not root.is_dir() or any(root.iterdir()):
        raise ValueError("fresh ordinary directory required")
    if os.name != "nt":
        root.chmod(0o700)
        metadata = root.lstat()
        if stat.S_IMODE(metadata.st_mode) != 0o700 or metadata.st_uid != os.geteuid():
            raise ValueError("private owner directory required")
        return None
    system = Path(os.environ["SystemRoot"]) / "System32"
    identity = subprocess.check_output([system / "whoami.exe", "/user", "/fo", "csv", "/nh"],
                                       timeout=10).decode("ascii", errors="replace")
    sid = next(csv.reader(identity.splitlines()))[-1]
    if not re.fullmatch(r"S-1-(?:[0-9]+-)+[0-9]+", sid):
        raise ValueError("invalid Windows user SID")
    for args in [["/reset"], ["/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F",
                             "/grant:r", "*S-1-5-18:(OI)(CI)F"]]:
        subprocess.run([system / "icacls.exe", root, *args], check=True, timeout=10,
                       stdout=subprocess.DEVNULL)
    verify_acl(root, sid, True)
    return sid


def verify_acl(path, owner, require_protected):
    import ctypes as c
    if linked(path):
        raise ValueError("unexpected reparse point")
    api = c.WinDLL("advapi32", use_last_error=True)
    free = c.WinDLL("kernel32").LocalFree
    free.argtypes = [c.c_void_p]
    free.restype = c.c_void_p
    acl, descriptor = c.c_void_p(), c.c_void_p()
    allocated = []
    try:
        error = api.GetNamedSecurityInfoW(c.c_wchar_p(str(path)), 1, 4, None, None,
                                          c.byref(acl), None, c.byref(descriptor))
        if error:
            raise c.WinError(error)
        control, revision = c.c_ushort(), c.c_ulong()
        if not api.GetSecurityDescriptorControl(descriptor, c.byref(control), c.byref(revision)):
            raise c.WinError(c.get_last_error())
        if require_protected and not control.value & 0x1000:
            raise ValueError("unprotected fixture directory")
        # ACL.AceCount is a WORD at byte four. Require precisely two full-access grants.
        if not acl.value or c.c_ushort.from_address(acl.value + 4).value != 2:
            raise ValueError("unexpected fixture readers")
        for principal in (owner, "S-1-5-18"):
            sid = c.c_void_p()
            if not api.ConvertStringSidToSidW(c.c_wchar_p(principal), c.byref(sid)):
                raise c.WinError(c.get_last_error())
            allocated.append(sid)
        seen = set()
        for index in range(2):
            ace = c.c_void_p()
            if not api.GetAce(acl, index, c.byref(ace)):
                raise c.WinError(c.get_last_error())
            if (c.c_ubyte.from_address(ace.value).value != 0
                    or c.c_ushort.from_address(ace.value + 2).value < 16
                    or c.c_uint32.from_address(ace.value + 4).value != 0x001f01ff):
                raise ValueError("unexpected fixture access mask")
            principal = c.c_void_p(ace.value + 8)
            if not api.IsValidSid(principal):
                raise ValueError("invalid fixture SID")
            seen.update(i for i, sid in enumerate(allocated) if api.EqualSid(principal, sid))
        if seen != {0, 1}:
            raise ValueError("unexpected fixture principals")
    finally:
        for pointer in [descriptor, *allocated]:
            if pointer.value:
                free(pointer)
