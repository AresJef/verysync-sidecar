"""Boundary contracts for an explicit private fixture, without network or trust writes."""
import importlib.util
import io
import os
import sys
import zipfile
from datetime import datetime, timezone, timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "ldap_tls_fixture", Path(__file__).resolve().parents[1] / "ldap_tls_fixture.py")
FIXTURE = importlib.util.module_from_spec(SPEC)
sys.path.insert(0, str(Path(SPEC.origin).parent))
import private_tls_fixture
SPEC.loader.exec_module(FIXTURE)
sys.path.pop(0)


class PrivateTlsFixtureTests(unittest.TestCase):
    def test_only_the_explicit_public_ca_section_supplies_the_password(self):
        source = ("### <ins>A. Self-Signed Certificate</ins>\nPassword: unrelated\n"
                  "### <ins>B. Public CA Certificate</ins> warning\nPassword: **synthetic value**\n"
                  "### <ins>C. Cert Bundle by Request</ins>\nPassword: unrelated\n")
        self.assertEqual(FIXTURE.publisher_password(source), b"synthetic value")
        with self.assertRaises(ValueError):
            FIXTURE.publisher_password(source.replace("B. Public CA Certificate", "other"))

    def test_dns_requires_every_result_to_be_loopback(self):
        FIXTURE.require_loopback(["127.0.0.1", "::1"])
        for addresses in [[], ["198.18.6.219"], ["127.0.0.1", "192.0.2.1"], ["invalid"]]:
            with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                FIXTURE.require_loopback(addresses)

    def test_resolver_is_bounded_and_requires_ipv4_loopback(self):
        for content, accepted in [(b'["127.0.0.1"]', True), (b'["::1"]', False),
                                  (b'["127.0.0.1","198.18.6.219"]', False),
                                  (b" " * 4097, False)]:
            result = mock.Mock(stdout=content)
            with mock.patch.object(FIXTURE.subprocess, "run", return_value=result) as run:
                if accepted:
                    FIXTURE.check_dns()
                else:
                    with self.assertRaises(ValueError):
                        FIXTURE.check_dns()
                self.assertEqual(run.call_args.kwargs["timeout"], 8)

    def test_private_reads_refuse_oversize_and_links(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "owned"
            path.write_bytes(b"private")
            self.assertEqual(FIXTURE.read_bounded(path, 7), b"private")
            with self.assertRaises(ValueError):
                FIXTURE.read_bounded(path, 6)
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(ValueError):
                    FIXTURE.read_bounded(path, 7)

    def test_manifest_cannot_select_other_hosts_keys_or_parent_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            base = {"hostname": FIXTURE.HOSTNAME, "certificate": "certificate-chain.pem",
                    "private_key": "private-key.pem", "leaf_sha256": "b" * 64,
                    "bundle_sha256": "c" * 64, "source": FIXTURE.SOURCE}
            for key, value in [("hostname", "example.com"), ("certificate", "../unowned"),
                               ("private_key", "/unowned"), ("leaf_sha256", "a" * 64)]:
                changed = dict(base, **{key: value})
                path.write_text(json.dumps(changed))
                with self.subTest(key=key), self.assertRaises(ValueError):
                    FIXTURE.load_manifest(path)

    def test_download_refuses_changed_or_oversized_pinned_content(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"changed"
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(FIXTURE.urllib.request, "build_opener", return_value=opener):
            for limit in [2, 3]:
                with self.assertRaises(ValueError):
                    FIXTURE.download(FIXTURE.BUNDLE_URL, limit, FIXTURE.BUNDLE_HOSTS)
                request = opener.open.call_args.args[0]
                self.assertEqual(request.get_header("User-agent"), "verysync-sidecar-ci-fixture/1.0")

    def test_cleanup_refuses_unowned_paths_without_reading_or_deleting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            unrelated = root / "user-data"
            unrelated.mkdir()
            path = unrelated / "manifest.json"
            path.write_text("must remain")
            with mock.patch.object(FIXTURE, "load_manifest", side_effect=AssertionError("unowned file read")):
                with self.assertRaises(ValueError):
                    FIXTURE.cleanup(path, root)
            self.assertEqual(path.read_text(), "must remain")

    def test_private_files_are_exclusive_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-key.pem"
            FIXTURE.write_private(path, b"synthetic test value")
            with self.assertRaises(FileExistsError):
                FIXTURE.write_private(path, b"replacement")
            self.assertEqual(path.read_bytes(), b"synthetic test value")


    def test_hosts_password_and_archive_bounds(self):
        for hosts, other in [(FIXTURE.BUNDLE_HOSTS, FIXTURE.README_URL),
                             (FIXTURE.README_HOSTS, FIXTURE.BUNDLE_URL)]:
            for url in [other, "http://" + next(iter(hosts)), "https://example.org"]:
                with self.assertRaises(ValueError):
                    FIXTURE.download(url, 20, hosts)
                with self.assertRaises(ValueError):
                    FIXTURE.DownloadPolicy(hosts).redirect_request(None, None, 302, "", {}, url)
        for raw in ["", "a" * 129, "a\tb", "a\x7fb", "é" * 65]:
            with self.assertRaises(ValueError):
                FIXTURE.publisher_password("### B. Public CA Certificate\nPassword: " + raw)
        for count, size, suffix in [(17, 0, ".crt"), (1, 65537, ".key"), (5, 60000, ".crt"),
                                    (1, 1, "/"), (1, 1, ".txt")]:
            with self.assertRaises(ValueError):
                FIXTURE.select_pair(archive({str(i) + suffix: b"a" * size for i in range(count)}), b"x")

    def test_private_bundle_and_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sid = FIXTURE.protect(root)
            bundle = private_tls_fixture.issue_ephemeral_ca_bundle(root)
            key = root / "server.key"
            leaf = x509.load_pem_x509_certificate((root / "server.pem").read_bytes())
            leaf.verify_directly_issued_by(x509.load_pem_x509_certificate((root / "ca.pem").read_bytes()))
            self.assertEqual(bundle["sha256"][str(root / "server.pem")], leaf.fingerprint(hashes.SHA256()).hex())
            if os.name == "nt":
                FIXTURE.verify_acl(key, sid, False)
                system = Path(os.environ["SystemRoot"]) / "System32"
                FIXTURE.subprocess.run([system / "icacls.exe", root, "/grant", "*S-1-1-0:(OI)(CI)R"], check=True)
                for path in [root, key]:
                    with self.assertRaises(ValueError):
                        FIXTURE.verify_acl(path, sid, path == root)
                link = root / "junction"
                FIXTURE.subprocess.run([system / "cmd.exe", "/d", "/c", "mklink", "/J", link, root], check=True)
                try:
                    with self.assertRaises(ValueError):
                        FIXTURE.verify_acl(link, sid, True)
                finally:
                    link.rmdir()
            else:
                self.assertEqual(root.stat().st_mode & 0o777, 0o700)
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                link = root / "link"
                link.symlink_to(key)
                with self.assertRaises(OSError):
                    FIXTURE.write_private(link, b"replacement")

    def test_chain_constraints_and_pin(self):
        bundle = self.bundle()
        chain, key, fingerprint, expiry = FIXTURE.select_pair(bundle, b"x")
        self.assertEqual(FIXTURE.select_pair(bundle, b"x", fingerprint), (chain, key, fingerprint, expiry))
        for pin in ["0" * 64, "", "Z" * 64]:
            with self.assertRaises(ValueError):
                FIXTURE.select_pair(bundle, b"x", pin)
        for invalid in ["expired", "future", "ca", "hostname", "client", "key", "self", "issuer"]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                FIXTURE.select_pair(self.bundle(invalid), b"x")

    @classmethod
    def setUpClass(cls):
        cls.signer, cls.key = [rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2)]

    def bundle(self, invalid=None):
        now = datetime.now(timezone.utc)
        day = timedelta(days=1)
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuer")])
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")])
        ca = (x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
              .public_key(self.signer.public_key()).serial_number(1)
              .not_valid_before(now - day).not_valid_after(now + day)
              .add_extension(x509.BasicConstraints(invalid != "issuer", None), True)
              .sign(self.signer, hashes.SHA256()))
        host = "example.com" if invalid == "hostname" else FIXTURE.HOSTNAME
        usage = ExtendedKeyUsageOID.CLIENT_AUTH if invalid == "client" else ExtendedKeyUsageOID.SERVER_AUTH
        leaf = (x509.CertificateBuilder().subject_name(name).issuer_name(name if invalid == "self" else issuer)
                .public_key(self.key.public_key()).serial_number(2)
                .not_valid_before(now + day if invalid == "future" else now - 2 * day)
                .not_valid_after(now - day if invalid == "expired" else now + 2 * day)
                .add_extension(x509.BasicConstraints(invalid == "ca", None), True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
                .add_extension(x509.ExtendedKeyUsage([usage]), False)
                .sign(self.key if invalid == "self" else self.signer, hashes.SHA256()))
        pem = serialization.Encoding.PEM
        key = self.signer if invalid == "key" else self.key
        return archive({"chain.crt": leaf.public_bytes(pem) + ca.public_bytes(pem),
                        "leaf.key": key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption())})

    def test_expiry_does_not_prevent_structural_cleanup(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(FIXTURE, "check_dns"), \
                mock.patch.object(FIXTURE, "download", side_effect=[
                    (b"### B. Public CA Certificate\nPassword: x", "1" * 64), (self.bundle(), "2" * 64)]):
            path = FIXTURE.prepare(directory)
            root = path.parent
            with self.assertRaises(ValueError):
                FIXTURE.load_manifest(path, expected_leaf_sha256="0" * 64)
            extra = root / "extra"
            extra.touch()
            with self.assertRaises(ValueError):
                FIXTURE.cleanup(path, directory)
            extra.unlink()
            receipt = path.read_bytes()
            path.write_text("{}")
            with self.assertRaises(ValueError):
                FIXTURE.cleanup(path, directory)
            path.write_bytes(receipt)
            if os.name != "nt":
                key = root / "private-key.pem"
                saved = key.read_bytes()
                key.unlink()
                key.symlink_to(path)
                with self.assertRaises(ValueError):
                    FIXTURE.cleanup(path, directory)
                key.unlink()
                FIXTURE.write_private(key, saved)
            with mock.patch.object(FIXTURE, "datetime", wraps=datetime) as clock:
                clock.now.return_value = datetime.now(timezone.utc) + timedelta(days=4)
                with self.assertRaises(ValueError):
                    FIXTURE.load_manifest(path)
                FIXTURE.cleanup(path, directory)
            self.assertFalse(root.exists())


def archive(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as output:
        for name, data in files.items():
            output.writestr(name, data)
    return stream.getvalue()


if __name__ == "__main__":
    unittest.main()
