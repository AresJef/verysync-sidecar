"""Offline contract checks for the synthetic host driver."""
from contextlib import chdir, redirect_stderr
import importlib
import io
import json
from pathlib import Path
import socket
import tempfile
import threading
import tomllib
import unittest
from unittest.mock import patch

driver = importlib.import_module("check-host-consumers")


class HostConsumers(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def baseline_layout(self):
        repository = self.root / "checkout"
        external = self.root / "published"
        repository.mkdir()
        external.mkdir()
        self.enterContext(patch.object(driver, "REPOSITORY", repository))
        return repository, external

    def test_external_baseline_only(self):
        repository, external = self.baseline_layout()
        inside = repository / "inside.crate"
        inside.touch()
        alias = external / "alias.crate"
        alias.symlink_to(inside)
        for path in (inside, alias, external / "missing"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                driver.select_packages(None, path)
        archive = external / "baseline.crate"
        archive.write_bytes(b"incorrect checksum")
        self.assertEqual(driver.select_packages(None, archive), ["B"])
        with chdir(repository):
            self.assertEqual(driver.select_packages(None, Path("../published/baseline.crate")), ["B"])
        with self.assertRaises(ValueError):
            driver.compat.unpack_baseline(archive, self.root / "unpacked", "0.2.0")

    def test_repository_alias_rejected_before_unpack_or_build(self):
        repository, external = self.baseline_layout()
        alias = self.root / "CHECKOUT"
        if not alias.exists():
            # Exercise the same ancestor identity on case-sensitive filesystems.
            alias.symlink_to(repository, target_is_directory=True)
        self.assertTrue(alias.samefile(repository))
        inside = alias / "internal.crate"
        inside.touch()
        incoming = external / "incoming.crate"
        incoming.symlink_to(inside)
        for source in (inside, incoming):
            with self.subTest(source=source), self.assertRaises(driver.ContractError):
                driver.select_packages(None, source)
        archive = external / "published.crate"
        archive.touch()
        # The resolved file is external. Only the lexical ancestor identifies the checkout.
        (repository / "out").symlink_to(external, target_is_directory=True)
        path = alias / "out" / archive.name
        self.assertTrue(path.samefile(archive))
        with chdir(repository), patch.object(driver.compat, "candidate_identity", return_value={"version": "0.2.0"}), \
                patch.object(driver, "checkout", return_value=("commit", "tree")), \
                patch.object(driver.compat, "unpack_baseline") as unpack, patch.object(driver, "build") as build:
            for flags in (["--baseline", str(path)],
                          ["--ci-baseline", str(path), "--candidate", "candidate", "--identity", "id"]):
                with self.subTest(flags=flags), patch.object(driver.sys, "argv", ["hosts", *flags]), \
                        redirect_stderr(io.StringIO()):
                    self.assertEqual(driver.main(), 1)
                    unpack.assert_not_called()
                    build.assert_not_called()

    def test_unverifiable_checkout_identity_is_rejected(self):
        repository, external = self.baseline_layout()
        archive = external / "published.crate"
        archive.touch()
        repository.rmdir()
        with self.assertRaises(driver.ContractError):
            driver.select_packages(None, archive)

    def test_matrix_version_policy(self):
        _, external = self.baseline_layout()
        archive = external / "baseline.crate"
        archive.touch()
        self.assertEqual(driver.select_packages("0.2.0", archive), ["B", "C"])
        self.assertEqual(driver.select_packages("0.2.1", None), ["C"])
        self.assertEqual(driver.select_packages("0.2.0", None, True), ["C"])
        for version, baseline in ((None, None), ("0.2.0", None), ("0.2.1", archive)):
            with self.subTest(version=version), self.assertRaises(ValueError):
                driver.select_packages(version, baseline)

    def test_ci_baseline_follows_verified_candidate_version(self):
        baseline = self.root / "published.crate"
        baseline.touch()
        argv = ["hosts", "--ci-baseline", str(baseline), "--candidate", "candidate", "--identity", "id"]
        for version, expected in (("0.2.0", ["B", "C"]), ("0.2.1", ["C"])):
            with self.subTest(version=version), patch.object(driver.sys, "argv", argv), \
                    patch.object(driver.compat, "candidate_identity", return_value={"version": version}), \
                    patch.object(driver, "checkout", return_value=("commit", "tree")), \
                    patch.object(driver.compat, "unpack_baseline") as published, \
                    patch.object(driver.compat, "unpack_clean") as candidate, \
                    patch.object(driver, "build", side_effect=ValueError) as build, redirect_stderr(io.StringIO()):
                self.assertEqual(driver.main(), 1)
                self.assertEqual(published.call_count, int("B" in expected))
                if published.called:
                    self.assertEqual(published.call_args.args[0], baseline)
                candidate.assert_called_once()
                build.assert_called_once()
                self.assertEqual(build.call_args.args[2], "1.89.0")

    def test_ci_baseline_requires_exclusive_candidate_pair(self):
        candidate = ["--candidate", "candidate"]
        identity = ["--identity", "id"]
        for extra in ([], candidate, identity, candidate + identity + ["--smoke"],
                      candidate + identity + ["--candidate-only"], candidate + identity + ["--baseline", "b"]):
            argv = ["hosts", "--ci-baseline", "published", *extra]
            with self.subTest(extra=extra), patch.object(driver.sys, "argv", argv), \
                    patch.object(driver.compat, "candidate_identity") as verify, redirect_stderr(io.StringIO()):
                self.assertEqual(driver.main(), 1)
                verify.assert_not_called()

    def test_unfinished_headers_expire_without_client_close(self):
        fixture = driver.Borrowed(self.root, [], [])
        errors = io.StringIO()

        def incomplete():
            with socket.create_connection(("127.0.0.1", int(fixture.address.split(":")[1])),
                                          timeout=5) as client:
                client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
                self.assertEqual(client.recv(1), b"")

        with patch.object(fixture, "matrix", incomplete), redirect_stderr(errors):
            with self.assertRaises(driver.ContractError):
                fixture.execute()
        self.assertEqual(errors.getvalue(), "")

    def test_interrupted_response_fails_without_traceback(self):
        fixture = driver.Borrowed(self.root, [], [])
        errors = io.StringIO()
        entered = threading.Event()
        disconnected = threading.Event()

        def interrupted(target):
            entered.set()
            if disconnected.wait(5):
                raise BrokenPipeError(str(self.root))
            return 500, {}

        def disconnect():
            fixture.ledger = []
            with socket.create_connection(("127.0.0.1", int(fixture.address.split(":")[1])),
                                          timeout=5) as client:
                client.sendall(f"GET / HTTP/1.1\r\nX-API-Key: {fixture.key}\r\n\r\n".encode())
                self.assertTrue(entered.wait(5))
            disconnected.set()

        with patch.object(fixture, "matrix", disconnect), patch.object(fixture, "reply", interrupted):
            with redirect_stderr(errors), self.assertRaises(driver.ContractError):
                fixture.execute()
        self.assertEqual(errors.getvalue(), "")

    def test_consumer_uses_only_its_own_lock_and_minimal_features(self):
        examples = self.root / "examples"
        (examples / "common").mkdir(parents=True)
        for item in ("diagnose_instance.rs", "desktop_events.rs", "owned_service.rs",
                     "common/host_connection.rs", "preview_control.rs"):
            (examples / item).touch()
        for index in (1, 2):
            source = self.root / f"archive-{index}"
            source.mkdir()
            (source / "Cargo.toml").write_text('[package]\nversion="0.2.0"\n', encoding="utf8")
            locked = f"1.54.{index}"
            dependencies = ["serde", "serde_json", "tokio"]
            original = ('[[package]]\nname="verysync-sidecar"\nversion="0.2.0"\n'
                        f'dependencies={json.dumps(dependencies)}\n')
            for name in dependencies:
                original += f'[[package]]\nname="{name}"\nversion="{locked}"\n'
            (source / "Cargo.lock").write_text(original, encoding="utf8")
            project = self.root / f"consumer-{index}"

            def cargo(command, *, cwd, env, **kwargs):
                self.assertEqual(cwd, project)
                self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
                self.assertEqual(Path(env["CARGO_TARGET_DIR"]), project / "target")
                lock = cwd / "Cargo.lock"
                self.assertEqual(command[:2], ["cargo", "+1.99.1"])
                if command[2] == "metadata":
                    self.assertEqual(lock.read_text(encoding="utf8"), original)
                    with lock.open("a", encoding="utf8") as stream:
                        stream.write('[[package]]\nname="host_consumer"\nversion="0.0.0"\n')
                else:
                    self.assertIn("--frozen", command)
                return driver.subprocess.CompletedProcess(command, 0)

            with patch.object(driver, "REPOSITORY", self.root), patch.object(
                    driver.subprocess, "run", side_effect=cargo):
                driver.build(project, source, "1.99.1")
            manifest = tomllib.loads((project / "Cargo.toml").read_text(encoding="utf8"))
            deps = manifest["dependencies"]
            self.assertEqual(set(deps), {"verysync-sidecar", *dependencies})
            self.assertEqual(deps["verysync-sidecar"]["path"], source.as_posix())
            self.assertEqual(deps["serde_json"], "=" + locked)
            self.assertEqual(deps["serde"]["features"], ["derive"])
            self.assertEqual(deps["tokio"]["version"], "=" + locked)
            self.assertEqual(set(deps["tokio"]["features"]), {"macros", "rt-multi-thread", "time", "sync"})
            self.assertEqual((source / "Cargo.lock").read_text(encoding="utf8"), original)

    def test_preview_fence_preserves_document_fields(self):
        line = '{"folder": {"id":"<folder-id>","paused":true},"folders":[]}'
        block = f"\x60\x60\x60json\n{line}\n\x60\x60\x60\n"
        heading = "### Private preview input\n"
        replacements = {"folder-id": "synthetic"}
        valid, invalid = driver.preview_inputs(block + heading + block + "## Later\n" + block,
                                               replacements)
        self.assertEqual(valid, line.replace("<folder-id>", "synthetic"))
        self.assertEqual(invalid, valid.replace('"folder"', '"folders().get"'))
        for document in (block, heading, heading + block * 2, (heading + block) * 2,
                         heading + block.replace("<folder-id>", "<unapproved>")):
            with self.subTest(document=document), self.assertRaises(ValueError):
                driver.preview_inputs(document, replacements)

    def test_redaction_guard_rejects_each_deliberate_leak(self):
        markers = ["synthetic-key", "synthetic-path", driver.device()]
        driver.check_private(b"sanitized", markers)
        driver.self_check(markers)
        for marker in markers:
            with self.assertRaises(ValueError):
                driver.check_private(json.dumps({"unexpected": marker}).encode(), markers)
        with patch.object(driver, "check_private", return_value=None), self.assertRaises(ValueError):
            driver.self_check(markers)

    def test_missing_duplicate_skipped_or_empty_matrix_fails(self):
        rows = [dict(id=case, result="passed") for case in sorted(driver.EXPECTED)]
        self.assertEqual(len(rows), 34)
        driver.verify_cases(rows)
        for invalid in ([], rows[1:], rows + rows[:1], rows[1:] + rows[1:2],
                        [dict(rows[0], result="skipped"), *rows[1:]]):
            with self.subTest(size=len(invalid)), self.assertRaises(ValueError):
                driver.verify_cases(invalid)

    def test_ephemeral_loopback_excludes_reserved_ports(self):
        for port in (0, 18886, 21027):
            self.assertFalse(driver.allowed_port(port))
        address, port = driver.authority().split(":")
        self.assertEqual(address, "127.0.0.1")
        self.assertTrue(driver.allowed_port(int(port)))
