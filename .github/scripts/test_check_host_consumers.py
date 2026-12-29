"""Offline contract checks for the synthetic host driver."""
from contextlib import chdir, closing, redirect_stderr, redirect_stdout
import importlib
import io
import json
from pathlib import Path
import socket
import tarfile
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

    def test_incomplete_candidate_rejected_before_archive_access_or_build(self):
        repository, external = self.baseline_layout()
        archive = external / "published.crate"
        archive.touch()
        baseline = ["--baseline", str(archive)]
        candidate = ["--candidate", "candidate.crate"]
        identity = ["--identity", "package.json"]
        with chdir(repository), patch.object(driver.compat, "candidate_identity") as verify, \
                patch.object(driver.compat, "unpack_baseline") as published, \
                patch.object(driver.compat, "unpack_clean") as unpack, patch.object(driver, "build") as build:
            for flags in ([], baseline, candidate, identity, baseline + candidate, baseline + identity):
                with self.subTest(flags=flags), patch.object(driver.sys, "argv", ["hosts", *flags]), \
                        redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(driver.main(), 1)
                    reason = json.loads(errors.getvalue())["error"]
                    self.assertIn("--candidate", reason)
                    self.assertIn("--identity", reason)
                    verify.assert_not_called()
                    published.assert_not_called()
                    unpack.assert_not_called()
                    build.assert_not_called()

    def test_external_baseline_for_paired_check(self):
        plan = driver.compat.comparison_plan("0.2.0")
        repository, external = self.baseline_layout()
        inside = repository / "inside.crate"
        inside.touch()
        alias = external / "alias.crate"
        alias.symlink_to(inside)
        for path in (inside, alias, external / "missing"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                driver.select_packages(plan, path)
        archive = external / "baseline.crate"
        archive.write_bytes(b"incorrect checksum")
        self.assertEqual(driver.select_packages(plan, archive), ["B", "C"])
        with chdir(repository):
            self.assertEqual(driver.select_packages(plan, Path("../published/baseline.crate")), ["B", "C"])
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
                driver.select_packages(driver.compat.comparison_plan("0.2.0"), source)
        archive = external / "published.crate"
        archive.touch()
        # The resolved file is external. Only the lexical ancestor identifies the checkout.
        (repository / "out").symlink_to(external, target_is_directory=True)
        path = alias / "out" / archive.name
        self.assertTrue(path.samefile(archive))
        with chdir(repository), patch.object(driver.compat, "candidate_identity", return_value={"version": "0.2.0"}), \
                patch.object(driver, "checkout", return_value=("commit", "tree")), \
                patch.object(driver.compat, "unpack_baseline") as unpack, patch.object(driver, "build") as build:
            for option in ("--baseline", "--ci-baseline"):
                flags = [option, str(path), "--candidate", "candidate", "--identity", "id"]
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
            driver.select_packages(driver.compat.comparison_plan("0.2.0"), archive)

    def test_matrix_version_policy(self):
        _, external = self.baseline_layout()
        archive = external / "baseline.crate"
        archive.touch()
        plan = driver.compat.comparison_plan
        for version in ("0.2.0", "0.2.1"):
            self.assertEqual(driver.select_packages(plan(version), archive), ["B", "C"])
            with self.assertRaises(driver.ContractError):
                driver.select_packages(plan(version), None)
        self.assertEqual(driver.select_packages(plan("0.2.0"), None, True), ["C"])
        self.assertEqual(driver.select_packages(plan("0.3.0"), None), ["C"])
        with self.assertRaises(driver.ContractError):
            driver.select_packages(None, None)

    def test_candidate_rejects_wrong_or_missing_baseline_before_unpack(self):
        repository, _ = self.baseline_layout()
        argv = ["hosts", "--candidate", "candidate", "--identity", "id"]
        pin = ("a" * 40, "b" * 64, "c" * 64)
        with chdir(repository), patch.dict(driver.compat.BASELINES, {"0.3.0": pin}), \
                patch.object(driver.compat, "unpack_clean") as unpack, patch.object(driver, "build") as build:
            for version, flags, reason in (
                ("0.3.0", ["--baseline", "candidate"], "rejects a host baseline"),
                ("0.3.0", ["--ci-baseline", "candidate"], "rejects a host baseline"),
                ("0.3.1", [], "missing external baseline"),
                ("0.3.1", ["--candidate-only"], "requires an external baseline"),
            ):
                with self.subTest(flags=flags), patch.object(driver.sys, "argv", argv + flags), \
                        patch.object(driver.compat, "candidate_identity", return_value={"version": version}), \
                        redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(driver.main(), 1)
                    self.assertIn(reason, json.loads(errors.getvalue())["error"])
            unpack.assert_not_called()
            build.assert_not_called()

    def test_ci_baseline_follows_verified_candidate_version(self):
        repository, external = self.baseline_layout()
        baseline = external / "published.crate"
        baseline.touch()
        argv = ["hosts", "--ci-baseline", str(baseline), "--candidate", "candidate", "--identity", "id"]
        for version in ("0.2.0", "0.2.1"):
            with chdir(repository), self.subTest(version=version), patch.object(driver.sys, "argv", argv), \
                    patch.object(driver.compat, "candidate_identity", return_value={"version": version}), \
                    patch.object(driver, "checkout", return_value=("commit", "tree")), \
                    patch.object(driver.compat, "unpack_baseline") as published, \
                    patch.object(driver.compat, "unpack_clean") as candidate, \
                    patch.object(driver, "build", side_effect=ValueError) as build, redirect_stderr(io.StringIO()):
                self.assertEqual(driver.main(), 1)
                published.assert_called_once()
                self.assertEqual(published.call_args.args[0], baseline)
                self.assertEqual(published.call_args.args[2], "0.2.0")
                candidate.assert_called_once()
                build.assert_called_once()
                self.assertEqual(build.call_args.args[2], "1.89.0")

    def test_ci_baseline_requires_exclusive_candidate_pair(self):
        repository, external = self.baseline_layout()
        baseline = external / "published.crate"
        baseline.touch()
        candidate = ["--candidate", "candidate"]
        identity = ["--identity", "id"]
        for extra in ([], candidate, identity, candidate + identity + ["--smoke"],
                      candidate + identity + ["--candidate-only"], candidate + identity + ["--baseline", "b"]):
            argv = ["hosts", "--ci-baseline", str(baseline), *extra]
            with chdir(repository), self.subTest(extra=extra), patch.object(driver.sys, "argv", argv), \
                    patch.object(driver.compat, "candidate_identity") as verify, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(driver.main(), 1)
                self.assertEqual(json.loads(errors.getvalue())["error"],
                                 "CI baseline requires a candidate pair and no other mode")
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
        candidate = self.root / "candidate"
        examples = candidate / "examples"
        (examples / "common").mkdir(parents=True)
        items = ("diagnose_instance.rs", "desktop_events.rs", "owned_service.rs",
                 "common/host_connection.rs", "preview_control.rs")
        for item in items:
            (examples / item).write_text("candidate", encoding="utf8")
        packages = (("B", "0.2.0"), ("C", "0.2.0"), ("C", "0.3.0"), ("B", "0.3.0"), ("C", "0.3.1"))
        for index, (label, version) in enumerate(packages, start=1):
            source = self.root / f"archive-{index}"
            (source / "examples/common").mkdir(parents=True)
            for item in items:
                (source / "examples" / item).write_text("archive", encoding="utf8")
            (source / "Cargo.toml").write_text(f'[package]\nversion="{version}"\n', encoding="utf8")
            locked = f"1.54.{index}"
            dependencies = ["serde", "serde_json", "tokio"]
            original = (f'[[package]]\nname="verysync-sidecar"\nversion="{version}"\n'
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

            with patch.object(driver.subprocess, "run", side_effect=cargo):
                driver.build(project, source, "1.99.1", examples_from=candidate)
            self.assertEqual((project / "examples/event_cursor.rs").read_text(encoding="utf8"),
                             driver.CURSOR_PROBE)
            for item in items:
                self.assertEqual((project / "examples" / item).read_text(encoding="utf8"), "candidate")
                path = examples / item
                path.unlink()
                with self.subTest(label=label, missing=item), patch.object(driver.subprocess, "run") as command, \
                        self.assertRaises(driver.ContractError):
                    driver.build(self.root / f"missing-{index}-{path.stem}", source, "1.99.1",
                                 examples_from=candidate)
                command.assert_not_called()
                path.write_text("candidate", encoding="utf8")
            manifest = tomllib.loads((project / "Cargo.toml").read_text(encoding="utf8"))
            deps = manifest["dependencies"]
            self.assertEqual(set(deps), {"verysync-sidecar", *dependencies})
            self.assertEqual(deps["verysync-sidecar"]["path"], source.as_posix())
            self.assertEqual(deps["verysync-sidecar"]["version"], "=" + version)
            self.assertEqual(deps["serde_json"], "=" + locked)
            self.assertEqual(deps["serde"]["features"], ["derive"])
            self.assertEqual(deps["tokio"]["version"], "=" + locked)
            self.assertEqual(set(deps["tokio"]["features"]), {"macros", "rt-multi-thread", "time", "sync"})
            self.assertEqual((source / "Cargo.lock").read_text(encoding="utf8"), original)

    def test_frozen_candidate_inputs_drive_each_sdk(self):
        repository, external = self.baseline_layout()
        baseline = external / "0.3.0.crate"
        published = self.root / "verysync-sidecar-0.3.0"
        published.mkdir()
        commit = "a" * 40
        (published / ".cargo_vcs_info.json").write_text(json.dumps({"git": {"sha1": commit}}), encoding="utf8")
        (published / "Cargo.toml").write_text(
            '[package]\nname="verysync-sidecar"\nversion="0.3.0"\n', encoding="utf8")
        (published / "Cargo.lock").write_text("version = 4\n", encoding="utf8")
        with tarfile.open(baseline, "w:gz") as archive:
            for member in published.iterdir():
                archive.add(member, arcname=f"{published.name}/{member.name}")
        pin = (commit, driver.sha256(baseline), driver.sha256(published / "Cargo.lock"))
        candidate = self.root / "candidate"
        (candidate / "docs/public").mkdir(parents=True)
        (candidate / "docs/public/control-preview.md").write_text("candidate preview", encoding="utf8")
        (candidate / "Cargo.lock").touch()

        def build(project, source, toolchain, *, examples_from=None):
            project.mkdir()
            if examples_from is None:
                probe = project / "probe"
                probe.touch()
                return probe
            self.assertEqual(examples_from, candidate)
            (project / "Cargo.lock").touch()
            return source.name

        unpack_clean = driver.compat.unpack_clean

        def unpack_archive(archive, destination, identity):
            if archive == baseline:
                return unpack_clean(archive, destination, identity)
            return candidate

        argv = ["hosts", "--candidate", "candidate.crate", "--identity", "id"]
        rows = [dict(id=case, result="passed") for case in sorted(driver.EXPECTED)]
        for version, flags, expected in (
            ("0.3.0", [], {"C": candidate.name}),
            ("0.3.1", ["--ci-baseline", str(baseline)], {"B": published.name, "C": candidate.name}),
            ("0.3.1", ["--baseline", str(baseline)], {"B": published.name, "C": candidate.name}),
        ):
            identity = dict(version=version, candidate_crate_sha256="d" * 64)
            with self.subTest(version=version, flags=flags), chdir(repository), \
                    patch.dict(driver.compat.BASELINES, {"0.3.0": pin}), patch.object(driver.sys, "argv", argv + flags), \
                    patch.object(driver.compat, "candidate_identity", return_value=identity), \
                    patch.object(driver, "checkout", return_value=("commit", "tree")), \
                    patch.object(driver.compat, "unpack_baseline", wraps=driver.compat.unpack_baseline) as unpack, \
                    patch.object(driver.compat, "unpack_clean", side_effect=unpack_archive), \
                    patch.object(driver, "build", side_effect=build), patch.object(driver, "managed"), \
                    patch.object(driver, "matrix", return_value=rows) as matrix, redirect_stdout(io.StringIO()) as output:
                self.assertEqual(driver.main(), 0)
                if "B" in expected:
                    unpack.assert_called_once()
                    self.assertEqual(unpack.call_args.args[::2], (baseline, "0.3.0"))
                else:
                    unpack.assert_not_called()
                self.assertEqual([(call.args[0].name, call.args[1], call.args[4]) for call in matrix.call_args_list],
                                 [(label, source, "candidate preview") for label, source in expected.items()])
                report = json.loads(output.getvalue())
                self.assertEqual(report["compatibility_line"], "0.3")
                self.assertEqual(report["pairing_policy"], "+".join(expected))
                self.assertEqual(report["mode"], "+".join(expected))
                self.assertEqual(set(report["packages"]), set(expected))
                self.assertTrue(report["isolated_materials_removed"])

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
        self.assertEqual(len(rows), 47)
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

    def test_bind_never_resolves_names(self):
        fixture = driver.Borrowed(self.root, [], [])
        with patch.object(socket, "getfqdn", side_effect=AssertionError), \
                patch.object(socket, "gethostbyaddr", side_effect=AssertionError), \
                patch.object(fixture, "matrix") as matrix:
            fixture.execute()
            matrix.assert_called_once()
            self.assertNotEqual(fixture.address, fixture.wrong_address)

    def test_borrowed_refuses_bodies_and_ambiguous_headers(self):
        fixture = driver.Borrowed(self.root, [], [])
        sentinel = "synthetic-body"
        fixture.ledger = []
        with fixture.endpoint(False) as address:
            for header, body, code in (
                (f"Content-Length: {len(sentinel)}", sentinel, 400),
                ("Content-Length: 0\r\ncontent-length: 0", "", 400),
                ("Transfer-Encoding: chunked", "", 400),
                ("x-api-key: invalid", "", 401),
            ):
                with self.subTest(code=code), closing(driver.http.client.HTTPConnection(address, timeout=5)) as client:
                    client.putrequest("GET", driver.STATUS)
                    for field in header.split("\r\n"):
                        name, value = field.split(": ")
                        client.putheader(name, value)
                    client.putheader("X-API-Key", fixture.key)
                    client.endheaders(body.encode())
                    response = client.getresponse()
                    self.assertEqual(response.status, code)
                    self.assertNotIn(sentinel.encode(), response.read(4096))
        self.assertEqual(len(fixture.ledger), 4)
        driver.check_private(repr(fixture.ledger).encode(), [fixture.key, sentinel])

    def test_denied_view_read_rejects_premature_refresh(self):
        program = """
import http.client
import json
import sys

connection = json.loads(sys.stdin.readline())
client = http.client.HTTPConnection(connection["endpoint"].removeprefix("http://"), timeout=5)
routes = json.loads(sys.argv[1])
print("Subscribed.", flush=True)
for index, route in enumerate(routes):
    if index == len(routes) - 1:
        print("Gap.", flush=True)
        if sys.argv[2] == "early":
            print("Refreshed.", flush=True)
    client.request("GET", route, headers={"X-API-Key": connection["api_key"]})
    response = client.getresponse()
    response.read(4096)
    if response.status == 403:
        print("Event access denied.", file=sys.stderr)
        sys.exit(1)
if sys.argv[2] != "early":
    print("Refreshed.", flush=True)
print("Events applied: 1.", flush=True)
sys.stdin.read()
print("Stopped.", flush=True)
"""
        routes = [driver.VERSION, driver.STATUS, driver.VERSION, driver.STATUS, driver.HEAD,
                  driver.STATUS, driver.STATUS, driver.HEAD, driver.STATUS, driver.BATCH,
                  driver.STATUS, driver.STATUS]
        host = driver.host

        def consumer(command, markers):
            args = [driver.sys.executable, "-I", "-S", "-c", program, json.dumps(routes), mode]
            return host(args, markers)

        def check(_args):
            with fixture.endpoint(False) as fixture.address:
                line = json.dumps(dict(endpoint="http://" + fixture.address, api_key=fixture.key))
                fixture.gap_cases(line, routes)

        for mode, expected in (("normal", 0), ("early", 1)):
            fixture = driver.Borrowed(self.root, [], [])
            with self.subTest(mode=mode), patch.object(driver, "host", side_effect=consumer), \
                    patch.object(driver, "check", side_effect=check), \
                    patch.object(driver.sys, "argv", ["hosts"]), redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(driver.main(), expected)
                self.assertEqual(len(fixture.ledger), 12)
                self.assertEqual(fixture.ledger[-1], ("GET", driver.STATUS, True, 403, True, False))
                if expected:
                    self.assertEqual(json.loads(errors.getvalue())["error"], "unexpected host output")
                else:
                    self.assertEqual(errors.getvalue(), "")

    def test_resume_requires_cursor_batch_and_refresh(self):
        fixture = driver.Borrowed(self.root, [], [])
        routes = [driver.VERSION, driver.STATUS, driver.VERSION, driver.STATUS, driver.HEAD,
                  driver.STATUS, driver.BATCH, driver.STATUS, driver.STATUS, driver.STATUS]
        for omitted in (6, 7):
            fixture.ledger = [("GET", route, True, 200, True, False)
                              for index, route in enumerate(routes) if index != omitted]

            def verify(_args):
                fixture.verify_routes("F3-recovered", routes)

            with self.subTest(omitted=omitted), patch.object(driver, "check", side_effect=verify), \
                    patch.object(driver.sys, "argv", ["hosts"]), redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(driver.main(), 1)
                self.assertEqual(json.loads(errors.getvalue())["error"], "unexpected borrowed request sequence")

    def test_busy_contender_requires_lease_diagnostic_and_no_commands(self):
        fixture = driver.Managed(self.root / "owner", self.root / "probe", [])
        commands = fixture.channel / "commands"
        commands.write_text("serve\n", encoding="ascii")
        for message, execute in (
            ("Engine lock held.", False),
            ("Engine startup failed after dispatch.", False),
            ("Engine startup dispatch uncertain.", False),
            ("State busy.", True),
        ):
            program = "import sys\n"
            if execute:
                program += "with open(sys.argv[1], 'a') as commands: commands.write('version\\n')\n"
            program += "print(sys.argv[2], file=sys.stderr)\nsys.exit(1)"
            with self.subTest(message=message), self.assertRaises(driver.ContractError):
                fixture.contend([driver.sys.executable, "-I", "-S", "-c", program, commands, message])
            self.assertFalse((fixture.channel / "abort").exists())

    def test_owner_failure_checks_all_registered_generations_before_cleanup(self):
        program = """
import os
from pathlib import Path
import sys

channel = Path(os.environ["HOST_PROBE_CHANNEL"])
generation = int(sys.argv[1])
with (channel / "commands").open("a", encoding="ascii") as commands:
    commands.write("serve\\n")
(channel / f"serve-{generation}").write_text(f"locked\\t{os.getpid()}\\n", encoding="ascii")
print("Ready." if generation == 1 else "Restarted.", flush=True)
sys.stdin.read()
"""
        for count in (1, 2):
            owners = []
            with self.subTest(generations=count), patch.object(driver.Managed, "cli") as cli, \
                    patch.object(driver.Managed, "check_process", wraps=driver.Managed.check_process) as check_pid:
                with self.assertRaisesRegex(driver.ContractError, "forced assertion"), driver.sandbox(self.root) as scratch:
                    with driver.managed(scratch / "owner", self.root / "probe", []) as fixture:
                        for generation in range(1, count + 1):
                            args = [driver.sys.executable, "-I", "-S", "-c", program, str(generation)]
                            with driver.host(args, [], fixture.env) as child:
                                owners.append(child.process)
                                child.expect("Ready." if generation == 1 else "Restarted.")
                                if generation == count:
                                    raise driver.ContractError("forced assertion")
                self.assertEqual([owner.poll() for owner in owners], [0] * count)
                cli.assert_called_once_with("check-lock")
                self.assertEqual(check_pid.call_count, count)
                self.assertFalse(scratch.exists())

    def test_uncertain_release_preserves_private_sandbox_and_original_failure(self):
        with patch.object(driver.Managed, "cli", side_effect=OSError(str(self.root))), \
                patch.object(driver.os, "kill", side_effect=ProcessLookupError):
            with self.assertRaises(driver.ReleaseUncertain) as raised, driver.sandbox(self.root) as scratch:
                with driver.managed(scratch / "owner", self.root / "probe", []) as fixture:
                    (fixture.channel / "serve-1").write_text("locked\t101\n", encoding="ascii")
                    raise driver.ContractError("forced assertion")
        self.assertIn("forced assertion", str(raised.exception))
        self.assertIn("release uncertain", str(raised.exception))
        self.assertNotIn(str(self.root), str(raised.exception))
        self.assertTrue((fixture.channel / "abort").is_file())
        if driver.os.name == "posix":
            self.assertEqual(scratch.stat().st_mode & 0o077, 0)
