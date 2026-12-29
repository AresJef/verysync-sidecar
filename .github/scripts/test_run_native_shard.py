"""Check the native manifest against Actions and exercise failure boundaries."""

from collections import Counter
import importlib.util
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("native", Path(__file__).with_name("run-native-shard.py"))
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)
ACTION = NATIVE.ROOT / ".github/actions/prepare-native-shard/action.yml"
WINDOWS = "windows-amd64-standard"
LINUX = "linux-amd64-standard"
PEER_PASSWORDS = "encrypted_folder_cases::peer_passwords_follow_device_identity_after_patch"
REQUIRED_NATIVE_TESTS = {
    ("configuration_engine", None): [PEER_PASSWORDS],
    ("file_transfer_engine", None): [
        "public_native_paths_match_long_unicode_case_and_link_filesystem_effects",
    ],
    ("file_history_engine", None): [
        "ftp_defaults_survive_restart_and_apply_to_new_folders",
        "sftp_defaults_survive_restart_and_apply_to_new_folders",
    ],
    ("peers_engine", "devices::"): ["devices::remote_zero_port_native_reply_and_connection_effect"],
}


def summary(passed, failed=0, ignored=0, filtered=0):
    result = "FAILED" if failed else "ok"
    return (f"test result: {result}. {passed} passed; {failed} failed; {ignored} ignored; "
            f"0 measured; {filtered} filtered out; finished in 1.00s")


class NativeShards(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(NATIVE.MANIFEST.read_text())

    def cases(self, package, shard):
        return NATIVE.select(self.data, package, shard)[1]

    def test_offline_only_and_private_interpreter(self):
        workflow = (NATIVE.ROOT / self.data["workflow"]).read_text()
        workflow += ACTION.read_text()
        source = Path(NATIVE.__file__).read_text()
        for marker in ["probe_live_upgrade_metadata", "--live-upgrade-metadata",
                       "ldap_tls", "Remove private LDAP trust"]:
            self.assertNotIn(marker, workflow.replace("test_ldap_tls_fixture.py", "") + source + json.dumps(self.data))
        self.assertEqual(workflow.count("test_ldap_tls_fixture.py"), 1)
        self.assertLess(workflow.index("prepare-storage-test-environment.py"), workflow.index("test_ldap_tls_fixture.py"))
        self.assertIn('"$VERYSYNC_STORAGE_TEST_PYTHON" -B .github/scripts/run-python-tests.py --start-dir .github/scripts/venv_tests --pattern test_ldap_tls_fixture.py', workflow)
        for platform in self.data["platforms"]:
            cases = self.cases(platform["package"], "core-lifecycle")
            ldap, = [c for c in cases if c["target"] == "ldap_trusted_ca_engine"]
            self.assertEqual((ldap["test_filter"], ldap["expected_passed"]), ("offline_", 2))
            linux = platform["os"] == "linux"
            self.assertIn('"strict_ldaps_positive_verified_here":' + json.dumps(linux), ldap["witnesses"])
            self.assertEqual(len(ldap.get("child_summaries", [])), 2 if linux else 0)

    def test_dispatch_only_probes(self):
        workflow = (NATIVE.ROOT / ".github/workflows/upstream-live-probes.yml").read_text()
        self.assertIn("on:\n  workflow_dispatch:", workflow)
        self.assertNotRegex(workflow, r"(?m)^  (push|pull_request|schedule):")
        for marker in ["permissions:\n  contents: read", "max-parallel: 2", "]] || exit 1",
                       "Select at least one probe", "Explicit tracker metadata permission required",
                       "allow_official_tracker_metadata", "github.run_id", "cancel-in-progress: false",
                       "persist-credentials: false", "if: always() && env.VERYSYNC_SHORT_TMPDIR"]:
            self.assertIn(marker, workflow)
        for action in re.findall(r"uses: (\S+)", workflow):
            self.assertRegex(action, "@[a-f0-9]{40}$")
        for marker in ["upload-artifact", "continue-on-error:"]:
            self.assertNotIn(marker, workflow)
        plan, probes = workflow.split("  probe-non-macos:\n")
        other, macos = probes.split("  probe-macos:\n")
        self.assertIn("python3 -B", plan)
        self.assertIn("windows-arm64-standard", other)
        self.assertIn("VERYSYNC_STORAGE_BASE_PYTHON", other)
        self.assertNotIn("windows-arm64-standard", macos)
        self.assertNotIn("VERYSYNC_STORAGE_BASE_PYTHON", macos)
        for job in (other, macos):
            self.assertNotIn("python3", job)
            for kind in ["upgrade_metadata", "wallpaper", "official_tracker", "ldap_public_ca"]:
                command = "python -B .github/scripts/run-native-shard.py --verify-probe-log "
                self.assertEqual(job.count(command + kind), 1)
        for name in ["inputs.probe_upgrade_metadata", "inputs.probe_ldap_public_ca"]:
            self.assertEqual(workflow.count("if: always() && " + name), 2)
        self.assertNotIn("upstream-live-probes.yml", Path(NATIVE.__file__).with_name("publish-github-release.py").read_text())

    def test_external_switches_fail_closed(self):
        cases = self.cases(LINUX, "external-egress")
        self.assertEqual([c["target"] for c in cases], ["download_engine", "upgrade_engine",
                         "upgrade_engine", "upgrade_engine", "wallpaper_engine"])
        self.assertIn("native_wallpaper_source_denial_preserved=true source_bypass_not_enabled=true normal_owned_tree_exit=true",
                      cases[-1]["witnesses"])
        for flag in ["--allow-wallpaper-source", "--allow-wallpaper", "--allow-upgrade-metadata",
                     "--allow-upgrade", "--allow-official-tracker", "--allow-official"]:
            for case in cases:
                with self.assertRaises(ValueError):
                    NATIVE.validate_case(dict(case, args=[flag]), "external-egress", set())
        with self.assertRaises(ValueError):
            NATIVE.validate_case(dict(kind="official_tracker", target="network"), "external-egress", set())

    def test_controlled_upgrade_witness_is_mandatory(self):
        report = dict(controlled_upgrade_metadata_enabled=True, loopback_only=True,
                      external_forwarding_implemented=False, official_upgrade_metadata_connections=0,
                      controlled_upgrade_metadata_connections=1, controlled_upgrade_metadata_served=1)
        NATIVE.check_controlled_metadata(report)
        for field, value in report.items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                NATIVE.check_controlled_metadata({**report, field: not value})

    def test_matrix_outputs(self):
        other, amd64, arm64 = NATIVE.split_matrices(self.data)
        self.assertEqual(len(other["include"]), 16)
        self.assertTrue(all(row["os"] != "macos" for row in other["include"]))
        macos = amd64["include"] + arm64["include"]
        self.assertEqual(len(amd64["include"]), 4)
        self.assertEqual(len(arm64["include"]), 4)
        rows = other["include"] + macos
        self.assertCountEqual(rows, NATIVE.matrix(self.data)["include"])
        self.assertEqual(Counter(row["timeout_minutes"] for row in rows), {60: 18, 35: 5, 40: 1})
        for row in rows:
            if row["timeout_minutes"] == 40:
                self.assertEqual((row["package"], row["shard"], row["runner"]),
                                 ("macos-amd64-standard", "external-egress", "macos-15-intel"))
            else:
                self.assertEqual(row["timeout_minutes"], 35 if row["shard"] == "external-egress" else 60)
        for arch, group in (("amd64", amd64), ("arm64", arm64)):
            self.assertEqual({row["package"] for row in group["include"]}, {f"macos-{arch}-standard"})
            self.assertCountEqual([row["shard"] for row in group["include"]],
                                  ["core-lifecycle", "files-storage-p2p", "config-sync", "external-egress"])
        output = subprocess.check_output([sys.executable, "-B", NATIVE.__file__, "--matrix"], text=True)
        self.assertEqual(output.splitlines(), [
            key + "=" + json.dumps(value, separators=(",", ":"))
            for key, value in [("matrix", other), ("macos_amd64_matrix", amd64), ("macos_arm64_matrix", arm64)]
        ])

    def test_v1_without_timeout_override_preserves_jobs_and_steps(self):
        jobs = NATIVE.expected_jobs(self.data)
        external = next(s for s in self.data["shards"] if s["id"] == "external-egress")
        del external["platform_timeout_minutes"]
        rows = NATIVE.matrix(self.data)["include"]
        self.assertEqual(Counter(row["timeout_minutes"] for row in rows), {60: 18, 35: 6})
        self.assertEqual(NATIVE.expected_jobs(self.data), jobs)
        self.assertEqual(len(jobs), 29)

    def test_invalid_timeout_overrides(self):
        shards = {s["id"]: s for s in self.data["shards"]}
        external = shards["external-egress"]
        key = "platform_timeout_minutes"
        package = "macos-amd64-standard"
        invalid = [None, [], {}, {"unknown": 40}, {LINUX: 40}, {package: 40, LINUX: 40}]
        invalid.extend({package: value} for value in (True, "40", 40.0, -1, 0, 35, 39, 41))
        for value in invalid:
            with self.subTest(value=value), patch.dict(external, {key: value}), self.assertRaises(ValueError):
                NATIVE.matrix(self.data)
        with patch.dict(external, platform_timeout_minute={package: 40}), self.assertRaises(ValueError):
            NATIVE.matrix(self.data)
        with patch.dict(shards["config-sync"], {key: {package: 40}}), self.assertRaises(ValueError):
            NATIVE.matrix(self.data)
        intel = next(p for p in self.data["platforms"] if p["package"] == package)
        with patch.dict(intel, runner="macos-15"), self.assertRaises(ValueError):
            NATIVE.matrix(self.data)

    def test_preparation_action(self):
        action = ACTION.read_text()
        for document in [(NATIVE.ROOT / self.data["workflow"]).read_text(), action]:
            for ref in re.findall(r"^ *(?:- )?uses: (\S+)", document, re.M):
                if ref.startswith("./.github/actions/"):
                    path = (NATIVE.ROOT / ref / "action.yml").resolve(strict=True)
                    self.assertTrue(path.is_file() and NATIVE.ROOT in path.parents)
                else:
                    self.assertRegex(ref, r"@[a-f0-9]{40}$")
        self.assertIn("  using: 'composite'", action)
        for step in action.split("\n    - ")[1:]:
            if "\n      run:" in step:
                self.assertIn("\n      shell: bash\n", step)
        flags = re.sub(r"inputs\.(?:storage_peer|test_examples|control_consumer|upgrade_source|upgrade_consumer) == 'true'",
                       "", action)
        self.assertNotRegex(flags, r"inputs\.(?!rust\b|package\b)")
        self.assertIn("if: inputs.storage_peer == 'true' && inputs.package == 'windows-arm64-standard'", action)
        self.assertIn("architecture: x64\n        update-environment: false", action)
        self.assertIn("if: inputs.storage_peer == 'true' && inputs.test_examples == 'true'", action)
        self.assertIn('[[ -d "$root" && ! -L "$root" ]] || exit 1', action)
        self.assertIn('chmod 0700 "$root"', action)
        self.assertIn('["validate_unix_socket_tmpdir"]()', action)
        self.assertIn('prepare-upgrade-receipt-consumer.py --toolchain "$TEST_TOOLCHAIN" --sdk-completion', action)
        self.assertIn("Prepare previous engine\n      if: inputs.upgrade_source == 'true'", action)
        self.assertIn("Prepare independent upgrade consumer\n      if: inputs.upgrade_consumer == 'true'", action)

    def test_job_inventory_and_cleanup(self):
        # Check the exact workflow layout without adding a dependency to repo hygiene.
        workflow = (NATIVE.ROOT / self.data["workflow"]).read_text()
        sections = re.split(r"^  ([a-z0-9-]+):$", workflow.split("\njobs:\n")[1], flags=re.M)
        jobs = dict(zip(sections[1::2], sections[2::2]))
        self.assertEqual(set(jobs), {
            "artifact-catalog", "native", "native-macos-amd64", "native-macos-arm64",
            "linux-host-privileged", "windows-browser-integration",
        })
        self.assertNotIn("continue-on-error:", workflow)
        static = jobs["artifact-catalog"]
        self.assertIn("    runs-on: " + self.data["static_job"]["runner"] + "\n", static)
        self.assertIn('id: plan\n        run: python3 -B .github/scripts/run-native-shard.py --matrix', static)
        self.assertIn("  group: engine-fixture-${{ github.event_name }}-"
                      "${{ github.event_name == 'pull_request' && github.ref || github.run_id }}", workflow)
        self.assertIn("  cancel-in-progress: ${{ github.event_name == 'pull_request' }}", workflow)
        other, amd64, arm64 = NATIVE.split_matrices(self.data)
        matrices = {"native": other["include"], "native-macos-amd64": amd64["include"],
                    "native-macos-arm64": arm64["include"]}
        for key, output in [("native", "matrix"), ("native-macos-amd64", "macos_amd64_matrix"),
                            ("native-macos-arm64", "macos_arm64_matrix")]:
            native = jobs[key]
            self.assertIn("      " + output + ": ${{ steps.plan.outputs." + output + " }}\n", static)
            self.assertIn("    needs: artifact-catalog\n", native)
            if key != "native":
                self.assertEqual(native.count("\n      - "), 6)
                self.assertIn("      max-parallel: 2\n", native)
                self.assertIn("      - name: Remove the short private Unix socket directory\n"
                              "        if: always() && env.VERYSYNC_SHORT_TMPDIR != ''\n"
                              "        shell: bash\n", native)
                self.assertIn(r'[[ "$root" =~ ^(/private)?/tmp/vs-ci\.[a-zA-Z0-9]{6}$ '
                              '&& -d "$root" && ! -L "$root" ]] || exit 1\n'
                              '          rm -rf -- "$root"\n', native)
            self.assertIn("      matrix: ${{ fromJSON(needs.artifact-catalog.outputs." + output + ") }}", native)
            self.assertIn("    timeout-minutes: ${{ matrix.timeout_minutes }}", native)
            self.assertLess(native.index("uses: actions/checkout@"),
                            native.index("uses: ./.github/actions/prepare-native-shard"))
            self.assertIn('if: always() && matrix.upgrade_source\n'
                          '        run: python .github/scripts/verify-owned-processes.py check-cleanup --upgrade-source', native)
            for field in ("package", "rust", "storage_peer", "test_examples", "control_consumer",
                          "upgrade_source", "upgrade_consumer"):
                self.assertIn("          " + field + ": ${{ matrix." + field + " }}\n", native)
        self.assertEqual(jobs["native-macos-amd64"].split("    steps:\n")[1],
                         jobs["native-macos-arm64"].split("    steps:\n")[1])
        self.assertIn('--watch-limit-log "$RUNNER_TEMP/vs-host-watch-limit-positive/host-control-engine.log"',
                      jobs["linux-host-privileged"])
        rows = NATIVE.matrix(self.data)["include"]
        self.assertEqual(len(rows), 24)
        for row in rows:
            self.assertEqual(row["upgrade_source"], row["shard"] in {"core-lifecycle", "external-egress"})
            self.assertEqual(row["upgrade_consumer"], row["shard"] == "external-egress")
        self.assertEqual(sum(row["upgrade_source"] for row in rows), 12)
        self.assertEqual(sum(r["os"] == "macos" for r in rows), 8)
        self.assertEqual({r["package"]: r["runner"] for r in rows}, {
            LINUX: "ubuntu-24.04", "linux-arm64-standard": "ubuntu-24.04-arm",
            WINDOWS: "windows-2025", "windows-arm64-standard": "windows-11-arm",
            "macos-amd64-standard": "macos-15-intel", "macos-arm64-standard": "macos-15",
        })
        actual = {}
        for key, job in jobs.items():
            template, = re.findall(r"^    name: (.+)$", job, re.M)
            conditions = re.findall(r"^    if: *(.*)$", job, re.M)
            self.assertEqual(conditions, [])
            if key == "artifact-catalog":
                actual[template] = job
                continue
            self.assertIn("      fail-fast: false", job)
            self.assertIn("    runs-on: ${{ matrix.runner }}", job)
            self.assertIn("        if: always()\n        run: python .github/scripts/verify-owned-processes.py check-cleanup\n", job)
            if key in matrices:
                profiles = matrices[key]
            else:
                profiles = []
                for entry in job.split("          - runner: ")[1:]:
                    runner = entry.splitlines()[0]
                    package, = re.findall(r"^            package: (.+)$", entry, re.M)
                    profiles.append({"runner": runner, "package": package})
            for row in profiles:
                name = template.replace("${{ matrix.package }}", row["package"])
                name = name.replace("${{ matrix.shard }}", row.get("shard", ""))
                if key not in matrices:
                    host = next(h for h in self.data["host_jobs"] if h["name"] == name)
                    self.assertEqual((host["key"], host["runner"]), (key, row["runner"]))
                self.assertNotIn(name, actual)
                actual[name] = job
        self.assertEqual(len(actual), 29)
        expected = NATIVE.expected_jobs(self.data)
        self.assertEqual(set(actual), set(expected))
        for name, steps in expected.items():
            self.assertTrue(set(steps) <= set(re.findall(r"^      - name: (.+)$", actual[name], re.M)))

    def test_required_platform_witnesses_are_declared(self):
        cases = [c for shard in self.data["shards"] for c in self.cases(WINDOWS, shard["id"])]
        for case in cases:
            if (case["target"] in {"authentication_engine", "configuration_engine", "sync_observation"}
                    or case.get("test_filter") == "devices::"):
                self.assertTrue(case["witnesses"], case["target"])
            if case["target"] == "configuration_engine":
                self.assertIn("native_sleep_distinct_images_gone=true", case["witnesses"])
                self.assertIn("native_sleep_role_cleanup_checked_after_case_outcome=2", case["witnesses"])
        for case in self.cases(LINUX, "files-storage-p2p"):
            if case["target"] == "network":
                self.assertTrue(case["witnesses"], case["test_filter"])

    def test_verify_libtest_log(self):
        with tempfile.TemporaryDirectory() as root:
            log = Path(root) / "cargo.log"
            argv = ["native", "--verify-libtest-log", str(log), "--expect-test", "module::real",
                    "--expect-passed", "1"]
            good = "running 1 test\ntest module::real ... ok\n" + summary(1)
            with patch.object(sys, "argv", argv):
                log.write_text(good)
                NATIVE.main()
                for bad in ("running 0 tests\n" + summary(0), good.replace(summary(1), summary(0, 1)),
                            good.replace("module::real", "module::other"), good.replace("1 test", "2 tests"),
                            good + "\n" + good, "running 1 test\ntest outer ... \n" + good + "\nok\n" + summary(1),
                            good.replace("... ok", "... FAILED"), good.replace("... ok", "... FAILED\nok"),
                            good.replace("... ok", "... ok\nok")):
                    log.write_text(bad)
                    with self.assertRaises(ValueError):
                        NATIVE.main()

    def test_consumer_and_packet_verifiers_accept_only_the_produced_case(self):
        workflows = NATIVE.ROOT / ".github/workflows"
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "case.log"
            for workflow, count in (("package-compatibility", 1), ("packet-qos-validation", 2)):
                lines = (workflows / (workflow + ".yml")).read_text().splitlines()
                commands = [shlex.split(line) for line in lines if "--exact-test" in line]
                self.assertEqual(len(commands), count)
                for command in commands:
                    selection = command[command.index("--exact-test") + 1]
                    names = [selection]
                    if workflow == "package-compatibility":
                        script = "\n".join(lines).replace("\\\n", " ")
                        names = [shlex.split(line)[2] for line in script.splitlines()
                                 if line.strip().startswith("run_consumer_test ")]
                        self.assertEqual(len(names), 4)
                    for name in names:
                        args = [name if arg == "$test_name" else arg for arg in command[3:]]
                        args[args.index("--verify-libtest-log") + 1] = str(log)
                        good = f"running 1 test\ntest {name} ... ok\n" + summary(1, filtered=2)
                        log.write_text(good)
                        with patch.object(sys, "argv", args):
                            NATIVE.main()
                        missing = args.copy()
                        index = missing.index("--exact-test")
                        del missing[index:index + 2]
                        extra = f"running 2 tests\ntest {name} ... ok\ntest other ... ok\n" + summary(2, filtered=1)
                        for argv, text in ((missing, good), (args, good.replace(name, "wrong")), (args, extra)):
                            log.write_text(text)
                            with patch.object(sys, "argv", argv), self.assertRaises(ValueError):
                                NATIVE.main()

    def test_filtered_logs_require_named_cli_selectors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "filtered.log"
            path.write_text("running 1 test\ntest devices::real ... ok\n" + summary(1, filtered=5))
            argv = ["native", "--verify-libtest-log", str(path)]
            for selection in (["--filter", "devices::"], ["--exact-test", "devices::real"]):
                with patch.object(sys, "argv", argv + selection):
                    NATIVE.main()
            for selection in ([], ["--filter", "sharing::"], ["--exact-test", "real"]):
                with patch.object(sys, "argv", argv + selection), self.assertRaises(ValueError):
                    NATIVE.main()

    def test_watch_limit_requires_one_real_restored_case(self):
        log = ("running 1 test\ntest privileged_native_watch_limit_is_raised_then_independently_restored ... "
               "native_host_actual_kernel_raised_by_one=true exact_original_kernel_limit_restored=true\nok\n"
               + summary(1))
        NATIVE.check_watch_limit(log)
        for invalid in ["running 0 tests\n" + summary(0), log.replace("privileged_native", "wrong"),
                        log.replace("restored=true", "restored=false"), log.replace(summary(1), summary(0, 1))]:
            with self.assertRaises(ValueError):
                NATIVE.check_watch_limit(invalid)

    def test_all_platforms_and_special_drivers(self):
        for platform in self.data["platforms"]:
            package = platform["package"]
            core = self.cases(package, "core-lifecycle")
            targets = [c["target"] for c in core]
            self.assertNotIn("engine_control", targets)
            self.assertEqual(targets.count("managed_instance"), 1)
            self.assertNotIn("lib", targets)
            if platform["os"] == "windows":
                self.assertIn("test restart_preserves_identity_folders_settings_and_samples ...",
                              core[targets.index("managed_instance")]["witnesses"])
            config = self.cases(package, "config-sync")
            self.assertEqual(sum(c["target"] == "engine_control" for c in config), 1)
            self.assertEqual("browser_engine" in targets, platform["os"] != "windows")
            self.assertEqual("windows_managed_permissions" in targets, platform["os"] == "windows")
            self.assertEqual(targets.count("authentication_engine"), 2 if package == WINDOWS else 1)
            controls = [c for c in core if c["target"].startswith("control_")]
            self.assertEqual(len(controls), 4)
            for c in controls:
                self.assertEqual(c["env"].get("VERYSYNC_TEST_REQUIRE_DIRECT_REQUEST_CAPTURE"),
                                 None if platform["os"] == "windows" else "1")
            files = self.cases(package, "files-storage-p2p")
            local, = [c for c in files if c["target"] == "local_sync_engine"]
            self.assertNotIn("test_filter", local)
            self.assertTrue(local["check_cleanup"])
            self.assertEqual(local["expected_passed"], 37)
            self.assertEqual(len(local["child_summaries"]), 2)
            self.assertEqual(files[3]["kind"], "bounded_disk_full")
            pair, = [case for case in files if case.get("test_filter") ==
                     "acceptance_pair_observes_real_files_and_disconnect_recovery"]
            self.assertNotIn("args", pair)
            self.assertEqual(pair["expected_passed"], 1)
            self.assertIn("two real TCP peers", pair["witnesses"][0])
            self.assertEqual(files[-1]["test_filter"], "probe_pending_device_after_unknown_native_announcement"
                             if package == LINUX else "actual_")
            external = self.cases(package, "external-egress")
            self.assertEqual([c["kind"] for c in external[2:4]],
                             ["upgrade_recovery_consumer", "upgrade_blocked_cli"])
            self.assertEqual(external[3]["args"], ["--blocked-upgrade-check"])
            self.assertEqual(external[-1]["args"], [])

    def test_unknown_inputs_and_missing_switch(self):
        for package, shard in [("unknown", "config-sync"), (LINUX, "unknown")]:
            with self.assertRaises(ValueError):
                self.cases(package, shard)
        for field, value in [("target", "unknown"), ("env", {}), ("env", {"VERYSYNC_BANDWIDTH_PHASE": "pilot"})]:
            case = self.data["shards"][1]["cases"][1]
            with patch.dict(case, {field: value}), self.assertRaises(ValueError):
                NATIVE.matrix(self.data)
        self.data["schema_version"] = 2
        with self.assertRaises(ValueError):
            NATIVE.matrix(self.data)

    def test_child_replay_cannot_replace_parent_or_supply_witness(self):
        child = "running 1 test\ntest inner ... child-marker\nok\n" + summary(1, filtered=10)
        start = "running 2 tests\ntest first ... \n" + child + "\nok\ntest second ... ok\n"
        case = {"child_summaries": [dict(parent="first", child="inner", status="ok", summary=[1, 0, 0, 0, 10])]}
        NATIVE.cargo_result(start + summary(2), case)
        second = child.replace("inner", "another")
        both = start.replace("second ... ok", "second ... \n" + second + "\nok")
        pair = {"child_summaries": case["child_summaries"] + [
            dict(parent="second", child="another", status="ok", summary=[1, 0, 0, 0, 10])]}
        NATIVE.cargo_result(both + summary(2), pair)
        for changed in [start, both.replace("first", "second"), both.replace("inner", "wrong"),
                        both.replace("another", "inner"), both.replace("child-marker\nok", "child-marker\nFAILED")]:
            with self.assertRaises(ValueError):
                NATIVE.cargo_result(changed + summary(2), pair)
        for end in ["", summary(1, failed=1), summary(0), summary(1), summary(2) + "\n" + summary(2)]:
            with self.assertRaises(ValueError):
                NATIVE.cargo_result(start + end, {})
        with self.assertRaises(ValueError):
            NATIVE.cargo_result(start + summary(2), {"witnesses": ["child-marker"]})

    def verify_probe(self, kind, log, valid):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "probe.log"
            path.write_text(log, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-B", "-S", NATIVE.__file__, "--verify-probe-log", kind, path],
                capture_output=True, text=True, timeout=10)
        if valid:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ValueError", result.stderr)

    def test_single_run_probe_logs(self):
        probes = {
            "wallpaper": (1, ["native_wallpaper_image_resource=true native_conditional_304=true"]),
            "official_tracker": (1, ["native tracker registration and controlled disconnect: ok"]),
            "ldap_public_ca": (2, ["native_ldap_trusted_ca_effects=12", "strict_chain_and_hostname=true",
                                   "system_trust_mutations=0", '"same_certificate_strict_ldaps_control_login":true',
                                   '"native_missing_server_name_refusal_preserved":true']),
        }
        for kind, (count, markers) in probes.items():
            with self.subTest(kind=kind):
                log = f"running {count} tests\n" + "\n".join(markers) + "\n" + summary(count)
                self.verify_probe(kind, log, valid=False)
                names = {
                    "wallpaper": ["wallpaper"],
                    "official_tracker": ["tracker_observation_cases::native_tracker_registers_and_exposes_controlled_disconnect"],
                    "ldap_public_ca": ["live_public_ca_ldaps", "live_public_ca_starttls"],
                }
                results = "".join(f"test {name} ... ok\n" for name in names[kind])
                log = log.replace(summary(count), results + summary(count))
                self.verify_probe(kind, log, valid=True)
                for marker in markers:
                    self.verify_probe(kind, log.replace(marker, ""), valid=False)

    def test_upgrade_requires_three_sequential_children_of_one_active_parent(self):
        prefix = "upgrade_receipt_native::upgrade_process_contracts::"
        parent = prefix + "native_upgrade_reopen_after_three_real_initiator_exits"
        child = prefix + "upgrade_receipt_child"
        for package, count in [(LINUX, 29), (WINDOWS, 30)]:
            case, = [case for case in self.cases(package, "external-egress")
                     if case["target"] == "upgrade_engine" and case["kind"] == "isolated_cargo_test"]
            start = f"running {count} tests\n"
            start += "".join(f"test {name} ... ignored\n" for name in case["allowed_ignored_helpers"])
            start += "".join(f"test other_{i} ... ok\n" for i in range(count - 4))
            start += f"test {parent} ... \n"
            run = f"running 1 test\ntest {child} ... ok\n" + summary(1, filtered=count - 1) + "\n"
            end = "ok\n" + summary(count - 3, ignored=3)
            NATIVE.cargo_result(start + run * 3 + end, case)
            witness = "public native kernel upgrade evidence: ok\n"
            log = start + run * 3 + witness + end
            self.verify_probe("upgrade_metadata", log, valid=True)
            for reason, invalid in {
                "no children": start + witness + end,
                "two children": start + run * 2 + witness + end,
                "wrong parent": log.replace(parent, "other_parent"),
                "wrong child": log.replace(f"test {child} ... ok", "test other_child ... ok", 1),
                "wrong filtered": log.replace(f"{count - 1} filtered", "0 filtered", 1),
                "failed child": log.replace(f"{child} ... ok", f"{child} ... FAILED", 1),
                "missing witness": start + run * 3 + end,
                "child witness": start + run.replace("test result:", witness + "test result:") + run * 2 + end,
            }.items():
                with self.subTest(package=package, reason=reason):
                    self.verify_probe("upgrade_metadata", invalid, valid=False)
            for reason, tail in {
                "wrong count": run.replace(f"{count - 1} filtered", "0 filtered") + run * 2 + end,
                "missing": run * 2 + end,
                "extra": run * 4 + end,
                "failed": run.replace("... ok", "... FAILED") + run * 2 + end,
                "finished parent": run * 2 + "ok\n" + run + end,
                "filtered outer": run * 3 + "ok\n" + summary(count - 3, ignored=3, filtered=1),
            }.items():
                with self.subTest(package=package, reason=reason), self.assertRaises(ValueError):
                    NATIVE.cargo_result(start + tail, case)

    def test_probe_driver_requires_each_independent_result(self):
        run = "running 1 test\ntest fixture ... ok\n" + summary(1) + "\n"
        selectors = ["fixture", "fixture"]
        NATIVE.check_probe_runs(run * 2, selectors)
        with self.assertRaises(ValueError):
            NATIVE.check_probe_runs(run * 2, ["fixture", "other"])
        with self.assertRaises(ValueError):
            NATIVE.check_probe_runs(run, selectors)
        with self.assertRaises(ValueError):
            NATIVE.check_probe_runs(run + run.replace(summary(1), summary(0)), selectors)

    def test_terminated_staging_child_has_no_summary(self):
        text = ("running 1 test\ntest download_staging_contracts::"
                "staging_reopens_after_the_actual_writer_process_exits ... \nrunning 1 test\nok\n")
        with self.assertRaises(ValueError):
            NATIVE.cargo_result(text + summary(1), {})
        with self.assertRaises(ValueError):
            NATIVE.cargo_result(text, {})

    def test_ignored_helpers_require_exact_names_and_count(self):
        log = "running 2 tests\ntest a ... ok\ntest mod::child ... ignored, subprocess\n" + summary(1, ignored=1)
        case = {"allowed_ignored_helpers": ["mod::child"]}
        NATIVE.cargo_result(log, case)
        for changed in [log.replace("mod::child", "other"), log.replace("1 ignored", "0 ignored")]:
            with self.assertRaises(ValueError):
                NATIVE.cargo_result(changed, case)
        with self.assertRaises(ValueError):
            NATIVE.cargo_result(log, {})

    def test_required_native_tests_on_all_standard_platforms(self):
        self.assertEqual(self.data["schema_version"], 1)
        self.assertEqual(len(NATIVE.expected_jobs(self.data)), 29)
        for system in ("linux", "macos", "windows"):
            for arch in ("amd64", "arm64"):
                package = f"{system}-{arch}-standard"
                cases = self.cases(package, "config-sync") + self.cases(package, "files-storage-p2p")
                for (target, selector), names in REQUIRED_NATIVE_TESTS.items():
                    with self.subTest(package=package, target=target):
                        case, = [c for c in cases if c["target"] == target and c.get("test_filter") == selector]
                        self.assertCountEqual(case["expect_tests"], names)

    def test_same_pass_count_cannot_replace_required_native_tests(self):
        for (target, selector), names in REQUIRED_NATIVE_TESTS.items():
            case = {"expect_tests": names, "test_filter": selector}
            lines = [f"test {name} ... ok" for name in names]
            text = "\n".join([f"running {len(names)} tests", *lines, summary(len(names))])
            NATIVE.cargo_result(text, case)
            for name in names:
                with self.subTest(target=target, missing=name):
                    changed = text.replace(f"test {name} ...", f"test {name}_renamed ...")
                    with self.assertRaisesRegex(ValueError, "expected test did not pass"):
                        NATIVE.cargo_result(changed, case)

    def test_windows_sleep_multi_case_and_required_cleanup(self):
        case = self.cases(WINDOWS, "config-sync")[0]
        lines = ["running 2 tests", f"test {PEER_PASSWORDS} ... ok", f"test {NATIVE.SLEEP} ... "]
        for enabled in (False, True, False):
            lines.append("native idle-sleep policy evidence: " + json.dumps({
                "enabled": enabled, "actual_syncing_observed": True, "actual_file_bytes_transferred": True,
                "actual_system_idle_sleep_assertion_observed": enabled,
                "actual_owned_windows_private_image_system_request_observed": enabled,
                "windows_request_unique_pid_attribution_claimed": False,
                "native_request_retained_past_original_150s_idle_window": False,
                "actual_assertion_and_owned_helper_released_after_transfer": True,
            }))
        lines.extend([*case["witnesses"], "ok", summary(2)])
        text = "\n".join(lines)
        NATIVE.windows_sleep(NATIVE.cargo_result(text, case))
        for changed in [text.replace(lines[4], ""), text.replace(NATIVE.SLEEP, "wrong"),
                        text.replace(lines[-1], summary(1, failed=1)),
                        *(text.replace(w, "") for w in case["witnesses"])]:
            with self.assertRaises(ValueError):
                NATIVE.windows_sleep(NATIVE.cargo_result(changed, case))

    def test_lost_reply_and_capture_require_output(self):
        for package in [LINUX, WINDOWS]:
            key = "VERYSYNC_TEST_GUI_RESTORE_LOST_REPLY" if package == WINDOWS else "VERYSYNC_TEST_REQUIRE_DIRECT_REQUEST_CAPTURE"
            case = next(c for c in self.cases(package, "core-lifecycle") if key in c["env"] and c["witnesses"])
            name = case.get("test_filter", "native")
            text = f"running 1 test\ntest {name} ... " + " ".join(case["witnesses"]) + "\nok\n" + summary(1)
            NATIVE.cargo_result(text, case)
            with self.assertRaises(ValueError):
                NATIVE.cargo_result(text.replace(case["witnesses"][0], ""), case)

    def test_precompile_groups_match_runtime_projects_and_features(self):
        temp = Path("temp")
        consumer = temp / "upgrade-package-consumer" / "consumer"
        for package in (LINUX, WINDOWS, "macos-arm64-standard"):
            for shard in self.data["shards"]:
                platform, cases = NATIVE.select(self.data, package, shard["id"])
                with patch.object(NATIVE.subprocess, "run") as build:
                    NATIVE.precompile(cases, "1.89.0", platform["os"], temp)
                groups = {}
                for call in build.call_args_list:
                    argv = call.args[0]
                    self.assertEqual(argv[:6], ["cargo", "+1.89.0", "test", "--no-run", "--locked", "--offline"])
                    self.assertTrue(call.kwargs["check"])
                    features = argv[argv.index("--features") + 1] if "--features" in argv else None
                    key = call.kwargs["cwd"], features
                    self.assertNotIn(key, groups)
                    targets = [argv[i + 1] for i, arg in enumerate(argv) if arg == "--test"]
                    self.assertEqual(len(targets), len(set(targets)))
                    groups[key] = set(targets)
                    if "--lib" in argv:
                        groups[key].add("lib")
                engines = {c["target"] for c in cases if c["kind"] in
                           {"isolated_cargo_test", "bounded_disk_full", "official_tracker"}}
                downloads = engines & {"cache_engine", "disk_full_engine", "file_transfer_engine",
                                       "maintenance_engine", "download_engine"}
                expected = {(NATIVE.ROOT, "engine-tests"): engines - downloads}
                if downloads:
                    expected[NATIVE.ROOT, "engine-tests,download"] = downloads
                if shard["id"] == "core-lifecycle":
                    probe = "windows_lifetime_probes" if package == WINDOWS else "lifetime_probes"
                    expected[NATIVE.ROOT, "engine-tests"].update({"lib", probe})
                    if package == WINDOWS:
                        expected[NATIVE.ROOT, "download"] = {"lib"}
                if shard["id"] == "external-egress":
                    expected[consumer, "engine-tests"] = {"upgrade_engine"}
                self.assertEqual(groups, expected)

    def test_any_failed_build_prevents_execution_and_first_case_failure_stops(self):
        platform, cases = NATIVE.select(self.data, LINUX, "external-egress")
        failure = subprocess.CalledProcessError(3, "fixture")
        for index in range(3):
            with patch.object(NATIVE.subprocess, "run", side_effect=[None] * index + [failure]) as build, \
                    patch.object(NATIVE, "run_case") as run:
                with self.assertRaises(subprocess.CalledProcessError):
                    NATIVE.run_shard(platform, cases, "1.89.0", Path("temp"))
                self.assertEqual(build.call_count, index + 1)
                run.assert_not_called()
        with patch.object(NATIVE.subprocess, "run") as build, patch.object(
                NATIVE, "run_case", side_effect=failure) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                NATIVE.run_shard(platform, cases, "1.89.0", Path("temp"))
            self.assertEqual(build.call_count, 3)
            run.assert_called_once()

    def test_upgrade_consumers_keep_separate_scopes(self):
        platform, cases = NATIVE.select(self.data, LINUX, "external-egress")
        with tempfile.TemporaryDirectory() as root, patch.object(NATIVE.subprocess, "run") as run:
            for i, case in enumerate(cases[2:4]):
                evidence = Path(root) / str(i)
                evidence.mkdir()
                n = case["expected_passed"]
                with self.assertRaises(ValueError):
                    NATIVE.cargo_result(f"running {n} tests\n" + summary(n), case)
                results = "".join(f"test {case['test_filter']}_{index} ... ok\n" for index in range(n))
                (evidence / "upgrade-engine.log").write_text(f"running {n} tests\n" + results + summary(n))
                NATIVE.run_case(case, platform, "1.89.0", Path(root), evidence)
            recovery, verify, blocked = [call.args[0] for call in run.call_args_list]
            self.assertIn("--upgrade-process-trace", recovery)
            self.assertIn("--verify", verify)
            self.assertIn("--blocked-upgrade-check", blocked)
            self.assertNotIn("--allow-upgrade-metadata", blocked)
            self.assertNotIn("--serve-pinned-upgrade-archive", blocked)
            self.assertNotEqual(recovery[-1], blocked[-1])


if __name__ == "__main__":
    unittest.main()
