"""Mutate the same in-memory inputs used by the current-tree inventory guard."""
from copy import deepcopy
from importlib import import_module
from pathlib import Path
import posixpath
import tempfile
import unittest
from unittest.mock import patch

from test_check_test_hygiene import check_linked_helpers

guard = import_module("check-test-inventory")


APPROVED_MANUAL = {
    "download_receipt_witness_ordinary_baseline":
        ((), "run the single-call witness baseline explicitly"),
    "download_receipt_windows_same_call_recovery_after_rollback":
        (("windows",), "run the Windows ARM64 same-call recovery witness explicitly"),
}


class Inventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = guard.inputs()

    def setUp(self):
        sources, *other = self.original
        self.files = sources.copy()
        self.policy, self.manifest, self.shards, self.workflows = deepcopy(other)

    def check(self):
        guard.check(self.files, self.policy, self.manifest, self.shards, self.workflows)

    def change_source(self, path, old, new):
        text = (guard.ROOT / path).read_text("utf-8")
        self.assertIn(old, text)
        self.files[path] = guard.parse(path, text.replace(old, new, 1))

    def reject_workflow(self, name, old, new):
        source = self.workflows[name]
        self.assertIn(old, source)
        self.workflows[name] = source.replace(old, new, 1)
        self.assertNotEqual(self.workflows[name], source)
        with self.assertRaises(ValueError, msg=f"{name} {new}"):
            self.check()
        self.workflows[name] = source

    def test_current_tree(self):
        self.check()
        targets = self.policy["targets"]
        self.assertEqual(len(targets.keys() - {guard.INPUT_CONTRACT}), 41)
        self.assertEqual(sum(t["packaged"] for t in targets.values()), 12)
        self.assertFalse(targets["admission_fixture"]["packaged"])
        self.assertEqual(len(self.policy["ignored"]), 23)
        self.assertEqual(guard.MANUAL, APPROVED_MANUAL)

    def test_input_validation_registration_requires_cross_platform_execution(self):
        name = guard.INPUT_CONTRACT
        path = f"tests/{name}.rs"
        if path not in self.files:
            self.files[path] = guard.parse(path, "#[test] fn validates_inputs() {}")
            self.policy["targets"][name] = {"layer": "cross-os-offline", "packaged": False}
            workflow = "cross-os-contracts.yml"
            self.workflows[workflow] = self.workflows[workflow].replace(
                "--test local_api_contract", "--test local_api_contract --test " + name)
        glob = Path.glob

        def fixture_glob(root, pattern):
            yield from glob(root, pattern)
            if root == guard.ROOT / "tests" and pattern == "*.rs":
                yield guard.ROOT / path

        with patch.object(Path, "glob", fixture_glob):
            self.check()
            self.reject_workflow("cross-os-contracts.yml", " --test " + name, "")

    def test_catalog_is_a_fixed_artifact(self):
        catalog = self.policy["targets"]["download_catalog"]
        self.assertEqual(catalog, {"layer": "fixed-artifact", "packaged": False,
                                   "driver": "engine-tests.yml:artifact-catalog"})
        catalog["layer"] = "pure-logic"
        with self.assertRaisesRegex(ValueError, "catalog"):
            self.check()

    def test_quality_groups_cannot_be_deleted_or_hidden_in_shell_blocks(self):
        workflow = "quality.yml"
        commands = [line for line in self.workflows[workflow].splitlines()
                    if "- run:" in line and "run-fast-checks.py cargo" in line]
        self.assertEqual(len(commands), 7)
        for line in commands:
            self.reject_workflow(workflow, line, "")
            command = line.split("- run: ", 1)[1]
            for before, after in (("if false; then", "fi"), ("set +e", "true")):
                block = f"      - run: |\n          {before}\n          {command}\n          {after}"
                self.reject_workflow(workflow, line, block)
        default = next(line for line in commands if "+1.89.0 test --lib" in line)
        self.reject_workflow(workflow, default, default.replace("--test admin_contract ", ""))
        self.reject_workflow(workflow, default, default.replace("test --lib", "test --no-default-features --lib"))

    def test_exact_producers_require_matching_verifiers(self):
        for workflow, selector in (
            ("package-compatibility.yml", '"$test_name"'),
            ("packet-qos-validation.yml", "packet_qos_cases::native_packet_class_marks_owned_tcp_data_and_retains_real_files"),
            ("packet-qos-validation.yml", "packet_qos_cases::native_ipv6_packet_class_marks_owned_tcp_data_and_retains_real_files"),
        ):
            for replacement in ("", "--exact-test wrong", "--filter " + selector):
                self.reject_workflow(workflow, "--exact-test " + selector, replacement)
        self.reject_workflow("package-compatibility.yml", '"${selection[@]}" --nocapture 2>&1 | tee "$log"',
                             '"${selection[@]}" --nocapture 2>&1 | tee "$other"')
        self.reject_workflow("packet-qos-validation.yml", "vs-owned-ipv6-packet-class/host-control-engine.log",
                             "vs-owned-packet-class/host-control-engine.log")

    def test_fast_verifiers_are_mandatory(self):
        self.reject_workflow("quality.yml", "test --lib --test", "test --test")
        for suffix in (" | true", " || true", " ; true", " | tee log"):
            self.reject_workflow("quality.yml", "--test admission_fixture --test input_validation_contract --locked --offline",
                                 "--test admission_fixture --test input_validation_contract --locked --offline" + suffix)
        self.reject_workflow("cross-os-contracts.yml", "python -B -S .github/scripts/run-fast-checks.py cargo -- cargo",
                             "cargo")
        condition = "if: inputs.storage_peer == 'true' && inputs.test_examples == 'true'"
        for replacement in ("if: false", condition + "\n      continue-on-error: true"):
            self.reject_workflow("action.yml", condition, replacement)

    def test_library_leaf_tests_require_a_reachable_configuration(self):
        lib = guard.graph(self.files, "src/lib.rs")
        self.assertGreater(len(lib.tests), 100)
        self.files["src/orphan.rs"] = guard.parse("src/orphan.rs", "#[test] fn orphan() {}")
        with self.assertRaisesRegex(ValueError, "uncovered test file"):
            self.check()
        del self.files["src/orphan.rs"]
        self.change_source("src/lib.rs", "", '#[cfg(feature="unselected")] #[test] fn hidden() {}\n')
        with self.assertRaisesRegex(ValueError, "lib: uncovered hidden"):
            self.check()

    def test_encoding(self):
        for data in (b'{}\r\n', b'{}\0', b'"\xff"', b'"\xc3\xa9"'):
            with self.assertRaises(ValueError):
                guard.inventory(data)

    def test_engine_features(self):
        for name in ("cache_engine", "download_catalog", "control_reliability_engine"):
            target = next(t for t in self.manifest["test"] if t["name"] == name)
            target["required-features"].remove("engine-tests")
            with self.assertRaisesRegex(ValueError, name):
                self.check()
            target["required-features"].append("engine-tests")
        for marker in ('"engine-tests"', '"VERYSYNC_TEST_BINARY"', '"VERYSYNC_TEST_ARCHIVE"',
                       "managed_fixture", "engine_fixture", "ManagedInstance::start", "official_programs"):
            self.change_source("tests/admission_fixture.rs", "", f"fn added() {{ {marker}(); }}\n")
            with self.assertRaisesRegex(ValueError, "admission_fixture"):
                self.check()

    def test_additional_managed_start_needs_engine_isolation(self):
        for call in ("ManagedInstance::start(other);", "ManagedInstance::start(options);"):
            with self.subTest(call=call):
                with self.assertRaisesRegex(ValueError, "managed_contract"):
                    self.change_source("tests/managed_contract.rs", "let owner = ManagedInstance::start(options)",
                                       call + " let owner = ManagedInstance::start(options)")
                    self.check()

    def test_managed_fixture_name_collisions(self):
        call = "drop(ManagedInstance::start(options).await);"
        for extra in (
            f"mod extra {{ pub async fn output_fixture(options: ManagedOptions) {{ {call} }} }}",
            f"mod extra {{ #[tokio::test] async fn output_fixture() {{ let options = missing(); {call} }} }}",
            f"async fn output_fixture() {{ {call} }}",
            "#[cfg(windows)] async fn output_fixture() {}",
            "#[cfg(unix)] fn startup_without_a_runtime_exposes_one_cause_and_never_dispatches() {}",
        ):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "managed_contract"):
                self.change_source("tests/managed_contract.rs", "", extra + "\n")
                self.check()

    def test_managed_fixture_requires_a_top_level_declaration(self):
        with self.assertRaisesRegex(ValueError, "managed_contract"):
            self.change_source("tests/managed_contract.rs", "async fn output_fixture()",
                               "async fn renamed_fixture()")
            self.check()

    def test_managed_fixture_start_must_belong_to_the_outer_function(self):
        for scope in ("", "mod inner", "impl Inner", "trait Inner"):
            inner = "async fn run(options: ManagedOptions) { drop(ManagedInstance::start(options).await); }"
            replacement = f"{scope} {{ {inner} }}" if scope else inner
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, "managed_contract"):
                self.change_source("tests/managed_contract.rs", "let owner = ManagedInstance::start(options).await?;",
                                   replacement)
                self.check()

    def test_download_validation_is_required(self):
        self.reject_workflow("quality.yml", " --expect-test cache_and_archive_admission_share_mirror_and_inventory_limits", "")
        self.reject_workflow("cross-os-contracts.yml", "--test input_validation_contract --features download",
                             "--features download")

    def test_download_gate(self):
        for name in ("cache", "download"):
            path = f"tests/{name}.rs"
            self.change_source(path, '#![cfg(feature = "download")]', "")
            with self.assertRaisesRegex(ValueError, "download crate gate"):
                self.check()
            self.files[path] = self.original[0][path]

    def test_ignored_attributes(self):
        for attr in ("ignore", 'ignore = "later"', "some::ignore", "::std::prelude::v1::ignore",
                     "cfg_attr(unix, ignore)", "cfg_attr(test, ::std::ignore)",
                     'cfg_attr(all(test, windows), allow(dead_code), foo::ignore = "reason")'):
            with self.assertRaisesRegex(ValueError, "ignored tests"):
                self.change_source("tests/cache.rs", "", f"#[test] #[{attr}] fn surprise() {{}}\n")
                self.check()
        self.assertFalse(guard.parse("stub.rs", '#[serde(rename = "ignore")] struct Stub;').tests)

    def test_manual_witness_cannot_expand_or_change_reason(self):
        path = "tests/transport_contract/download_receipt_controls.rs"
        for name, (cfg, reason) in APPROVED_MANUAL.items():
            with self.subTest(name=name):
                self.change_source(path, reason, reason + " changed")
                with self.assertRaisesRegex(ValueError, "manual witness"):
                    self.check()
                attrs = f'#[tokio::test]\n#[ignore = "{reason}"]'
                if cfg:
                    attrs = "#[cfg(windows)]\n" + attrs
                with self.assertRaisesRegex(ValueError, "manual witness|source or cfg mismatch"):
                    changed = attrs.replace("windows", "unix") if cfg else "#[cfg(unix)]\n" + attrs
                    self.change_source(path, attrs, changed)
                    self.check()
        self.change_source(path, "", '#[test] #[ignore = "manual"] fn third() {}\n')
        row = next(e for e in self.policy["ignored"] if e["caller_kind"] == "manual_witness")
        self.policy["ignored"].append(dict(row, name="download_receipt_controls::third"))
        with self.assertRaisesRegex(ValueError, "manual witness"):
            self.check()

    def test_parent_launch_and_driver(self):
        path = "tests/transport_contract/control_process_contracts.rs"
        self.change_source(path, '"--ignored"', '"--other"')
        with self.assertRaisesRegex(ValueError, "parent launch"):
            self.check()
        self.files[path] = self.original[0][path]
        row = next(e for e in self.policy["ignored"] if e["match"] == "prefix")
        row["filter"] = "deep_repair_"
        with self.assertRaisesRegex(ValueError, "missing driver"):
            self.check()

    def test_owned_launch_paths_require_both_process_levels(self):
        cache = "tests/cache_engine.rs"
        launcher = "src/managed/launcher.rs"
        for path, old, new in (
            (cache, "verify_cache_after_owner_exit(&root", "unused(&root"),
            (cache, '"persistent_cache_test_child"', '"wrong_child"'),
            (cache, '"--ignored"', '"--list"'),
            (cache, "std::env::current_exe()", "another_binary()"),
            (cache, ".spawn()?", ".output()?"),
            (launcher, "LauncherProcess::spawn(command(", "unused(command("),
            (launcher, '"managed::launcher::tests::fixture_process"', '"wrong"'),
            (launcher, '"--ignored"', '"--list"'),
            (launcher, 'command(&root, "descendant")?.spawn()', 'other(&root, "descendant")?.spawn()'),
            (launcher, 'command(root.path(), "root")', 'other(root.path(), "root")'),
        ):
            self.reject_launch_change(path, old, new)

    def reject_launch_change(self, path, old, new):
        with self.subTest(path=path, replacement=new):
            text = (guard.ROOT / path).read_text("utf-8")
            self.assertIn(old, text)
            self.files[path] = guard.parse(path, text.replace(old, new))
            with self.assertRaisesRegex(ValueError, "parent launch"):
                self.check()
            self.files[path] = self.original[0][path]
    def test_optional_or_nested_launches_do_not_prove_execution(self):
        cache = "tests/cache_engine.rs"
        launcher = "src/managed/launcher.rs"
        call = "verify_cache_after_owner_exit(&root, &cache, first.program().path(), old_digest).await?;"
        root = 'LauncherProcess::spawn(command(root.path(), "root")?, io())?'
        child = 'let child = command(&root, "descendant")?.spawn()?;'
        for path, old, new in (
            (cache, call, 'if std::env::var_os("RUN_PERSISTENT_CACHE").is_some() { ' + call + ' }'),
            (cache, call, '#[cfg(target_arch = "wasm32")] { ' + call + ' }'),
            (cache, call, "let unused = || async { " + call + " };"),
            (cache, call, "async fn unused() { " + call + " }"),
            (cache, call, '#[cfg(windows)] ' + call),
            (cache, "let mut child = Owner(", "#[cfg(windows)] let mut child = Owner("),
            (launcher, root, "if enabled() { " + root + " } else { return Ok(()) }"),
            (launcher, child, "if enabled() { " + child + " }"),
            (launcher, child, "let unused = || { " + child + " };"),
            (launcher, 'if mode == "root" {', 'if mode == "root" && enabled() {'),
        ):
            self.reject_launch_change(path, old, new)

    def test_parent_and_child_need_a_shared_configuration(self):
        for path, child, parent in (
            ("tests/cache_engine.rs", "async fn persistent_cache_test_child",
             "async fn shared_preparation_offline_hit_and_corrupt_index_repair"),
            ("src/managed/launcher.rs", "fn fixture_process", "#[test]"),
        ):
            row = next(e for e in self.policy["ignored"] if e["source"] == path)
            text = (guard.ROOT / path).read_text("utf-8")
            if path.endswith("launcher.rs"):
                start = text.index("fn descendant(")
                text = text[:start] + text[start:].replace(parent, "#[cfg(unix)] " + parent)
            else:
                text = text.replace(parent, "#[cfg(unix)] " + parent)
            self.files[path] = guard.parse(path, text.replace(child, "#[cfg(windows)] " + child))
            row["cfg"].append("windows")
            with self.assertRaisesRegex(ValueError, "parent launch"):
                self.check()
            row["cfg"].pop()
            self.files[path] = self.original[0][path]

    def test_host_consumers_must_follow_the_complete_profile_loop(self):
        workflow = "package-compatibility.yml"
        command, = [line for line in self.workflows[workflow].splitlines() if "check-host-consumers.py" in line]
        end = "          done"
        for replacement in ("", "#" + command, "          if false; then\n" + command + "\n          fi",
                            command + " || true", "          exit 0\n" + command,
                            command.replace("--candidate ", '--ci-baseline "$RUNNER_TEMP/0.2.0.crate" --candidate '),
                            command.replace("--candidate ", '--baseline "$RUNNER_TEMP/0.2.0.crate" --candidate '),
                            command.replace("--candidate ", "--candidate-only --candidate "),
                            command.replace("1.89.0", "1.99.1")):
            self.assertNotEqual(command, replacement)
            self.reject_workflow(workflow, command, replacement)
        self.reject_workflow(workflow, end + "\n" + command, command + "\n" + end)

    def test_patch_requires_both_archives_and_the_matching_api_and_host_comparisons(self):
        workflow = "package-compatibility.yml"
        source = self.workflows[workflow]
        self.manifest["package"]["version"] = "0.3.1"
        with self.assertRaisesRegex(ValueError, "published 0.3.0 pin"):
            self.check()
        pins = guard.compatibility.BASELINES
        digest = "b" * 64
        self.enterContext(patch.dict(pins, {"0.3.0": ("a" * 40, digest, "c" * 64)}))
        start = source.index("          curl ", source.index("Compare candidate API"))
        historical = source[start:source.index('          cd "$GITHUB_WORKSPACE"', start)]
        active = historical.replace("0.2.0", "0.3.0").replace(pins["0.2.0"][1], digest)
        old = '--baseline "$RUNNER_TEMP/0.2.0.crate" --baseline-identity 0.2.0 --release-type minor'
        new = old.replace("0.2.0", "0.3.0").replace("minor", "patch")
        host = '--ci-baseline "$RUNNER_TEMP/0.3.0.crate" '
        source = source.replace(historical, historical + active, 1).replace(old, new, 1)
        source = source.replace("pinned 0.2.0 baseline", "pinned 0.3.0 baseline", 1)
        self.workflows[workflow] = source.replace("--toolchain 1.89.0 --candidate ",
                                                  "--toolchain 1.89.0 " + host + "--candidate ", 1)
        self.check()
        for original, replacement in (
            (historical, ""), (active, ""), (digest, "f" * 64),
            ("pinned 0.3.0 baseline", "pinned 0.2.0 baseline"),
            (new, new.replace("patch", "minor")), (new, new.replace("0.3.0.crate", "0.2.0.crate")),
            (new, new.replace("identity 0.3.0", "identity 0.2.0")),
            (host, ""), (host, host.replace("0.3.0", "0.2.0")), (host, host.replace("--ci-", "--")),
        ):
            with self.subTest(original=original, replacement=replacement):
                self.reject_workflow(workflow, original, replacement)

    def test_host_probe_has_one_fixed_location_and_no_tests(self):
        path = ".github/scripts/host_consumer_probe/managed_host.rs"
        for attribute in ("#[test]", "#[tokio::test]"):
            self.files[path] = guard.parse(path, attribute + " async fn orphan() {}")
            with self.assertRaises(ValueError):
                self.check()
        self.files[".github/scripts/probes/managed_host.rs"] = self.original[0][path]
        del self.files[path]
        with self.assertRaises(ValueError):
            self.check()

    def test_package_profiles_and_independent_suite(self):
        workflow = "package-compatibility.yml"
        for profile in ("minimal", "default", "all"):
            loop = "for profile in minimal default all; do"
            self.reject_workflow(workflow, loop, loop.replace(" " + profile, ""))
        for row in self.policy["ignored"]:
            if row["caller_kind"] == "package_consumer":
                self.reject_workflow(workflow, row["name"], "missing")
        self.reject_workflow(workflow, "selection=(--ignored --exact)", "selection=(--exact)")
        self.reject_workflow(workflow, "--allow-ignored " + guard.UPGRADE, "")
        self.reject_workflow(workflow, '--test upgrade_receipt_contract | tee', '--test upgrade_receipt_contract --no-run | tee')

    def test_package_profile_setup_cannot_skip_dispatch(self):
        loop = "for profile in minimal default all; do"
        prepare = '--profile "$profile"'
        for old, new in (
            (loop, loop + '\n            [[ "$profile" == default ]] || continue'),
            (prepare, prepare + " || continue"),
            (prepare, prepare + " || break"),
            ("              set -a", "              exit 0\n              set -a"),
            ('source "$settings"', 'source "$settings" || exit 0'),
            (prepare, "--profile default"),
        ):
            self.reject_workflow("package-compatibility.yml", old, new)

    def test_helper_lists_match_the_selected_targets(self):
        for workflow in ("quality.yml", "cross-os-contracts.yml", "platform-matrix.yml"):
            for name in (guard.LAUNCHER, guard.REOPEN, "download_staging_contracts::staging_process_fixture"):
                self.reject_workflow(workflow, "--allow-ignored " + name, "")
        for workflow in ("quality.yml", "cross-os-contracts.yml"):
            self.reject_workflow(workflow, "--allow-ignored tests::reopen_fixture_process", "")
        case = next(case for shard in self.shards["shards"] for case in shard["cases"]
                    if case["target"] == "cache_engine")
        del case["allowed_ignored_helpers"]
        with self.assertRaisesRegex(ValueError, "cache helper"):
            self.check()

    def test_managed_repair_driver_cfg(self):
        row = next(e for e in self.policy["ignored"] if "deep_repair_macos_" in e["name"])
        old = '#[cfg(target_os = "macos")]'
        original = row["cfg"]
        for extra, error in (
            ('target_arch="aarch64"', None),
            ('feature="download"', "lib: uncovered"),
            ('target_env="musl"', "unsupported cfg"),
        ):
            with self.subTest(extra=extra):
                self.change_source(row["source"], old, old + f"\n#[cfg({extra})]")
                row["cfg"] = original + [extra]
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        self.check()
                else:
                    self.check()

    def test_managed_repair_requires_matching_platform(self):
        repair = next(case for shard in self.shards["shards"] for case in shard["cases"]
                      if case["kind"] == "managed_repair")
        repair["os"] = ["linux", "windows"]
        with self.assertRaisesRegex(ValueError, "lib: uncovered .*deep_repair_macos_"):
            self.check()

    def test_windows_permissions_driver_features(self):
        row = next(e for e in self.policy["ignored"] if "windows_rejects_the_foreign" in e["name"])
        old = '#[ignore = "requires a disposable Windows service-owned ACL fixture"]'
        original = row["cfg"]
        for feature in ("download", "engine-tests"):
            extra = f'feature="{feature}"'
            self.change_source(row["source"], old, f"#[cfg({extra})]\n" + old)
            row["cfg"] = original + [extra]
            if feature == "download":
                self.check()
            else:
                with self.assertRaisesRegex(ValueError, "lib: uncovered"):
                    self.check()

    def test_filters(self):
        path = "tests/peers_engine.rs"
        for extra in ("#[test] fn orphan() {}", "mod new_cases { #[test] fn orphan() {} }", "mod new_cases;"):
            module = "tests/new_cases/mod.rs"
            self.files[module] = guard.parse(module, "#[test] fn orphan() {}")
            self.change_source(path, "", extra + "\n")
            with self.assertRaisesRegex(ValueError, "uncovered"):
                self.check()

    def test_layer_and_lifetime_driver(self):
        cases = self.shards["shards"][0]["cases"]
        cases.append({"kind": "isolated_cargo_test", "target": "admin_contract"})
        with self.assertRaisesRegex(ValueError, "native shard"):
            self.check()
        cases.pop()
        cases[:] = [c for c in cases if c["kind"] != "lifetime_probe"]
        with self.assertRaisesRegex(ValueError, "lifetime driver"):
            self.check()

    def test_resource_closure(self):
        path = "tests/resource_usage_engine.rs"
        self.change_source(path, "mod managed_fixture;",
                           "#[allow(dead_code)] #[cfg(unix)] pub(crate) mod managed_fixture;")
        self.check()
        for dep in ("common/wait.rs", "fixtures/prepare_engine.rs"):
            self.change_source(path, "", f'#[path = "{dep}"] #[allow(dead_code)] pub mod extra;\n')
            with self.assertRaisesRegex(ValueError, "resource inputs"):
                self.check()
        self.files[path] = self.original[0][path]
        self.reject_workflow("resource-collection.yml", "      - tests/common/net.rs", "")

    def test_package_roots_and_closure(self):
        includes = self.manifest["package"]["include"]
        for path in ("/tests/admin_contract.rs", "/tests/common/net.rs"):
            includes.remove(path)
            with self.assertRaisesRegex(ValueError, "packaged tests"):
                self.check()
            includes.append(path)
        for prefix in ("/", "./", "././", "/./", "../", "tests/../"):
            includes.append(prefix + "tests/admission_fixture.rs")
            with self.assertRaisesRegex(ValueError, "packaged tests|package traversal"):
                self.check()
            includes.pop()
        for macro in ("include", "include_str", "include_bytes"):
            self.change_source("tests/client_contract.rs", "", f'#[cfg(windows)] {macro}!("common/test_scripts.rs");\n')
            with self.assertRaisesRegex(ValueError, "packaged tests"):
                self.check()

    def test_dynamic_and_literal_selectors(self):
        self.reject_workflow("package-compatibility.yml", "run_consumer_test control_contract ",
                             "run_consumer_test missing ")
        self.reject_workflow("acceptance-node-validation.yml", "--example acceptance_node", '--example "$unknown"')
        self.reject_workflow("action.yml", "--example prepare_engine", "--example missing")
        self.reject_workflow("platform-matrix.yml", "--test-target engine_control", "--test-target missing")
        self.reject_workflow("windows-arm64-sdk-wire.yml", "examples/paired_wire_arm64.rs",
                             "examples/missing.rs")
        self.assertIn('--example "$example"', self.workflows["acceptance-node-validation.yml"])
        self.check()

    def test_fixtures_and_diagnostics(self):
        self.reject_workflow("engine-tests.yml", "test --example prepare_engine", "build --example prepare_engine")
        self.reject_workflow("resource-collection.yml", "--pattern test_gate.py", "echo ok")
        self.reject_workflow("windows-sdk-wire.yml", "run-python-tests.py", "disabled.py")
        self.reject_workflow("windows-arm64-sdk-wire.yml", "tests::allows_only_main_release_branches", "tests::wrong")
        self.reject_workflow("windows-arm64-sdk-wire.yml", "wire_ref_tests::allows_only", "wire_ref_tests::wrong")

    def test_linked_helpers(self):
        check_linked_helpers(self, "check-test-inventory.py",
                             ("release_domains.py", "run-native-shard.py", "libtest_verify.py",
                              "check-control-candidate-compatibility.py", "consumer_harness.py"))

    def test_linked_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            target = Path(directory) / "external"
            (root / "Cargo.toml").symlink_to(target)
            for content in ((guard.ROOT / "Cargo.toml").read_bytes(), b"\xff"):
                target.write_bytes(content)
                with patch.object(guard, "ROOT", root), self.assertRaisesRegex(ValueError, r"Cargo\.toml:1 \[link\]"):
                    guard.inputs()

    def test_step_continuations_and_comments(self):
        commands = [("repo-hygiene.yml", "python3 -B -S .github/scripts/check-test-hygiene.py")]
        for version in ("1.99.1", "1.89.0"):
            commands.append(("quality.yml", f"python3 -B -S .github/scripts/check-doc-snippets.py --toolchain {version}"))
        for workflow, command in commands:
            for suffix in ("\n          || true", "\n\n          --help", "\n# note\n          --help",
                           "\n      # note\n        continue-on-error: true", "\n# note\n        if: false",
                           "\n    # note\n        shell: bash"):
                with self.subTest(workflow=workflow, command=command, suffix=suffix):
                    self.reject_workflow(workflow, command, command + suffix)
            original = self.workflows[workflow]
            self.workflows[workflow] = original.replace(command, command + "\n      # between steps")
            self.check()
            self.workflows[workflow] = original

    def test_step_mapping_columns(self):
        for prefix, column in (("-  ", 9), ("-   ", 10), ("-\n         ", 9), ("- # note\n\n         ", 9)):
            with self.subTest(prefix=prefix):
                text = f"    steps:\n      {prefix}run: 'echo ready'\n      # note\n" + " " * column + "if: false"
                (_, step), = guard.steps(text)
                self.assertEqual(step.lines, ["echo ready"])
                self.assertEqual(step.options, ["if: false"])
        for step in ("-\trun: 'echo ready'", "-  run: 'echo ready'\n        if: false",
                     "-\n         run: 'echo ready'\n        \tif: false"):
            with self.subTest(step=step), self.assertRaises(ValueError):
                list(guard.steps("    steps:\n      " + step))

    def test_aligned_optional_steps(self):
        for workflow, selector, quote, option in (
            ("quality.yml", "check-doc-snippets.py --toolchain 1.99.1", "'", "continue-on-error: true"),
            ("quality.yml", "check-doc-snippets.py --toolchain 1.89.0", '"', "if: false"),
            ("quality.yml", "+1.99.1 test --features download --lib --test download", "'", "if: false"),
            ("quality.yml", "+1.99.1 test --doc", "'", "if: false"),
        ):
            with self.subTest(selector=selector):
                line, = [line for line in self.workflows[workflow].splitlines() if selector in line]
                command = line.removeprefix("      - run: ")
                self.reject_workflow(workflow, line, f"      -  run: {quote}{command}{quote}\n         {option}")
        workflow = "repo-hygiene.yml"
        text = self.workflows[workflow]
        checkout = text[text.index("      - uses: actions/checkout@"):text.index("      - name: Check test hygiene")]
        aligned = checkout.replace("- uses:", "-  uses:").replace("\n        ", "\n         ")
        self.reject_workflow(workflow, checkout, aligned + "         if: false\n")

    def test_release_contracts_require_unconditional_named_suite(self):
        workflow = "release-contracts.yml"
        name = "      - name: Run release metadata and repository contract tests"
        command = "        run: python3 -B -S .github/scripts/run-python-tests.py"
        self.check()
        for key, value in (("if", "false"), ("continue-on-error", "true")):
            for quote in ("", "'", '"'):
                for space in ("", " "):
                    option = f"{quote}{key}{quote}{space}: {value}"
                    with self.subTest(option=option):
                        self.reject_workflow(workflow, "  contracts:", f"  contracts:\n    {option}")
                        self.reject_workflow(workflow, name, f"{name}\n        {option}")
        self.reject_workflow(workflow, name, "      - name: Other checks")
        self.reject_workflow(workflow, command, command.replace("python3", "echo python3"))
        line, = [line for line in self.workflows[workflow].splitlines() if line.startswith(command)]
        aligned = name.replace("- name:", "-  name:")
        self.reject_workflow(workflow, name + "\n" + line,
                             f'{aligned}\n         run: "{line.removeprefix("        run: ")}"\n         if: false')

    def test_checkout_immediately_precedes_hygiene(self):
        workflow = "repo-hygiene.yml"
        text = self.workflows[workflow]
        start = text.index("      - name: Check repository tree")
        tree = text[start:text.index("      - name: Check commit history", start)]
        hygiene = "      - name: Check test hygiene"
        self.reject_workflow(workflow, text, text.replace(tree, "").replace(hygiene, tree + hygiene))
        for extra in ("run: python3 -B -S .github/scripts/check-test-inventory.py", "uses: actions/cache@v4"):
            self.reject_workflow(workflow, hygiene, f"      - {extra}\n{hygiene}")
        self.reject_workflow(workflow, hygiene, f"      -\n        run: echo early\n{hygiene}")
        self.reject_workflow(workflow, hygiene, f"      -  run: echo early\n{hygiene}")
        self.reject_workflow(workflow, "uses: actions/checkout@", "uses: actions/cache@")

    def test_sources_reject_links_before_decoding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            outside = Path(directory) / "outside"
            outside.mkdir()
            bad = outside / "bad.rs"
            bad.write_bytes(b"\xff")
            for relative, target in (("tests/linked.rs", bad), ("src/nested", outside),
                                     (".github/diagnostics", outside)):
                link = root / relative
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(target, target_is_directory=target.is_dir())
                with patch.object(guard, "ROOT", root), self.assertRaises(ValueError) as error:
                    guard.sources()
                self.assertIn(f"{relative}:1 [link]", str(error.exception))
                link.unlink()

    def test_hygiene_precedes_inventory_and_discovery(self):
        workflow = "repo-hygiene.yml"
        text = self.workflows[workflow]
        hygiene = "      - name: Check test hygiene\n        run: python3 -B -S .github/scripts/check-test-hygiene.py\n"
        for name in ("Check test inventory", "Test repository checks"):
            start = text.index(f"      - name: {name}\n")
            step = text[start:text.index("      - name:", start + 1)]
            self.reject_workflow(workflow, text, text.replace(step, "").replace(hygiene, step + hygiene))

    def test_quality_snippets_require_one_standalone_check_per_toolchain(self):
        for version, other in (("1.99.1", "1.89.0"), ("1.89.0", "1.99.1")):
            step = f"      - run: python3 -B -S .github/scripts/check-doc-snippets.py --toolchain {version}\n"
            for bad in ("", step + step, step.replace(version, other), step.rstrip() + " || true\n",
                        step + "        if: false\n", step + "        continue-on-error: true\n"):
                self.reject_workflow("quality.yml", step, bad)

    def test_public_input_and_error_contracts_step(self):
        workflow = "repo-hygiene.yml"
        name = "Check public input and error contracts"
        text = self.workflows[workflow]
        start = text.index(f"      - name: {name}\n")
        original = text[start:text.index("      - name:", start + 1)]
        commands = [line for line in original.splitlines(keepends=True)[2:]
                    if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(len(commands), 4)
        export, consume = commands[-2:]
        commented = original.replace(consume, "\n          # Read the exported index.\n" + consume)
        for step in (original, commented):
            self.workflows[workflow] = text.replace(original, step)
            self.check()
            lines = step.splitlines(keepends=True)
            first, second = lines.index(export), lines.index(consume)
            lines[first], lines[second] = consume, export
            for bad in ("", step + step, step.replace(name, name + " renamed"),
                        step.replace("run:", "if: false\n        run:"),
                        step.replace("run:", "continue-on-error: true\n        run:"),
                        "".join(lines), step.replace("public-index.json", "wrong.json"),
                        step.replace(consume, consume.rstrip() + " || true\n"),
                        step.replace("python3", "echo python3", 1)):
                self.assertNotEqual(step, bad)
                self.reject_workflow(workflow, step, bad)
            for command in commands:
                self.reject_workflow(workflow, step, step.replace(command, ""))
            for scalar in (f'"{name}"', f"'{name}'", name + "  # check", f"  {name}  ",
                           f'  "{name}" # check', name.replace(" and ", "\n          and "),
                           "|\n          " + name, ">-\n          " + name):
                self.reject_workflow(workflow, step, step + step.replace(name, scalar))

    def test_guard_steps(self):
        for kind in ("inventory", "hygiene"):
            command = f"python3 -B -S .github/scripts/check-test-{kind}.py"
            step = f"      - name: Check test {kind}\n        run: {command}\n"
            for bad in ("echo ok", command + " || true", "# " + command, "echo " + command):
                self.reject_workflow("repo-hygiene.yml", command, bad)
            for bad in ("", step + step, step.replace("run:", "if: false\n        run:")):
                self.reject_workflow("repo-hygiene.yml", step, bad)

    def test_example_evidence(self):
        for workflow in ("quality.yml", "cross-os-contracts.yml"):
            for old, new in (("set -eo pipefail", "set -e"), ("--expect-passed 2", "--expect-passed 1"),
                             ("--example receipt_retention", "--example gui_listener_recovery"), ("unset VERYSYNC", "echo VERYSYNC"),
                             ("tests::reopen_fixture_process", "tests::wrong")):
                self.reject_workflow(workflow, old, new)

    def test_cargo_discovery_and_driver_feature_sets(self):
        for option in ("autotests", "autoexamples"):
            self.manifest["package"][option] = False
            with self.assertRaisesRegex(ValueError, "unresolved"):
                self.check()
            del self.manifest["package"][option]
        for name in ("cache_engine", "peers_engine"):
            target = next(t for t in self.manifest["test"] if t["name"] == name)
            original = target["required-features"]
            target["required-features"] = list(set(original) ^ {"download"})
            with self.assertRaisesRegex(ValueError, "driver features"):
                self.check()
            target["required-features"] = original
        self.change_source("tests/peers_engine.rs", "", "use verysync_sidecar::ProgramCache;\n")
        with self.assertRaisesRegex(ValueError, "download API"):
            self.check()
        self.files["tests/peers_engine.rs"] = self.original[0]["tests/peers_engine.rs"]
        for cfg in ('all(feature = "download")', 'not(feature = "tls")'):
            self.change_source("tests/client_contract.rs", "", f"#![cfg({cfg})]\n")
            with self.assertRaisesRegex(ValueError, "whole-crate"):
                self.check()

    def test_conditional_witnesses_and_tests(self):
        path = "tests/transport_contract/download_receipt_controls.rs"
        reason = 'ignore = "run the single-call witness baseline explicitly"'
        for replacement in (f"cfg_attr(windows, {reason})", f"cfg_attr(test, cfg_attr(unix, {reason}))"):
            with self.assertRaisesRegex(ValueError, "conditional"):
                self.change_source(path, reason, replacement)
                self.check()
        for attr in ("cfg_attr(test, test)", "cfg_attr(unix, cfg_attr(test, tokio::test))"):
            self.change_source("tests/peers_engine.rs", "", f"#[{attr}] fn orphan() {{}}\n")
            with self.assertRaisesRegex(ValueError, "uncovered"):
                self.check()

    def test_child_module_directory_depends_on_mount(self):
        for suffix in ("helper.rs", "helper/mod.rs"):
            adjacent = "src/" + suffix
            nested = "src/extra/" + suffix
            for mount, expected in [('#[path="extra.rs"] mod x;', adjacent), ("mod extra;", nested)]:
                with self.subTest(mount=mount, suffix=suffix):
                    sources = {"src/lib.rs": "#[cfg(test)] " + mount, "src/extra.rs": "mod helper;",
                               adjacent: "pub fn helper() {}", nested: "pub fn helper() {}"}
                    files = {path: guard.parse(path, text) for path, text in sources.items()}
                    self.assertEqual(guard.graph(files, "src/lib.rs").files,
                                     {"src/lib.rs", "src/extra.rs", expected})
                    del files[expected]
                    with self.assertRaisesRegex(ValueError, "unresolved module helper"):
                        guard.graph(files, "src/lib.rs")

    def test_conditional_module_paths_exclusions_and_triggers(self):
        for path in ("tests/client_contract.rs", "tests/resource_usage_engine.rs"):
            for attr in ('path="test_scripts.rs"', 'cfg_attr(test, path="test_scripts.rs")'):
                with self.assertRaisesRegex(ValueError, "conditional path"):
                    self.change_source(path, "", f"pub mod common {{ #[cfg_attr(windows, {attr})] pub mod net; }}\n")
                    self.check()
        self.reject_workflow("resource-collection.yml", "    paths:", "    paths-ignore:")
        self.manifest["package"]["include"].append("!/tests/common/net.rs")
        with self.assertRaisesRegex(ValueError, "package exclusion"):
            self.check()

    def test_inactive_native_and_dedicated_drivers(self):
        cases = [c for shard in self.shards["shards"] for c in shard["cases"]]
        invitations = next(c for c in cases if c.get("test_filter") == "invitations::")
        invitations.update(platforms=["linux-amd64-standard"], os=["windows"])
        with self.assertRaisesRegex(ValueError, "uncovered"):
            self.check()
        self.shards = deepcopy(self.original[3])
        cases = self.shards["shards"][0]["cases"]
        cases[:] = [c for c in cases if c["kind"] != "managed_repair"]
        with self.assertRaisesRegex(ValueError, "ignored test driver"):
            self.check()
        self.shards = deepcopy(self.original[3])
        self.reject_workflow("production-continuity-platform.yml", "run-production-reliability.py --scope hosted", "echo")
        self.reject_workflow("engine-tests.yml", "run-native-shard.py --platform", "inactive --platform")
        for job in ("native-macos-amd64", "native-macos-arm64"):
            header = f"  {job}:\n"
            self.reject_workflow("engine-tests.yml", header,
                                 header + "    if: ${{ !cancelled() && needs.artifact-catalog.result == 'success' }}\n")
        self.reject_workflow("engine-tests.yml", "run-native-shard.py --matrix", "inactive --matrix")
        cases = self.shards["shards"][0]["cases"]
        next(c for c in cases if c["kind"] == "lifetime_probe")["os"] = ["linux"]
        with self.assertRaisesRegex(ValueError, "lifetime driver"):
            self.check()

    def test_child_execution_belongs_to_called_method(self):
        path = "tests/transport_contract/control_process_contracts.rs"
        for old, new in (('"--nocapture"', '"--list"'),
                         ("Ok(Self(", "unimplemented!() } fn unused() { Ok(Self("),
                         ("Actor::start(", "Actor::other(")):
            if old == "Actor::start(":
                source = (guard.ROOT / path).read_text("utf-8")
                self.files[path] = guard.parse(path, source.replace(old, new))
            else:
                self.change_source(path, old, new)
            with self.assertRaisesRegex(ValueError, "parent launch"):
                self.check()

    def test_shell_boundaries_and_quoted_options(self):
        workflow = "acceptance-node-validation.yml"
        for command in ('cargo test "--example=missing"', 'cargo test "--example" "$unknown"',
                        'args=(--example "$target"); cargo build "${args[@]}" --locked',
                        'cargo test --lib -- --list && cargo test --test missing',
                        'cargo test --lib -- --list; cargo test "--test=missing"'):
            self.reject_workflow(workflow, 'cargo +"$TEST_TOOLCHAIN" build --example acceptance_node --locked', command)
        self.workflows[workflow] = self.workflows[workflow].replace("--example acceptance_node", '"--example=acceptance_node"')
        self.check()

    def test_production_platform_calls_are_required(self):
        caller = "production-continuity.yml"
        self.reject_workflow(caller, "uses: ./.github/workflows/production-continuity-platform.yml",
                             "uses: ./.github/workflows/other.yml")
        self.reject_workflow(caller, "runner: ubuntu-24.04-arm", "runner: ubuntu-24.04")
        self.reject_workflow(caller, "needs: package", "if: false\n    needs: package")
        self.reject_workflow(caller, "version: ${{ needs.package.outputs.version }}", "version: stale")
        self.reject_workflow(caller, "version: ${{ steps.version.outputs.value }}", "version: stale")

    def test_production_platform_requires_calibration(self):
        platform = "production-continuity-platform.yml"
        self.reject_workflow(platform, "workflow_call:", "workflow_dispatch:")
        self.reject_workflow(platform, "required: true", "required: false")
        self.reject_workflow(platform, "needs: calibration", "needs: []")
        self.reject_workflow(platform, "needs: calibration", "continue-on-error: true\n    needs: calibration")
        self.reject_workflow(platform, "runs-on: ${{ inputs.runner }}", "runs-on: ubuntu-24.04")
        self.reject_workflow(platform, "${{ inputs.version }}/Cargo.toml", "stale/Cargo.toml")

    def test_production_job_controls(self):
        for job in ("package", "calibration", "hosted"):
            workflow = "production-continuity.yml" if job == "package" else "production-continuity-platform.yml"
            for control in ('"if": false', "if : inputs.runner != 'windows-11-arm'", '"continue-on-error": true',
                            "'if': false", "'continue-on-error': true", "continue-on-error : true"):
                with self.subTest(job=job, control=control):
                    marker = f"  {job}:\n"
                    self.reject_workflow(workflow, marker, marker + f"    {control}\n")

    def test_production_evidence_step_controls(self):
        workflow = "production-continuity-platform.yml"
        for marker in ("- name: Create the exact private", "- name: Run the same SDK"):
            for control in ('"if": false', "'if' : false", "if : false", '"continue-on-error": true'):
                with self.subTest(marker=marker, control=control):
                    self.reject_workflow(workflow, marker, f"- {control}\n        {marker[2:]}")

    def test_production_evidence_shell_conditions(self):
        workflow = "production-continuity-platform.yml"
        source = self.workflows[workflow]
        observer = next(line for line in source.splitlines() if "test_sample_production_resources.py" in line)
        start = source.index("          python .github/scripts/run-production-reliability.py --scope hosted")
        hosted = source[start:source.index("\n      - name:", start)]
        for block in (observer, hosted):
            for prefix in ("exit 0", "return 0"):
                with self.subTest(block=block, prefix=prefix):
                    self.reject_workflow(workflow, block, f"          {prefix}\n{block}")
            self.reject_workflow(workflow, block, '          if [[ "$RUNNER_OS" != "Windows" ]]; then\n'
                                 + block + "\n          fi")
            self.reject_workflow(workflow, block, block + " || true")
        moved = source.replace(observer + "\n", "").replace("          fi\n", observer + "\n          fi\n", 1)
        self.reject_workflow(workflow, source, moved)

    def test_disabled_workflow_steps(self):
        for workflow, marker in (
            ("quality.yml", "- run: python3 -B -S .github/scripts/run-fast-checks.py cargo"),
            ("engine-tests.yml", "- name: Exercise offline preparation"),
            ("resource-collection.yml", "- name: Calibrate the Intel resident"),
            ("windows-sdk-wire.yml", "- name: Build the same SDK source on native Windows AMD64"),
            ("windows-arm64-sdk-wire.yml", "- name: Build the exact native Rust receiver"),
        ):
            self.reject_workflow(workflow, marker, "- if: false\n        " + marker[2:])

    def test_execution_and_log_provenance(self):
        self.reject_workflow("quality.yml", "--test admission_fixture --test input_validation_contract --locked",
                             "--test admission_fixture --test input_validation_contract --locked -- --list")
        self.reject_workflow("package-compatibility.yml", 'test --locked --offline "$@"', 'build --locked --offline "$@"')
        self.reject_workflow("resource-collection.yml", "collect-native-resources.py --stage all", "inactive")
        self.reject_workflow("resource-collection.yml", "run.sh collect", "run.sh prepare")
        for workflow in ("windows-arm64-sdk-wire.yml", "windows-sdk-wire.yml"):
            self.reject_workflow(workflow, '--verify-libtest-log "$', '--verify-libtest-log "stale.log" "$')
            self.reject_workflow(workflow, "TEMP/wire.log", "TEMP/stale.log")

        self.reject_workflow("windows-sdk-wire.yml", '--verify-libtest-log "$env:RUNNER_TEMP/wire.log"',
                             '--verify-libtest-log "$env:RUNNER_TEMP/stale.log"')

    def test_os_matrix_and_cross_platform_control_flow(self):
        workflow = "cross-os-contracts.yml"
        self.reject_workflow(workflow, "    steps:", "        exclude:\n          - runner: windows-2025\n    steps:")
        for bypass in ('if [[ "$RUNNER_OS" == Windows ]]; then exit 0; fi', "set -e +o pipefail",
                       "false || exit 0", "return 0"):
            self.reject_workflow(workflow, "          unset VERYSYNC", f"          {bypass}\n          unset VERYSYNC")

    def test_windows_engine_checks_require_both_profiles_and_all_targets(self):
        workflow = "cross-os-contracts.yml"
        targets = ("browser_engine", "configuration_engine", "windows_lifetime_probes")
        check = "cargo +1.99.1 check" + "".join(f" --test {target}" for target in targets)
        commands = [f"{check} {features} --locked --offline"
                    for features in ("--features engine-tests", "--all-features")]
        for command in commands:
            with self.subTest(command=command):
                self.reject_workflow(workflow, command, "")
                self.reject_workflow(workflow, command, command + " || true")
                for target in targets:
                    reduced = command.replace(f" --test {target}", "")
                    self.reject_workflow(workflow, command, reduced)

        body = "\n".join(f"            {command}" for command in commands)
        guarded = 'if [[ "$RUNNER_OS" == Windows ]]; then\n' + body + "\n          fi"
        self.reject_workflow(workflow, guarded, body.lstrip())

    def test_uncovered_rust_files(self):
        for path, message in (
            ("examples/manage_owned.rs", "uncovered example tests"),
            ("tests/fixtures/native_folder_opener.rs", "uncovered test file"),
            ("tests/probes/orphan.rs", "uncovered test file"),
            ("tests/new_suite/main.rs", "unsupported directory test crate"),
        ):
            with self.subTest(path=path):
                source = (guard.ROOT / path).read_text("utf-8") if path in self.files else ""
                self.files[path] = guard.parse(path, source + "\n#[test] fn orphan() {}")
                with self.assertRaisesRegex(ValueError, message):
                    self.check()
                self.files = self.original[0].copy()

    def test_data_includes_do_not_register_tests(self):
        for root, child, error in (
            ("examples/gui_listener_recovery.rs", "examples/manage_owned.rs", "uncovered example tests"),
            ("tests/fixtures/prepare_engine.rs", "tests/fixtures/native_folder_opener.rs", "uncovered test file"),
            ("tests/fixtures/prepare_engine.rs", "tests/probes/linux_lifetime_owner.rs", "uncovered test file"),
            (guard.PEER + "/src/lib.rs", guard.PEER + "/src/main.rs", "uncovered diagnostic"),
        ):
            for macro, typ in (("include_str", "str"), ("include_bytes", "[u8]")):
                with self.subTest(child=child, macro=macro):
                    self.files = self.original[0].copy()
                    path = guard.ROOT / child
                    relative = posixpath.relpath(child, posixpath.dirname(root))
                    data = f'\nconst _: &{typ} = {macro}!("{relative}");'
                    self.files[root] = guard.parse(root, (guard.ROOT / root).read_text("utf-8") + data)
                    self.files[child] = guard.parse(child, path.read_text("utf-8") + "\n#[test] fn orphan() {}")
                    crate = guard.graph(self.files, root)
                    self.assertIn(child, crate.files)
                    self.assertNotIn("orphan", crate.tests)
                    with self.assertRaisesRegex(ValueError, error):
                        self.check()

    def test_compiled_fixture_tests_are_registered(self):
        root = "tests/fixtures/prepare_engine.rs"
        child = "tests/fixtures/controls.rs"
        self.files[child] = guard.parse(child, "#[test] fn child() {}")
        for edge in ('mod controls;', 'include!("controls.rs");'):
            with self.subTest(edge=edge):
                self.files[root] = guard.parse(root, "#[test] fn parent() {} " + edge)
                self.check()

    def test_absolute_test_attributes(self):
        for attr in ("::tokio::test", "::core::prelude::v1::test", "cfg_attr(test, ::tokio::test)"):
            self.change_source("tests/peers_engine.rs", "", f"#[{attr}] async fn orphan() {{}}\n")
            with self.assertRaisesRegex(ValueError, "peers_engine: uncovered orphan"):
                self.check()

    def test_run_scalars_and_expansions(self):
        for workflow, indent in (("acceptance-node-validation.yml", "    "), ("action.yml", "  ")):
            marker = indent + "steps:"
            command = "cargo test --example missing"
            for scalar in (f"'{command}'", f'"{command}"', "| # note", "|+", "|", ">-", ">+ # note",
                           "|2", 'args="--example missing"; cargo build $args --locked',
                           "python .github/scripts/run-isolated-engine-tests.py $args"):
                with self.subTest(workflow=workflow, scalar=scalar):
                    run = scalar
                    if scalar.startswith(("|", ">")):
                        run += f"\n{indent}     {command}"
                    self.reject_workflow(workflow, marker, f"{marker} # note\n{indent}  - run: {run}")
            step = f"{marker}\n{indent}  - run: |\n{indent}     "
            self.reject_workflow(workflow, marker, step + 'args="--example missing"\n'
                                 + indent + '     cargo build "$args" --locked')
            self.workflows[workflow] = self.workflows[workflow].replace(
                marker, f"{marker} # note\n{indent}  - run: 'cargo build --example \"acceptance_node\"'")
            self.check()

    def test_negative_resource_patterns(self):
        last = "      - .github/workflows/resource-collection.yml"
        for pattern in ("'!tests/common/net.rs'", '"!tests/common/**"', "'!tests/resource_usage_engine.rs'"):
            self.reject_workflow("resource-collection.yml", last, f"{last}\n\n      # excluded\n      - {pattern}")

    def test_filter_and_platform_must_match_together(self):
        path = "tests/network/local_announcement_cases.rs"
        name = "probe_pending_device_after_unknown_native_announcement_windows"
        for cfg in ("windows", 'target_arch="aarch64"', 'target_os="macos"'):
            self.change_source(path, "", f"#[cfg({cfg})] #[test] fn {name}() {{}}\n")
            with self.assertRaisesRegex(ValueError, f"network: uncovered .*{name}"):
                self.check()
        self.change_source(path, "", f'#[cfg(target_os="linux")] #[test] fn {name}() {{}}\n')
        self.check()

    def test_feature_coverage(self):
        for path, name, error in (
            ("tests/peers_engine/invitations.rs", "download_invitation", "peers_engine: uncovered invitations::"),
            ("tests/admin_contract.rs", "hidden_download_test", "admin_contract: uncovered "),
        ):
            self.change_source(path, "", f'#[cfg(feature="download")] #[test] fn {name}() {{}}\n')
            with self.assertRaisesRegex(ValueError, error + name):
                self.check()
            self.files[path] = self.original[0][path]
        workflow = self.workflows["quality.yml"]
        line = next(line for line in workflow.splitlines() if "test --no-default-features" in line)
        self.workflows["quality.yml"] = workflow.replace(line, "")
        with self.assertRaisesRegex(ValueError, 'transport_contract: uncovered .*not\\(feature="tls"'):
            self.check()

    def test_unreachable_subprocess_parent(self):
        path = "tests/transport_contract/local_sync_workflow_contracts.rs"
        parent = "new_receipt_is_reopened_by_a_separate_process_with_zero_writes"
        self.change_source(path, "async fn " + parent, '#[cfg(feature="download")] async fn ' + parent)
        with self.assertRaisesRegex(ValueError, "transport_contract: uncovered .*" + parent):
            self.check()

    def test_subprocess_parent_and_child_need_a_common_config(self):
        parent = "async fn new_receipt_is_reopened_by_a_separate_process_with_zero_writes"
        self.change_source("tests/transport_contract/local_sync_workflow_contracts.rs",
                           parent, "#[cfg(unix)] " + parent)
        child = "async fn private_receipt_observer_child"
        self.change_source("tests/transport_contract.rs", child, "#[cfg(windows)] " + child)
        entry = next(row for row in self.policy["ignored"] if row["name"] == "private_receipt_observer_child")
        entry["cfg"] = ["windows"]
        with self.assertRaisesRegex(ValueError, "private_receipt_observer_child: missing parent launch"):
            self.check()

    def test_unsupported_cfg(self):
        for cfg in ('target_env="musl"', 'any(test,target_env="musl")', 'not(test,unix)', 'all(test,,unix)', 'test()'):
            self.change_source("tests/admin_contract.rs", "", f"#[cfg({cfg})] #[test] fn unknown() {{}}\n")
            with self.assertRaisesRegex(ValueError, "unsupported cfg"):
                self.check()

    def test_dedicated_platform_drivers(self):
        self.reject_workflow("engine-tests.yml", "run-windows-browser-tests.py", "missing.py")
        self.reject_workflow("packet-qos-validation.yml", "--test-filter packet_qos_cases::native_packet",
                             "--test-filter packet_qos_cases::unused_packet")
        self.change_source("tests/windows_lifetime_probes.rs", '"windows::windows_probe_host"', '"missing"')
        with self.assertRaisesRegex(ValueError, "missing Windows lifetime child"):
            self.check()

    def test_folded_script_boundaries(self):
        for workflow, indent in (("acceptance-node-validation.yml", "    "), ("action.yml", "  ")):
            marker = indent + "steps:"
            body = indent + "      "
            step = f"{marker}\n{indent}  - name: Review\n{indent}    shell: bash\n{indent}    run: >- # folded\n{body}"
            for first, second in (("# selected tests", "cargo build $args --locked"),
                                  ("cargo test --lib -- --list", "cargo build --example ghost")):
                for separator in ("\n\n" + body, "\n" + body + "  "):
                    with self.subTest(workflow=workflow, first=first, separator=separator):
                        self.reject_workflow(workflow, marker, step + first + separator + second)
            valid = step + "cargo build --example\n" + body + "acceptance_node --locked"
            self.workflows[workflow] = self.workflows[workflow].replace(marker, valid)
            self.check()
        self.assertEqual(guard.fold_block(["first", "  indented", "next", "", "", "last"]),
                         "first\n  indented\nnext\n\nlast")

    def test_equivalent_driver_paths(self):
        for workflow, indent in (("acceptance-node-validation.yml", "    "), ("action.yml", "  ")):
            marker = indent + "steps:"
            original = self.workflows[workflow]
            for base in (".github/scripts", "./.github/scripts", ".github/scripts/.", ".github/other/../scripts"):
                with self.subTest(workflow=workflow, base=base):
                    prefix = f"{marker}\n{indent}  - run: |\n{indent}      "
                    driver = f"python {base}/run-isolated-engine-tests.py"
                    bad = prefix + f'args="--test-target ghost"\n{indent}      {driver} $args'
                    self.reject_workflow(workflow, marker, bad)
                    valid = prefix + driver + ' --toolchain "$TEST_TOOLCHAIN" --test-target engine_control'
                    self.workflows[workflow] = original.replace(marker, valid)
                    self.check()
                    self.workflows[workflow] = original
        name = "acceptance-node-validation.yml"
        self.workflows[name] = self.workflows[name].replace(
            "python .github/scripts/verify-acceptance-node.py", "python ./.github/scripts/verify-acceptance-node.py")
        self.check()

    def test_catalog_positional_filters(self):
        self.change_source("tests/download_catalog.rs", "",
                           '#[cfg(feature="download")] #[test] fn catalog_format_regression() {}\n')
        self.check()
        command = "--test download_catalog --locked -- --nocapture"
        for replacement in ("--test download_catalog every_fixed_official_archive --locked -- --nocapture",
                            command + " every_fixed_official_archive",
                            "--test download_catalog --locked -- every_fixed_official_archive --nocapture"):
            self.reject_workflow("engine-tests.yml", command, replacement)

    def test_resource_prebuild_never_grants_execution(self):
        workflow = "resource-collection.yml"
        command = "cargo +\"$TEST_TOOLCHAIN\" test --release --no-run --features engine-tests,download"
        self.change_source("tests/admin_contract.rs", "",
                           '#[cfg(feature="download")] #[test] fn hidden_download_test() {}\n')
        extra = "cargo +1.89.0 test --no-run --features engine-tests,download --test admin_contract --locked"
        self.reject_workflow(workflow, command, extra + "\n      - run: " + command)
        self.files["tests/admin_contract.rs"] = self.original[0]["tests/admin_contract.rs"]
        path = "tests/resource_usage_engine.rs"
        self.change_source(path, "", '#[cfg(not(feature="default"))] #[test] fn no_defaults() {}\n')
        with self.assertRaisesRegex(ValueError, "resource_usage_engine: uncovered no_defaults"):
            self.check()
        self.reject_workflow(workflow, command, command + " --no-default-features")
        self.change_source(path, "", '#[cfg(all(feature="tls",feature="download"))] #[test] fn defaults() {}\n')
        self.check()

    def test_preparation_fixture_configuration(self):
        path = "tests/fixtures/prepare_engine.rs"
        for name in ("fn both_catalogs_are_selectable", "async fn offline_receipts_and_no_clobber"):
            for cfg, error in (("windows", "prepare_engine: uncovered"), ('target_env="musl"', "unsupported cfg")):
                self.change_source(path, name, f"#[cfg({cfg})] {name}")
                with self.assertRaisesRegex(ValueError, error):
                    self.check()
            self.change_source(path, name, f'#[cfg(all(target_os="linux",feature="download"))] {name}')
            self.check()
