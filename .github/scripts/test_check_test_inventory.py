"""Mutate the same in-memory inputs used by the current-tree inventory guard."""
from copy import deepcopy
from importlib import import_module
import unittest

guard = import_module("check-test-inventory")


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
        with self.assertRaises(ValueError, msg=f"{name} {new}"):
            self.check()
        self.workflows[name] = source

    def test_current_tree(self):
        self.check()
        targets = self.policy["targets"]
        self.assertEqual(len(targets), 41)
        self.assertEqual(sum(t["packaged"] for t in targets.values()), 12)
        self.assertFalse(targets["admission_fixture"]["packaged"])
        self.assertEqual(len(self.policy["ignored"]), 16)
        self.assertEqual(set(guard.MANUAL), {
            "download_receipt_witness_ordinary_baseline",
            "download_receipt_windows_same_call_recovery_after_rollback",
        })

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

    def test_download_gate(self):
        for name in ("cache", "download"):
            path = f"tests/{name}.rs"
            self.change_source(path, '#![cfg(feature = "download")]', "")
            with self.assertRaisesRegex(ValueError, "download crate gate"):
                self.check()
            self.files[path] = self.original[0][path]

    def test_ignored_attributes(self):
        for attr in ("ignore", 'ignore = "later"', "some::ignore", "cfg_attr(unix, ignore)",
                     'cfg_attr(all(test, windows), allow(dead_code), foo::ignore = "reason")'):
            self.change_source("tests/cache.rs", "", f"#[test] #[{attr}] fn surprise() {{}}\n")
            with self.assertRaisesRegex(ValueError, "ignored tests"):
                self.check()
        self.assertFalse(guard.parse("stub.rs", '#[serde(rename = "ignore")] struct Stub;').tests)

    def test_manual_witness_cannot_expand_or_change_reason(self):
        path = "tests/transport_contract/download_receipt_controls.rs"
        self.change_source(path, "witness baseline explicitly", "witness baseline differently")
        with self.assertRaisesRegex(ValueError, "manual witness"):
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
        includes.append("/tests/admission_fixture.rs")
        with self.assertRaisesRegex(ValueError, "packaged tests"):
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
        self.reject_workflow("resource-collection.yml", "python -B .github/resource-intel-bounds/test_gate.py", "echo ok")
        self.reject_workflow("windows-sdk-wire.yml", "unittest discover", "unittest disabled")
        self.reject_workflow("windows-arm64-sdk-wire.yml", "tests::allows_only_main_release_branches", "tests::wrong")
        self.reject_workflow("windows-arm64-sdk-wire.yml", "wire_ref_tests::allows_only", "wire_ref_tests::wrong")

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
                             ('tee "$receipt"', 'tee "$gui"'), ("unset VERYSYNC", "echo VERYSYNC"),
                             ("tests::reopen_fixture_process", "tests::wrong")):
                self.reject_workflow(workflow, old, new)
