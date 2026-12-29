"""Negative controls for the cross-series migration gate."""
from importlib import import_module
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


from test_control_candidate_compatibility import LOCK, package

migration = import_module("check-migration-reconciliation")
CHECK = vars(migration)
OUTPUT = """Checked [ 0.1s] 229 checks: 228 pass, 1 fail, 0 warn, 31 skip
--- failure inherent_method_missing: method removed ---
Failed in:
  Client::folder, previously in file src/client.rs:12

Summary semver requires new major version: 1 major and 0 minor checks failed
Finished [ 0.2s] verysync-sidecar
"""
ROW = "| `Client::folder` | `folders::FoldersClient::get` | ABCD | Borrow |"


class MigrationTests(unittest.TestCase):
    def test_checked_paths(self):
        findings = CHECK["findings"](OUTPUT)
        table = CHECK["mapping"](ROW)
        targets = {"folders::FoldersClient::get"}
        CHECK["reconcile"](findings, table, targets)
        for replacement in ("", ROW.replace("::get", "::missing")):
            with self.subTest(row=replacement), self.assertRaises(ValueError):
                CHECK["reconcile"](findings, CHECK["mapping"](replacement), targets)

    def test_truncated_unknown_and_zero(self):
        for output in ("", OUTPUT.split("Finished")[0], OUTPUT.replace("229 checks", "0 checks"),
                       OUTPUT.replace("Client::folder", "unknown format"),
                       OUTPUT.replace("1 fail", "2 fail")):
            with self.subTest(output=output), self.assertRaises(ValueError):
                CHECK["findings"](output)

    def test_duplicate_mapping(self):
        with self.assertRaises(ValueError):
            CHECK["mapping"](ROW + "\n" + ROW)

    def test_members_expand_to_distinct_public_paths(self):
        table = CHECK["mapping"]("| `Peer` | `devices::Peer` | AB | Move `id` `status` |")
        self.assertEqual(table["Peer::id"], "devices::Peer::id")
        del table["Peer::status"]
        with self.assertRaises(ValueError):
            CHECK["reconcile"]({"Peer::status"}, table, set(table.values()))

    def test_history_requires_known_versions_and_sources(self):
        for tag in ("text", "text,0.1", "text,0.1.2"):
            with self.assertRaises(ValueError):
                CHECK["historical_blocks"](f"```{tag}\nold()\n```")
        with self.assertRaisesRegex(ValueError, "dev-baseline"):
            CHECK["compile_history"]("```text,0.1.2-dev\nold()\n```", None, None, None)

    def test_corrupt_before_reaches_compiler_and_failure_propagates(self):
        broken = "client.nonexistent_m4_method().await?"

        def reject(command, *, cwd, check):
            self.assertTrue(check)
            self.assertEqual(command[:5], ["cargo", "+1.99.1", "check", "--locked", "--offline"])
            self.assertIn(broken, (cwd / "before.rs").read_text())
            raise subprocess.CalledProcessError(101, command)

        with tempfile.TemporaryDirectory() as directory, patch("subprocess.run", side_effect=reject):
            source = Path(directory) / "source"
            source.mkdir()
            for version in ("0.1.1", "0.1.2-dev"):
                text = f"```text,{version}\n{broken};\n```"
                with self.subTest(version=version), self.assertRaises(subprocess.CalledProcessError):
                    CHECK["compile_history"](text, source, source, directory)


def entry(name, kind, data, visibility="public"):
    return dict(name=name, visibility=visibility, inner={kind: data})


def resolved(name, key, argument=None):
    args = None
    if argument is not None:
        args = {"angle_bracketed": {"args": [{"type": argument}], "constraints": []}}
    return {"resolved_path": {"path": name, "id": key, "args": args}}


def api(changed=False, type_id=10, raw=False):
    ty = {"resolved_path": {"path": "Value", "id": type_id}}
    index = {
        "0": entry("sdk", "module", {"items": [1, 2, 3]}),
        "1": entry("Input", "struct", {"kind": {"plain": {"fields": [4]}},
                                     "impls": [] if changed else [5, 6]}),
        "2": entry("Event", "enum", {"variants": [7], "impls": []}),
        "3": entry("submit", "function", {"sig": {"inputs": [["value", ty]], "output": None},
                                          "header": {}, "generics": {}}),
        "4": entry("id", "struct_field", ty, "default" if changed else "public"),
        "7": entry("Ready", "variant", {"kind": {"tuple": [8]}}),
        "8": entry("0", "struct_field", ty),
    }
    paths = {str(type_id): {"path": ["sdk", "new" if changed else "old", "Value"]}}
    for key, trait in (("5", "core::fmt::Display"), ("6", "serde_core::de::Deserialize")):
        paths[key] = {"path": trait.split("::")}
        index[key] = entry(None, "impl", {
            "trait": {"path": trait, "id": key, "args": None}, "for": resolved("Input", 1), "generics": {},
            "is_negative": False, "is_synthetic": False, "blanket_impl": None,
        })
    document = {"root": 0, "index": index, "paths": paths}
    return document if raw else migration.surface(document, detailed=True)


class ProfileTests(unittest.TestCase):
    def test_structural_changes_are_independent_of_names_and_local_ids(self):
        previous, current = api(), api(True)
        self.assertEqual(previous, api(type_id=22))
        rows = [
            ("signature", "submit"), ("field", "Input::id"), ("payload", "Event::Ready"),
            ("trait", "Input as core::fmt::Display"), ("trait", "Input as serde_core::de::Deserialize"),
        ]
        guide = "\n".join(f"| minimal,default,all | {kind} | `{path}` | `submit` |" for kind, path in rows)
        tables = migration.profile_mapping(guide)
        for profile, table in tables.items():
            migration.reconcile_profile(profile, previous, current, set(), table)
            for row in rows:
                incomplete = dict(table)
                del incomplete[row]
                with self.subTest(profile=profile, row=row), self.assertRaisesRegex(ValueError, "unmapped"):
                    migration.reconcile_profile(profile, previous, current, set(), incomplete)
        with self.assertRaisesRegex(ValueError, "extra"):
            migration.reconcile_profile("all", previous, previous, set(), tables["all"])

    def test_specialized_methods_and_impl_bounds(self):
        def methods(order, changed=None, bounded=False):
            doc = api(raw=True)
            index = doc["index"]
            index["1"]["inner"]["struct"]["impls"] = order
            for key, name in enumerate(("A", "B", "T"), 11):
                arg = {"generic": "T"} if name == "T" else resolved(name, key + 20)
                doc["paths"][str(key + 20)] = {"path": [name]}
                bounds = ["Clone"] if bounded and name == "T" else []
                index[str(key)] = entry(None, "impl", {
                    "trait": None, "for": resolved("Input", 1, arg), "items": [key + 10],
                    "generics": {"where_predicates": bounds},
                })
                output = {"primitive": "u64" if changed == name else "u32"}
                index[str(key + 10)] = entry("get" if name == "T" else "operation_summary", "function", {
                    "sig": {"inputs": [], "output": output}, "header": {}, "generics": {},
                })
            return migration.surface(doc, True)

        order = [11, 12, 13]
        previous = methods(order)
        self.assertEqual(previous, methods(order[::-1]))
        cases = [("signature", "Input<T>::get", methods(order, bounded=True))]
        for key, name in ((11, "A"), (12, "B")):
            path = f"Input<{name}>::operation_summary"
            cases.append(("signature", path, methods(order, changed=name)))
            cases.append(("removed", path, methods([i for i in order if i != key])))
        for kind, path, current in cases:
            target = path if kind == "signature" else "Input"
            tables = migration.profile_mapping(f"| all | {kind} | `{path}` | `{target}` |")
            for profile, table in tables.items():
                candidate = current if profile == "all" else previous
                migration.reconcile_profile(profile, previous, candidate, set(), table)
            with self.subTest(kind=kind, path=path), self.assertRaisesRegex(ValueError, "unmapped"):
                migration.reconcile_profile("all", previous, current, {("signature", "submit")},
                                            {("signature", "submit"): "submit"})

    def test_conversions_belong_to_receiver_and_each_argument_requires_a_row(self):
        doc = api(raw=True)
        index = doc["index"]
        index["0"]["inner"]["module"]["items"].append(9)
        index["9"] = entry("A", "struct", {"kind": "unit", "impls": []})
        current = migration.surface(doc, True)
        index["9"]["inner"]["struct"]["impls"].append(11)
        doc["paths"]["20"] = {"path": ["core", "convert", "From"]}
        args = [resolved("A", 9), {"primitive": "u32"}, {"primitive": "u64"}]
        for key, arg in enumerate(args, 11):
            index["1"]["inner"]["struct"]["impls"].append(key)
            index[str(key)] = entry(None, "impl", {
                "trait": resolved("From", 20, arg)["resolved_path"], "for": resolved("Input", 1),
                "generics": {}, "is_negative": False, "is_synthetic": False, "blanket_impl": None,
            })
        previous = migration.surface(doc, True)
        keys = {f"Input as core::convert::From<{arg}>" for arg in ("A", "u32", "u64")}
        self.assertEqual(previous.keys() - current.keys(), keys)
        guide = "\n".join(f"| minimal,default,all | trait | `{key}` | `Input` |" for key in keys)
        for profile, table in migration.profile_mapping(guide).items():
            migration.reconcile_profile(profile, previous, current, set(), table)
            for key in table:
                incomplete = table.copy()
                del incomplete[key]
                with self.subTest(key=key, profile=profile), self.assertRaisesRegex(ValueError, "unmapped"):
                    migration.reconcile_profile(profile, previous, current, set(), incomplete)

    def test_public_reexports_resolve_before_fields_payloads_and_signatures(self):
        def exported(module, reference):
            doc = api(type_id=reference, raw=True)
            index = doc["index"]
            for key, alias in ((10, "Value"), (11, "Other")):
                index[str(key)] = entry("Value", "struct", {"kind": "unit", "impls": []})
                index[str(key + 10)] = entry(None, "use", {"id": key, "name": alias, "is_glob": False})
                doc["paths"][str(key)] = {"path": ["sdk", module, alias, "Value"]}
                index["0"]["inner"]["module"]["items"].append(key + 10)
            return migration.surface(doc, True)

        previous = exported("private_a", 10)
        self.assertEqual(previous, exported("private_b", 10))
        current = exported("private_b", 11)
        rows = {("signature", "submit"): "submit", ("signature", "Input::id"): "Input",
                ("payload", "Event::Ready"): "Event"}
        migration.reconcile_profile("all", previous, current, set(), rows)
        for row in rows:
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "unmapped"):
                migration.reconcile_profile("all", previous, current, set(),
                                            {key: value for key, value in rows.items() if key != row})

    def test_clean_checker_does_not_mask_rustdoc_changes(self):
        log = "Checked [ 0.1s] 229 checks: 229 pass, 31 skip\nFinished [ 0.2s] verysync-sidecar\n"
        broken = migration.findings(log, detailed=True)
        self.assertEqual(broken, set())
        with self.assertRaisesRegex(ValueError, "unmapped"):
            migration.reconcile_profile("minimal", api(), api(True), broken, {})
        with self.assertRaises(ValueError):
            migration.findings(log + OUTPUT, detailed=True)

    def test_target_must_exist_in_the_same_profile(self):
        row = "| all | removed | `old` | `new` |"
        tables = migration.profile_mapping(row)
        previous = {"old": ("struct", None)}
        migration.reconcile_profile("all", previous, {"new": ("struct", None)}, set(), tables["all"])
        for table in (tables["all"], tables["minimal"]):
            with self.assertRaises(ValueError):
                migration.reconcile_profile("minimal", previous, {"other": ("struct", None)}, set(), table)
        for invalid in (row + "\n" + row, row.replace("all", "unknown")):
            with self.assertRaises(ValueError):
                migration.profile_mapping(invalid)


class MigrationCandidate(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.candidate = self.root / "candidate.crate"
        self.identity = self.root / "package.json"
        self.source = "a" * 40
        self.tree = "b" * 40
        baseline = self.root / "baseline.crate"
        digest = package(baseline, "0.1.1", "c" * 40)
        self.enterContext(patch.dict(migration.compatibility.BASELINES, {"0.1.1": ("c" * 40, digest, LOCK)}))
        self.enterContext(patch.object(Path, "cwd", return_value=self.root))
        self.enterContext(patch.object(migration.compatibility, "checkout", return_value=(self.source, self.tree)))
        guide = self.root / "guide.md"
        guide.write_text(ROW + "\n```text,0.1.1\nold();\n```\n")
        self.argv = ["migration", "--baseline", str(baseline), "--candidate", str(self.candidate),
                     "--guide", str(guide), "--checker", str(self.root / "checker"),
                     "--evidence", str(self.root / "logs")]
        self.enterContext(patch("subprocess.check_output", return_value="cargo-semver-checks 0.51.0"))
        self.commands = self.enterContext(patch("subprocess.run", side_effect=self.execute))
        self.enterContext(patch.object(migration, "rustdoc", side_effect=self.paths))

    def paths(self, root):
        if root.name == "verysync-sidecar-0.1.1":
            return {"Client::folder"}
        return {"folders::FoldersClient::get"}

    def execute(self, command, **kwargs):
        if command[0] == "cargo":
            self.assertIn("old();", (kwargs["cwd"] / "before.rs").read_text())
            return subprocess.CompletedProcess(command, 0)
        self.assertEqual(command[2].parent.name, f"verysync-sidecar-{self.version}")
        self.assertEqual(command[4].name, "verysync-sidecar-0.1.1")
        banner = f"Checking verysync-sidecar v0.1.1 -> v{self.banner} (assume patch change)\n"
        return subprocess.CompletedProcess(command, 100, banner + OUTPUT)

    def freeze(self, version, **options):
        self.version = self.banner = version
        (self.root / "Cargo.toml").write_text(f'[package]\nname="verysync-sidecar"\nversion="{version}"\n')
        digest = package(self.candidate, version, self.source, **options)
        self.identity.write_text(json.dumps(dict(
            version=version, source=self.source, tree=self.tree, candidate_crate_sha256=digest,
            candidate_crate_bytes=self.candidate.stat().st_size, locked_source_dependencies_sha256=LOCK,
        )))

    def invoke(self):
        with patch("sys.argv", self.argv + ["--identity", str(self.identity)]):
            migration.main()

    def test_reconcile_frozen_versions(self):
        for version in ("0.2.0", "0.2.1"):
            with self.subTest(version=version):
                self.freeze(version)
                self.commands.reset_mock()
                self.invoke()
                commands = [call.args[0] for call in self.commands.call_args_list]
                self.assertEqual(commands[0][0], "cargo")
                self.assertEqual([cmd[-1] for cmd in commands[1:]],
                                 ["--only-explicit-features", "--default-features", "--all-features"])

    def test_new_series_reconciles_all_three_profiles_against_external_pin(self):
        self.freeze("0.3.0")
        (self.root / "checker").touch()
        baseline = self.root / "baseline.crate"
        digest = package(baseline, "0.2.0", "c" * 40)
        compat = migration.compatibility
        self.enterContext(patch.dict(compat.BASELINES, {"0.2.0": ("c" * 40, digest, LOCK)}))
        guide = self.root / "guide.md"
        self.enterContext(patch.object(compat, "MIGRATION_GUIDE", str(guide)))
        guide.write_text("| minimal,default,all | lint:inherent_method_missing | `Client::folder` | `get` |\n"
                         "| minimal,default,all | removed | `Client::folder` | `get` |\n")
        migration.rustdoc.side_effect = lambda root, detailed: {
            "Client::folder" if root.name.endswith("0.2.0") else "get": ("function", None)
        }
        banner = "Checking verysync-sidecar v0.2.0 -> v0.3.0 (assume patch change)\n"
        self.commands.side_effect = None
        self.commands.return_value = subprocess.CompletedProcess([], 100, banner + OUTPUT)
        argv = self.argv[:5] + self.argv[7:] + ["--identity", str(self.identity), "--cargo", "cargo",
                                               "--parent", str(self.root), "--release-type", "minor"]
        with patch("sys.argv", argv[:-1] + ["major"]), self.assertRaisesRegex(ValueError, "0.3.0 requires"):
            compat.main()
        self.commands.assert_not_called()
        with patch("sys.argv", argv):
            compat.main()
        commands = [call.args[0] for call in self.commands.call_args_list]
        self.assertEqual([cmd[-1] for cmd in commands], list(compat.CHECKER_PROFILES.values()))
        self.assertTrue(all(cmd[4].name == "verysync-sidecar-0.2.0" for cmd in commands))
        report = json.loads((self.root / "logs/api-compatibility.json").read_text())
        self.assertEqual(report["baseline_crate_sha256"], digest)
        self.assertEqual([row["mappings"] for row in report["profiles"]], [2, 2, 2])
        baseline.write_bytes(self.candidate.read_bytes())
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.invoke()

    def test_identity_required(self):
        with patch("sys.argv", self.argv), self.assertRaises(SystemExit) as error:
            migration.main()
        self.assertEqual(error.exception.code, 2)
        self.commands.assert_not_called()

    def test_bad_checksum_or_version_prevents_compilation(self):
        self.freeze("0.2.1")
        self.candidate.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.invoke()
        self.freeze("0.2.1-rc.1")
        with self.assertRaises(ValueError):
            self.invoke()
        self.commands.assert_not_called()

    def test_reject_unverified_archive_before_comparison(self):
        for options in ({"stamp": {"sha1": "d" * 40}}, {"stamp": {"dirty": True}},
                        {"root": "verysync-sidecar-0.2.0"}, {"manifest_version": "0.2.0"}, {"name": "other"}):
            with self.subTest(options=options):
                self.freeze("0.2.1", **options)
                self.commands.reset_mock()
                with self.assertRaises(ValueError):
                    self.invoke()
                self.assertTrue(all(call.args[0][0] == "cargo" for call in self.commands.call_args_list))

    def test_stale_banner(self):
        self.freeze("0.2.1")
        self.banner = "0.2.0"
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.commands.call_args.args[0][-1], "--only-explicit-features")
