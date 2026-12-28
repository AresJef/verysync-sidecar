"""Exercise privacy, input types and profile binding with synthetic public exports."""
from importlib import import_module
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

guard = import_module("check-public-inputs")


def method(output=None, inputs=()):
    return {"kind": "function", "signature": {"sig": {"inputs": list(inputs), "output": output}}}


class PublicInputs(unittest.TestCase):
    def setUp(self):
        self.symbols = {name: {"kind": "struct", "impls": []}
                        for name in guard.PRIVATE | guard.IDS | guard.RECEIPTS | guard.PATCHES | {"PinnedVersion"}}
        for name in guard.IDS | {"PinnedVersion"}:
            self.symbols[name]["impls"].append({"path": "core::str::traits::FromStr", "parameter": "text"})
        for name in guard.PATCHES:
            self.symbols[name + "::is_empty"] = method({"primitive": "bool"})
            self.symbols[name + "::selected_field_count"] = method({"primitive": "usize"})
            self.symbols[name + "::validate"] = method()
            self.symbols[name + "::set"] = method({"generic": "Self"})
        self.allowed = {f"{name}::selected_field_count return usize" for name in guard.PATCHES}
        self.assertEqual(guard.check(self.symbols, self.allowed), [])

    def test_privacy_and_traits(self):
        self.symbols["EventCursor::id"] = dict(kind="struct_field", visibility="public")
        self.symbols["DeviceId"]["impls"].append({"path": "core::fmt::Display"})
        self.symbols["DeliveryReceipt"]["impls"].append({"path": "serde_core::de::Deserialize"})
        self.symbols["SelectiveScope"] = {"kind": "struct"}
        problems = guard.check(self.symbols, self.allowed)
        for expected in ("public field", "Display", "Deserialize", "retired export"):
            self.assertTrue(any(expected in error for error in problems), problems)

    def test_required_parsers(self):
        for name in guard.IDS | {"PinnedVersion"}:
            with self.subTest(name=name):
                symbols = {**self.symbols, name: dict(kind="struct")}
                self.assertEqual(guard.check(symbols, self.allowed), [f"{name} missing FromStr"])

    def test_raw_inputs(self):
        string = {"resolved_path": {"path": "alloc::string::String"}}
        args = {"angle_bracketed": {"args": [{"type": string}]}}
        into = {"trait_bound": {"trait": {"path": "core::convert::Into", "args": args}}}
        types = {"String": string, "impl Into<String>": {"impl_trait": [into]},
                 "&Path": {"borrowed_ref": {"type": {"resolved_path": {"path": "std::path::Path"}}}}}
        for name in ("Vec", "Option"):
            types[f"{name}<String>"] = {"resolved_path": {"path": name, "args": args}}
        for name in ("u32", "u64", "i32", "i64"):
            types[name] = {"primitive": name}
        for name, ty in types.items():
            with self.subTest(name=name):
                self.symbols["Client::send"] = method(inputs=[["value", ty]])
                self.assertEqual(guard.check(self.symbols, self.allowed), [f"unapproved signature Client::send 0 {name}"])

    def test_patch_contract(self):
        del self.symbols["FolderPatch::is_empty"]
        self.symbols["DevicePatch::set"] = method({"resolved_path": {"path": "Result"}})
        self.assertEqual(len(guard.check(self.symbols, self.allowed)), 2)

    def test_patch_outputs(self):
        boolean = {"primitive": "bool"}
        count = {"primitive": "usize"}
        option = {"resolved_path": {"path": "Option", "args": {"angle_bracketed": {"args": [{"type": count}]}}}}
        result = {"resolved_path": {"path": "Result", "args": {"angle_bracketed": {
            "args": [{"type": boolean}, {"type": {"resolved_path": {"path": "Error"}}}]}}}}
        for member, required, swapped in (("is_empty", "bool", count), ("selected_field_count", "usize", boolean)):
            path = "FolderPatch::" + member
            for output in (swapped, None, {"tuple": []}, {"primitive": "u64"}, option, result):
                with self.subTest(member=member, output=output):
                    errors = guard.check({**self.symbols, path: method(output)}, self.allowed)
                    self.assertIn(f"{path} must return {required}", errors)

    def test_one_broken_profile(self):
        path = "FolderPatch::is_empty"
        for broken in guard.PROFILES:
            profiles = {name: {"symbols": self.symbols.copy()} for name in guard.PROFILES}
            profiles[broken]["symbols"][path] = method({"tuple": []})
            with (
                patch.object(guard, "load_index", return_value=profiles),
                patch.object(guard, "ALLOWED", self.allowed),
                patch.object(guard, "ALL_ONLY", set()),
                patch("sys.argv", ["guard"]),
                patch("builtins.print"),
                self.assertRaises(SystemExit) as error,
            ):
                guard.main()
            self.assertEqual(str(error.exception), f"{broken} {path} must return bool")

    def test_malformed_signatures(self):
        for path in ("FolderPatch::is_empty", "Client::send"):
            for fields in ({}, {"signature": {}}, {"signature": {"sig": {"inputs": []}}},
                           {"signature": {"sig": {"output": None}}}, {"signature": {"sig": None}},
                           {"signature": {"sig": {"inputs": [[]], "output": None}}},
                           {"signature": {"sig": {"inputs": [], "output": "bool"}}}):
                with self.subTest(path=path, fields=fields):
                    symbols = {**self.symbols, path: dict(kind="function", **fields)}
                    self.assertIn(f"{path} malformed signature.sig inputs or output", guard.check(symbols, self.allowed))

    def test_exact_argument_and_return_exemptions(self):
        for raw in ("Duration", "PathBuf", "isize"):
            ty = {"primitive": raw} if raw == "isize" else {"resolved_path": {"path": "std::" + raw}}
            self.symbols["api::new"] = method(ty, [["arg", ty]])
            expected = {"api::new 0 " + raw, "api::new return " + raw}
            self.assertEqual(len(guard.check(self.symbols, self.allowed)), 2)
            self.assertEqual(guard.check(self.symbols, self.allowed | expected), [])
            errors = guard.check(self.symbols, self.allowed | expected | {"other::new 0 " + raw})
            self.assertIn("stale exemption", errors[0])

    def test_reexported_trait_method_and_tuple_field(self):
        def entry(key, name, **inner):
            return dict(id=key, name=name, inner=inner, attrs=[], docs="doc", span=None, visibility="public")

        index = {"0": entry(0, "sdk", module={"items": [1, 3]}),
                 "1": entry(1, None, use={"name": "EventCursor", "is_glob": False, "id": 2}),
                 "2": entry(2, "PrivateName", struct={"kind": {"tuple": [None, 5]}, "impls": []}),
                 "3": entry(3, "Stream", trait={"items": [4]}),
                 "4": entry(4, "read", function={"sig": {"inputs": [], "output": None}}),
                 "5": entry(5, None, struct_field={"primitive": "usize"})}
        result = guard.extract({"root": 0, "index": index})
        self.assertEqual(result["Stream::read"]["docs"], "doc")
        self.assertEqual(result["EventCursor::1"]["visibility"], "public")

    def conversion_document(self, trait, name, parameter):
        def entry(name, **inner):
            return dict(name=name, inner=inner, attrs=[], docs="", span=None, visibility="public")

        function = method({"generic": "Self"}, [[parameter, {"primitive": "str"}]])["signature"]
        block = {"is_negative": False, "is_synthetic": False, "blanket_impl": None,
                 "for": {"resolved_path": {"id": 1}}, "trait": {"path": trait}, "items": [3]}
        index = {"0": entry("sdk", module={"items": [1]}),
                 "1": dict(entry("Id", struct={"kind": "unit", "impls": [2]}), id=1),
                 "2": entry(None, impl=block),
                 "3": entry(name, function=function)}
        return {"root": 0, "index": index}

    def test_conversion_parameters_come_from_each_method(self):
        for trait, name, parameter in (("core::str::traits::FromStr", "from_str", "value"),
                                       ("core::convert::TryFrom", "try_from", "payload")):
            document = self.conversion_document(trait, name, parameter)
            self.assertEqual(guard.extract(document)["Id"]["impls"][0]["parameter"], parameter)

    def test_conversion_requires_a_single_named_parameter(self):
        for trait, name in (("core::str::traits::FromStr", "from_str"), ("core::convert::TryFrom", "try_from")):
            document = self.conversion_document(trait, name, "payload")
            index = document["index"]
            diagnostic = f"default Id::{name} malformed signature"
            for items in ([], [4], None):
                with self.subTest(name=name, items=items), self.assertRaisesRegex(ValueError, diagnostic):
                    index["2"]["inner"]["impl"]["items"] = items
                    guard.extract(document, "default")
            index["2"]["inner"]["impl"]["items"] = [3]
            invalid = [None, {}, {"sig": {"output": None}}]
            invalid.extend(method(inputs=inputs)["signature"] for inputs in (
                [], [["a", {}], ["b", {}]], [["a"]], [[None, {}]], [["self", {}]], [["", {}]],
                [["a-b", {}]], [["_", {}]]))
            for function in invalid:
                with self.subTest(name=name, function=function), self.assertRaisesRegex(ValueError, diagnostic):
                    index["3"]["inner"]["function"] = function
                    guard.extract(document, "default")

    def test_complete_bound_profiles_only(self):
        binding = dict(commit="a" * 40, tree="b" * 40, target="test", toolchain="1.99.1", schema_version=61)
        data = {}
        for profile in guard.PROFILES:
            row = dict(binding, profile=profile, symbols=self.symbols, json_sha256="c" * 64)
            row["index_sha256"] = guard.digest(row)
            data[profile] = row
        with tempfile.TemporaryDirectory() as work, patch.object(guard, "binding", return_value=binding):
            path = Path(work) / "index.json"
            path.write_text(json.dumps(data))
            self.assertEqual(guard.load_index(path), data)
            for change in ({"tree": "d" * 40}, {"symbols": {}}, {"profile": "minimal"},
                           {"index_sha256": "0" * 64}, {"json_sha256": "bad"}):
                path.write_text(json.dumps({**data, "all": {**data["all"], **change}}))
                with self.assertRaises(ValueError):
                    guard.load_index(path)
            del data["default"]
            path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                guard.load_index(path)
            path.write_text("{")
            with self.assertRaises(ValueError):
                guard.load_index(path)
