"""Synthetic public contract and Markdown mutations."""
from importlib import import_module
from itertools import product
from pathlib import Path
import tempfile
import unittest

guard = import_module("check-error-contracts")


DEBUG = {"path": "core::fmt::Debug"}


def resolved(path, *args):
    return {"resolved_path": {"path": path, "args": {"angle_bracketed": {
        "args": [{"type": arg} for arg in args]}}}}


class Errors(unittest.TestCase):
    def setUp(self):
        self.symbols = {name: dict(kind="enum", attrs=["non_exhaustive"]) for name in guard.ENUMS}
        self.symbols.update({name: dict(kind="struct") for name in guard.DEDICATED})
        for item in self.symbols.values():
            item["impls"] = [DEBUG]
        for name in guard.CORE_VARIANTS:
            self.symbols["Error::" + name] = dict(kind="variant")
        for path in guard.HELPERS:
            self.symbols[path] = dict(kind="function", signature={"sig": {"inputs": [], "output": None}})
        result = resolved("core::result::Result", {"generic": "T"}, resolved("verysync_sidecar::Error"))
        self.symbols["Result"] = dict(kind="type_alias", signature={"type": result})
        self.api = dict(kind="function", docs="# Errors\nInvalid input.",
                        signature={"sig": {"inputs": [["request", {}]], "output": resolved("verysync_sidecar::Result")}})
        self.symbols["Client::send"] = self.api
        self.assertEqual(guard.check(self.symbols), [])

    def test_fences_and_real_headings(self):
        for docs in ("<!-- # Errors -->", "<!--\n# Errors\n-->", "", "## Errors", "    # Errors", "See # Errors", "```rust\n# Errors\n```",
                     "~~~\n# Errors\n~~~", "````rust\n```\n# Errors\n````"):
            self.api["docs"] = docs
            self.assertEqual(guard.check(self.symbols), ["Client::send missing # Errors or empty section"])
        self.assertTrue(guard.has_errors_heading("```\n# Errors\n```\n # Errors ##\nInvalid input."))

    def test_retired_variants_in_errors(self):
        for variant in ("InvalidConfiguration", "ResponseTooLarge", "DownloadRejected",
                        "CacheRejected", "ResourceTransferRejected", "BatchUnavailable"):
            self.api["docs"] = "# Errors\n`Error::" + variant + "`"
            self.assertIn(variant, guard.check(self.symbols)[0])

    def test_retired_variants_and_types_in_public_items(self):
        self.assertEqual(len(guard.RETIRED_VARIANTS), 22)
        for variant in guard.RETIRED_VARIANTS:
            self.api["docs"] = "# Errors\nReturns Error::" + variant
            self.assertIn(variant, guard.check(self.symbols)[0])
        self.api["docs"] = "Returns Error::InvalidFolderId"
        self.assertIn("InvalidFolderId", guard.check(self.symbols)[0])
        self.api["docs"] = "# Errors\nInvalid input."
        self.symbols["Error::InvalidConfiguration"] = dict(kind="variant")
        self.assertIn("Error::InvalidConfiguration", guard.check(self.symbols)[0])
        del self.symbols["Error::InvalidConfiguration"]
        for name in ("Error::InvalidFolderId", "FolderIntroductionObservationError", "DownloadCheckpointRejection"):
            self.symbols["Error"]["docs"] = name
            self.assertIn(name, guard.check(self.symbols)[0])
        self.symbols["Error"]["docs"] = "EventGapReason::BatchUnavailable"
        self.assertEqual(guard.check(self.symbols), [])

    def test_nested_and_associated_external_types(self):
        inner = {"path": "url::Url"}
        angle = {"args": [{"type": {"resolved_path": inner}}], "constraints": []}
        nested = {"resolved_path": {"path": "core::option::Option", "args": {"angle_bracketed": angle}}}
        self.api["signature"]["sig"]["inputs"] = [["source", nested]]
        self.symbols["Error"]["impls"] = [DEBUG, dict(path="core::iter::Iterator", associated={"Item": nested})]
        self.assertEqual(guard.check(self.symbols), [])
        for path in ("tokio::runtime::task::error::JoinError", "url::parser::ParseError",
                     "jiff::error::Error", "reqwest::error::Error", "another_dependency::Failure"):
            inner["path"] = path
            self.assertCountEqual(guard.check(self.symbols), [f"Error exposes {path}", f"Client::send exposes {path}"])

    def test_missing_classification_and_unexpected_error(self):
        del self.symbols["ErrorStage"]
        self.symbols["InputIssue"]["attrs"] = []
        self.symbols["OtherError"] = dict(kind="struct", impls=[DEBUG])
        self.symbols["DownloadCheckpointRejection"] = dict(kind="enum", impls=[DEBUG])
        self.assertEqual(len(guard.check(self.symbols)), 4)

    def test_conversion_error_identity(self):
        for trait, associated in (("TryFrom", "Error"), ("FromStr", "Err")):
            impl = dict(path="core::" + trait, parameter="input", associated={associated: {"primitive": "str"}})
            self.symbols["Id"] = dict(kind="struct", impls=[DEBUG, impl])
            self.assertIn(trait, guard.check(self.symbols)[0])
            impl["associated"][associated] = {"resolved_path": {"path": "verysync_sidecar::Error"}}
            self.assertEqual(guard.check(self.symbols), [])

    def test_only_dedicated_operation_errors(self):
        ty = {"path": "verysync_sidecar::admin::GuiLoginError"}
        args = [{"type": {"generic": "T"}}, {"type": {"resolved_path": ty}}]
        self.api["signature"]["sig"]["output"] = {
            "resolved_path": {"path": "core::result::Result", "args": {"angle_bracketed": {"args": args}}}}
        self.assertEqual(guard.check(self.symbols), [])
        ty["path"] = "verysync_sidecar::operation::OpaqueError"
        self.assertIn("unauthorized", guard.check(self.symbols)[0])

    def test_empty_and_unknown_error_docs(self):
        for docs in ("# Errors\n", "# Errors\n<!-- TODO -->\n# Examples\nText",
                     "# Errors\nFailure.\n# Errors\n", "# Errors\nError::NetworkFailure"):
            self.api["docs"] = docs
            with self.subTest(docs=docs):
                self.assertTrue(any("Client::send" in error for error in guard.check(self.symbols)))

    def test_required_symbols_and_debug(self):
        for name in ("Error::InvalidInput", "Error::category"):
            symbols = self.symbols.copy()
            del symbols[name]
            self.assertIn(name, guard.check(symbols)[0])
        self.symbols["DeviceId"] = dict(kind="struct")
        self.assertEqual(guard.check(self.symbols), ["DeviceId missing Debug"])

    def test_result_alias_and_nested_errors(self):
        signature = self.symbols["Result"]["signature"]
        bad = resolved("core::result::Result", {"generic": "T"}, resolved("std::io::Error"))
        signature["type"] = bad
        self.assertIn("Client::send returns an unauthorized error type", guard.check(self.symbols))
        signature["type"] = resolved("verysync_sidecar::Result")
        self.assertIn("cyclic type alias", guard.check(self.symbols)[0])
        del self.symbols["Result"]
        self.api["signature"]["sig"]["output"] = resolved("core::option::Option", bad)
        self.assertIn("Client::send returns an unauthorized error type", guard.check(self.symbols))
        for allowed in (resolved("alloc::sync::Arc", resolved("verysync_sidecar::Error")),
                        {"qualified_path": {"name": "Error", "trait": {"path": "serde_core::ser::Serializer"}}}):
            self.api["signature"]["sig"]["output"] = resolved("core::result::Result", {"generic": "T"}, allowed)
            self.assertEqual(guard.check(self.symbols), [])

    def test_foreign_result_aliases_require_documentation_and_fail_even_with_it(self):
        unit = {"tuple": []}
        io = resolved("core::io::error::Result", unit)
        outputs = [io, resolved("core::option::Option", io), resolved("std::io::Result", unit),
                   resolved("std::io::error::Result", unit), resolved("core::fmt::Result"),
                   resolved("Result", unit, resolved("verysync_sidecar::Error"))]
        for output in outputs:
            self.api["signature"]["sig"]["output"] = output
            for docs in ("", "# Errors\n", "# Errors\nRead failed."):
                with self.subTest(output=output, docs=docs):
                    self.api["docs"] = docs
                    expected = ["Client::send returns an unauthorized error type"]
                    if output["resolved_path"]["path"] == "Result":
                        expected.append("Client::send exposes Result")
                    if "Read failed." not in docs:
                        expected.append("Client::send missing # Errors or empty section")
                    self.assertCountEqual(guard.check(self.symbols), expected)

    def test_iterator_item_result_direct_and_through_alias(self):
        item = resolved("core::result::Result", {"tuple": []}, resolved("core::io::error::Error"))
        iterator = dict(path="core::iter::traits::iterator::Iterator", associated={"Item": item})
        self.symbols["Readings"] = dict(kind="struct", impls=[DEBUG, iterator])
        violation = "Readings returns an unauthorized error type"
        self.assertEqual(guard.check(self.symbols), [violation])
        self.symbols["Reading"] = dict(kind="type_alias", signature={"type": item})
        iterator["associated"]["Item"] = resolved("verysync_sidecar::Reading")
        self.assertIn(violation, guard.check(self.symbols))
        self.symbols["Reading"]["signature"]["type"] = resolved("verysync_sidecar::Result", {"tuple": []})
        self.assertEqual(guard.check(self.symbols), [])

    def test_location_literals(self):
        for concrete in ("GuiListenerChange", "DeviceRemoval", "verysync_sidecar::admin::GuiListenerUpdate"):
            self.symbols[f"operation::ControlOperationResult<{concrete}>::operation_summary"] = self.api
        self.symbols["sync::SyncClient<'_>::subscribe_events"] = self.api
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lib.rs").write_text(
                'context!("Client::send", Validate);\ncontext!(\n "Client::subscribe_events", Receive);\n'
                'context!("SyncClient::subscribe_events", Receive);\n'
                'context!("ControlOperationResult::operation_summary", Validate);\n'
                'ErrorLocation::new("ControlOperationResult::operation_summary", None);')
            problems = list(guard.location_errors(root, self.symbols))
            self.assertEqual(len(problems), 3)
            self.assertIn("Client::subscribe_events", problems[0])
            self.assertIn(":5 unknown public entry ControlOperationResult::operation_summary", problems[1])
            self.assertIn(":6 unknown public entry ControlOperationResult::operation_summary", problems[2])

    def locations(self, source, *others):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lib.rs").write_text(source)
            return list(guard.location_errors(root, self.symbols, *others))

    def test_public_parameters_and_fields(self):
        self.symbols["Record::id"] = dict(kind="struct_field", visibility="public")
        self.symbols["Event::Changed"] = dict(kind="variant")
        self.symbols["Event::Changed::time"] = dict(kind="struct_field", visibility="default")
        self.symbols["Record::secret"] = dict(kind="struct_field", visibility="default")
        receiver = ["self", {"borrowed_ref": {"is_mutable": False, "type": {"generic": "Self"}}}]
        self.symbols["Record::pattern"] = dict(kind="function", signature={"sig": {
            "inputs": [receiver], "output": {"primitive": "bool"}}})
        self.symbols["Record::label"] = dict(kind="function", signature={"sig": {
            "inputs": [["self", {"generic": "Self"}], ["value", {}]], "output": {"generic": "Self"}}})
        for method in ("validate", "validate_for_target"):
            self.symbols["Record::" + method] = dict(kind="function", signature={"sig": {
                "inputs": [receiver], "output": None}})
        self.assertEqual(self.locations("""
            context!("Client::send", stage(a, b), Some(/*input*/ r#"request"#));
            ErrorLocation::new(
                "Record::validate", Some("label"),).detail(Some("id"), None);
            context!("Record::validate_for_target", Validate, Some("id"));
            location.detail(Some("time"), None).detail(Some(r"pattern"), None);
            location.detail(None, Some(0));
            ErrorLocation::new(entry, parameter).detail(Some(field), index);
            ErrorLocation::new(concat!(stringify!($name), "::parse"), Some("value"));
        """), [])
        for value in ("apiKey", "useTLS", "encryptionPassword", "_private", "a-b", "a.b", "extra",
                      "backuponly", "secret", "label", "self"):
            with self.subTest(value=value):
                errors = self.locations(f'context!("Client::send", Validate, Some("{value}"));'
                                        f'location.detail(Some("{value}"), None);')
                self.assertEqual(len(errors), 2)
                self.assertIn("parameter", errors[0])
                self.assertIn("field", errors[1])
        for value in ("pattern", "secret", "self", "validate", "selected_field_count", "is_empty"):
            errors = self.locations(f'ErrorLocation::new("Record::validate", Some("{value}"))')
            self.assertEqual(len(errors), 1)
            self.assertIn("unknown public parameter", errors[0])

    def test_trait_parameter_pairing(self):
        self.symbols["admin::OfficialAccountStatus"] = dict(kind="enum", impls=[
            {"path": "core::convert::TryFrom", "parameter": "value"},
            {"path": "core::str::traits::FromStr", "parameter": "text"}])
        self.symbols["OnlyParse"] = dict(kind="struct", impls=[
            {"path": "core::str::traits::FromStr", "parameter": "value"}])
        self.assertEqual(self.locations('context!("OnlyParse::from_str", Validate, Some("value"))'), [])
        errors = self.locations('context!("OnlyParse::from_str", Validate, Some("text"))')
        self.assertIn("unknown public parameter", errors[0])
        for method, valid, wrong in (("try_from", "value", "text"), ("from_str", "text", "value")):
            prefix = f'ErrorLocation::new("OfficialAccountStatus::{method}", '
            self.assertEqual(self.locations(prefix + f'Some("{valid}"))'), [])
            errors = self.locations(prefix + f'Some("{wrong}"))')
            self.assertEqual(len(errors), 1)
            self.assertIn("unknown public parameter", errors[0])
        self.assertIn("unknown public entry", self.locations('context!("OnlyParse::try_from", Validate, Some("value"))')[0])

    def test_try_from_rejects_stale_parameter(self):
        self.symbols["admin::OfficialAccountStatus"] = dict(kind="struct", impls=[
            {"path": "core::convert::TryFrom", "parameter": "payload"}])
        self.assertEqual(self.locations('context!("OfficialAccountStatus::try_from", Validate, Some("payload"))'), [])
        errors = self.locations('context!("OfficialAccountStatus::try_from", Validate, Some("value"))')
        self.assertEqual(len(errors), 1)
        self.assertIn("unknown public parameter", errors[0])

    def test_conversion_index_requires_parameter(self):
        for trait, method, key in (("TryFrom", "try_from", "Error"), ("FromStr", "from_str", "Err")):
            impl = dict(path="core::" + trait, associated={key: {"resolved_path": {"path": "verysync_sidecar::Error"}}})
            self.symbols["Id"] = dict(kind="struct", impls=[DEBUG, impl])
            expected = [f"Id::{method} missing or invalid parameter"]
            self.assertEqual(guard.check(self.symbols), expected)
            for parameter in (None, [], "", " ", "a-b", "_", "self"):
                with self.subTest(trait=trait, parameter=parameter):
                    impl["parameter"] = parameter
                    self.assertEqual(guard.check(self.symbols), expected)

    def test_profile_union_and_short_names(self):
        def function(arg):
            return dict(kind="function", signature={"sig": {"inputs": [[arg, {}]], "output": None}})

        self.symbols["a::Client<'a>::send"] = function("first")
        self.symbols["b::Client::send"] = function("second")
        self.symbols["a::publish"] = function("message")
        other = {"a::Client<'_>::send": function("third")}
        self.assertEqual(self.locations("""
            context!("a::Client::send", Validate, Some("first"));
            context!("a::Client::send", Validate, Some("third"));
            context!("Client::send", Validate, Some("second"));
            context!("publish", Validate, Some("message"));
        """, other), [])
        errors = self.locations('context!("a::Client::send", Validate, Some("second"))', other)
        self.assertIn("unknown public parameter", errors[0])

    def test_literal_boundaries(self):
        errors = self.locations(r"""
            ErrorLocation::new(concat!("A", "::parse"), Some("apiKey"));
            ErrorLocation::new("Client::se\x6ed", None);
            context!("Client::send", Validate, Some("re\x71uest"));
            location.detail(Some("i\x64"), None);
        """)
        self.assertEqual([error.split("lib.rs:")[1] for error in errors], [
            "2 invalid public parameter", "3 unsupported entry string escape",
            "4 unsupported parameter string escape", "5 unsupported field string escape"])

    def test_all_marker_spellings_without_source_echo(self):
        variants = ["[" + "".join(chars) + "]" for chars in product(*[(c, c.upper()) for c in "redacted"])]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "lib.rs"
            path.write_text("redacted REDACTED_MARKER [RED [REDACTED]\nprivate " + " ".join(variants))
            self.assertEqual(list(guard.redaction_errors(root)), [f"{path}:2 nonstandard redaction marker"] * 255)

    def test_foreign_errors_and_marker(self):
        for ty in ("reqwest::Error", "rustls::error::Error", "serde_json::Error", "rmpv::decode::Error",
                   "tar::Error", "rawzip::Error", "flate2::Error"):
            self.api["signature"]["sig"]["inputs"] = [["source", {"resolved_path": {"path": ty}}]]
            self.assertIn(ty, guard.check(self.symbols)[0])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lib.rs").write_text("[REDACTED]\n[redacted]")
            self.assertIn("lib.rs:2", next(guard.redaction_errors(root)))
