"""Synthetic public contract and Markdown mutations."""
from importlib import import_module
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
            self.symbols[path] = dict(kind="function", signature={"sig": {"output": None}})
        result = resolved("core::result::Result", {"generic": "T"}, resolved("verysync_sidecar::Error"))
        self.symbols["Result"] = dict(kind="type_alias", signature={"type": result})
        self.api = dict(kind="function", docs="# Errors\nInvalid input.",
                        signature={"sig": {"output": {"resolved_path": {"path": "verysync_sidecar::Result"}}}})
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
            impl = dict(path="core::" + trait, associated={associated: {"primitive": "str"}})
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

    def test_foreign_errors_and_marker(self):
        for ty in ("reqwest::Error", "rustls::error::Error", "serde_json::Error", "rmpv::decode::Error",
                   "tar::Error", "rawzip::Error", "flate2::Error"):
            self.api["signature"]["sig"]["inputs"] = [["source", {"resolved_path": {"path": ty}}]]
            self.assertIn(ty, guard.check(self.symbols)[0])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lib.rs").write_text("[REDACTED]\n[redacted]")
            self.assertIn("lib.rs:2", next(guard.redaction_errors(root)))
