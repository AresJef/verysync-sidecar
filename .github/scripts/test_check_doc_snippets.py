"""Exercise guide classification and fail-closed Rustdoc accounting."""
from pathlib import Path
import json
import tempfile
from contextlib import redirect_stdout
from io import StringIO
from importlib import import_module
import unittest
import subprocess
from unittest.mock import patch


CHECK = vars(import_module("check-doc-snippets"))


class GuideTests(unittest.TestCase):
    def blocks(self, text, guide="events"):
        return list(CHECK["discover"](Path(guide + ".md"), text))

    def test_categories_and_hidden_feature_lines(self):
        body = '# #[cfg(feature = "download")]\n# fn demo() {}'
        for guide, category in (("events", "former"), ("external", "other"),
                                (CHECK["MIGRATION"], "migration")):
            for tag in ("rust", "no_run", "rust,no_run", "compile_fail", "rust,compile_fail"):
                with self.subTest(guide=guide, tag=tag):
                    self.assertEqual(self.blocks(f"```{tag}\n{body}\n```", guide),
                                     [(category, tag, 1, body)])
        history = "```text,0.1.1\nold()\n```"
        self.assertEqual(self.blocks(history, CHECK["MIGRATION"])[0][1], "text,0.1.1")
        with self.assertRaises(ValueError):
            self.blocks(history)

    def test_nested_fences_are_rejected(self):
        for prefix in ("> ", "  ", "- ", "1. > "):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ValueError, "nested"):
                self.blocks(f"{prefix}```rust\n{prefix}fn main() {{ no_such_fn(); }}\n{prefix}```")

    def test_external_guides_cannot_be_embedded(self):
        for left, right in ("()", "[]", "{}"):
            macro = f'include_str!{left}"../docs/public/getting-started.md"{right}'
            with self.subTest(macro=macro), self.assertRaisesRegex(ValueError, "external"):
                CHECK["check_embeds"](f'#![doc = {macro}]')
            CHECK["check_embeds"](f'/* {macro} */ const S: &str = r#"{macro}"#;')
        with self.assertRaisesRegex(ValueError, "external"):
            CHECK["check_embeds"]('include_str /* nested /* comment */ */ ! [r#"../docs/public/x.md"#]')

    def test_invalid_or_empty_fence(self):
        for text in ("```\nx\n```", "```rust\nx", "```rust\n```", "~~~ignore\nx\n~~~"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.blocks(text)

    def test_failed_missing_and_ignored_tests(self):
        good = "test result: ok. 1 passed; 0 failed; 0 ignored"
        CHECK["verify"](good, 1)
        for output in ("", good.replace("ok.", "FAILED."), good.replace("0 ignored", "1 ignored"),
                       "error[E0425]: cannot find value"):
            with self.assertRaises(ValueError):
                CHECK["verify"](output, 1)
        with self.assertRaises(ValueError):
            CHECK["verify"](good, 2)

    def test_receipt_uses_verified_manifest_version(self):
        success = subprocess.CompletedProcess(["rustdoc"], 0, "test result: ok. 1 passed; 0 failed; 0 ignored")
        with tempfile.TemporaryDirectory() as directory, patch("subprocess.run", return_value=success):
            root = Path(directory)
            with patch.dict(CHECK, ROOT=root):
                for version in ("0.2.0", "0.2.1"):
                    (root / "Cargo.toml").write_text(
                        f'[package]\nname = "verysync-sidecar"\nversion = "{version}"\n')
                    with redirect_stdout(StringIO()) as output:
                        CHECK["run_tests"](["rustdoc"], directory, 1)
                    self.assertEqual(output.getvalue().splitlines()[-1], f"{version} expected=1 executed=1")

    def test_broken_snippet_propagates_compiler_exit(self):
        failure = subprocess.CompletedProcess(["rustdoc"], 101, "error[E0425]")
        with patch("subprocess.run", return_value=failure), redirect_stdout(StringIO()) as output:
            with self.assertRaises(subprocess.CalledProcessError):
                CHECK["run_tests"](["rustdoc"], ".", 1)
        self.assertNotIn("executed=", output.getvalue())

    def test_discarded_evidence_requires_one_lint_at_each_site(self):
        def result(lines, status=1, code="unused_must_use"):
            errors = [json.dumps({"level": "error", "code": {"code": code},
                                  "spans": [{"is_primary": True, "line_start": line}]})
                      for line in lines]
            return subprocess.CompletedProcess(["rustc"], status, stderr="\n".join(errors))

        expected = [1, 2, 3, 4, 5]
        self.assertEqual(len(CHECK["EVIDENCE"]), len(expected))
        CHECK["verify_discard"](result(expected), expected)
        for invalid in (result(expected, 0), result(expected, 101), result(expected, code="E0425"),
                        result(expected[:-1]), result([1, 2, 3, 4, 4]), result(expected + [6])):
            with self.assertRaises(ValueError):
                CHECK["verify_discard"](invalid, expected)
