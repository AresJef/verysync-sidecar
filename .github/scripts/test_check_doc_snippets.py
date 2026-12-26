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

    def test_static_fences_do_not_enter_the_compiler_or_execute_commands(self):
        guide = "```sh\nexit 1\n```\n~~~json\n{}\n~~~\n```rust\nfn main() {}\n```"
        with patch("subprocess.run") as run:
            blocks = CHECK["check_guide"](Path("events.md"), guide)
            run.assert_not_called()
        self.assertEqual([block[1] for block in blocks], ["sh", "json", "rust"])
        self.assertEqual(self.blocks(guide), [("former", "rust", 7, "fn main() {}")])

    def test_readme_requires_a_published_dependency(self):
        path = Path("README.md")
        manifest = '```toml\n[dependencies]\nverysync-sidecar = "0.2.0"\n```'
        CHECK["check_guide"](path, manifest)
        for invalid in ("", manifest + "\n" + manifest, manifest.replace("[dependencies]", "["),
                        manifest.replace("0.2.0", "0.1.1"), manifest.replace('"0.2.0"', '{ path = "." }')):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                CHECK["check_guide"](path, invalid)

    def test_consumer_manifest_and_copy_paths(self):
        for name, changes in {
            "first-success": [("1.54", "1.48"), ("examples/first_owned.rs", "src/first_owned.rs")],
            "host-integration": [('"derive"', '"alloc"'), ('"time"', '"signal"'),
                                 ('"sync"', '"sync", "io-std"'), ("serde_json", "json"),
                                 ("common/host_connection.rs", "host_connection.rs")],
        }.items():
            path = CHECK["ROOT"] / "docs/public" / (name + ".md")
            guide = path.read_text()
            CHECK["check_guide"](path, guide)
            for old, new in changes:
                with self.subTest(name=name, change=new):
                    self.assertIn(old, guide)
                    with self.assertRaises(ValueError):
                        CHECK["check_guide"](path, guide.replace(old, new))

    def test_preview_requires_a_single_unambiguous_json_line(self):
        path = Path("control-preview.md")
        connection = {"api_key": "<api-key>", "endpoint": "<endpoint>", "expected_device_id": "<id>"}
        preview = {"connection": connection, "readback": connection, "listener": {"bind": "<bind>"},
                   "folder": {"id": "one", "paused": False}, "folders": [{"id": "two", "label": "New"}]}
        line = json.dumps(preview)

        def fence(body):
            return f"```json\n{body}\n```"

        CHECK["check_guide"](path, fence(line) + "\n```rust\nclient.folders().get(&id).await?;\n```")
        invalid = ["", fence(line) + "\n" + fence(line), fence(line[:-1]), fence(json.dumps(preview, indent=2)),
                   fence(line.replace('"folder"', '"folders().get"')),
                   fence(line.replace('"folder":', '"folder": {}, "folder":')),
                   fence(line.replace('"id":', '"id": "extra", "id":')),
                   fence(line.replace('"bind"', '"address"')), fence(line.replace("<api-key>", "")),
                   fence(line.replace('"paused"', '"unknown"')), fence(line.replace('false', '"false"')),
                   fence(line.replace('"<bind>"', 'null')), fence(line.replace('"New"', 'NaN')),
                   fence(line.replace('"<id>"', '42')), fence(line.replace('"one"', 'null'))]
        invalid.append(fence(line.replace('"two"', '"one"')))
        for key in preview:
            invalid.append(fence(json.dumps({k: v for k, v in preview.items() if k != key})))
        for index, guide in enumerate(invalid):
            with self.subTest(case=index), self.assertRaises(ValueError):
                CHECK["check_guide"](path, guide)

    def test_current_guidance_and_historical_evidence(self):
        old = "[guide](https://example.org/blob/v0.1.1/docs/public/events.md)"
        migration = Path(CHECK["MIGRATION"] + ".md")
        history = f"```text,0.1.1\n{old}\n```"
        CHECK["check_guide"](migration, history)
        with self.assertRaises(ValueError):
            CHECK["check_guide"](migration, history + "\n" + old)
        path = Path("events.md")
        CHECK["check_guide"](path, "The 0.1.1-rc.2 tests exercised HTTPS.\n"
                             "Use `client.folders().get(&id)`.\npython3 .github/scripts/example.py")
        for stale in (old, "Use the unreleased 0.2.0 package", "Select the 0.2 series once published",
                      "0.2.0 is not yet published", "python3 scripts/example.py",
                      "cargo run --example folders().create", "Read `folders().get` / `folderID`."):
            with self.subTest(stale=stale), self.assertRaises(ValueError):
                CHECK["check_guide"](path, stale)

    def test_command_arguments_and_example_pairing(self):
        cases = {
            "first-success": [
                ('http "$TEST_URL" "$TEST_DEVICE"', 'http "$TEST_DEVICE" "$TEST_URL"'),
                ('cp "$VSS_SOURCE/examples/first_owned.rs" src/main.rs',
                 'cp src/main.rs "$VSS_SOURCE/examples/first_owned.rs"'),
                ('copy "$TEST_URL" "$TEST_DEVICE"', '"$TEST_URL" "$TEST_DEVICE" copy'),
                ('cp "$VSS_SOURCE', 'mv "$VSS_SOURCE'),
                ('"$TEST_STATE"', '$TEST_STATE'),
            ],
            "host-integration": [
                ('host_connection.rs" examples/common/', 'host_connection.rs" examples/'),
                ("--example desktop_events", "--example diagnose_instance"),
                ('"$PRIVATE_STATE" "$LOOPBACK_URL"', '"$LOOPBACK_URL" "$PRIVATE_STATE"'),
                (' "$PROGRAM_SHA256"', ''),
                ("--precise 0.2.0", "--precise 0.1.1"),
            ],
            "reopen-receipts": [
                ('before-upload "$RECEIPT"', '"$RECEIPT" before-upload'),
                ("--example reopen_receipt", "--example preview_control"),
            ],
        }
        for name, changes in cases.items():
            path = CHECK["ROOT"] / "docs/public" / (name + ".md")
            guide = path.read_text()
            blocks = CHECK["check_guide"](path, guide)
            commands = [line for _, tag, _, body in blocks if tag == "sh" for line in body.splitlines()]
            first, second = commands[:2]
            changes.extend([(first, ""), (first, first + "\n" + first),
                            (first + "\n" + second, second + "\n" + first)])
            for old, new in changes:
                with self.subTest(guide=name, change=new):
                    self.assertIn(old, guide)
                    with self.assertRaises(ValueError):
                        CHECK["check_guide"](path, guide.replace(old, new, 1))

    def test_host_requires_one_shared_connection_line(self):
        path = CHECK["ROOT"] / "docs/public/host-integration.md"
        guide = path.read_text()
        blocks = CHECK["check_guide"](path, guide)
        line, = [body for _, tag, _, body in blocks if tag == "json"]
        connection = json.loads(line)
        fence = f"```json\n{line}\n```"
        self.assertIn(fence, guide)
        invalid = [line[:-1], json.dumps(connection, indent=2),
                   line.replace("expected_device_id", "expected_device"),
                   json.dumps({**connection, "extra": "unknown"})]
        for key in ("api_key", "endpoint", "expected_device_id"):
            invalid.append(json.dumps({k: v for k, v in connection.items() if k != key}))
            invalid.append(json.dumps({**connection, key: 1}))
            invalid.append('{"' + key + '":"<duplicate>",' + line[1:])
        variants = [guide.replace(fence, ""), guide + "\n" + fence]
        variants.extend(guide.replace(line, body) for body in invalid)
        for index, variant in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(ValueError):
                CHECK["check_guide"](path, variant)
