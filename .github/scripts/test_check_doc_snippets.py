"""Exercise guide classification and fail-closed Rustdoc accounting."""
from pathlib import Path
import json
import tempfile
import tomllib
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
                for version in ("0.3.0", "0.2.1"):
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
        manifest = '```toml\n[dependencies]\nverysync-sidecar = "0.3.0"\n```'
        CHECK["check_guide"](path, manifest)
        for invalid in ("", manifest + "\n" + manifest, manifest.replace("[dependencies]", "["),
                        manifest.replace("0.3.0", "0.1.1"), manifest.replace('"0.3.0"', '{ path = "." }')):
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
        self.assertEqual(CHECK["check_guide"](migration, history + "\n" + old), [])
        path = Path("events.md")
        CHECK["check_guide"](path, "The 0.1.1-rc.2 tests exercised HTTPS.\n"
                             "Use `client.folders().get(&id)`.\npython3 .github/scripts/example.py")
        for stale in (old, "Use the unreleased 0.2.0 package", "Select the 0.2 series once published",
                      "0.2.0 is not yet published", "python3 scripts/example.py",
                      "cargo run --example folders().create", "Read `folders().get` / `folderID`."):
            with self.subTest(stale=stale), self.assertRaises(ValueError):
                CHECK["check_guide"](path, stale)

    def test_stale_consumer_sentences(self):
        path = Path("events.md")
        for stale in (
            "The current SDK version 0.3 is unpublished.",
            "The current SDK 0.3.0 is not yet published.",
            "Version 0.3 is unreleased.",
            "The current crate is compatible with versions 0.2.x.",
            "Verify that Cargo.lock contains verysync-sidecar 0.2.0.",
            "Check Cargo.lock lists verysync-sidecar version 0.2.0.",
            "Run the example for the 0.2.0 example walkthrough.",
            "If you use 0.2.x, migrate to 0.3.0, then install 0.2.0.",
            "The previous release was compatible with 0.2.x, so use 0.2.x.",
            "If you use 0.2.x, keep it for new apps.",
            "The current crate is still compatible with\n`0.2.x`.",
            "We maintain backward compatibility with verysync-sidecar 0.2.7.",
            "New consumers should install `verysync-sidecar = \"0.2.0\"`.",
            "Use version 0.2 for new projects.",
            "For new users, pin verysync-sidecar to v0.2.1.",
            "0.2.x is the recommended version for new users.",
            "The latest release is **0.2.0**.",
            "The crate is 0.2.x-compatible.",
            "Run cargo update -p verysync-sidecar --precise 0.2.0.",
            "Prerequisite: verysync-sidecar 0.2.x.",
            "Requires 0.2.0 or later.",
            "For 0.2.x, use the following configuration.",
            "0.2.0: install this crate first.",
            "The 0.2.x series remains supported.",
            'Set `verysync-sidecar = "0.2.9"`.',
            "Migrate from 0.2.0. Use 0.2.x for new apps.",
        ):
            with self.subTest(stale=stale), self.assertRaisesRegex(ValueError, "outdated consumer"):
                CHECK["check_guide"](path, stale)
        for valid in (
            "If you use 0.2.x, migrate to 0.3.0.",
            "The previous release was compatible with 0.2.x.",
            "A past release was compatible with 0.2.x.",
            "Version 0.3 was unreleased at the time.",
            "The libc version 0.3 is unreleased.",
            "Dependency libc 0.3.0 is not yet published.",
            "Verify that Cargo.lock contains libc 0.2.186.",
            "## [Unreleased]",
            "Migrate from 0.2.0. Use 0.3.0 for new projects.",
            "Use the 0.2 to 0.3 migration guide.",
            "This release is not compatible with 0.2.x.",
            "Do not use 0.2.0 for new projects.",
            "Use libc 0.2.186. Use version 0.20.",
            "Compare against the published 0.2.0 archive.",
        ):
            with self.subTest(valid=valid):
                CHECK["check_guide"](path, valid)

    def test_versioned_example_guidance(self):
        path = Path("events.md")
        for stale in (
            "Copy the source for the 0.2.0 example.",
            "Copy the source for the 0.2.x examples.",
            "Copy files for 0.2.0 examples.",
            "Copy files for\n`v0.2.1` example code.",
        ):
            with self.subTest(stale=stale), self.assertRaisesRegex(ValueError, "outdated consumer guidance"):
                CHECK["check_guide"](path, stale)
        for valid in (
            "Copy the source for the 0.3.0 example.",
            "Do not copy files for the 0.2.0 example.",
            "Baseline archive for the 0.2.0 migration.",
            "The changelog for the 0.2.0 release lists the changes.",
            "The 0.2.0 examples were retired.",
        ):
            with self.subTest(valid=valid):
                CHECK["check_guide"](path, valid)

    def test_first_success_example_version(self):
        path = CHECK["ROOT"] / "docs/public/first-success.md"
        guide = path.read_text(encoding="utf-8")
        original = "for the three examples below."
        self.assertEqual(guide.count(original), 1)
        CHECK["check_guide"](path, guide)
        CHECK["check_guide"](path, guide.replace(original, "for the 0.3.0 example below."))
        with self.assertRaisesRegex(ValueError, "outdated consumer guidance"):
            CHECK["check_guide"](path, guide.replace(original, "for the 0.2.0 example below."))

    def test_sdk_download_destinations(self):
        path = Path("events.md")
        url = "https://crates.io/api/v1/crates/verysync-sidecar/0.2.0/download"
        static = "https://static.crates.io/crates/verysync-sidecar/verysync-sidecar-0.2.0.crate"
        for stale in (
            f'[0.3.0 archive]({url} "SDK source")',
            f"Copy examples from [source]({url}?raw=1 'SDK source').",
            f"Download [source]({static}#docs (SDK source)).",
            f"Download {url} and copy examples.",
            f"Copy examples from {static}.",
        ):
            with self.subTest(stale=stale), self.assertRaisesRegex(ValueError, "outdated consumer"):
                CHECK["check_guide"](path, stale)
        for valid in (
            f"Download {url} as a migration baseline.",
            f"Use [archive]({url} (SDK source)) as a historical baseline.",
            f"Use [archive]({url} 'source') as a historical baseline.",
            f"Download {url.replace('verysync-sidecar', 'libc')} and copy examples.",
            f"Download {static.replace('0.2.0', '0.3.0')} and copy examples.",
        ):
            with self.subTest(valid=valid):
                CHECK["check_guide"](path, valid)

    def test_consumer_guide_version_rollbacks(self):
        public = CHECK["ROOT"] / "docs/public"
        readme = CHECK["ROOT"] / "README.md"
        started = public / "getting-started.md"
        first = public / "first-success.md"
        host = public / "host-integration.md"
        archive = "[0.3.0 archive](https://crates.io/api/v1/crates/verysync-sidecar/0.3.0/download)"
        cases = [
            (first, archive, archive.replace("0.3.0", "0.2.0")),
            (first, "[0.3.0 archive]", "[0.2.0 archive]"),
            (first, "/0.3.0/download", "/0.2.0/download"),
            (first, "verify 0.3.0", "verify 0.2.0"),
            (started, "from the 0.3.0 archive", "from the 0.2.0 archive"),
        ]
        for path in (readme, started, first, host):
            cases.append((path, "compatible 0.3.x", "compatible 0.2.x"))
        for path in (readme, started, host):
            cases.append((path, "reproduce 0.3.0", "reproduce 0.2.0"))
        for path in (readme, public / "api-compatibility.md"):
            for verb in ("maintain", "will maintain"):
                cases.append((path, "within 0.3.x maintain", f"within 0.2.x {verb}"))
        for path, current, stale in cases:
            with self.subTest(guide=path.name, stale=stale):
                guide = path.read_text(encoding="utf-8")
                self.assertEqual(guide.count(current), 1)
                with self.assertRaisesRegex(ValueError, "outdated consumer guidance"):
                    CHECK["check_guide"](path, guide.replace(current, stale, 1))

    def test_consumer_context_distinguishes_baselines_and_dependencies(self):
        path = CHECK["ROOT"] / "docs/public/events.md"
        guide = path.read_text(encoding="utf-8") + "\n\n"
        link = "[archive](https://static.crates.io/crates/verysync-sidecar/verysync-sidecar-0.2.0.crate)"
        for valid in (
            "Run cargo update -p libc --precise 0.2.186.",
            "Run cargo update --package other-sdk --precise 0.2.1.",
            "Use the published 0.2.0 archive as the migration baseline.",
            f"Use the {link} as a historical baseline.",
            "Updates within 0.2.x will not maintain SemVer compatibility.",
            "Cargo cannot select a compatible 0.2.x release.",
            "Do not copy examples from the 0.2.0 archive.",
            "Check libc 0.2.186 in Cargo.lock.",
        ):
            with self.subTest(valid=valid):
                CHECK["check_guide"](path, guide + valid)
        for stale in (
            "Use the published 0.2.0 archive for new projects.",
            f"Copy examples from the {link}.",
            "Cargo resolves a compatible\n0.2.x release.",
            "Patches in 0.2.x will preserve SemVer compatibility.",
            "Check Cargo.lock for version 0.2.0.",
            "Lock verysync-sidecar to 0.2.0.",
        ):
            with self.subTest(stale=stale), self.assertRaisesRegex(ValueError, "outdated consumer"):
                CHECK["check_guide"](path, guide + stale)

    def test_repository_guides_without_rewrites(self):
        root = CHECK["ROOT"]
        for path in [root / "README.md", *sorted((root / "docs/public").glob("*.md"))]:
            with self.subTest(guide=path.name):
                CHECK["check_guide"](path, path.read_text(encoding="utf-8"))

    def test_current_migration_keeps_other_checks_and_rust_examples(self):
        path = Path(CHECK["CURRENT_MIGRATION"] + ".md")
        guide = "Use 0.2.0.\n```rust\nassert!(true);\n```"
        self.assertEqual(CHECK["check_guide"](path, guide), [("other", "rust", 2, "assert!(true);")])
        for invalid in ("unpublished 0.2.0", "python3 scripts/example.py",
                        "`LocalApiClient::raw`", "```rust\n```"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                CHECK["check_guide"](path, guide + "\n" + invalid)

    def test_frozen_after_example_checks_documented_modules_and_propagates_failure(self):
        command = ["cargo", "+1.99.1", "check", "--offline", "--locked", "--example", "migration_after"]

        def reject(args, *, cwd, check):
            self.assertEqual(args, command)
            self.assertEqual(cwd, root)
            self.assertTrue(check)
            manifest = tomllib.loads((cwd / "Cargo.toml").read_text())
            self.assertEqual(manifest["lints"]["rust"]["missing_docs"], "deny")
            self.assertEqual(manifest["example"], [{"name": "migration_after", "path": "after.rs"}])
            source = (cwd / "after.rs").read_text()
            self.assertTrue(source.startswith("//! "))
            self.assertNotRegex(source, r"allow\s*\(\s*missing_docs\s*\)")
            self.assertIn("fn main() {}", source)
            for index in range(2):
                self.assertIn(f"mod example{index} {{\nconst _: u8 = {index + 1};\n}}", source)
            raise subprocess.CalledProcessError(101, args)

        with tempfile.TemporaryDirectory() as directory, patch("subprocess.run", side_effect=reject) as run:
            root = Path(directory)
            (root / "Cargo.toml").write_text(
                '[package]\nname = "history"\nversion = "0.1.0"\nedition = "2021"\n'
                '[lints.rust]\nmissing_docs = "deny"\n')
            (root / "Cargo.lock").write_text('version = 4\n\n[[package]]\nname = "history"\nversion = "0.1.0"\n')
            guide = root / (CHECK["MIGRATION"] + ".md")
            guide.write_text("```text,0.1.1\nold\n```\n```text,0.1.2-dev\nold\n```\n"
                             "```rust\nconst _: u8 = 1;\n```\n```rust\nconst _: u8 = 2;\n```")
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                CHECK["verify_frozen_guide"](root, guide)
            run.assert_called_once()
            self.assertEqual(failure.exception.returncode, 101)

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
                ("--precise 0.3.0", "--precise 0.1.1"),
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

    def test_inline_signatures_and_retired_symbols(self):
        methods = {"Settings": {"new": {("NonZeroTimeout",)}},
                   "ManagedInstance": {"rotate_api_key": {("ReplacementApiKey", "NonZeroTimeout")}}}
        path = Path("events.md")
        CHECK["check_guide"](path, "`Settings::new(NonZeroTimeout)`", methods)
        CHECK["check_guide"](path, "`ManagedInstance::rotate_api_key(ReplacementApiKey, NonZeroTimeout)`", methods)
        for snippet in ("SelectiveScope", "Error::BatchUnavailable", "Settings::new(Duration)",
                        "Settings::new(a, b)", "Settings::gone", "EventFilter::new", "LocalApiClient::raw(",
                        "LocalSyncEventOptions::resume(", "rotate_api_key", "native_random_string",
                        "local_api_enabled", "from_local_archive", "ManagedInstance::rotate_api_key(&str, Duration)"):
            with self.subTest(snippet=snippet), self.assertRaises(ValueError):
                CHECK["check_guide"](path, f"Use `{snippet}`.", methods)

    def test_annotated_and_nested_signatures(self):
        methods = {"LocalProgram": {"new": {("LocalAbsolutePath",)}},
                   "Limits": {"new": {("Option<u32>", "&Vec<Result<A, B>>", "usize")}}}
        check = CHECK["check_inline"]
        check("api.md", "`Limits::new(a: Option<u32>, &Vec<Result<A,B>>, usize)`", methods)
        for call in ("LocalProgram::new(path: TotallyFakeType)", "RetiredProgram::new(path)",
                     "LocalProgram::new(Option<WrongType>)", "LocalProgram::new(u64)",
                     "Limits::new(Option<u32>, &Vec<Result<A,B>>, u32)",
                     "Limits::new(Option<u32>, Vec<Result<A,B>>, usize)"):
            with self.subTest(call=call), self.assertRaises(ValueError):
                check("api.md", f"`{call}`", methods)

    def test_retired_errors_in_current_and_historical_guidance(self):
        text = "Returns `Error::InvalidFolderId`."
        for path in ("README.md", "events.md"):
            with self.assertRaisesRegex(ValueError, "InvalidFolderId"):
                CHECK["check_guide"](Path(path), text)
        migration = Path("migration-0.2-to-0.3.md")
        CHECK["check_guide"](migration, "### Before\n" + text + "\n### After\nCurrent.")
        with self.assertRaisesRegex(ValueError, "InvalidFolderId"):
            CHECK["check_guide"](migration, "## Before you start\n" + text)

    def test_public_field_paths_are_not_method_calls(self):
        symbols = {"PreferenceReport::current": dict(kind="struct_field", visibility="public"),
                   "PreferenceReport::hidden": dict(kind="struct_field", visibility="default")}
        methods = CHECK["signatures"]({"all": {"symbols": symbols}})
        CHECK["check_inline"]("events.md", "`PreferenceReport::current`", methods)
        for code in (
            "`PreferenceReport::hidden`", "`PreferenceReport::current()`", "`PreferenceReport::current(...)`",
            "`PreferenceReport::current(value.clone())`", "`PreferenceReport::current ()`",
        ):
            with self.assertRaises(ValueError):
                CHECK["check_inline"]("events.md", code, methods)

    def test_extracted_borrows_and_explicit_empty_calls(self):
        def resolved(name):
            return {"resolved_path": {"path": "verysync_sidecar::" + name, "args": None}}

        folder = resolved("core::status::FolderId")
        borrowed = {"borrowed_ref": {"lifetime": None, "type": folder, "is_mutable": False}}
        inputs = {
            "LocalApiClient::folder": [["folder", borrowed]],
            "ManagedInstance::rotate_api_key": [["key", resolved("admin::ReplacementApiKey")],
                                                ["timeout", resolved("NonZeroTimeout")]],
        }
        symbols = {path: dict(kind="function", signature={"sig": {"inputs": args}})
                   for path, args in inputs.items()}
        methods = CHECK["signatures"]({"all": {"symbols": symbols}})
        for call in ("LocalApiClient::folder(&FolderId)", "ManagedInstance::rotate_api_key"):
            CHECK["check_inline"]("events.md", f"`{call}`", methods)
        for call in ("LocalApiClient::folder(FolderId)", "ManagedInstance::rotate_api_key()"):
            with self.assertRaisesRegex(ValueError, "invalid signature"):
                CHECK["check_inline"]("events.md", f"`{call}`", methods)

        angle = {"args": [{"type": folder}], "constraints": []}
        option = {"resolved_path": {"path": "core::option::Option", "args": {"angle_bracketed": angle}}}
        borrowed["borrowed_ref"].update(lifetime="'a", is_mutable=True, type={"slice": option})
        self.assertEqual(CHECK["public"].type_name({"tuple": [borrowed, folder]}, short=True),
                         "(&'a mut [Option<FolderId>], FolderId)")

    def test_msrv_compiles_all_examples_without_index_toolchain(self):
        libraries = ("verysync_sidecar", "tokio", "serde_json", "url", "sha2")
        build = "\n".join(json.dumps({"target": {"name": name}, "filenames": [name + ".rlib"]})
                          for name in libraries)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            (root / "src").mkdir()
            (root / "src/lib.rs").write_text("")
            (root / "docs/public").mkdir(parents=True)
            example = "```rust\nassert!(true);\n```\n"
            (root / "README.md").write_text(example * 3)
            (root / "docs/public/events.md").write_text(example * 77)
            (root / "docs/public/other.md").write_text(example * 4)
            with (
                patch("sys.argv", ["check-doc-snippets.py", "--toolchain", "1.89.0"]),
                patch.object(CHECK["public"], "load_index", side_effect=AssertionError("no 1.99.1")),
                patch("subprocess.check_output", return_value=build) as cargo,
                patch.dict(CHECK, ROOT=root, FORMER={"events"}, MANIFESTS={}, COMMANDS={},
                           probe_evidence=lambda *args: None, run_tests=unittest.mock.Mock()),
                redirect_stdout(StringIO()),
            ):
                CHECK["main"]()
                self.assertEqual(cargo.call_args.args[0][:2], ["cargo", "+1.89.0"])
                command, _, total = CHECK["run_tests"].call_args.args
                self.assertEqual(command[:2], ["rustdoc", "+1.89.0"])
                self.assertEqual(total, 84)
                (root / "docs/public/events.md").write_text("Error::InvalidFolderId")
                with self.assertRaisesRegex(ValueError, "InvalidFolderId"):
                    CHECK["main"]()
