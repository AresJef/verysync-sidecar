"""Exercise release identities with real Git trees and an unrelated worktree state."""
import json
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from unittest.mock import patch

from release_domains import SITE_LAYOUTS, compute_release_digest, tokens, tokens_with_lines

MANIFEST = '[package]\nname = "verysync-sidecar"\nversion = "0.1.0"\n'
ROOT = '[[package]]\nname = "verysync-sidecar"\nversion = "0.1.0"\n'
LOCK = ROOT + '[[package]]\nname = "other"\nversion = "1.0.0"\n'
DOC = '#![doc = include_str!("../docs/public/getting-started.md")]\n'
ENV = 'env!("CARGO_PKG_VERSION")'
BINARY = "releases/verysync-v2.33.2-standard-binaries.json"
PROTOCOL = "tests/fixtures/resource-protocol.json"
DOMAIN = ".github/scripts/release_domains.py"


class ReleaseDomains(unittest.TestCase):
    def test_token_lines_across_literals_and_nested_comments(self):
        text = 'r#first // x\n/* a\n /* b */ */ r#"c\nd"#\nlast'
        expected = [("first", 1), ('r#"c\nd"#', 3), ("last", 5)]
        self.assertEqual(list(tokens_with_lines(text)), expected)
        self.assertEqual(list(tokens(text)), [word for word, _ in expected])

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, *args], text=True).strip()

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit({
            "Cargo.toml": MANIFEST, "Cargo.lock": LOCK, "src/lib.rs": DOC,
            "src/client.rs": f'client.user_agent(concat!("verysync-sidecar/", {ENV}));',
            "src/capabilities.rs": f"library_version: {ENV},",
            "docs/public/getting-started.md": "Guide", "README.md": "Intro",
            "CHANGELOG.md": "History", PROTOCOL: "{}", BINARY: "{}",
            ".github/workflows/cross-os-contracts.yml": "offline",
            ".github/workflows/resource-collection.yml": "workflow", DOMAIN: "domain",
        })
        self.original = compute_release_digest(self.repo, self.base)

    def commit(self, changes):
        if hasattr(self, "base"):
            self.git("reset", "--hard", self.base)
        for path, content in changes.items():
            file = self.repo / path
            file.parent.mkdir(exist_ok=True, parents=True)
            if content is None:
                file.unlink()
            else:
                file.write_text(content)
        self.git("add", "-A")
        self.git("commit", "-qm", "Synthetic release")
        return self.git("rev-parse", "HEAD")

    def test_external_guides_are_not_compilation_inputs(self):
        before = compute_release_digest(self.repo, self.commit({"src/lib.rs": ""}))
        after = compute_release_digest(self.repo, self.commit({
            "src/lib.rs": "", "docs/public/getting-started.md": "revised",
        }))
        self.assertNotEqual(before["input_digest"], after["input_digest"])
        self.assertEqual(before["resource_input_digest"], after["resource_input_digest"])

    def test_complete_site_layouts(self):
        legacy, moved = SITE_LAYOUTS
        client = {"src/client.rs": None, "src/client/mod.rs": (self.repo / "src/client.rs").read_text()}
        capabilities = {"src/capabilities.rs": None, "src/core/capabilities.rs": f"library_version: {ENV},"}
        self.assertEqual(set(moved), {"src/client/mod.rs", "src/core/capabilities.rs"})
        self.assertEqual(compute_release_digest(self.repo, self.base), self.original)
        candidate = self.commit(client | capabilities)
        plan = runpy.run_path(str(Path(__file__).with_name("publish-github-release.py")))["plan"]
        proof = plan(self.repo, self.base, candidate)
        self.assertEqual(proof["candidate"]["source"], candidate)
        self.assertEqual(proof["baseline"]["source"], self.base)
        self.assertIn("input_digest_changed", proof["reasons"])
        for changes in (client, capabilities, {"src/client.rs": None}, client | {"src/capabilities.rs": None},
                        client | capabilities | {"src/other.rs": ENV}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                compute_release_digest(self.repo, self.commit(changes))
        with patch("release_domains.SITE_LAYOUTS", (legacy, legacy)):
            with self.assertRaises(ValueError):
                compute_release_digest(self.repo, self.base)

    def test_docs_and_version(self):
        for changes in [
            {"README.md": "new", "CHANGELOG.md": "new", "docs/public/getting-started.md": "new"},
            {"Cargo.toml": MANIFEST.replace("0.1.0", "0.1.1"),
             "Cargo.lock": LOCK.replace("0.1.0", "0.1.1")},
            {"Cargo.toml": MANIFEST + 'description = "Display only"\n'},
        ]:
            with self.subTest(changes=changes):
                result = compute_release_digest(self.repo, self.commit(changes))
                self.assertNotEqual(result["tree"], self.original["tree"])
                for key in ("input_digest", "resource_input_digest",
                            "canonical_cargo_sha256", "canonical_lock_sha256"):
                    self.assertEqual(result[key], self.original[key])

    def test_commit_is_independent_of_checkout(self):
        self.commit({"src/lib.rs": DOC + "fn changed() {}"})
        (self.repo / "Cargo.toml").write_text("invalid")
        (self.repo / "build.rs").touch()
        self.assertEqual(compute_release_digest(self.repo, self.base), self.original)

    def test_cross_os_gate_is_mandatory_only_for_candidates(self):
        old = self.commit({".github/workflows/cross-os-contracts.yml": None})
        self.assertNotEqual(compute_release_digest(self.repo, old)["input_digest"],
                            self.original["input_digest"])
        with self.assertRaisesRegex(ValueError, "cross-OS"):
            compute_release_digest(self.repo, old, candidate=True)

    def test_domain_membership(self):
        changes = {
            "src/lib.rs": DOC + "fn changed() {}",
            "Cargo.toml": MANIFEST + '[dependencies]\nother = "1"\n',
            "Cargo.lock": LOCK.replace("1.0.0", "1.0.1"),
            BINARY: "new", PROTOCOL: "new", DOMAIN: "new",
            "tests/resource_usage_engine.rs": "new", "tests/common/resource_fixture.rs": "new",
            ".github/scripts/measure-native-resources.py": "new", ".github/resource-intel-bounds/x": "new",
        }
        full_only = {".github/workflows/cross-os-contracts.yml", "docs/capabilities.csv", ".github/workflows/quality.yml",
                     "docs/public/unreferenced.md", "scripts/another.py", "LICENSE-MIT"}
        for path, content in (changes | dict.fromkeys(full_only, "new")).items():
            with self.subTest(path=path):
                result = compute_release_digest(self.repo, self.commit({path: content}))
                self.assertNotEqual(result["input_digest"], self.original["input_digest"])
                same = result["resource_input_digest"] == self.original["resource_input_digest"]
                self.assertEqual(same, path in full_only)

    def test_guide_used_as_runtime_fixture(self):
        loader = {"tests/reader.rs": 'std::fs::read_to_string("docs/public/getting-started.md");'}
        before = compute_release_digest(self.repo, self.commit(loader))
        after = compute_release_digest(self.repo, self.commit({
            **loader, "docs/public/getting-started.md": "changed",
        }))
        self.assertNotEqual(before["input_digest"], after["input_digest"])
        self.assertEqual(before["resource_input_digest"], after["resource_input_digest"])

    def test_resource_common_dependencies(self):
        required = {"managed_fixture", "env", "lifecycle", "net", "resource_faults", "resource_fixture"}
        unrelated = {"mock_server", "http_wire", "concurrent_http", "ldap_service",
                     "storage_service", "http_proxy", "setting_dat", "wait", "engine_fixture"}
        for name in sorted(required | unrelated):
            path = f"tests/common/{name}.rs"
            with self.subTest(path=path):
                changed = compute_release_digest(self.repo, self.commit({path: "changed"}))
                self.assertEqual(changed["resource_input_digest"] !=
                                 self.original["resource_input_digest"], name in required)

    def test_resource_include_dependencies(self):
        for source, target, macro, resource in [
            ("src/releases.rs", "releases/verysync-v2.33.2.json", "include_str", True),
            ("src/other.rs", "assets/new.bin", "include_bytes", True),
            ("tests/resource_usage_engine.rs", "other/fixture.csv", "include_str", True),
            ("tests/common/managed_fixture.rs", "assets/new.bin", "include_bytes", True),
            ("tests/ordinary.rs", "other/fixture.csv", "include_str", False),
            ("examples/demo.rs", "assets/new.bin", "include_bytes", False),
        ]:
            with self.subTest(source=source, target=target):
                relative = "../" * source.count("/") + target
                reader = {source: f'{macro}!("{relative}")'}
                with self.assertRaisesRegex(ValueError, "unresolved include"):
                    compute_release_digest(self.repo, self.commit(reader))
                before = compute_release_digest(self.repo, self.commit({**reader, target: "{}"}))
                after = compute_release_digest(self.repo, self.commit({**reader, target: "{}\n"}))
                self.assertNotEqual(before["input_digest"], after["input_digest"])
                changed = before["resource_input_digest"] != after["resource_input_digest"]
                self.assertEqual(changed, resource)

    def test_nested_resource_fragment(self):
        inputs = {
            "src/other.rs": 'include!("../shared/code.inc")',
            "tests/ordinary.rs": 'include!("../shared/code.inc")',
            "shared/code.inc": 'include_bytes!("data.bin")',
            "shared/data.bin": "first",
        }
        before = compute_release_digest(self.repo, self.commit(inputs))
        inputs["shared/data.bin"] = "second"
        after = compute_release_digest(self.repo, self.commit(inputs))
        self.assertNotEqual(before["input_digest"], after["input_digest"])
        self.assertNotEqual(before["resource_input_digest"], after["resource_input_digest"])
        inputs["shared/code.inc"] = ENV
        with self.assertRaisesRegex(ValueError, "unaudited package"):
            compute_release_digest(self.repo, self.commit(inputs))

    def test_package_environment_in_all_compilation_units(self):
        for folder in ("src", "tests", "tests/common", "examples"):
            for macro in ("env", "option_env"):
                path = f"{folder}/extra.rs"
                with self.subTest(path=path, macro=macro):
                    allowed = {path: f'{macro}!("CARGO_MANIFEST_DIR")'}
                    compute_release_digest(self.repo, self.commit(allowed))
                    for key in ("CARGO_PKG_VERSION", "CARGO_PKG_NAME", "CARGO_PKG_DESCRIPTION"):
                        ref = self.commit({path: f'{macro}!("{key}")'})
                        with self.assertRaisesRegex(ValueError, "unaudited package"):
                            compute_release_digest(self.repo, ref)

    def test_raw_manifest_bytes_are_scoped_to_the_reading_domain(self):
        bump = {
            "Cargo.toml": MANIFEST.replace("0.1.0", "0.1.1"),
            "Cargo.lock": LOCK.replace("0.1.0", "0.1.1"),
        }
        for path, resource in [("src/reader.rs", True), ("tests/resource_usage_engine.rs", True),
                               ("tests/ordinary.rs", False), ("examples/demo.rs", False)]:
            for macro in ("include_str", "include_bytes"):
                for target in ("Cargo.toml", "Cargo.lock"):
                    with self.subTest(path=path, macro=macro, target=target):
                        reader = {path: f'{macro}!("../{target}")'}
                        before = compute_release_digest(self.repo, self.commit(reader))
                        for edit in (bump, {target: "# bytes only\n" + (MANIFEST if target == "Cargo.toml" else LOCK)}):
                            after = compute_release_digest(self.repo, self.commit({**reader, **edit}))
                            for key in ("canonical_cargo_sha256", "canonical_lock_sha256"):
                                self.assertEqual(before[key], after[key])
                            self.assertNotEqual(before["input_digest"], after["input_digest"])
                            changed = before["resource_input_digest"] != after["resource_input_digest"]
                            self.assertEqual(changed, resource)

    def test_invalid_inputs(self):
        for path, content in [
            ("build.rs", ""), ("src/build.rs", ""), (".cargo/config.toml", ""),
            ("Cargo.toml", MANIFEST + 'build = "custom.rs"'), ("Cargo.toml", "invalid"),
            ("Cargo.toml", MANIFEST.replace("verysync-sidecar", "wrong")),
            ("Cargo.lock", LOCK + ROOT), ("Cargo.lock", LOCK.replace("verysync-sidecar", "wrong")),
            (PROTOCOL, None), (DOMAIN, None), (BINARY, None),
            ("src/client.rs", ENV), ("src/capabilities.rs", ""),
        ]:
            with self.subTest(path=path, content=content):
                ref = self.commit({path: content})
                with self.assertRaises(ValueError):
                    compute_release_digest(self.repo, ref)

    def test_macro_guards(self):
        for rust in [
            'include_str!(concat!("..", "/README.md"))',
            'macro_rules! hidden { () => { include_bytes! /* hi */ [path] } }',
            'include!{name}', 'include_str!("../docs/public/getting-started.md")',
            'include_bytes!(r#"../README.md"#)', ENV, 'env!("CARGO_PKG_NAME")',
            'option_env!("CARGO_PKG_VERSION")', 'env!(concat!("CARGO_", "PKG_VERSION"))',
        ]:
            with self.subTest(rust=rust):
                ref = self.commit({"src/extra.rs": rust})
                with self.assertRaises(ValueError):
                    compute_release_digest(self.repo, ref)
        for folder in ("tests", "examples"):
            ref = self.commit({folder + "/extra.rs": 'include_str!("../README.md")'})
            with self.assertRaises(ValueError):
                compute_release_digest(self.repo, ref)

    def test_literals_and_nested_comments(self):
        self.commit({"src/extra.rs": '''
            /* /* inner */ include!(variable) */
            // env!("CARGO_PKG_NAME")
            const TEXT: &str = r###"include_str!(concat!("x")) // "###;
            const OTHER: &str = "include!(name)";
        '''})
        compute_release_digest(self.repo)

    def test_nonregular_entries(self):
        for mode, oid in [("120000", self.git("rev-parse", "HEAD:README.md")), ("160000", self.base)]:
            self.git("reset", "--hard", self.base)
            self.git("update-index", "--add", "--cacheinfo", f"{mode},{oid},link")
            self.git("commit", "-qm", "Nonregular input")
            with self.assertRaisesRegex(ValueError, "regular file"):
                compute_release_digest(self.repo)


class LiveRelease(unittest.TestCase):
    def test_cli_matches_head(self):
        root = Path(__file__).resolve().parents[2]
        result = compute_release_digest(root)
        self.assertEqual(result["source"], subprocess.check_output(
            ["git", "-C", root, "rev-parse", "HEAD"], text=True).strip())
        self.assertEqual(result, json.loads(subprocess.check_output(
            [sys.executable, "-B", root / DOMAIN, "--repo", root, "--ref", "HEAD"])))
