"""Frozen identity binds literal external compilation inputs, not just .rs bytes."""
import importlib.util
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "compilation_metrics", Path(__file__).resolve().parent / "measure-native-resources.py")
METRICS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(METRICS)


class CompilationInputIdentity(unittest.TestCase):
    def test_real_git_checkout_keeps_compiled_data_bytes_with_windows_autocrlf(self):
        root = Path(__file__).resolve().parents[2]
        documents = re.findall(r'^#!\[doc = include_str!\("\.\./([^"\n]+)"\)\]',
                               (root / 'src/lib.rs').read_text(), re.MULTILINE)
        self.assertEqual(len(documents), 0)
        self.assertEqual(len(documents), len(set(documents)))
        native_reader = ['.github/scripts/darwin-owned-sample.c', '.github/scripts/darwin_owned_reader.py']
        tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=root)
        names = set(map(os.fsdecode, tracked.rstrip(b'\0').split(b'\0')))
        self.assertTrue(set(documents + ['releases/verysync-v2.33.2.json'] + native_reader) <= names)
        for name in sorted(names):
            blob = subprocess.check_output(['git', 'show', 'HEAD:' + name], cwd=root)
            checked_out = subprocess.check_output(
                ['git', '-c', 'core.autocrlf=true', 'cat-file', '--filters',
                 '--path=' + name, 'HEAD:' + name], cwd=root)
            self.assertTrue(checked_out == blob,
                            'Windows-style Git checkout changed tracked bytes: ' + name)

    def test_resource_identity_across_clean_commits(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ):
            os.environ.pop("GITHUB_SHA", None)
            root = Path(temporary)
            def git(*args):
                subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

            git("init", "-q")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "commit.gpgsign", "false")

            def commit(changes):
                for name, value in changes.items():
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(value)
                git("add", ".")
                git("commit", "-qm", "Fixture")
                return METRICS.checkout_identity(root)["resource_input_digest"]

            manifest = 'name = "verysync-sidecar"\nversion = "0.1.2"\n'
            dependency = '[[package]]\nname = "other"\nversion = "1.0.0"\n'
            base = commit({
                "Cargo.toml": "[package]\n" + manifest,
                "Cargo.lock": "[[package]]\n" + manifest + dependency,
                "src/lib.rs": '#![doc = include_str!("../docs/public/getting-started.md")]',
                "src/client.rs": 'c.user_agent(concat!("verysync-sidecar/", env!("CARGO_PKG_VERSION")));',
                "src/capabilities.rs": 'library_version: env!("CARGO_PKG_VERSION"),',
                "docs/public/getting-started.md": "Guide",
                "tests/fixtures/resource-protocol.json": "{}",
                "releases/verysync-v2.33.2-standard-binaries.json": "{}",
                ".github/workflows/resource-collection.yml": "workflow",
                ".github/scripts/release_domains.py": "domain",
                ".github/scripts/libtest_verify.py": "original verifier",
                ".github/scripts/run-python-tests.py": "original runner",
            })
            for name in ["README.md", "CHANGELOG.md", "docs/public/getting-started.md"]:
                self.assertEqual(base, commit({name: "changed docs"}))
            manifest = manifest.replace("0.1.2", "0.1.3")
            lock = "[[package]]\n" + manifest + dependency
            self.assertEqual(base, commit({"Cargo.toml": "[package]\n" + manifest, "Cargo.lock": lock}))
            (root / "README.md").write_text("dirty")
            with self.assertRaisesRegex(ValueError, "clean checkout"):
                METRICS.checkout_identity(root)
            git("restore", "README.md")
            for name in ["src/changed.rs", "Cargo.lock", "releases/verysync-v2.33.2-standard-binaries.json",
                         "releases/verysync-v2.33.2.json", ".github/scripts/measure-native-resources.py",
                         ".github/resource-intel-bounds/measure_cycles.py", ".github/scripts/darwin-owned-sample.c",
                         ".github/scripts/darwin_owned_reader.py", ".github/scripts/macos-observer-activity.py",
                         ".github/scripts/libtest_verify.py", ".github/scripts/run-python-tests.py",
                         "tests/fixtures/prepare_engine.rs", ".github/scripts/verify-owned-processes.py"]:
                with self.subTest(name=name):
                    value = lock.replace("1.0.0", "1.0.1") if name == "Cargo.lock" else "changed"
                    changed = commit({name: value})
                    self.assertNotEqual(base, changed)
                    with self.assertRaisesRegex(ValueError, "resource_input_digest"):
                        METRICS.check_source({"resource_input_digest": changed}, {"resource_input_digest": base})
                    base = changed

    def test_unresolved_or_dynamic_compilation_inputs_fail_closed(self):
        spec = importlib.util.spec_from_file_location("release_domains", METRICS.ROOT / ".github/scripts/release_domains.py")
        domains = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(domains)
        for expression in ['"../missing.json"', '"../../outside.txt"', 'concat!("../", "catalog.json")']:
            with self.subTest(expression=expression), self.assertRaisesRegex(ValueError, "unresolved|single literal"):
                domains.rust_inputs({"src/lib.rs": (b"100644", f"include_str!({expression})".encode())})


if __name__ == "__main__":
    unittest.main()
