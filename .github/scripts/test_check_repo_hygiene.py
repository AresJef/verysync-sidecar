"""Exercise the hygiene CLI against disposable repositories."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

CHECK = Path(__file__).with_name("check-repo-hygiene.py").resolve()
LINTS = '[lints.rust]\nunsafe_code = "deny"\n'
CONFIG = """scripts:
  setup: |
    echo ready
    echo done
setupAgentStartupPolicy: wait-for-setup
defaultTabs:
  - name: Editor
  - name: Shell
    command: echo ready
"""
IGNORE = """tools/
.worktreeinclude
docs/internal/
**/*.log
**/.env
**/.env.*
**/.envrc
**/.envrc.*
**/CLAUDE.local.md
**/.claude/settings.local.json
"""


class HygieneTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.parent = Path(temporary.name).resolve()
        self.root = self.parent / "repo"
        self.root.mkdir()
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "tests@example.invalid")
        self.git("config", "user.name", "Tests")
        self.write(".gitignore", IGNORE)
        self.write("orca.yaml", CONFIG)
        self.write("AGENTS.md", "[Guide](docs/agents-md-refs/guide.md#usage)\n")
        self.write("CLAUDE.md", "@AGENTS.md\n")
        self.write("docs/agents-md-refs/guide.md", "# Usage\n[Back](../../AGENTS.md) [Web](https://example.com) "
                   "[Mail](mailto:test@example.invalid) [Here](#usage)\n")
        self.write("Cargo.toml", LINTS + '[package]\ninclude = ["/src/**/*.rs", "/docs/public/**/*.md"]\n')
        self.write("src/lib.rs", "// \u4e2d\n")
        self.write("tests/example.rs", "// \u6587\n")
        self.commit()
        self.base = self.git("rev-parse", "HEAD")

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")

    def check(self, rule=None, *args):
        result = subprocess.run([sys.executable, "-B", CHECK, "--repo-root", self.root,
                                 "--json", *args], env=self.env, cwd=self.parent,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, int(rule is not None), result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["ok"], rule is None)
        if rule:
            self.assertIn(rule, [e["rule"] for e in data["errors"]], data)
        return result.stdout + result.stderr

    def test_clean_and_optional_documents(self):
        self.check()
        for path in ("AGENTS.md", "CLAUDE.md", "orca.yaml", "docs/agents-md-refs/guide.md"):
            (self.root / path).unlink()
        self.commit()
        self.check(None, "--range", self.base + "..HEAD")

    def test_include_file_and_broken_symlink(self):
        self.write(".worktreeinclude", "tools/\n")
        self.check("worktreeinclude")
        path = self.root / ".worktreeinclude"
        path.unlink()
        path.symlink_to("missing")
        self.check("worktreeinclude")

    def test_boundary_values(self):
        self.write("AGENTS.md", "Line\n" * 150)
        config = "setupAgentStartupPolicy: start-immediately\n#"
        self.write("orca.yaml", config.ljust(256 * 1024, "a"))
        self.check()

    def test_yaml_contract(self):
        for config, rule in [
            ("worktree:\n  sharedDirectories: [tools]", "forbidden-key"),
            ("worktree:\n  sharedDirectories: [target]", "forbidden-key"),
            ("worktree:\n  include: []", "forbidden-key"),
            ("commands: []", "root"),
            ("secrets: []", "forbidden-key"),
            ("scripts: {}\nscripts: {}", "duplicate-key"),
            ('scripts:\n  setup: a\n  "setup": b', "duplicate-key"),
            ("defaultTabs:\n  - name: editor\n    command: ls", "first-tab-command"),
            ("defaultTabs: []", "default-tabs"),
            ("setupAgentStartupPolicy: later", "startup-policy"),
            ("scripts: {}\n#" + "a" * 262144, "size"),
            ("worktree: {include: [tools]}", "syntax"),
        ]:
            with self.subTest(rule=rule):
                self.write("orca.yaml", config + "\n")
                self.check("yaml-" + rule)

    def test_claude_pointer(self):
        self.check()
        for content in (
            "@AGENTS.md",
            "@AGENTS.md\n\n",
            "@AGENTS.md\n\nAGENTS.md is the single source of engineering rules for this repository.\n",
            " @AGENTS.md\n",
            "@AGENTS.md \n",
            "See [instructions](AGENTS.md).\n",
            "",
        ):
            with self.subTest(content=content):
                self.write("CLAUDE.md", content)
                self.check("claude-pointer")

    def test_local_claude_ignores(self):
        rule = "git check-ignore failed (exit 1)"
        for name in ("CLAUDE.local.md", ".claude/settings.local.json"):
            for missing, retained in ((name, f"/src/{name}"), (f"src/{name}", f"/{name}")):
                with self.subTest(missing=missing):
                    self.write(".gitignore", IGNORE.replace(f"**/{name}", retained))
                    errors = json.loads(self.check(rule))["errors"]
                    self.assertEqual(errors, [{"rule": rule, "path": missing}])

    def test_ignore_each_required_path(self):
        self.write(".gitignore", "tools/\n")
        self.check("git check-ignore failed (exit 1)")
        self.write(".gitignore", IGNORE + "CLAUDE.md\n")
        self.check("tracked-ignored")

    def add_then_remove(self, path, content):
        self.write(path, content)
        self.git("add", "-f", path)
        self.commit()
        added = self.git("rev-parse", "HEAD")
        (self.root / path).unlink()
        self.commit()
        return added

    def test_historical_ignore_rules(self):
        self.add_then_remove("scripts/demo.txt", "ordinary")
        self.check(None, "--range", self.base + "..HEAD")
        direct = self.add_then_remove("scripts/demo.log", "ordinary")
        self.git("switch", "-qc", "side")
        side = self.add_then_remove("scripts/side.log", "ordinary")
        self.git("switch", "-q", "main")
        self.git("merge", "--no-ff", "-qm", "merge", "side")
        self.check()
        data = json.loads(self.check("tracked-ignored", "--range", self.base + "..HEAD"))
        self.assertCountEqual(data["errors"], [
            {"rule": "tracked-ignored", "path": direct + ":scripts/demo.log"},
            {"rule": "tracked-ignored", "path": side + ":scripts/side.log"},
        ])

    def test_history_ignore_command_failure(self):
        self.add_then_remove("scripts/demo.txt", "ordinary")
        wrapper = self.parent / "git"
        wrapper.write_text("""#!/bin/sh
if [ "$1" = check-ignore ] && [ "$2" = --no-index ]; then
    exit 128
fi
PATH="$ORIGINAL_PATH" exec git "$@"
""")
        wrapper.chmod(0o755)
        self.env["ORIGINAL_PATH"] = self.env["PATH"]
        self.env["PATH"] = str(self.parent) + os.pathsep + self.env["PATH"]
        self.check("git check-ignore failed (exit 128)", "--range", self.base + "..HEAD")

    def test_types_references_and_placeholders(self):
        self.write("src/sample.rs", "struct Sample { password: String }\n")
        self.write("src/other.rs", "fn f(token: Option<String>, secret_key: impl Display, passwd: &str) {}\n"
                   "let password = settings.password.clone();\n")
        self.write("scripts/sample.py", "password: str = supplied\ntoken = os.getenv('TOKEN')\n"
                   "secret_key = existing_key\n")
        self.write("schema.json", '{"password": "string", "token": "<redacted>"}')
        self.write("notes.md", "password: String\nsecret_key: impl Display\n")
        self.commit()
        self.check(None, "--range", self.base + "..HEAD")

    def test_literal_forms_and_redaction(self):
        marker = "Opaque9" * 4
        cases = {
            "src/sample.rs": 'let password = "' + marker + '";',
            "src/typed.rs": 'let password: &str = "' + marker + '";',
            "scripts/typed.py": 'token: str = "' + marker + '"',
            "tests/sample.rs": 'Sample { token: "' + marker + '" }',
            "scripts/sample.py": "secret_key = '" + marker + "'",
            "data.json": '{"passwd": "' + marker + '"}',
            "settings.yaml": "tok" + "en: " + marker,
            "config.yml": "api_" + "key: " + marker + "-7",
            "run.sh": "PASS" + "WORD=" + marker + "-7",
            "certificate.txt": "-----BEGIN " + "PRIVATE KEY-----\n" + marker + "\n-----END PRIVATE KEY-----",
        }
        for i, prefix in enumerate(("ghp_", "github_pat_", "sk-")):
            cases[f"notes{i}.txt"] = prefix + marker
        for path, content in cases.items():
            self.write(path, content)
        self.commit()
        head = self.git("rev-parse", "HEAD")
        output = self.check("credential", "--range", self.base + "..HEAD")
        self.assertNotIn(marker, output)
        self.assertCountEqual(json.loads(output)["errors"], [
            {"rule": "credential", "path": head + ":" + path} for path in cases
        ])

    def test_deleted_forced_file(self):
        self.add_then_remove("docs/internal/leak.md", "private")
        self.check()
        self.check("forbidden-path", "--range", self.base + "..HEAD")

    def test_merged_side_branch(self):
        self.git("switch", "-qc", "side")
        self.add_then_remove("tasks/local.md", "private")
        self.git("switch", "-q", "main")
        self.git("merge", "--no-ff", "-qm", "merge", "side")
        self.check()
        self.check("forbidden-path", "--range", self.base + "..HEAD")

    def test_forbidden_index_paths(self):
        names = [
            "tasks/draft", "docs/internal/a", "docs/archive/a", ".archify/a",
            "tools/local", ".cargo/config", ".orca/state", ".env", ".env.test",
            ".envrc", "src/.envrc.local", "a.pem", "a.key", "id_rsa", "id_ed25519", "id_ecdsa",
            "a.p12", "a.pfx", "setting.dat.old", "a.sock", "verysync", "verysync.exe",
            "a.crate", "a.bundle", ".DS_Store", "__pycache__/a", "a.pyc", "a.rsls", "a.rslsd",
        ]
        for path in names:
            self.write(path, "fixture")
        self.git("add", "-f", *names)
        data = json.loads(self.check("forbidden-path"))
        found = {e["path"] for e in data["errors"] if e["rule"] == "forbidden-path"}
        self.assertEqual(found, {"index:" + name for name in names})

    def test_index_and_head_independently(self):
        self.write("docs/id_ecdsa", "fixture")
        self.git("add", "docs/id_ecdsa")
        self.check("forbidden-path")
        self.commit()
        self.git("rm", "docs/id_ecdsa")
        self.check("forbidden-path")

    def test_symlinks(self):
        link = self.root / "docs/link"
        link.symlink_to("missing")
        self.check("dangling-link")
        self.git("add", "docs/link")
        self.check("tracked-symlink")
        self.commit()
        link.unlink()
        self.commit()
        self.check("tracked-symlink", "--range", self.base + "..HEAD")

    def test_private_history_and_redaction(self):
        marker = "fixture" + "Redacted"
        self.add_then_remove("example.txt", "api_key" + " = " + marker)
        self.add_then_remove("notes.txt", "/Us" + "ers/" + marker + "/repo")
        self.add_then_remove("AGENTS.md", b"binary\0")
        self.write("AGENTS.md", "Restored\n")
        self.commit()
        output = self.check("credential", "--range", self.base + "..HEAD")
        self.assertIn("machine-path", output)
        self.assertIn("binary-nul", output)
        self.assertNotIn(marker, output)

    def test_workflow_checks_diverged_and_missing_push_bases(self):
        workflow = (CHECK.parents[1] / "workflows/repo-hygiene.yml").read_text()
        step = workflow.split("      - name: Check commit history\n", 1)[1].split("        run: |\n", 1)[1]
        script = step.split("\n      - ", 1)[0]
        parallel = self.git("commit-tree", "HEAD^{tree}", "-p", self.base, "-m", "parallel")
        self.git("update-ref", "refs/remotes/origin/main", parallel)
        self.write("witness.crate", "synthetic")
        self.commit()
        (self.root / "witness.crate").unlink()
        self.commit()
        self.check()
        self.write(".github/scripts/check-repo-hygiene.py", CHECK.read_bytes())
        self.write(".github/scripts/markdown_links.py", CHECK.with_name("markdown_links.py").read_bytes())
        summary = self.parent / "summary"
        env = dict(self.env, GITHUB_SHA=self.git("rev-parse", "HEAD"), GITHUB_STEP_SUMMARY=str(summary),
                   PR_BASE="", BASE_REF="")
        for before in ("0" * 40, parallel, "f" * 40):
            with self.subTest(before=before):
                summary.write_text("")
                result = subprocess.run(["bash", "-eo", "pipefail"], input=script, text=True,
                                        cwd=self.root, env=dict(env, BEFORE=before), capture_output=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn(self.base + "..HEAD", summary.read_text())
                self.assertIn("witness.crate", result.stderr)

    def test_linked_helper_never_executes(self):
        marker = self.parent / "executed"
        helper = ".github/scripts/markdown_links.py"
        for name in (helper, ".github/scripts", ".github"):
            self.write(".github/scripts/check-repo-hygiene.py", CHECK.read_bytes())
            self.write(helper, f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
            path = self.root / name
            outside = path.rename(self.parent / path.name)
            path.symlink_to(outside, target_is_directory=outside.is_dir())
            for flags in (["-B", "-S"], ["-I", "-B", "-S"]):
                with self.subTest(name=name, flags=flags):
                    result = subprocess.run(
                        [sys.executable, *flags, self.root / ".github/scripts" / CHECK.name, "--help"],
                        env=self.env, cwd=self.parent, capture_output=True, text=True)
                    self.assertFalse(marker.exists())
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertTrue(result.stderr.startswith(f"{name}:1 [link] "), result.stderr)
            path.unlink()

    def test_helper_must_be_a_matching_regular_file(self):
        entry = self.root / ".github/scripts" / CHECK.name
        self.write(".github/scripts/check-repo-hygiene.py", CHECK.read_bytes())
        helper = entry.with_name("markdown_links.py")
        for kind in ("missing", "directory", "changed"):
            with self.subTest(kind=kind):
                if kind == "directory":
                    helper.mkdir()
                if kind == "changed":
                    helper.rmdir()
                    helper.write_text("raise AssertionError()\n")
                with patch("os.path.samestat", return_value=False), self.assertRaises(SystemExit) as error:
                    runpy.run_path(str(entry))
                self.assertTrue(str(error.exception).startswith(".github/scripts/markdown_links.py:1 [link] "))

    def test_range_does_not_replay_document_or_lint_checks(self):
        self.write("AGENTS.md", "[Old](#missing)\n")
        self.write("Cargo.toml", '[package]\ninclude = ["/src/**/*.rs"]\n')
        self.commit()
        self.git("restore", "--source", self.base, "AGENTS.md", "Cargo.toml")
        self.commit()
        self.check(None, "--range", self.base + "..HEAD")

    def test_range_validation(self):
        self.check("empty-range", "--range", "HEAD..HEAD")
        self.check(None, "--range", "HEAD..HEAD", "--allow-empty-range")
        self.check("invalid-range", "--range", "HEAD...HEAD")
        for arg in ("missing..HEAD", "HEAD..missing"):
            self.check("git rev-parse failed (exit 128)", "--range", arg)

    def test_text_and_links(self):
        self.write("untracked.md", "hidden")
        for path, data, rule in [
            ("AGENTS.md", "\u4e00", "english-only"),
            ("AGENTS.md", b"\xff", "utf-8"),
            ("AGENTS.md", "a\r\n", "lf-only"),
            ("AGENTS.md", "x\n" * 151, "agents-lines"),
            ("AGENTS.md", "[bad](missing.md)", "relative-link"),
            ("AGENTS.md", "[bad](untracked.md)", "relative-link"),
            (".github/scripts/test.py", "\u9fff", "english-only"),
            (".github/workflows/repo-hygiene.yml", "a\r", "lf-only"),
            ("docs/agents-md-refs/guide.md", "[bad](../missing)", "relative-link"),
        ]:
            with self.subTest(path=path, rule=rule):
                self.write(path, data)
                self.check(rule)
                if self.git("ls-files", path):
                    self.git("restore", path)
                else:
                    (self.root / path).unlink()

    def test_markdown_links_and_references(self):
        self.write("docs/public/page.md", '## Test & CI Craft Rules\n<a name="legacy"></a>\n')
        self.git("add", "docs/public/page.md")
        self.write("AGENTS.md", """# Workspace & Isolation
[Here](#workspace--isolation) [there](docs/public/page.md#test--ci-craft-rules)
<a href="docs/public/page.md#leg%61cy">Legacy</a> <img src="src/lib.rs">
<span id="local"></span> [id](#local)
[guide][Test
 Label] [Usage][]

[test label]: docs/public/page.md
[usage]: docs/agents-md-refs/guide.md#usage

`[missing][] [bad](#missing) <img src="missing">`
```
[missing][wrong] [bad](missing) <a href="missing">
```
""")
        self.check()

    def test_reference_destinations_across_lines(self):
        guide = "docs/agents-md-refs/testing-and-isolation.md"
        self.write(guide, "## Test & CI Craft Rules\n")
        self.git("add", guide)
        for prefix in ("[test label]: ", "[test\nlabel]: ", "[test\nlabel]:\n  "):
            for target, rule in [
                ("missing.md", "relative-link"),
                (guide + "#test--ci-craft-rules", None),
                (guide + "#missing", "broken-anchor"),
                ("", "invalid-markdown"),
                ("AGENTS.md)", "invalid-markdown"),
                ("missing(.md", "invalid-markdown"),
                ("<missing.md", "invalid-markdown"),
                ("<AGENTS.md>>", "invalid-markdown"),
            ]:
                with self.subTest(prefix=prefix, target=target):
                    self.write("AGENTS.md", f"[Guide][Test Label]\n\n{prefix}{target}\n")
                    expected = [{"rule": rule, "path": "AGENTS.md"}] if rule else []
                    self.assertEqual(json.loads(self.check(rule)), {"ok": not rule, "errors": expected})

    def test_reference_definition_tails(self):
        check_docs = runpy.run_path(str(CHECK))["check_docs"]
        path = "AGENTS.md"

        def check_definition(source, rule=None):
            with self.subTest(source=source):
                errors = []
                text = f"# Safe\n[Guide][test label]\n\n{source}\n"
                check_docs(self.root, {path}, path, text, {},
                           lambda code, name: errors.append((code, name)))
                self.assertEqual(errors, [(rule, path)] if rule else [])

        for prefix in ("[test label]: ", "[test\nlabel]: ", "[test label]:\n  "):
            definition = prefix + "#safe"
            check_definition(definition)
            check_definition(prefix + "#missing", "broken-anchor")
            for tail in ("#missing", '"unclosed', "'unclosed", "(unclosed", "extra",
                         '"title" extra', "(nested (title))", r'"escaped\"'):
                check_definition(f"{definition} {tail}", "invalid-markdown")

            for separator in ("\t", "  \n  "):
                for title in (
                    r'"See \"[x][y]\" [FAQ](missing.md) <img src=missing.md>"',
                    r"'See \'[x][y]\' [FAQ](missing.md)'",
                    r"(See [x][y] [FAQ]\(missing.md\))",
                ):
                    check_definition(f"{definition}{separator}{title} \t")
                phantom = """'<a id="phantom"></a>'"""
                check_definition(f"{definition}{separator}{phantom}\n[Go](#phantom)", "broken-anchor")

            check_definition(f"{definition}\n[next]: #safe\n[Next][next]")
            check_definition(f"{definition}\n[next]: #missing", "broken-anchor")
            check_definition(f"{definition}\nRead [FAQ](missing.md)", "relative-link")
            check_definition(f'{definition}\n"Text" and [Go](#missing)', "broken-anchor")
            check_definition(f"{definition}\n# Next\n[Go](#next)")

            for following, rule in [
                ('> "[Go](#missing)"', "broken-anchor"),
                ('- "[FAQ](missing.md)"', "relative-link"),
                ("- (see [Note][missing])", "undefined-reference"),
                ("1. '[Go](#missing)'", "broken-anchor"),
                ('"note\n## Help\n[Go](#missing)"', "broken-anchor"),
                ('"note\n---\n[Go](#missing)"', "broken-anchor"),
                ('"note\n\n[Go](#missing)"', "broken-anchor"),
                ('"note\n```\n[FAQ](missing.md)\n```\n[Go](#missing)"', "broken-anchor"),
            ]:
                check_definition(f"{definition}\n{following}", rule)
            for boundary in ("# Heading", "###### Heading", "> quote", "+ item", "2) item",
                             "***", "_ _ _", "- - -", "~~~\n~~~", ""):
                check_definition(f'{definition} "unclosed\n{boundary}\n[Go](#missing)"',
                                 "invalid-markdown")

            multiline = f'{definition}\n"See\n[FAQ](missing.md)"'
            check_definition(multiline)
            check_definition("> " + multiline.replace("\n", "\n> "))
            check_definition("- " + multiline.replace("\n", "\n  "))
            quoted = "> " + definition.replace("\n", "\n> ")
            check_definition(f'{quoted}\n"[Go](#missing)"', "broken-anchor")
            check_definition(f'{quoted}\n> > "[Go](#missing)"', "broken-anchor")
            listed = "- " + definition.replace("\n", "\n  ")
            check_definition(f'{listed}\n"[Go](#missing)"', "broken-anchor")

            for invalid, valid in [
                ('"See `"debug"` in [report](missing.md)"',
                 r'"See `\"debug\"` in [report](missing.md)"'),
                ("'See `'debug'` in [report](missing.md)'",
                 r"'See `\'debug\'` in [report](missing.md)'"),
                ("(See `foo()`)", r"(See `foo\(\)`)"),
                (r'"See ``\\"debug``"', r'"See ``\\\"debug``"'),
            ]:
                check_definition(f"{definition} {invalid}", "invalid-markdown")
                check_definition(f"{definition} {valid}")
                check_definition(f"{definition}\n{valid}")
            check_definition(f"{definition}\nRead `[FAQ](missing.md)` and `[x][y]`.")
            check_definition(f'{definition} "See `code"\n[Go](#missing) `', "broken-anchor")

    def test_markdown_diagnostics_hide_destinations(self):
        for source, rule in [
            ("[bad](#privateMarker)", "broken-anchor"),
            ("[bad](#)", "broken-anchor"),
            ("[bad](src/lib.rs#privateMarker)", "broken-anchor"),
            ('<a href="docs/agents-md-refs/guide.md#privateMarker">x</a>', "broken-anchor"),
            ('<img src="privateMarker">', "relative-link"),
            ('<a href="privateMarker">x</a>', "relative-link"),
            ("[guide][ref]\n\n[ref]: privateMarker", "relative-link"),
            ('<a href="privateMarker>', "invalid-markdown"),
            ('<img src="privateMarker" src="other">', "invalid-markdown"),
            ("[bad](../privateMarker)", "relative-link"),
            ("[bad](docs%5CprivateMarker)", "relative-link"),
            ("[bad](privateMarker%zz)", "relative-link"),
            ("[bad](privateMarker%ff)", "relative-link"),
            ("[bad](#privateMarker%ff)", "broken-anchor"),
            ("[text][privateMarker]\n\n[privateMark]: AGENTS.md", "undefined-reference"),
            ("[privateMarker][]", "undefined-reference"),
            ("[guide][private\nMarker]", "undefined-reference"),
            ("[private\nMarker][]", "undefined-reference"),
        ]:
            with self.subTest(source=source):
                self.write("AGENTS.md", source + "\n")
                output = self.check(rule)
                self.assertNotIn("privateMarker", output)
                self.assertEqual(json.loads(output)["errors"], [{"rule": rule, "path": "AGENTS.md"}])

    def test_malformed_anchor_target_reports_only_source(self):
        self.write("AGENTS.md", "[one](docs/public/page.md#here)\n")
        for content in (b"privateMarker\xff", b'<img src="privateMarker>', b"# \099\0"):
            with self.subTest(content=content):
                self.write("docs/public/page.md", content)
                self.git("add", "docs/public/page.md")
                output = self.check("broken-anchor")
                self.assertNotIn("privateMarker", output)
                self.assertEqual(json.loads(output)["errors"],
                                 [{"rule": "broken-anchor", "path": "AGENTS.md"}])

    def test_anchor_targets_checked_before_read_and_cached_per_audit(self):
        audit = runpy.run_path(str(CHECK))["audit"]
        targets = ("docs/archive/private.md", "docs/public/leaf.md", "docs/linked/page.md")
        for name in (*targets, "docs/public/safe.md"):
            self.write(name, "# Here\n")
        self.git("add", "-f", "docs")
        for name in ("docs/public/leaf.md", "docs/linked"):
            path = self.root / name
            outside = path.rename(self.parent / path.name)
            path.symlink_to(outside, target_is_directory=outside.is_dir())
        self.write("AGENTS.md", "".join(f"[link]({name}#here)\n" for name in targets)
                   + "".join(f"[test\nlabel {index}]: {name}#here\n"
                             for index, name in enumerate(targets))
                   + "[one](docs/public/safe.md#here) [two](docs/public/safe.md#here)\n")
        args = SimpleNamespace(check_workspace=False, range=None)
        safe = self.root / "docs/public/safe.md"
        original_open = Path.open
        for content, broken in [("# Here\n", 0), ("# Changed\n", 2)]:
            self.write("docs/public/safe.md", content)
            errors = []
            with patch.dict(os.environ, self.env), patch.object(
                    Path, "open", autospec=True, side_effect=original_open) as opened:
                audit(self.root, args, lambda rule, path: errors.append((rule, path)))
            reads = [call.args[0].resolve() for call in opened.call_args_list]
            self.assertEqual(reads.count(safe), 1)
            for name in targets:
                self.assertNotIn((self.root / name).resolve(), reads)
            self.assertEqual(errors.count(("relative-link", "AGENTS.md")), 2 * len(targets))
            self.assertEqual(errors.count(("broken-anchor", "AGENTS.md")), broken)

    def test_manifest_requires_unsafe_code_deny(self):
        package = '[package]\ninclude = ["/src/**/*.rs"]\n'
        for prefix in ("", "[lints.rust]\n", LINTS.replace("deny", "warn"),
                       LINTS.replace("deny", "allow")):
            with self.subTest(prefix=prefix):
                self.write("Cargo.toml", prefix + package)
                data = json.loads(self.check("unsafe-code"))
                self.assertEqual(data["errors"], [{"rule": "unsafe-code", "path": "Cargo.toml"}])
        self.write("Cargo.toml", '[package]\ninclude = ["/.gitignore"]\n')
        data = json.loads(self.check("unsafe-code"))
        self.assertCountEqual(data["errors"], [
            {"rule": "unsafe-code", "path": "Cargo.toml"},
            {"rule": "package-include", "path": ".gitignore"},
        ])

    def test_packaging(self):
        original = (self.root / "Cargo.toml").read_text()
        self.check()
        for path in (".gitignore", ".gitattributes"):
            with self.subTest(path=path):
                self.write("Cargo.toml", original.rstrip()[:-1] + f', "/{path}"]\n')
                data = json.loads(self.check("package-include"))
                self.assertEqual(data["errors"], [{"rule": "package-include", "path": path}])
        for pattern in ("orca.yaml", ".github/**", "/AGENTS.md", "/CLAUDE.md",
                        "/docs/agents-md-refs/**/*.md", "/docs/**", "**/*.py"):
            with self.subTest(pattern=pattern):
                self.write("Cargo.toml", LINTS + f'[package]\ninclude = ["{pattern}"]\n')
                self.check("package-include")

    def install_cargo_stub(self):
        cargo = self.parent / "cargo"
        cargo.write_text(f"#!{sys.executable}\n" + """
import json, os, sys
assert sys.argv[1:] == "metadata --locked --offline --no-deps --format-version 1".split()
data = {"target_directory": os.environ["TEST_TARGET"]}
if "CARGO_BUILD_BUILD_DIR" in os.environ:
    data["build_directory"] = os.environ["CARGO_BUILD_BUILD_DIR"] or None
print(json.dumps(data))
""")
        cargo.chmod(0o755)
        self.env["PATH"] = str(self.parent) + os.pathsep + self.env["PATH"]
        self.env.pop("CARGO_BUILD_BUILD_DIR", None)
        self.env["TEST_TARGET"] = str(self.root / "target")
        return cargo

    def test_root_env_entries(self):
        self.install_cargo_stub()
        marker = "synthetic-env-marker"
        env = self.root / ".env"
        self.write(".env", marker)
        self.write(".env.local", marker)
        (self.root / ".env.bak").symlink_to("missing")
        (self.root / ".ENV.dir").mkdir()
        (self.root / ".env.link").symlink_to("Cargo.toml")
        self.write(".environment", marker)
        expected = [{"rule": "plaintext-env", "path": name} for name in
                    (".ENV.dir", ".env", ".env.bak", ".env.link", ".env.local")]

        def check_modes():
            for args in ((), ("--check-workspace",)):
                output = self.check("plaintext-env", *args)
                self.assertNotIn(marker, output)
                self.assertEqual(json.loads(output)["errors"], expected)

        check_modes()
        env.chmod(0o000)
        try:
            check_modes()
        finally:
            env.chmod(0o600)
        env.unlink()
        env.symlink_to("missing")
        check_modes()

    def test_recursive_env_entries(self):
        self.install_cargo_stub()
        marker = "synthetic-env-marker"
        names = (".envrc", ".envrc.local", "src/.env", "src/.env.local", "src/.envrc",
                 "src/.envrc.local", "src/deep/.EnVrC.Local", "src/deep/.ENV")
        for name in names:
            self.write(name, marker)
        self.write("src/.environment", marker)
        self.write(".git/.env", marker)
        self.write("src/target/.envrc", marker)
        outside = self.parent / "outside"
        outside.mkdir()
        (outside / ".env").write_text(marker)
        (self.root / "src/link").symlink_to(outside)
        (self.root / "src/.envrc.link").symlink_to(outside)
        (self.root / "src/.envrc.broken").symlink_to("missing")
        (self.root / "src/.envrc.dir").mkdir()
        expected = names + ("src/.envrc.link", "src/.envrc.broken", "src/.envrc.dir")
        for args in ((), ("--check-workspace",)):
            output = self.check("plaintext-env", *args)
            self.assertNotIn(marker, output)
            self.assertCountEqual(json.loads(output)["errors"], [
                {"rule": "plaintext-env", "path": name} for name in expected
            ])

    def test_forbidden_governance_files_are_not_read(self):
        names = (".github/scripts/.env.py", "docs/agents-md-refs/.envrc.md")
        for name in names:
            self.write(name, b"synthetic-env-marker\0")
            path = self.root / name
            self.addCleanup(path.chmod, 0o600)
            path.chmod(0o000)
        output = self.check("plaintext-env")
        self.assertNotIn("synthetic-env-marker", output)
        self.assertCountEqual(json.loads(output)["errors"], [
            {"rule": "plaintext-env", "path": name} for name in names
        ])

    def test_env_ignore_rules(self):
        rule = "git check-ignore failed (exit 1)"
        for pattern in (".env", ".env.*", ".envrc", ".envrc.*"):
            with self.subTest(pattern=pattern):
                self.write(".gitignore", IGNORE.replace(f"**/{pattern}\n", ""))
                name = pattern.replace("*", "local")
                self.assertCountEqual(json.loads(self.check(rule))["errors"], [
                    {"rule": rule, "path": name}, {"rule": rule, "path": f"src/{name}"}
                ])

    def test_workspace_tools(self):
        self.install_cargo_stub()
        tools = self.root / "tools"
        self.write("tools/keychain.py", "# private fixture")
        self.write("tools/nested/.envrc", "synthetic-env-marker")

        def check_tools():
            for args in ((), ("--check-workspace",),
                         ("--check-workspace", "--primary-root", self.parent)):
                output = self.check("private-tools-in-worktree", *args)
                errors = json.loads(output)["errors"]
                self.assertIn({"rule": "private-tools-in-worktree", "path": "tools"}, errors)
                self.assertNotIn("plaintext-env", [error["rule"] for error in errors])
                self.assertNotIn("synthetic-env-marker", output)

        check_tools()
        tools.rename(self.parent / "outside")
        tools.touch()
        check_tools()
        tools.unlink()
        tools.symlink_to("missing")
        check_tools()
        tools.unlink()
        tools.symlink_to(self.parent / "outside")
        check_tools()
        self.env["TEST_TARGET"] = str(self.parent)
        self.check("build-isolation", "--check-workspace")

    def test_tools_directory_identity(self):
        audit = runpy.run_path(str(CHECK))["audit"]
        self.install_cargo_stub().write_text("#!/bin/sh\nexit 42\n")
        self.write("Tools/nested/.envrc.local", "private fixture")
        self.write("src/.env", "public control")
        tools = self.root / "tools"
        tools.mkdir(exist_ok=True)
        expected = [("private-tools-in-worktree", "tools"), ("plaintext-env", "src/.env")]
        if not os.path.samestat(tools.lstat(), (self.root / "Tools").lstat()):
            expected.append(("plaintext-env", "Tools/nested/.envrc.local"))

        for primary in (False, True):
            with self.subTest(primary=primary):
                args = SimpleNamespace(check_workspace=primary, primary_root=self.root, range=None)
                errors = []
                with patch.dict(os.environ, self.env), patch("os.scandir", wraps=os.scandir) as scan:
                    audit(self.root, args, lambda rule, path: errors.append((rule, path)))
                scanned = [Path(call.args[0]) for call in scan.call_args_list]
                self.assertIn(self.root / "src", scanned)
                self.assertFalse(any(path.samefile(tools) for path in scanned))
                extra = [("primary-workspace", ".")] if primary else []
                self.assertCountEqual(errors, expected + extra)

    def test_primary_workspace_skips_cargo(self):
        cargo = self.install_cargo_stub()
        cargo.write_text("#!/bin/sh\nexit 42\n")
        output = self.check("primary-workspace", "--check-workspace", "--primary-root", self.root)
        self.assertEqual(json.loads(output)["errors"], [{"rule": "primary-workspace", "path": "."}])

    def test_build_isolation(self):
        cargo = self.install_cargo_stub()
        self.check(None, "--check-workspace")
        self.env["CARGO_BUILD_BUILD_DIR"] = ""
        self.check(None, "--check-workspace")
        self.check("primary-workspace", "--check-workspace", "--primary-root", self.root)
        (self.root / "alias").symlink_to(self.parent)
        for path in [self.parent / "build", self.root / "alias/new/build", self.root]:
            self.env["CARGO_BUILD_BUILD_DIR"] = str(path)
            self.check("build-isolation", "--check-workspace")
        self.env["CARGO_BUILD_BUILD_DIR"] = str(self.root / "build")
        self.check(None, "--check-workspace", "--primary-root", self.parent)
        self.env["TEST_TARGET"] = str(self.parent / "target")
        self.check("build-isolation", "--check-workspace")
        cargo.write_text("#!/bin/sh\nexit 42\n")
        self.check("cargo metadata failed (exit 42)", "--check-workspace")


if __name__ == "__main__":
    unittest.main()
