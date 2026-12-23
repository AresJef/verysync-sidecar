"""Exercise release planning, hosted evidence and publication without network access."""

from copy import deepcopy
from hashlib import sha256
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import test_release_domains as domains

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).with_name("publish-github-release.py")
SUCCESS = {"status": "completed", "conclusion": "success"}


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = load(SCRIPT)


def metadata():
    return {
        "repository": "AresJef/verysync-sidecar", "crate": "verysync-sidecar",
        "source": "a" * 40, "tree": "b" * 40, "version": "0.1.2",
        "publisher": "AresJef", "publisher_id": 448021, "package_sha256": "c" * 64,
        "candidate_runs": {lane: {"id": n, "attempt": 2}
                           for n, lane in enumerate(release.ACTION_WORKFLOWS, 1)},
    }


class HostedEvidence(unittest.TestCase):
    def setUp(self):
        self.data = metadata()
        self.base = {"source": "d" * 40, "tree": "e" * 40, "version": "0.1.1"}
        self.data["reuse_baseline"] = self.base
        self.compare = {"status": "ahead", "ahead_by": 2, "behind_by": 0,
                        "merge_base_commit": {"sha": self.base["source"]}}
        self.replies = {}
        self.paths = {}
        self.jobs = {}
        self.roster = release.CANDIDATE_ACTION_JOBS | {"engine": release.engine_jobs(ROOT, "HEAD")}
        for lane, ref in self.data["candidate_runs"].items():
            if lane in release.HEAVY:
                ref["origin"] = "reused"
            self.add_run(lane)
        self.github = self.enterContext(patch.object(release, "github", side_effect=self.respond))
        self.proof = self.enterContext(patch.object(release, "plan", return_value={
            "tier": "tier0", "reasons": [], "candidate": deepcopy(self.data), "baseline": deepcopy(self.base),
        }))

    def add_run(self, lane):
        ref = self.data["candidate_runs"][lane]
        source = self.base["source"] if ref.get("origin") == "reused" else self.data["source"]
        path = f'actions/runs/{ref["id"]}'
        self.paths[lane] = path
        filename = release.ACTION_WORKFLOWS[lane]
        workflow = {"id": ref["id"] + 100, "path": ".github/workflows/" + filename}
        self.replies["actions/workflows/" + filename] = workflow
        repo = {"full_name": self.data["repository"]}
        self.replies[path] = {**SUCCESS, "id": ref["id"], "head_sha": source, "run_attempt": 2,
                              "event": "workflow_dispatch", "repository": repo, "head_repository": repo,
                              "path": workflow["path"], "workflow_id": workflow["id"],
                              "run_started_at": "2026-11-16T00:00:00Z"}
        jobs = [{**SUCCESS, "name": name, "id": n, "runner_id": 42, "head_sha": source,
                 "run_id": ref["id"], "run_attempt": 2,
                 "steps": [dict(SUCCESS, name=step) for step in steps]}
                for n, (name, steps) in enumerate(self.roster[lane].items(), 1)]
        first = [dict(job, id=job["id"] + 100, run_attempt=1) for job in jobs]
        self.replies[path + "/attempts/1/jobs?per_page=100&page=1"] = {"total_count": len(first), "jobs": first}
        self.jobs[lane] = jobs
        self.replies[path + "/attempts/2/jobs?per_page=100&page=1"] = {"total_count": len(jobs), "jobs": jobs}

    def respond(self, path):
        key = path.removeprefix("repos/AresJef/verysync-sidecar/")
        if key == f'compare/{self.base["source"]}...{self.data["source"]}':
            return self.compare
        for item in (self.base, self.data):
            if key == "git/commits/" + item["source"]:
                return {"sha": item["source"], "tree": {"sha": item["tree"]}}
        return self.replies[key]

    def verify(self):
        with patch.object(release, "engine_jobs", return_value=self.roster["engine"]) as expand:
            counts = release.verify_candidate_actions(self.data)
            expand.assert_called_once_with(".", self.replies[self.paths["engine"]]["head_sha"])
        self.assertEqual(sum(row["required_jobs"] for row in counts.values()), 61)
        return counts

    def test_full_attempts_and_mixed_fresh_heavy(self):
        self.data["candidate_runs"]["platform"]["origin"] = "fresh"
        self.add_run("platform")
        self.replies[self.paths["quality"]].update(event="push", head_branch="ci/release/test")
        result = self.verify()
        self.assertEqual(result["platform"]["head_sha"], self.data["source"])
        self.assertEqual(result["resources"]["head_sha"], self.base["source"])
        for path in self.paths.values():
            self.assertEqual(sum(c.args[0].endswith("/" + path) for c in self.github.call_args_list), 2)

    def test_fresh_and_workflow_steps(self):
        del self.data["reuse_baseline"]
        for lane, ref in self.data["candidate_runs"].items():
            ref.pop("origin", None)
            self.add_run(lane)
            workflow = (ROOT / ".github/workflows" / release.ACTION_WORKFLOWS[lane]).read_text()
            for steps in self.roster[lane].values():
                for step in steps:
                    self.assertIn("      - name: " + step + "\n", workflow)
        release.validate_metadata(self.data, "all")
        self.verify()
        self.proof.assert_not_called()

    def test_required_hygiene_steps(self):
        job = self.jobs["hygiene"][0]
        for name in ("Check test inventory", "Check test hygiene"):
            self.assertIn(name, release.CANDIDATE_ACTION_JOBS["hygiene"]["hygiene"])
            for conclusion in (None, "failure", "skipped"):
                with self.subTest(step=name, conclusion=conclusion):
                    steps = [step for step in job["steps"] if step["name"] != name]
                    if conclusion is not None:
                        steps.append(dict(SUCCESS, name=name, conclusion=conclusion))
                    with patch.dict(job, steps=steps), self.assertRaisesRegex(
                        ValueError, f"required step: hygiene / {name}$"
                    ):
                        self.verify()

    def test_metadata_refusals(self):
        with self.assertRaises(ValueError):
            release.validate_metadata(self.data, "all")
        for mutate in (
            lambda m: m["candidate_runs"].pop("quality"),
            lambda m: m["candidate_runs"].update(extra={"id": 99, "attempt": 1}),
            lambda m: m["candidate_runs"]["quality"].update(origin="reused"),
            lambda m: m["candidate_runs"]["engine"].update(id=1),
            lambda m: m["candidate_runs"]["engine"].update(attempt=True),
            lambda m: m["reuse_baseline"].update(version="0.2.0"),
            lambda m: m["reuse_baseline"].update(source=m["source"]),
            lambda m: m.pop("reuse_baseline"),
            lambda m: m.update(version="01.1.1"),
            lambda m: m.update(publisher_id=42),
        ):
            item = deepcopy(self.data)
            mutate(item)
            with self.assertRaises(ValueError):
                release.validate_metadata(item)

    def test_compare_and_tree_refusals(self):
        for change in ({"behind_by": 1}, {"ahead_by": 0}, {"status": "diverged"},
                       {"merge_base_commit": {"sha": "f" * 40}}):
            with patch.dict(self.compare, change), self.assertRaises(ValueError):
                self.verify()
        for key in ("candidate", "baseline"):
            with patch.dict(self.proof.return_value[key], tree="f" * 40), self.assertRaises(ValueError):
                self.verify()

    def test_run_and_step_refusals(self):
        engine = self.replies[self.paths["engine"]]
        light = self.replies[self.paths["quality"]]
        jobs = self.jobs["resources"]
        for item, change in (
            (engine, {"head_sha": "f" * 40}), (light, {"head_sha": self.base["source"]}),
            (engine, {"event": "push", "head_branch": "main"}), (light, {"event": "pull_request"}),
            (light, {"event": "push", "head_branch": "other"}), (engine, {"head_repository": None}),
            (jobs[0], {"id": jobs[1]["id"]}), (jobs[0], {"run_attempt": 1}),
            (jobs[0], {"runner_id": 0}), (jobs[0], {"steps": []}),
            (jobs[0], {"steps": jobs[0]["steps"] * 2}),
            (jobs[0]["steps"][0], {"conclusion": "skipped"}),
        ):
            with patch.dict(item, change), self.assertRaises(ValueError):
                self.verify()
        jobs.pop()
        with self.assertRaises(ValueError):
            self.verify()

    def audit_second_attempt(self, names, rerun, *, failed=(), catalog=None):
        source = self.data["source"]
        expected = {name: ("Verify",) for name in names}
        first = []
        second = []
        for index, name in enumerate(names, 1):
            job = dict(SUCCESS, id=index, name=name, run_id=50876156576, run_attempt=1,
                       runner_id=index, head_sha=source, steps=[dict(SUCCESS, name="Verify")],
                       started_at="2026-11-16T00:00:00Z", completed_at="2026-11-16T00:10:00Z")
            copy = dict(job, id=index + 100, run_attempt=2)
            if name in failed:
                job["conclusion"] = "failure"
            if name in rerun:
                copy.update(started_at="2026-11-16T01:00:00Z", completed_at="2026-11-16T01:10:00Z")
            first.append(job)
            second.append(copy)
        with patch.object(release, "candidate_attempt_jobs", side_effect=[first, second]):
            return release.candidate_job_audit("actions/runs/50876156576", {"id": 50876156576, "attempt": 2},
                                               source, self.data["tree"], expected, catalog)

    def test_partial_rerun_preserves_cloned_successes(self):
        failed = ["macos-arm64-standard"]
        result = self.audit_second_attempt(release.NATIVE_TARGETS, failed, failed=failed)
        self.assertEqual(result["rerun_jobs"], failed)
        self.assertEqual(result["attempts_used"], [1, 2])
        self.assertEqual(result["job_attempts"], {
            name: 2 if name in failed else 1 for name in release.NATIVE_TARGETS
        })

    def test_full_rerun_replaces_all_executions(self):
        result = self.audit_second_attempt(release.NATIVE_TARGETS, release.NATIVE_TARGETS)
        self.assertEqual(result["rerun_jobs"], sorted(release.NATIVE_TARGETS))
        self.assertEqual(result["attempts_used"], [2])

    def test_new_catalog_rejects_cloned_shard(self):
        with self.assertRaisesRegex(ValueError, "candidate jobs span different artifact catalogs"):
            self.audit_second_attempt(["catalog", "shard"], ["catalog"], catalog="catalog")

    def test_bounded_partial_reruns(self):
        lane = "contracts"
        ref = self.data["candidate_runs"][lane]
        path = self.paths[lane]
        run = self.replies[path]
        first = self.replies[path + "/attempts/1/jobs?per_page=100&page=1"]["jobs"]
        ref["attempt"] = run["run_attempt"] = 1
        self.assertEqual(self.verify()[lane]["attempts_used"], [1])
        first[0]["conclusion"] = "failure"
        for attempt in (2, 3):
            ref["attempt"] = run["run_attempt"] = attempt
            job = dict(self.jobs[lane][0], id=attempt, run_attempt=attempt)
            self.replies[f"{path}/attempts/{attempt}/jobs?per_page=100&page=1"] = {
                "total_count": 1, "jobs": [job]}
            result = self.verify()[lane]
            self.assertEqual(result["attempts_used"], [1, attempt])
            self.assertEqual(result["rerun_jobs"], [job["name"]])
            self.assertEqual(result["job_attempts"][job["name"]], attempt)
            job["conclusion"] = "failure"
        ref["attempt"] = run["run_attempt"] = 4
        with self.assertRaises(ValueError):
            self.verify()

    def test_latest_job_and_identity_are_mandatory(self):
        job = self.jobs["quality"][0]
        for change in ({"conclusion": "failure"}, {"conclusion": "cancelled"},
                       {"status": "in_progress"}, {"head_sha": "f" * 40},
                       {"tree_sha": "f" * 40}, {"run_id": 999}, {"steps": []}):
            with patch.dict(job, change), self.assertRaises(ValueError):
                self.verify()
        path = self.paths["engine"] + "/attempts/2/jobs?per_page=100&page=1"
        with patch.dict(self.replies[path], jobs=self.jobs["engine"][:1], total_count=1):
            with self.assertRaisesRegex(ValueError, "artifact catalogs"):
                self.verify()

    def test_attempt_change_between_reads(self):
        path = self.paths["quality"]
        responses = iter([self.replies[path], dict(self.replies[path], run_attempt=3)])
        self.github.side_effect = lambda url: next(responses) if url.endswith("/" + path) else self.respond(url)
        with self.assertRaises(ValueError):
            self.verify()


class ArtifactRetention(unittest.TestCase):
    def check_uploads(self, workflow):
        # Count references independently so unsupported YAML cannot silently skip a step.
        lines = [re.sub(r"(?:^|\s+)#.*$", "", line).rstrip() for line in workflow.splitlines()]
        content = "\n".join(line for line in lines if line)
        candidates = content.lower().count("actions/upload-artifact")
        uploads = 0
        for step in re.split(r"(?m)(?=^ *-(?: +|$))", content):
            if "actions/upload-artifact" not in step.lower():
                continue
            # Normalize the first mapping key to the same indentation as its siblings.
            step = re.sub(r"^ *- +", lambda match: " " * len(match[0]), step)
            action = re.search(
                r"""(?im)^( *)(?:uses|'uses'|"uses") *: *(?:\n\1 +)?"""
                r"""(['"]?)actions/upload-artifact@[^'"\s]+\2$""", step)
            self.assertIsNotNone(action, "Use a block step with a literal upload action:\n" + step)
            indent = action[1]
            inputs = re.findall(
                rf"""(?m)^{indent}(?:with|'with'|"with") *:\n((?:{indent} +[^\n]*(?:\n|$))+)""", step)
            self.assertEqual(len(inputs), 1, "Expected one upload with block:\n" + step)
            block = inputs[0]
            child_indent = block[:len(block) - len(block.lstrip(" "))]
            values = re.findall(
                rf"""(?m)^{child_indent}(?:retention-days|'retention-days'|"retention-days") *: *(.*)$""",
                block)
            self.assertEqual(len(values), 1, step)
            self.assertRegex(values[0], r"""^(['"]?)(?:[1-9]|1[0-4])\1$""")
            uploads += 1
        self.assertEqual(uploads, candidates, "Use one literal upload reference per block step")
        return uploads

    def test_all_workflow_uploads_have_bounded_retention(self):
        count = 0
        for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
            with self.subTest(workflow=path.name):
                count += self.check_uploads(path.read_text(encoding="utf-8"))
        self.assertGreater(count, 0)

    def test_upload_yaml_variants(self):
        for key in ("uses:", "uses :", "uses:\n          ", '"uses":', "'uses':"):
            for quote in ("", "'", '"'):
                action = f"      - {key} {quote}actions/upload-artifact@v6{quote} # pinned\n"
                step = action + "        with: # inputs\n\n          name: example\n\n"
                for days in (1, 7, 14):
                    with self.subTest(key=key, quote=quote, days=days):
                        value = f"          retention-days: {quote}{days}{quote} # days\n"
                        self.assertEqual(self.check_uploads(step + value), 1)
                for invalid in ("", "          retention-days: 90\n", "          retention-days: 0\n"):
                    with self.subTest(key=key, quote=quote, invalid=invalid), self.assertRaises(AssertionError):
                        self.check_uploads(step + invalid)

    def test_unparsed_upload_references_fail_closed(self):
        valid = "  - uses: actions/upload-artifact@v6\n    with:\n      retention-days: 7\n"
        self.assertEqual(self.check_uploads("# actions/upload-artifact@v6\n" + valid), 1)
        for extra in ("  - {uses: actions/upload-artifact@v6}\n",
                      "      name: actions/upload-artifact@v6\n"):
            with self.subTest(extra=extra), self.assertRaises(AssertionError):
                self.check_uploads(valid + extra)

    def test_invalid_retention_cannot_use_another_steps_limit(self):
        upload = "      - uses: actions/upload-artifact@v6\n        with:\n          name: example\n"
        valid = upload + "          retention-days: 7\n"
        self.assertEqual(self.check_uploads(valid), 1)
        for value in ("", "          retention-days: 90\n", "          retention-days: 0\n"):
            with self.subTest(value=value), self.assertRaises(AssertionError):
                self.check_uploads(upload + value + valid)


class Planning(unittest.TestCase):
    def test_cli_and_immutable_git_proof(self):
        fixture = domains.ReleaseDomains()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        repo, base = fixture.repo, fixture.base
        doc = fixture.commit({"README.md": "Revised"})
        result = json.loads(subprocess.check_output([sys.executable, "-B", "-S", SCRIPT, "plan",
                                                     "--repo", repo, "--baseline", base]))
        self.assertEqual(result["tier"], "tier0")
        self.assertEqual(result["waves"], [list(release.LIGHT)])
        full = release.plan(repo, base, doc, "all")
        self.assertEqual(full["waves"][1][0], "resources")
        workflow = (ROOT / ".github/workflows/platform-matrix.yml").read_text()
        tier = workflow.split("workflow_dispatch:", 1)[1].split("  pull_request:", 1)[0]
        self.assertIn("      tier:", tier)
        self.assertIn("default: full", tier)
        self.assertIn("options: [full, core]", tier)
        self.assertIn("cross-os-contracts.yml", result["commands"]["contracts"])
        for lane, command in full["commands"].items():
            self.assertEqual(command.endswith(" -f tier=full"), lane == "platform")
        self.assertIn("not_ancestor", release.plan(repo, doc, base)["reasons"])
        changed = fixture.commit({"src/lib.rs": "pub fn changed() {}"})
        candidate = release.compute_release_digest(repo, changed)
        data = metadata()
        data.update({key: candidate[key] for key in ("source", "tree", "version")})
        data["reuse_baseline"] = {key: fixture.original[key] for key in ("source", "tree", "version")}
        data["candidate_runs"]["engine"]["origin"] = "reused"
        with patch.object(release, "github") as remote:
            with self.assertRaisesRegex(ValueError, "input_digest_changed"):
                release.verify_candidate_actions(data, repo)
            data["input_digest"] = fixture.original["input_digest"]
            with self.assertRaises(ValueError):
                release.verify_candidate_actions(data, repo)
            remote.assert_not_called()

class Archives(unittest.TestCase):
    def setUp(self):
        self.data = metadata()
        self.files = dict.fromkeys(release.PACKAGE_REQUIRED, b"text")
        self.files[".cargo_vcs_info.json"] = json.dumps({"git": {"sha1": self.data["source"]}}).encode()
        self.files["Cargo.toml"] = b'[package]\nname="verysync-sidecar"\nversion="0.1.2"\n'

    def archive(self):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as tar:
            for name, data in self.files.items():
                member = tarfile.TarInfo("verysync-sidecar-0.1.2/" + name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        content = output.getvalue()
        self.data["package_sha256"] = sha256(content).hexdigest()
        return content

    def test_archive_limits_and_members(self):
        self.assertEqual(release.validate_package(self.data, self.archive()), self.files)
        with self.assertRaisesRegex(ValueError, "input exceeds"):
            release.validate_package(self.data, bytes(release.PACKAGE_LIMIT + 1))
        for name, value, reason in (
            ("src/lib.rs", b"x" * (8 * 1024 * 1024), "unpacked"),
            ("src/lib.rs", b"\x00", "binary"), ("src/lib.rs", b"\xff", "UTF-8"),
            ("scripts/" + "sdk-completion-cases.tsv", b"x", "outside"),
            ("src/LIB.rs", b"x", "duplicate"), ("src/../lib.rs", b"x", "unexpected"),
            (".cargo_vcs_info.json", json.dumps({"git": {"sha1": self.data["source"],
                                                         "dirty": True}}).encode(), "dirty"),
        ):
            with patch.dict(self.files, {name: value}), self.assertRaisesRegex(ValueError, reason):
                release.validate_package(self.data, self.archive())

    def check_limits(self, content, error=None):
        self.data["package_sha256"] = sha256(content).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.crate"
            path.write_bytes(content)
            if error:
                with self.assertRaisesRegex(ValueError, error):
                    release.validate_package(self.data, content)
                with self.assertRaisesRegex(ValueError, error):
                    release.check_archive_bounds(path)
            else:
                self.assertEqual(release.validate_package(self.data, content), self.files)
                self.assertEqual(release.check_archive_bounds(path), {
                    "compressed_bytes": len(content), "members": len(self.files),
                    "unpacked_bytes": sum(map(len, self.files.values())),
                    "checked_markdown_files": sum(name.endswith(".md") for name in self.files),
                    "checked_relative_links": getattr(self, "expected_links", 0),
                })

    def test_engine_test_exclusion(self):
        self.files["tests/client_contract.rs"] = b"// Offline contract"
        self.check_limits(self.archive())
        for name in ("tests/network.rs", "tests/network/probe.rs", "tests/upgrade_engine.rs",
                     "tests/upgrade_engine/receipt.rs", "tests/Network/child.rs"):
            with self.subTest(name=name), patch.dict(self.files, {name: b"text"}):
                self.check_limits(self.archive(), "engine test target")

    def test_private_members(self):
        for name in ("scripts/foo.py", "docs/capabilities.csv", "docs/platforms.csv",
                     "tests/common/control_loopback_capture.py", ".github/scripts/check.py"):
            with self.subTest(name=name), patch.dict(self.files, {name: b"text"}):
                self.check_limits(self.archive(), "outside")

    def test_shipped_links(self):
        guide = "docs/public/platform-validation.md"
        self.files[guide] = b"""# Heading
# Heading
# Heading
> ## **More** _with_ `code` and [links](#heading)
[again](#heading-1) [third](#heading-2) [formatted](#more-with-code-and-links)
[home]: ../../README.md#start
> - 1. [read][nested]
>
>      [nested]: <../../README.md?view=1#start> "title"
> - ~~~sh
>   [example](missing)
>   # Fake
>   ~~~
`` ` [fake](missing) ` ``
[example](a(b).md "balanced")
![image](<a(b).md>)
[explicit](../../README.md#custom)
"""
        self.files["docs/public/a(b).md"] = b""
        self.files["README.md"] = b"""# Start
<a href="#start">go</a>
<span id="custom"></span><a name='named'></a>
[guide](docs/public/platform-validation.md) [web](https://example.org)

Setext
======
[text](#setext) [named](#named) <img src="README.md">
"""
        self.expected_links = 14
        self.check_limits(self.archive())
        for link in (b"[bad](../platforms.csv)", b"[bad]: <../../../README.md>",
                     b"[bad](/README.md)", b"[bad](?query)", b"[bad](%zz)",
                     b"[bad](../../Cargo.toml#start)", b"[bad](..%5cREADME.md)",
                     b'<img src="missing">', b'<a href="broken>',
                     b"~~~\n# Fake\n~~~\n[bad](#fake)", b"`# Fake`\n[bad](#fake)"):
            with self.subTest(link=link):
                self.files[guide] = link
                self.check_limits(self.archive(), "invalid package link")

    def test_source_matched_broken_links_in_both_commands(self):
        guide = "docs/public/managed-instances.md"
        self.files["README.md"] = b"# Start"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            checkout = root / "source"
            checkout.mkdir()
            env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
            env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org",
                     "-c", "commit.gpgSign=false", *args], cwd=checkout, env=env, text=True).strip()

            git("init", "-q")
            for name, data in self.files.items():
                if name not in (".cargo_vcs_info.json", "Cargo.toml.orig"):
                    path = checkout / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
            self.files["Cargo.toml.orig"] = self.files["Cargo.toml"]
            (checkout / guide).parent.mkdir(parents=True)
            for link in (b"[jump](#never-existed)", b"[other](../../README.md#never-existed)",
                         b"[query](../../README.md?x#absent)",
                         b"> [Related][missing]\n>\n> [missing]: missing-in-quote.md",
                         b"1. - [missing]: missing-in-list.md",
                         b'<a href="missing-file.md">test</a>',
                         b"[escape](%2e%2e/../../README.md)"):
                self.files[guide] = link
                (checkout / guide).write_bytes(link)
                git("add", ".")
                git("commit", "-qm", "Synthetic broken link")
                self.data["source"], self.data["tree"] = git("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
                self.files[".cargo_vcs_info.json"] = json.dumps({"git": {"sha1": self.data["source"]}}).encode()
                package = root / "candidate.crate"
                package.write_bytes(self.archive())
                binding = root / "metadata.json"
                binding.write_text(json.dumps(self.data))
                for mode in ("--check-archive-bounds", "--check-package"):
                    with self.subTest(link=link, mode=mode):
                        result = subprocess.run(
                            [sys.executable, "-B", "-S", SCRIPT, mode, package, "--metadata", binding],
                            cwd=checkout, env=env, capture_output=True, text=True)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("invalid package link", result.stderr)

    def test_member_boundary(self):
        for i in range(998 - len(self.files)):
            self.files[f"src/file{i}.rs"] = b""
        self.check_limits(self.archive())
        self.files["src/extra.rs"] = b""
        self.check_limits(self.archive(), "unpacked")

    def test_compressed_boundary(self):
        content = self.archive().ljust(2_097_151, bytes(1))
        self.check_limits(content)
        self.check_limits(content + bytes(1), "input exceeds")

    def test_unpacked_boundary(self):
        self.files["src/fill.rs"] = b"x" * (8_388_607 - sum(map(len, self.files.values())))
        self.check_limits(self.archive())
        self.files["src/fill.rs"] += b"x"
        self.check_limits(self.archive(), "unpacked")

    def test_unsafe_paths(self):
        for name, reason in (("src/LIB.rs", "duplicate"), ("src/../lib.rs", "unexpected")):
            with patch.dict(self.files, {name: b""}):
                self.check_limits(self.archive(), reason)

    def test_archive_git_blob_mismatch(self):
        content = self.archive()
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / "input.crate"
            package.write_bytes(content)
            def reference(command, **kwargs):
                output = Path(command[-1]) / "package"
                output.mkdir()
                (output / "verysync-sidecar-0.1.2.crate").write_bytes(content)
            git = [os.fsencode(Path.cwd()), f'{self.data["source"]}\n{self.data["tree"]}'.encode(),
                   b"", b"100644 blob " + b"0" * 40 + b"\tsrc/lib.rs\0"]
            with patch.object(subprocess, "check_output", side_effect=git), patch.object(subprocess, "run", reference):
                with self.assertRaisesRegex(ValueError, "Git blob"):
                    release.verify_local_package(self.data, package)


class Publication(unittest.TestCase):
    def test_get_only_retry(self):
        for code, payload, count in ((502, None, 3), (503, None, 3), (504, None, 3),
                                     (403, None, 1), (502, {}, 1)):
            error = subprocess.CompletedProcess([], 1, "", f"gh: error (HTTP {code})")
            with patch.object(subprocess, "run", return_value=error) as call, patch.object(release.time, "sleep"):
                with self.assertRaises(RuntimeError):
                    release.github("fixture", payload)
                self.assertEqual(call.call_count, count)

    def test_publish_requires_dispatch(self):
        data = metadata()
        with patch.dict(os.environ, GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="push",
                        GITHUB_REPOSITORY=data["repository"]), patch.object(release, "github") as api:
            with self.assertRaises(ValueError):
                release.publish(data)
            api.assert_not_called()

    def test_tag_depth_and_sparse_index(self):
        data = metadata()
        tag = {"object": {"type": "tag", "sha": "d" * 40}}
        commit = {"object": {"type": "commit", "sha": data["source"]}}
        with patch.object(release, "github", side_effect=[tag] * 4 + [commit]):
            self.assertEqual(release.tag_target(data["repository"], "v0.1.2"), data["source"])
        row = dict(vers=data["version"], name=data["crate"], cksum=data["package_sha256"], yanked=False)
        with patch.object(release, "public_bytes", return_value=json.dumps(row).encode()):
            release.verify_sparse_index(data)
            with self.assertRaises(ValueError):
                release.verify_sparse_index(dict(data, package_sha256="0" * 64))

    def test_registry_requires_owner_publisher_and_downloaded_bytes(self):
        data = metadata()
        owner = {"login": "AresJef", "id": 448021}
        record = {"num": data["version"], "checksum": data["package_sha256"],
                  "published_by": owner, "yanked": False}
        responses = [json.dumps({"version": record}).encode(), json.dumps({"users": [owner]}).encode(),
                     b"downloaded"]
        def inspect(item, path):
            self.assertEqual(item, data)
            self.assertEqual(path.read_bytes(), b"downloaded")
        with patch.object(release, "public_bytes", side_effect=responses), patch.object(
                release, "verify_local_package", side_effect=inspect) as check:
            release.verify_published_registry(data)
            check.assert_called_once()
        for bad in (dict(record, published_by={}), dict(record, checksum="0" * 64)):
            with self.assertRaises(ValueError):
                release.validate_registry(data, bad)
        with patch.object(release, "public_bytes", side_effect=[responses[0], b'{"users":[]}']):
            with self.assertRaises(ValueError):
                release.verify_published_registry(data)

    def test_publish_checks_before_creation_and_never_moves_tag(self):
        data = metadata()
        data["reuse_baseline"] = {"source": "d" * 40, "tree": "e" * 40, "version": "0.1.1"}
        runs = {}
        for lane, ref in data["candidate_runs"].items():
            reused = lane in release.HEAVY
            ref["origin"] = "reused" if reused else "fresh"
            runs[lane] = dict(ref, head_sha="d" * 40 if reused else data["source"],
                              tested_at="2026-11-16T00:00:00Z")
        self.enterContext(patch.dict(os.environ, GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="workflow_dispatch",
                                     GITHUB_REPOSITORY=data["repository"]))
        self.enterContext(patch.object(subprocess, "check_output", return_value=data["source"] + "\n" + data["tree"]))
        self.enterContext(patch.object(release, "verify_candidate_actions", return_value=runs))
        self.enterContext(patch.object(release, "verify_published_registry"))
        sparse = self.enterContext(patch.object(release, "verify_sparse_index"))
        writes = []
        def api(path, payload=None, optional=False):
            if payload is None:
                return None
            sparse.assert_called()
            writes.append(payload)
            return dict(payload, html_url="https://example.invalid/release")
        self.enterContext(patch.object(release, "github", side_effect=api))
        with patch.object(release, "tag_target", return_value="f" * 40), self.assertRaises(ValueError):
            release.publish(data)
        self.assertFalse(writes)
        with patch.object(release, "tag_target", side_effect=[None, data["source"]]), patch("builtins.print"):
            release.publish(data)
        self.assertEqual(writes[0], {"ref": "refs/tags/v0.1.2", "sha": data["source"]})
        body = writes[1]["body"]
        self.assertEqual(body.count("/attempts/2"), 9)
        for text in ("QEMU", "Alpine", "2026-11-16", "fresh", "reused", data["reuse_baseline"]["source"]):
            self.assertIn(text, body)
