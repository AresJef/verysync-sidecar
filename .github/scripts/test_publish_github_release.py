"""Exercise release planning, hosted evidence and publication without network access."""

from copy import deepcopy
from hashlib import sha256
import importlib.util
import io
import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import test_release_domains as domains
from test_check_test_hygiene import check_linked_helpers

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
        "source": "a" * 40, "tree": "b" * 40, "version": "0.2.1",
        "publisher": "AresJef", "publisher_id": 448021, "package_sha256": "c" * 64,
        "candidate_runs": {lane: {"id": n, "attempt": 2}
                           for n, lane in enumerate(release.ACTION_WORKFLOWS, 1)},
    }


class ReleaseHelpers(unittest.TestCase):
    helpers = ("markdown_links.py", "release_domains.py", "check-control-candidate-compatibility.py",
               "consumer_harness.py", "run-native-shard.py", "libtest_verify.py")

    def test_linked_helpers(self):
        check_linked_helpers(self, SCRIPT.name, self.helpers, "--help")

    def test_isolated_import_and_invalid_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / ".github/scripts"
            scripts.mkdir(parents=True)
            for name in (SCRIPT.name, *self.helpers):
                shutil.copyfile(SCRIPT.with_name(name), scripts / name)

            result = subprocess.run([sys.executable, "-I", "-B", "-S", scripts / SCRIPT.name, "--help"],
                                    cwd=root, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)

            probe = """
import importlib.util
import sys
spec = importlib.util.spec_from_file_location("release", sys.argv[1])
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
print(len(release.engine_jobs(sys.argv[2], "HEAD")))
assert "libtest_verify" not in sys.modules
"""

            def run(*flags):
                return subprocess.run([sys.executable, *flags, "-B", "-S", "-c", probe,
                                       scripts / SCRIPT.name, ROOT],
                                      cwd=root, capture_output=True, text=True, timeout=15)

            marker = root / "imported"
            mark = f"open({str(marker)!r}, 'w').close()\n"
            (root / "libtest_verify.py").write_text(mark, "utf-8")
            for flags in ((), ("-I",)):
                result = run(*flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "29")
                self.assertFalse(marker.exists())

            for name in self.helpers:
                path = scripts / name
                path.write_text(mark + path.read_text("utf-8"), "utf-8")

            def rejected(path):
                result = run("-I")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f"{path.relative_to(root).as_posix()}:1 [link]", result.stderr)
                self.assertFalse(marker.exists())

            for path in (scripts.parent, scripts, *(scripts / name for name in self.helpers)):
                target = root / "original"
                path.rename(target)
                path.symlink_to(target, target_is_directory=target.is_dir())
                rejected(path)
                path.unlink()
                target.rename(path)
            helper = scripts / "consumer_harness.py"
            helper.unlink()
            rejected(helper)
            helper.mkdir()
            rejected(helper)

    def test_verified_dependency_bindings_are_restored(self):
        existing = {"consumer_harness": object(), "libtest_verify": object()}
        with patch.dict(sys.modules, existing):
            isolated = load(SCRIPT)
            self.assertEqual(len(isolated.engine_jobs(ROOT, "HEAD")), 29)
            self.assertEqual(isolated.compat.comparison_plan("0.3.0").baseline, "0.2.0")
            for name, previous in existing.items():
                self.assertIs(sys.modules[name], previous)

    def test_reference_labels_in_paragraphs(self):
        source = """[`Path`][]
[`Path`]: guide.md
[read
more][missing]
[another][two
words]
[broken

label][ignored]
[inline](guide(a).md "[a][b]") [more](<[c][d]>)
"""
        definitions, references = release.markdown_links.reference_labels(source)
        self.assertEqual(definitions, {"path"})
        self.assertEqual(references, {"path", "missing", "two words"})

    def test_multiline_definitions_only_extend_governance_checks(self):
        source = """[Guide][Test Label] [Test
Label][]

[test label]: guide.md
[test
label]:
  <other&amp;guide.md> "Title"
"""
        anchors, links, definitions, references = release.markdown_links.governance_document(source)
        self.assertEqual((anchors, links), (set(), ["guide.md", "other&guide.md"]))
        self.assertEqual(definitions, {"test label"})
        self.assertEqual(references, definitions)
        self.assertEqual(release.markdown_links.markdown_document(source), (set(), ["guide.md"]))
        files = {"README.md": source.encode(), "guide.md": b""}
        self.assertEqual(release.check_package_links(files),
                         {"checked_markdown_files": 2, "checked_relative_links": 1})

    def test_reference_labels_are_separate_from_package_counts(self):
        source = """[First   LABEL]: guide.md
[guide][first label] [First Label][] [other][missing] [typo][]
`[hidden][code]`
~~~
[fenced]: ignored.md
[ignored][fenced]
~~~
"""
        definitions, references = release.markdown_links.reference_labels(source)
        self.assertEqual(definitions, {"first label"})
        self.assertEqual(references, {"first label", "missing", "typo"})
        files = {"README.md": source.encode(), "guide.md": b""}
        self.assertEqual(release.check_package_links(files),
                         {"checked_markdown_files": 2, "checked_relative_links": 1})


class HostedEvidence(unittest.TestCase):
    def setUp(self):
        self.data = metadata()
        self.base = {"source": "d" * 40, "tree": "e" * 40, "version": "0.2.0"}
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
        self.replies[path + "/attempts/1"] = dict(self.replies[path], run_attempt=1)
        jobs = [{**SUCCESS, "name": name, "id": ref["id"] * 1000 + n, "runner_id": 42, "head_sha": source,
                 "run_id": ref["id"], "run_attempt": 2,
                 "steps": [dict(SUCCESS, name=step) for step in steps]}
                for n, (name, steps) in enumerate(self.roster[lane].items(), 1)]
        first = [dict(job, id=job["id"] + 100, run_attempt=1) for job in jobs]
        self.replies[path + "/attempts/1/jobs?per_page=100&page=1"] = {"total_count": len(first), "jobs": first}
        self.jobs[lane] = jobs
        self.replies[path + "/attempts/2/jobs?per_page=100&page=1"] = {"total_count": len(jobs), "jobs": jobs}

    def respond(self, path, *, headers=None):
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
        self.assertEqual(len(counts), 10)
        self.assertEqual(sum(row["required_jobs"] for row in counts.values()), 61)
        self.assertEqual({lane: row["required_jobs"] for lane, row in counts.items()}, {
            "contracts": 3, "quality": 2, "hygiene": 1, "package": 1, "release_contracts": 1,
            "platform": 15, "resources": 6, "windows_amd64_packets": 2, "windows_arm64_packets": 1,
            "engine": 29,
        })
        return counts

    def test_unregistered_candidates_refused_before_hosted_queries(self):
        for version in ("0.1.1", "0.1.2", "0.1.99", "0.4.0"):
            for origin in ("fresh", "reused"):
                with self.subTest(version=version, origin=origin):
                    self.github.reset_mock()
                    self.proof.reset_mock()
                    data = deepcopy(self.data) if origin == "reused" else metadata()
                    data["version"] = version
                    if origin == "reused":
                        data["reuse_baseline"]["version"] = version.rsplit(".", 1)[0] + ".0"
                    release.validate_metadata(data)
                    with self.assertRaises(ValueError):
                        release.verify_candidate_actions(data)
                    self.github.assert_not_called()
                    self.proof.assert_not_called()

    def test_package_comparison_tracks_the_candidate_line(self):
        del self.data["reuse_baseline"]
        for lane in release.HEAVY:
            self.data["candidate_runs"][lane]["origin"] = "fresh"
            self.add_run(lane)
        job, = self.jobs["package"]
        steps = job["steps"]
        comparison = steps[3]
        self.assertIn("pinned 0.2.0 baseline", comparison["name"])
        future = dict(comparison, name=comparison["name"].replace("0.2.0", "0.3.0"))
        for version in ("0.2.1", "0.3.0"):
            self.data["version"] = version
            self.verify()
            with patch.dict(comparison, future), self.assertRaisesRegex(ValueError, "required step"):
                self.verify()
        self.data["version"] = "0.3.1"
        with self.assertRaisesRegex(ValueError, "published 0.3.0 pin"):
            self.verify()
        with patch.dict(release.compat.BASELINES, {"0.3.0": ("a" * 40, "b" * 64, "c" * 64)}):
            with self.assertRaisesRegex(ValueError, "required step"):
                self.verify()
            steps[3] = future
            self.verify()
            for invalid in (steps[:3] + steps[4:], steps + [future],
                            steps[:3] + [dict(future, conclusion="skipped")] + steps[4:]):
                with patch.dict(job, steps=invalid), self.assertRaisesRegex(ValueError, "required step"):
                    self.verify()

    def test_full_attempts_and_mixed_fresh_heavy(self):
        self.data["candidate_runs"]["platform"]["origin"] = "fresh"
        self.add_run("platform")
        self.replies[self.paths["quality"]].update(event="push", head_branch="ci/release/test")
        result = self.verify()
        self.assertEqual(result["platform"]["head_sha"], self.data["source"])
        self.assertEqual(result["resources"]["head_sha"], self.base["source"])
        self.assertEqual([call.args[0].split("/actions/runs/")[-1]
                          for call in self.github.call_args_list[-len(self.paths):]],
                         [str(ref["id"]) for ref in self.data["candidate_runs"].values()])
        for path in self.paths.values():
            self.assertEqual(sum(c.args[0].endswith("/" + path) for c in self.github.call_args_list), 2)

    def test_fresh_and_workflow_steps(self):
        del self.data["reuse_baseline"]
        repo_version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
        self.data["version"] = repo_version
        baseline = release.compat.comparison_plan(repo_version).baseline
        (job_name, required), = self.roster["package"].items()
        package_steps = tuple(
            re.sub(r"pinned [0-9.]+ baseline", f"pinned {baseline} baseline", step)
            for step in required
        )
        self.assertEqual(len(package_steps), 8)
        self.roster["package"] = {job_name: package_steps}
        for lane, ref in self.data["candidate_runs"].items():
            ref.pop("origin", None)
            self.add_run(lane)
            workflow = (ROOT / ".github/workflows" / release.ACTION_WORKFLOWS[lane]).read_text()
            if lane == "package":
                comparisons = re.findall(r"^      - name: (Compare candidate API .+)$", workflow, re.M)
                expected, = (step for step in package_steps if step.startswith("Compare candidate API "))
                self.assertEqual(comparisons, [expected])
            for steps in self.roster[lane].values():
                for step in steps:
                    self.assertIn("      - name: " + step + "\n", workflow)
        release.validate_metadata(self.data, "all")
        self.verify()
        job, = self.jobs["package"]
        for step in job["steps"]:
            others = [entry for entry in job["steps"] if entry != step]
            for invalid in (others, others + [dict(step, name=step["name"] + " renamed")]):
                with self.subTest(step=step["name"], count=len(invalid)), patch.dict(job, steps=invalid):
                    with self.assertRaisesRegex(ValueError, "required step"):
                        self.verify()
        self.proof.assert_not_called()

    def test_release_contracts_require_fresh_candidate_push_or_dispatch(self):
        lane = "release_contracts"
        self.assertEqual(self.roster[lane], {
            "Release metadata contracts": ("Run release metadata and repository contract tests",),
        })
        run = self.replies[self.paths[lane]]
        run.update(event="push", head_branch="ci/release/test")
        self.assertEqual(self.verify()[lane]["head_sha"], self.data["source"])
        for item, change in (
            (run, {"event": "pull_request"}),
            (run, {"head_sha": self.base["source"]}),
            (self.jobs[lane][0], {"steps": []}),
            (self.jobs[lane][0], {"conclusion": "skipped"}),
        ):
            with self.subTest(change=change), patch.dict(item, change), self.assertRaises(ValueError):
                self.verify()

    def test_required_hygiene_steps(self):
        job = self.jobs["hygiene"][0]
        for name in ("Check test inventory", "Check test hygiene", "Check public input and error contracts"):
            self.assertIn(name, release.CANDIDATE_ACTION_JOBS["hygiene"]["hygiene"])
            others = [step for step in job["steps"] if step["name"] != name]
            step = dict(SUCCESS, name=name)
            for replacements in ([], [step, step], [dict(step, name=name + " renamed")],
                                 [dict(step, conclusion="failure")], [dict(step, conclusion="skipped")],
                                 [dict(step, status="in_progress")]):
                with self.subTest(step=name, replacements=replacements), patch.dict(job, steps=others + replacements):
                    with self.assertRaisesRegex(ValueError, f"required step: hygiene / {name}$"):
                        self.verify()

    def test_metadata_refusals(self):
        with self.assertRaises(ValueError):
            release.validate_metadata(self.data, "all")
        for mutate in (
            lambda m: m["candidate_runs"].pop("quality"),
            lambda m: m["candidate_runs"].update(extra={"id": 99, "attempt": 1}),
            lambda m: m["candidate_runs"]["quality"].update(origin="reused"),
            lambda m: m["candidate_runs"]["release_contracts"].update(origin="reused"),
            lambda m: m["candidate_runs"]["engine"].update(id=1),
            lambda m: m["candidate_runs"]["engine"].update(attempt=True),
            lambda m: m["candidate_runs"]["engine"].update(attempt=0),
            lambda m: m["candidate_runs"]["engine"].update(attempt=-1),
            lambda m: m["reuse_baseline"].update(version="0.3.0"),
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
        self.replies["actions/runs/50876156576/attempts/1"] = dict(
            SUCCESS, id=50876156576, run_attempt=1, head_sha=source, conclusion="failure" if failed else "success")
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
            self.replies[f"{path}/attempts/{attempt}"] = dict(run, conclusion="failure")
        ref["attempt"] = run["run_attempt"] = 4
        fourth = [dict(job, id=40000 + n, run_attempt=4) for n, job in enumerate(self.jobs[lane])]
        self.replies[path + "/attempts/4/jobs?per_page=100&page=1"] = {"total_count": len(fourth), "jobs": fourth}
        with self.assertRaisesRegex(ValueError, "attempt budget"):
            self.verify()

    def history(self, lane, conclusions):
        ref = self.data["candidate_runs"][lane]
        ref.update(id=51493469031, attempt=len(conclusions) + 1)
        self.add_run(lane)
        path = self.paths[lane]
        run = self.replies[path]
        run["run_attempt"] = ref["attempt"]
        attempts = []
        for attempt, conclusion in enumerate([*conclusions, "success"], 1):
            key = f"{path}/attempts/{attempt}"
            self.replies[key] = dict(run, run_attempt=attempt, conclusion=conclusion)
            jobs = [dict(job, id=100000 * attempt + n, run_attempt=attempt)
                    for n, job in enumerate(self.jobs[lane])]
            self.replies[key + "/jobs?per_page=100&page=1"] = {"total_count": len(jobs), "jobs": jobs}
            attempts.append(jobs)
        return attempts

    def capacity(self, job):
        # Sanitized evidence shape from GitHub Actions run 51493469031.
        cid = job["id"]
        path = f"check-runs/{cid}"
        job.update(conclusion="cancelled", runner_id=None, runner_name="", steps=[],
                   check_run_url=f"https://api.github.com/repos/{self.data['repository']}/{path}")
        check = dict(id=cid, head_sha=job["head_sha"], app={"slug": "github-actions"},
                     status="completed", conclusion="cancelled", output={"annotations_count": 3})
        notice = dict(path=".github", annotation_level="notice", message=(
            "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times."))
        annotations = [dict(path=".github", annotation_level="failure", message=(
            "The job was not acquired by Runner of type hosted even after multiple attempts")), notice, notice.copy()]
        self.replies[path] = check
        self.replies[path + "/annotations?per_page=100&page=1"] = annotations
        return check, annotations

    def test_hosted_capacity_and_real_failure_budget(self):
        first, second, final = self.history("quality", ["failure", "failure"])
        self.capacity(first[0])
        self.capacity(second[0])
        result = self.verify()["quality"]
        self.assertEqual((result["exempt_attempts"], result["exempt_no_runner_jobs"],
                          result["non_exempt_attempts"], result["non_exempt_failures"]), (2, 2, 1, 0))
        first, second, third, final = self.history("quality", ["failure", "cancelled", "failure"])
        for job in first:
            job["conclusion"] = "failure"
        self.capacity(second[0])
        third[0]["conclusion"] = "timed_out"
        result = self.verify()["quality"]
        self.assertEqual((result["non_exempt_attempts"], result["non_exempt_failures"]), (3, 2))
        second[1]["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "attempt budget"):
            self.verify()

    def test_mixed_failure_excludes_capacity_from_receipt(self):
        first, final = self.history("quality", ["failure"])
        self.capacity(first[0])
        first[1]["conclusion"] = "failure"
        result = self.verify()["quality"]
        self.assertEqual((result["exempt_attempts"], result["non_exempt_failures"],
                          result["exempt_no_runner_jobs"]), (0, 1, 0))

    def test_already_green_reruns_consume_attempts(self):
        self.history("quality", ["success"] * 4)
        with self.assertRaisesRegex(ValueError, "attempt budget"):
            self.verify()

    def test_check_identity_counts_and_annotation_pages(self):
        first, final = self.history("quality", ["failure"])
        job = first[0]
        check, annotations = self.capacity(job)
        for change in (dict(id=0), dict(app={"slug": "other"}), dict(head_sha="f" * 40),
                       dict(status="queued"), dict(conclusion="failure"), dict(output={}),
                       *(dict(output={"annotations_count": n}) for n in (True, -1, 2, 4))):
            with self.subTest(change=change), patch.dict(check, change), self.assertRaises(ValueError):
                self.verify()
        for url in ("https://example.invalid/check-runs/1", job["check_run_url"] + "?redirect=1",
                    job["check_run_url"].replace("AresJef", "another")):
            with patch.dict(job, check_run_url=url), self.assertRaises(ValueError):
                self.verify()
        check["output"]["annotations_count"] = 101
        annotations.extend([annotations[1]] * 97)
        last = f"check-runs/{job['id']}/annotations?per_page=100&page=2"
        self.replies[last] = []
        with self.assertRaises(ValueError):
            self.verify()
        self.replies[last] = [annotations[1]]
        first[1].update({k: job[k] for k in ("check_run_url", "conclusion", "runner_id", "runner_name", "steps")})
        self.github.reset_mock()
        self.assertEqual(self.verify()["quality"]["exempt_no_runner_jobs"], 2)
        reads = [call.args[0] for call in self.github.call_args_list if "/check-runs/" in call.args[0]]
        self.assertEqual(len(reads), 3)
        self.assertTrue(all(path.startswith("repos/AresJef/verysync-sidecar/check-runs/") for path in reads))
        self.assertEqual(len(set(reads)), 3)

    def test_check_and_annotation_read_failures_are_fatal(self):
        first, final = self.history("quality", ["failure"])
        self.capacity(first[0])
        for code in (403, 404, 429):
            for suffix in ("", "/annotations?per_page=100&page=1"):
                failed = f"/check-runs/{first[0]['id']}{suffix}"

                def respond(path, **kwargs):
                    if path.endswith(failed):
                        raise RuntimeError(f"HTTP {code}")
                    return self.respond(path, **kwargs)

                with self.subTest(code=code, suffix=suffix), patch.object(release, "github", side_effect=respond):
                    with self.assertRaises(RuntimeError):
                        self.verify()

    def test_capacity_requires_explicit_empty_runner_name_for_fourth_attempt(self):
        first, second, third, final = self.history("quality", ["failure", "cancelled", "failure"])
        first[0]["conclusion"] = "failure"
        third[0]["conclusion"] = "timed_out"
        job = second[0]
        self.capacity(job)
        del job["runner_name"]
        for change in ({}, dict(runner_name=" \t"), dict(runner_name=False)):
            with self.subTest(change=change), patch.dict(job, change), self.assertRaisesRegex(
                    ValueError, "attempt budget"):
                self.verify()
        for name in (None, ""):
            with patch.dict(job, runner_name=name):
                audit = self.verify()["quality"]
                self.assertEqual((audit["exempt_attempts"], audit["non_exempt_failures"]), (1, 2))

    def test_unproven_cancellations_consume_budget(self):
        first, final = self.history("quality", ["failure"])
        job = first[0]
        check, annotations = self.capacity(job)
        for change in (dict(steps=[dict(SUCCESS, name="Start")]), dict(runner_id=2), dict(runner_id=False),
                       dict(runner_name="owned"), dict(status="queued")):
            with self.subTest(change=change), patch.dict(job, change):
                self.assertEqual(self.verify()["quality"]["non_exempt_failures"], 1)
        for item, change in ((annotations[0], dict(path="other")), (annotations[0], dict(annotation_level="warning")),
                             (annotations[1], dict(annotation_level="failure")),
                             (annotations[1], dict(annotation_level="warning")),
                             (annotations[2], dict(title="Manually stopped")),
                             (annotations[2], dict(raw_details="Cancelled by user")),
                             (annotations[2], dict(message="Superseded by newer request"))):
            with self.subTest(change=change), patch.dict(item, change):
                self.assertEqual(self.verify()["quality"]["exempt_attempts"], 0)

    def unexpanded_engine(self, jobs):
        catalog = next(job for job in jobs if job["name"] == release.CATALOG)
        # GitHub returned the literal display name in run 50802049557, job 156796886471.
        placeholders = [dict(catalog, id=catalog["id"] + offset,
                             name="${{ matrix.package }} / ${{ matrix.shard }}", conclusion="skipped",
                             steps=[], labels=[], runner_id=None, runner_name=None)
                        for offset in (100, 101, 102)]
        page = self.replies[f'{self.paths["engine"]}/attempts/{catalog["run_attempt"]}/jobs?per_page=100&page=1']
        page.update(jobs=[catalog, *placeholders], total_count=4)
        return page, catalog, placeholders

    def test_engine_placeholder_and_expanded_skips(self):
        first, final = self.history("engine", ["failure"])
        page, catalog, placeholders = self.unexpanded_engine(first)
        self.capacity(catalog)
        placeholder = placeholders[0]
        placeholder["runner_id"] = 0
        result = self.verify()["engine"]
        self.assertEqual(result["listed_jobs"], 33)
        self.assertEqual((result["exempt_attempts"], result["exempt_no_runner_jobs"],
                          result["non_exempt_attempts"], result["non_exempt_failures"]), (1, 1, 1, 0))
        self.assertEqual(result["artifact_catalog_job_id"], next(
            job["id"] for job in final if job["name"] == release.CATALOG))
        self.assertEqual(set(result["job_attempts"]), set(self.roster["engine"]))
        self.assertEqual(result["rerun_jobs"], [release.CATALOG])
        with patch.dict(final[-1], name=placeholder["name"]), self.assertRaises(ValueError):
            self.verify()
        for change in (dict(name="native-other"), dict(name=release.CATALOG), dict(labels=["linux"]),
                       dict(runner_id=False), dict(runner_id=42), dict(runner_name="hosted"),
                       dict(steps=[SUCCESS]), dict(conclusion="success"), dict(id=placeholders[1]["id"]),
                       dict(tree_sha="f" * 40), dict(id=catalog["id"])):
            with self.subTest(change=change), patch.dict(placeholder, change), self.assertRaises(ValueError):
                self.verify()
        with patch.dict(placeholder):
            del placeholder["runner_name"]
            with self.assertRaises(ValueError):
                self.verify()
            placeholder["runner_name"] = " "
            with self.assertRaises(ValueError):
                self.verify()
            placeholder["runner_name"] = ""
            self.assertEqual(self.verify()["engine"]["exempt_attempts"], 1)
        for matrix in ("native-macos-wave1", "native-macos-wave2"):
            with patch.dict(placeholder, name=matrix), self.assertRaises(ValueError):
                self.verify()
        for matrix in ("native-macos-amd64", "native-macos-arm64"):
            with patch.dict(placeholder, name=matrix):
                self.assertEqual(self.verify()["engine"]["exempt_attempts"], 1)
        shard = next(job for job in first if job["name"].startswith("linux-amd64-standard / "))
        with patch.dict(placeholder, name=shard["name"]):
            self.assertEqual(self.verify()["engine"]["exempt_attempts"], 1)
        placeholder["name"] = "native"
        page.update(jobs=[placeholder, catalog, shard], total_count=3)
        with self.assertRaises(ValueError):
            self.verify()

    def test_engine_placeholder_capacity(self):
        first, final = self.history("engine", ["failure"])
        page, catalog, placeholders = self.unexpanded_engine(first)
        self.capacity(catalog)
        shards = [next(job for job in first if job["name"] in names) for names in release.MATRICES.values()]
        extra = dict(placeholders[0], id=catalog["id"] + 103)
        for expanded in range(4):
            jobs = [catalog, *shards[:expanded], *placeholders[:3 - expanded]]
            with self.subTest(expanded=expanded):
                page.update(jobs=jobs, total_count=len(jobs))
                self.assertEqual(self.verify()["engine"]["exempt_attempts"], 1)
                page.update(jobs=[*jobs, extra], total_count=len(jobs) + 1)
                with self.assertRaises(ValueError):
                    self.verify()
        named = dict(extra, name="native")
        page.update(jobs=[catalog, named, *placeholders], total_count=5)
        with self.assertRaises(ValueError):
            self.verify()
        page.update(jobs=[catalog, named, dict(placeholders[0], name="native")], total_count=3)
        with self.assertRaises(ValueError):
            self.verify()

    def test_unexpanded_engine_failure_budget(self):
        first, final = self.history("engine", ["failure"])
        page, catalog, placeholders = self.unexpanded_engine(first)
        catalog["conclusion"] = "failure"
        result = self.verify()["engine"]
        self.assertEqual((result["exempt_attempts"], result["exempt_no_runner_jobs"],
                          result["non_exempt_attempts"], result["non_exempt_failures"]), (0, 0, 2, 1))
        with patch.dict(placeholders[0], name="native"):
            self.assertEqual(self.verify()["engine"]["non_exempt_failures"], 1)
        with patch.dict(placeholders[0], runner_id=42), self.assertRaises(ValueError):
            self.verify()
        for jobs in self.history("engine", ["failure"] * 3)[:-1]:
            page, catalog, placeholders = self.unexpanded_engine(jobs)
            catalog["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "candidate attempt budget exceeded"):
            self.verify()

    def test_cancelled_engine_placeholder_consumes_attempt(self):
        first, final = self.history("engine", ["cancelled"])
        page, catalog, placeholders = self.unexpanded_engine(first)
        self.capacity(catalog)
        placeholders[0]["conclusion"] = "cancelled"
        result = self.verify()["engine"]
        self.assertEqual((result["exempt_attempts"], result["exempt_no_runner_jobs"],
                          result["non_exempt_attempts"], result["non_exempt_failures"]), (0, 0, 2, 1))
        placeholders[-1]["labels"] = ["linux"]
        with self.assertRaises(ValueError):
            self.verify()

    def test_only_direct_dependents_can_skip(self):
        first, second, third, final = self.history("engine", ["failure"] * 3)
        self.capacity(next(job for job in first if job["name"] == release.CATALOG))
        second[0]["conclusion"] = third[0]["conclusion"] = "failure"
        for host in (job for job in first if " / " not in job["name"] and job["name"] != release.CATALOG):
            with patch.dict(host, conclusion="skipped", runner_id=None, runner_name="", steps=[]), self.assertRaisesRegex(
                    ValueError, "attempt budget"):
                self.verify()
        self.assertTrue(any(job["name"].startswith("Linux host effects") for job in first))

    def test_only_wire_depends_on_windows_fixture(self):
        lane = "windows_amd64_packets"
        first, final = self.history(lane, ["failure"])
        fixture, wire = first
        build = "Build the same SDK source on native Windows AMD64"
        without_build = [step for step in final[1]["steps"] if step["name"] != build]
        with patch.dict(final[1], steps=without_build), self.assertRaises(ValueError):
            self.verify()
        self.capacity(fixture)
        wire.update(conclusion="skipped", steps=[], runner_id=None, runner_name="")
        self.assertEqual(self.verify()[lane]["exempt_attempts"], 1)
        with patch.dict(wire):
            del wire["runner_name"]
            self.assertEqual(self.verify()[lane]["non_exempt_failures"], 1)
            wire["runner_name"] = " "
            self.assertEqual(self.verify()[lane]["non_exempt_failures"], 1)
            wire["runner_name"] = None
            self.assertEqual(self.verify()[lane]["exempt_attempts"], 1)
        self.capacity(wire)
        fixture.update(conclusion="skipped", steps=[], runner_id=None, runner_name="")
        self.assertEqual(self.verify()[lane]["non_exempt_failures"], 1)

    def test_unrelated_skip_is_a_real_failure(self):
        first, final = self.history("quality", ["failure"])
        self.capacity(first[0])
        first[1].update(conclusion="skipped", steps=[], runner_id=0, runner_name=None)
        self.assertEqual(self.verify()["quality"]["non_exempt_failures"], 1)

    def test_release_contracts_skips_consume_the_attempt_budget(self):
        lane = "release_contracts"
        for failures in (2, 3):
            *prior, _ = self.history(lane, ["failure"] * failures)
            for job, in prior:
                job.update(conclusion="skipped", steps=[], runner_id=0, runner_name=None)
            if failures == 2:
                self.assertEqual(self.verify()[lane]["non_exempt_failures"], 2)
            else:
                with self.assertRaisesRegex(ValueError, "attempt budget"):
                    self.verify()

    def test_historical_run_and_job_identity(self):
        first, final = self.history("quality", ["failure"])
        run = self.replies[self.paths["quality"] + "/attempts/1"]
        for change in (dict(id=2), dict(run_attempt=True), dict(head_sha="f" * 40), dict(status="queued")):
            with patch.dict(run, change), self.assertRaises(ValueError):
                self.verify()
        for change in (dict(id=True), dict(id=0), dict(id=final[0]["id"]), dict(run_id=2), dict(run_attempt=True),
                       dict(name="unexpected"), dict(name=first[1]["name"]), dict(head_sha="f" * 40)):
            with patch.dict(first[0], change), self.assertRaises(ValueError):
                self.verify()

    def test_job_pagination_and_counts(self):
        path = "actions/runs/123/attempts/1/jobs?per_page=100&page="
        self.replies[path + "1"] = dict(total_count=101, jobs=[dict(id=i) for i in range(1, 101)])
        last = self.replies[path + "2"] = dict(total_count=101, jobs=[dict(id=101)])
        self.assertEqual(len(release.candidate_attempt_jobs("actions/runs/123", 1, 101)), 101)
        for change in (dict(total_count=100), dict(jobs=[]), dict(jobs=[dict(id=1)])):
            with patch.dict(last, change), self.assertRaises(ValueError):
                release.candidate_attempt_jobs("actions/runs/123", 1, 101)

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
        self.github.side_effect = lambda url, **kwargs: next(responses) if url.endswith("/" + path) else self.respond(url)
        with self.assertRaises(ValueError):
            self.verify()


class ArtifactRetention(unittest.TestCase):
    LIMITS = {"relay": (1, 3), "light_log": (1, 1), "report": (3, 7), "candidate_package": (3, 7)}

    def definitions(self, root):
        for suffix in ("yml", "yaml"):
            yield from (root / ".github/workflows").glob("*." + suffix)
            yield from (root / ".github/actions").rglob("action." + suffix)

    # Consume complete quoted scalars before considering a separated hash a
    # comment. Reject unmatched quotes instead of guessing where a scalar ends.
    QUOTED = re.compile(r"""'(?:''|[^'])*'|"(?:\\.|[^"\\])*["]""")
    # Only open quotes at YAML separators. An apostrophe in a plain
    # word must not consume the opening quote of a later flow-map value.
    TOKEN = re.compile(
        r"""(?<![^\s:,\[{])(?:""" + QUOTED.pattern + r"""|['"]"""
        r"""|(?P<reference>&(?!&(?:\s|$))|\*(?![.*]))(?=[^\s,\[\]{}]))|(?<!\S)#.*"""
    )
    RUN = re.compile(r"""^( *(?:- +)?)(?:run|'run'|"run") *:[ \t]*(.*)$""")

    def yaml_content(self, workflow, *, reject_references=False):
        lines = []
        block_indent = None
        for line in workflow.splitlines():
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            if block_indent is not None and indent > block_indent:
                # Literal script text has its own quoting and comment rules.
                lines.append(line.rstrip())
                continue
            block_indent = None
            run = self.RUN.match(line)
            for token in self.TOKEN.finditer(line):
                if token[0].startswith("#"):
                    line = line[:token.start()]
                    break
                if token.lastgroup == "reference":
                    # A run value can itself be an alias, but subsequent shell
                    # arguments are not YAML nodes. Glob prefixes *. and ** are
                    # harmless because their corresponding anchors are forbidden.
                    shell_argument = run and token.start() > run.start(2) and not run[2].startswith("!")
                    if reject_references and not shell_argument:
                        self.fail("Use explicit YAML nodes for upload inventory: " + line)
                else:
                    self.assertGreater(len(token[0]), 1, line)
            if line.strip():
                lines.append(line.rstrip())
                if run and re.fullmatch(r"[|>](?:[+-]?[1-9]?|[1-9][+-])", line[run.start(2):].strip()):
                    block_indent = len(run[1])
        return "\n".join(lines)

    def artifact_name(self, value):
        if value.startswith(("'", '"')):
            self.assertIsNotNone(self.QUOTED.fullmatch(value), value)
            if value.startswith("'"):
                return value[1:-1].replace("''", "'")
            try:
                return json.loads(value)
            except ValueError:
                self.fail(f"Unsupported quoted upload name {value!r}")
        self.assertNotRegex(value, r"""['"]$""")
        return value

    def check_release_policy(self, workflow, *, publish):
        # Accept only the repository's explicit block form. A second event,
        # permission map or job must never hide in alternate YAML syntax.
        content = self.yaml_content(workflow, reject_references=True)
        header, separator, steps = content.partition("\n    steps:\n")
        self.assertTrue(separator and steps)
        for line in steps.splitlines():
            self.assertTrue(line.startswith("      "), line)
        if publish:
            # Normalize only single-line display text in the two unbound fields.
            def display_field(match):
                key, value = match.groups()
                if not self.QUOTED.fullmatch(value):
                    self.assertNotRegex(value, r"""^[!&*|>{}\[\],%@`'"\s]|^[-?:](?:\s|$)|:(?:\s|$)""")
                return key + " <display>"

            header = re.sub(r"(?m)^(        description:|    name:) +(.+)$", display_field, header)
            expected = """name: Release
on:
  workflow_dispatch:
    inputs:
      metadata_json:
        description: <display>
        required: true
        type: string
permissions: {}
concurrency:
  group: release-${{ github.ref }}
  cancel-in-progress: false
jobs:
  publish:
    name: <display>
    if: github.repository == 'AresJef/verysync-sidecar' && github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch' && inputs.metadata_json != ''
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
      actions: read
      checks: read"""
        else:
            paths = """    paths:
      - .github/workflows/release-contracts.yml
      - .github/workflows/release.yml
      - .github/scripts/**
      - .github/native-shards.json"""
            expected = """name: Release contracts
on:
  push:
    branches: [main, 'ci/release/**']
{paths}
  pull_request:
{paths}
  workflow_dispatch:
permissions:
  contents: read
concurrency:
  group: release-contracts-${{ github.ref }}
  cancel-in-progress: false
jobs:
  contracts:
    name: Release metadata contracts
    runs-on: ubuntu-24.04
    timeout-minutes: 5""".replace("{paths}", paths)
        self.assertEqual(header, expected)

    def check_permissions(self, path, workflow):
        # Include quoted keys and values, inline maps, event lists and split scalars.
        content = self.yaml_content(workflow)
        # Removing quotes must not turn fragments such as 're''ad' into a grant.
        for match in re.finditer(r"""(?i)\b(permissions|actions|contents)['"]?\s*:\s*""", content):
            value = content[match.end():]
            if value.startswith(("'", '"')):
                scalar = self.QUOTED.match(value)
                self.assertIsNotNone(scalar, value)
                self.assertRegex(scalar[0], r"""^(['"])[a-zA-Z-]+\1$""")
                self.assertRegex(value[scalar.end():], r"^[ \t]*(?:[,}\n]|$)")
            else:
                self.assertNotRegex(value, r"""^[^\s,{}]+['"]""")
        content = content.replace('"', "").replace("'", "").lower()
        self.assertNotRegex(content, r"\bworkflow_run\b")
        self.assertNotRegex(content, r"\bpermissions\s*:\s*(?:write-all\b|[!&*|>])")
        for key, value in re.findall(r"\b(actions|contents)\s*:\s*([^\s,}]+)", content):
            permitted = {"read", "none"}
            if key == "contents" and path == ".github/workflows/release.yml":
                permitted.add("write")
            self.assertIn(value, permitted)

    def check_uploads(self, workflow, roles=None):
        # Count references independently so unsupported YAML cannot silently skip a step.
        content = self.yaml_content(workflow, reject_references=True)
        candidates = content.lower().count("actions/upload-artifact")
        uploads = 0
        found = set()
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
            value = re.fullmatch(r"""(['"]?)([1-9][0-9]?)\1""", values[0])
            self.assertIsNotNone(value, step)
            lower, upper = 1, 14
            if roles is not None:
                names = re.findall(rf"""(?m)^{child_indent}(?:name|'name'|"name") *: *(.*)$""", block)
                self.assertEqual(len(names), 1, step)
                name = self.artifact_name(names[0])
                self.assertIn(name, roles)
                self.assertNotIn(name, found)
                found.add(name)
                self.assertIn(roles[name], self.LIMITS)
                lower, upper = self.LIMITS[roles[name]]
            self.assertTrue(lower <= int(value[2]) <= upper, step)
            uploads += 1
        self.assertEqual(uploads, candidates, "Use one literal upload reference per block step")
        if roles is not None:
            self.assertEqual(found, set(roles))
        return uploads

    def test_all_workflow_uploads_have_bounded_retention(self):
        workflows = ROOT / ".github/workflows"
        platform = workflows / "production-continuity-platform.yml"
        inventory = {
            workflows / "engine-tests.yml": {"native-frozen-package": "candidate_package"},
            workflows / "windows-sdk-wire.yml": {"windows-hyperv-sdk-peer-without-engine": "relay"},
            workflows / "production-continuity.yml": {"production-continuity-package": "relay"},
            platform: {
                "${{ steps.transfer.outputs.artifact_name }}": "relay",
                "production-calibration-evidence-${{ inputs.package }}-a${{ github.run_attempt }}": "report",
                "production-continuity-${{ inputs.package }}-a${{ github.run_attempt }}": "report",
            },
            workflows / "packet-qos-validation.yml": {
                "owned-packet-class-${{ matrix.package }}-${{ github.run_id }}-a${{ github.run_attempt }}": "report",
            },
            workflows / "resource-collection.yml": {
                "native-resources-${{ matrix.package }}-a${{ github.run_attempt }}": "report",
                "native-resources-macos-amd64-standard-a${{ github.run_attempt }}": "report",
            },
        }
        count = 0
        for path in sorted(self.definitions(ROOT)):
            with self.subTest(path=path):
                workflow = path.read_text(encoding="utf-8")
                if path == platform:
                    # The relay uses a step output. Check its source name as well.
                    self.assertIn(
                        "ARTIFACT_NAME: production-continuity-inputs-${{ inputs.package }}-a${{ github.run_attempt }}",
                        [line.strip() for line in self.yaml_content(workflow).splitlines()],
                    )
                count += self.check_uploads(workflow, inventory.get(path, {}))
        self.assertEqual(count, 9)

    def test_permissions_across_workflows_and_actions(self):
        paths = list(self.definitions(ROOT))
        for filename in ("release.yml", "release-contracts.yml"):
            workflow = ROOT / ".github/workflows" / filename
            self.assertIn(workflow, paths)
            self.check_release_policy(workflow.read_text(encoding="utf-8"), publish=filename == "release.yml")
        for path in paths:
            with self.subTest(path=path):
                self.check_permissions(path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8"))

    def release_dispatch(self, workflow):
        match = re.search(r"^on:\n.*?(?=\n+permissions:)", workflow, re.M | re.S)
        self.assertIsNotNone(match)
        return match[0]

    def test_release_display_copy_and_dispatch_spacing(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        dispatch = self.release_dispatch(workflow)
        for spacing in ("\n", "\n\n\n"):
            variant = re.sub(r"\n+permissions:", spacing + "permissions:", workflow)
            self.assertEqual(self.release_dispatch(variant), dispatch)
            self.check_release_policy(variant, publish=True)
        for field, text in (
            ("        description:", "Candidate metadata (stable, credential-free)."),
            ("    name:", "Publish GitHub release"),
        ):
            pattern = "^" + field + " .*?$"
            for value in (text, f'"{text}"', f"'{text}'"):
                variant, count = re.subn(pattern, field + " " + value, workflow, flags=re.M)
                self.assertEqual(count, 1)
                self.check_release_policy(variant, publish=True)
            for value in ("|", ">-", "{push: true}", "[push]", "!tag text", "&title text", "*title",
                          "'unfinished", '"unfinished', '"closed" extra', "text: mapping"):
                variant = re.sub(pattern, field + " " + value, workflow, flags=re.M)
                with self.subTest(field=field, value=value), self.assertRaises(AssertionError):
                    self.check_release_policy(variant, publish=True)

    def test_release_rejects_extra_triggers_and_permission_changes(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        dispatch = self.release_dispatch(workflow)
        for event in ("push", "pull_request", "pull_request_target", "schedule", "workflow_call", "workflow_run"):
            for trigger in (
                f"{dispatch}\n  {event}:", f'{dispatch}\n  "{event}" :',
                f"'on' : [workflow_dispatch, {event}]",
                f"on: {{workflow_dispatch: {{}}, {event}: {{}}}}", f"on:\n  - workflow_dispatch\n  - {event}",
                f"events: &events [workflow_dispatch, {event}]\non: *events",
            ):
                with self.subTest(trigger=trigger), self.assertRaises(AssertionError):
                    self.check_release_policy(workflow.replace(dispatch, trigger, 1), publish=True)
        for old, new in (
            ("permissions: {}", "permissions: write-all"),
            ("permissions: {}", "permissions:\n  contents: write"),
            ("permissions: {}", "'permissions' : {contents: write}"),
            ("      checks: read", "      checks: write"),
            ("      actions: read", ""),
            ("      contents: write", "      contents: read"),
            ("  publish:", "  other:\n    permissions: {contents: write}\n  publish:"),
        ):
            self.assertIn(old, workflow)
            with self.subTest(new=new), self.assertRaises(AssertionError):
                self.check_release_policy(workflow.replace(old, new), publish=True)

    def test_discovery_and_forbidden_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = {root / ".github" / name for name in (
                "workflows/a.yaml", "workflows/b.yml", "actions/build/action.yml", "actions/a/b/action.yaml")}
            for path in paths:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            self.assertEqual(set(self.definitions(root)), paths)
        for path in (".github/workflows/release.yml", ".github/workflows/release.yaml",
                     ".github/actions/build/action.yml"):
            for rule in ("permissions: write-all", "permissions: {actions: write}",
                         "permissions: &all write-all", "permissions: {actions: *grant}",
                         "permissions:\n  'actions': \"write\"", "on: [push, workflow_run]", "on:\n  workflow_run:"):
                for prefix in ("", "jobs:\n  build:\n    "):
                    with self.subTest(path=path, rule=rule, prefix=prefix), self.assertRaises(AssertionError):
                        self.check_permissions(path, prefix + rule.replace("\n", "\n    "))
            write = "jobs:\n  publish:\n    permissions:\n      contents: write"
            if path == ".github/workflows/release.yml":
                self.check_permissions(path, write)
            else:
                for rule in (write, "permissions: { 'contents': 'write' }"):
                    with self.assertRaises(AssertionError):
                        self.check_permissions(path, rule)

    def test_quoted_hash_cannot_hide_events_or_writes(self):
        path = ".github/workflows/demo.yml"
        for quote in ("'", '"'):
            event = f'"on": {{push: {{paths: [{quote}docs/Issue #123.md{quote}]}}, workflow_run: {{workflows: [CI]}}}}'
            job = f"jobs:\n  build: {{name: {quote}Build #1{quote}, permissions: {{actions: write, contents: write}}}}"
            for text in (event + "\n" + job, event, job.replace(", contents: write", ""),
                         job.replace("actions: write, ", ""), job.replace("{actions: write, contents: write}", "write-all")):
                with self.subTest(text=text), self.assertRaises(AssertionError):
                    self.check_permissions(path, text + " # trailing")
            self.check_permissions(path, f"name: {quote}Build #1{quote} # workflow_run, actions: write")
        with self.assertRaises(AssertionError):
            self.check_permissions(path, "build: {name: team's job, label: 'Job #1', actions: write}")
        for rule in ("permissions: !!str write-all", "actions: !custom read", "contents: !!str read",
                     "permissions: 'read-all", 'actions: "read', "contents: read'",
                     "actions: 're''ad'", "permissions: 'read-all'junk", 'contents: "re"ad'):
            with self.subTest(rule=rule), self.assertRaises(AssertionError):
                self.check_permissions(path, rule)

    def test_exact_quoted_upload_names_and_comments(self):
        step = ("jobs:\n  archive:\n    steps:\n      - uses: actions/upload-artifact@v6\n"
                "        with:\n          name: {} # trailing\n          path: logs\n          retention-days: 3\n")
        for literal, name in (('"example #2"', "example #2"), ("'example #2'", "example #2"),
                              ("'team''s #2'", "team's #2"), (r'"build \\ \" #2"', 'build \\ " #2')):
            with self.subTest(literal=literal):
                with self.assertRaises(AssertionError):
                    self.check_uploads(step.format(literal), {"example": "relay"})
                self.assertEqual(self.check_uploads(step.format(literal), {name: "relay"}), 1)
        for literal in ("'example", 'example"', '"example"extra', "'example\""):
            with self.subTest(literal=literal), self.assertRaises(AssertionError):
                self.check_uploads(step.format(literal), {"example": "relay"})

    def test_upload_inventory_rejects_yaml_reuse(self):
        step = ("      - name: Report\n        uses: actions/upload-artifact@v6\n"
                "        with:\n          name: evidence\n          retention-days: 3\n")
        workflow = "jobs:\n  observe:\n    steps:\n"
        probe = "  probe:\n    steps:\n"
        roles = {"evidence": "report"}
        self.assertEqual(self.check_uploads(workflow + step, roles), 1)
        anchored = step.replace("- name:", "- &report\n        name:")
        for first, second in ((anchored, "      - *report\n"), (step, step)):
            with self.subTest(second=second), self.assertRaises(AssertionError):
                self.check_uploads(workflow + first + probe + second, roles)
        for node in ("- &report", "- *report", "steps: &shared", "steps: *shared",
                     "probe: *observe", "<<: *upload", "steps: [*a]", "run: *script"):
            with self.subTest(node=node), self.assertRaises(AssertionError):
                self.check_uploads(node, {})

    def test_upload_inventory_allows_globs_quotes_and_shell(self):
        workflow = """on:
  push:
    paths: ['**/*.rs']
  pull_request:
    paths:
      - *.md
      - **/*.rs
  schedule:
    - cron: '0 * * * *'
jobs:
  check:
    if: always() && success()
    name: "a &b *c" # *comment
    steps:
      - run: echo foo && ls *
      - run: echo *pattern &wait
      - run: |
          echo &script *argument
"""
        self.assertEqual(self.check_uploads(workflow, {}), 0)

    def test_role_limits_and_exact_upload_inventory(self):
        upload = "  - uses: actions/upload-artifact@v6\n    with:\n      name: example\n"
        key = "      retention-days: "
        for role, allowed in (("relay", range(1, 4)), ("light_log", (1,)),
                              ("report", range(3, 8)), ("candidate_package", range(3, 8))):
            for days in (*range(9), 14, "01", "-1", "${{ inputs.days }}"):
                with self.subTest(role=role, days=days):
                    step = upload + key + str(days) + "\n"
                    if days in allowed:
                        self.assertEqual(self.check_uploads(step, {"example": role}), 1)
                    else:
                        with self.assertRaises(AssertionError):
                            self.check_uploads(step, {"example": role})
        valid = upload + key + "3\n"
        for invalid in (upload, valid + key + "3\n", valid + valid, upload + valid,
                        valid.replace("example", "unknown"), valid.replace("name:", "other:"),
                        valid.replace("name: example", "name: example\n      name: example"),
                        "  - uses: actions/upload-artifact@v6\n    with: {name: example, retention-days: 3}"):
            with self.subTest(invalid=invalid), self.assertRaises(AssertionError):
                self.check_uploads(invalid, {"example": "relay"})
        for roles in ({}, {"example": "unreviewed"}, {"example": "report", "missing": "relay"}):
            with self.assertRaises(AssertionError):
                self.check_uploads(valid, roles)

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
        version = tomllib.loads(domains.MANIFEST)["package"]["version"]
        with patch.multiple(domains, MANIFEST=domains.MANIFEST.replace(version, "0.2.0"),
                            LOCK=domains.LOCK.replace(version, "0.2.0")):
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
        self.assertEqual(len(full["commands"]), 10)
        for plan in (result, full):
            self.assertIn("release_contracts", plan["waves"][0])
            self.assertTrue(plan["commands"]["release_contracts"].startswith("gh workflow run release-contracts.yml "))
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
        self.files["Cargo.toml"] = b'[package]\nname="verysync-sidecar"\nversion="0.2.1"\n'

    def archive(self):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as tar:
            for name, data in self.files.items():
                member = tarfile.TarInfo(f"verysync-sidecar-{self.data['version']}/" + name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        content = output.getvalue()
        self.data["package_sha256"] = sha256(content).hexdigest()
        return content

    def test_series_guide_must_ship_in_archive(self):
        self.data["version"] = "0.3.0"
        self.files["Cargo.toml"] = self.files["Cargo.toml"].replace(b"0.2.1", b"0.3.0")
        self.files["docs/public/migration-0.1-to-0.2.md"] = b"Historical"
        with self.assertRaisesRegex(ValueError, "migration guide"):
            release.validate_package(self.data, self.archive())
        self.files["docs/public/migration-0.2-to-0.3.md"] = b"Migration"
        self.assertEqual(release.validate_package(self.data, self.archive()), self.files)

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
                (output / "verysync-sidecar-0.2.1.crate").write_bytes(content)
            git = [os.fsencode(Path.cwd()), f'{self.data["source"]}\n{self.data["tree"]}'.encode(),
                   b"", b"100644 blob " + b"0" * 40 + b"\tsrc/lib.rs\0"]
            with patch.object(subprocess, "check_output", side_effect=git), patch.object(subprocess, "run", reference):
                with self.assertRaisesRegex(ValueError, "Git blob"):
                    release.verify_local_package(self.data, package)


class Publication(unittest.TestCase):
    def test_get_only_retry(self):
        for code, payload, count in ((502, None, 3), (503, None, 3), (504, None, 3),
                                     (403, None, 1), (429, None, 1), (502, {}, 1)):
            error = subprocess.CompletedProcess([], 1, f"HTTP/2.0 {code}\r\n\r\n", "fake HTTP 404")
            with patch.object(subprocess, "run", return_value=error) as call, patch.object(release.time, "sleep"):
                with self.assertRaises(RuntimeError):
                    release.github("fixture", payload)
                self.assertEqual(call.call_count, count)

    def test_http_status_and_body_are_authoritative(self):
        for version in ("1.1", "2", "2.0"):
            for newline in ("\r\n", "\n"):
                output = newline.join(["HTTP/1.1 100 Continue", "", f"HTTP/{version} 200 OK",
                                       "Content-Type: application/json", "", '{"id": 1}'])
                result = subprocess.CompletedProcess([], 0, output, "")
                with patch.object(subprocess, "run", return_value=result) as call:
                    self.assertEqual(release.github("fixture"), {"id": 1})
                    self.assertIn("-i", call.call_args.args[0])
        result = subprocess.CompletedProcess([], 1, "HTTP/2.0 404 Not Found\r\n\r\n{}", "")
        with patch.object(subprocess, "run", return_value=result):
            self.assertIsNone(release.github("fixture", optional=True))
            with self.assertRaises(RuntimeError):
                release.github("fixture")
        for output in ("", "garbage HTTP 404\n\n", "HTTP/2 403\n\n{}", "HTTP/2 429\n\n{}",
                       "HTTP/2 200\n\n{", "HTTP/2 200\n\nnull", "HTTP/2 302\n\n{}"):
            result = subprocess.CompletedProcess([], 0, output, "HTTP 404")
            with patch.object(subprocess, "run", return_value=result), self.assertRaises((RuntimeError, ValueError)):
                release.github("fixture", optional=True)

    def test_extra_job_page_refused(self):
        output = 'HTTP/2 200\nLink: <https://example.invalid>; rel="next"\n\n{"jobs":[{"id":1}],"total_count":1}'
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output, "")):
            with self.assertRaises(ValueError):
                release.candidate_attempt_jobs("actions/runs/123", 1)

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
            self.assertEqual(release.tag_target(data["repository"], "v0.2.1"), data["source"])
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

    def publication(self):
        data = metadata()
        data["reuse_baseline"] = {"source": "d" * 40, "tree": "e" * 40, "version": "0.2.0"}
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
        self.writes = []
        self.target = None
        self.record = None
        self.drafts = []
        self.readback = {}
        self.tag = "v" + data["version"]
        self.url = f"https://github.com/{data['repository']}/releases/tag/{self.tag}"

        def api(path, payload=None, optional=False, *, headers=None):
            root = "repos/" + data["repository"]
            if payload is None:
                if path == f"{root}/git/ref/tags/{self.tag}":
                    return {"object": {"type": "commit", "sha": self.target}} if self.target else None
                if path == f"{root}/releases/tags/{self.tag}":
                    if not optional and self.record:
                        return self.record | self.readback
                    return self.record
                if path.startswith(root + "/releases?per_page=100&page="):
                    start = (int(path.split("=")[-1]) - 1) * 100
                    return self.drafts[start:start + 100]
                self.fail(path)
            sparse.assert_called()
            self.writes.append(payload)
            if path == root + "/git/refs":
                self.assertIsNone(self.target)
                self.target = payload["sha"]
                return {"ref": payload["ref"]}
            self.assertEqual(path, root + "/releases")
            self.assertIsNone(self.record)
            self.assertEqual(self.target, data["source"])
            self.record = dict(payload, html_url=self.url, published_at="2026-11-16T00:00:00Z")
            return self.record.copy()

        self.enterContext(patch.object(release, "github", side_effect=api))
        self.enterContext(patch("builtins.print"))
        return data

    def test_publish_checks_before_creation_and_never_moves_tag(self):
        data = self.publication()
        self.target = "f" * 40
        with self.assertRaises(ValueError):
            release.publish(data)
        self.assertFalse(self.writes)
        self.target = None
        release.publish(data)
        self.assertEqual(self.writes[0], {"ref": "refs/tags/v0.2.1", "sha": data["source"]})
        body = self.writes[1]["body"]
        self.assertEqual(body.count("/attempts/2"), 10)
        for lane, ref in data["candidate_runs"].items():
            self.assertIn(f'[{lane}](https://github.com/{data["repository"]}/actions/runs/{ref["id"]}/attempts/2)', body)
        for text in ("QEMU", "Alpine", "2026-11-16", "fresh", "reused", data["reuse_baseline"]["source"]):
            self.assertIn(text, body)
        self.writes.clear()
        release.publish(data)
        self.assertEqual(self.writes, [])
        self.record["name"] = "different"
        with self.assertRaises(ValueError):
            release.publish(data)
        self.assertEqual(self.writes, [])

    def test_draft_on_second_page_prevents_both_writes(self):
        data = self.publication()
        self.drafts = [dict(tag_name=f"v0.0.{i}", draft=False) for i in range(100)]
        self.drafts.append(dict(tag_name=self.tag, draft=True))
        with self.assertRaises(ValueError):
            release.publish(data)
        self.assertEqual(self.writes, [])

    def test_tag_only_recovery_and_canonical_readback(self):
        data = self.publication()
        self.target = data["source"]
        self.readback = dict(name="different")
        with self.assertRaises(ValueError):
            release.publish(data)
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.writes[0]["tag_name"], self.tag)
        self.writes.clear()
        for change in (dict(name="different"), dict(tag_name="other"), dict(body="other"), dict(draft=0),
                       dict(prerelease=True), dict(html_url="https://example.invalid"), dict(published_at="")):
            self.readback = change
            with self.subTest(change=change), self.assertRaises(ValueError):
                release.publish(data)
        self.readback = {}
        release.publish(data)
        with patch.object(release, "tag_target", side_effect=[self.target, self.target, "f" * 40]):
            with self.assertRaises(ValueError):
                release.publish(data)
        self.assertEqual(self.writes, [])
        with patch.object(release, "verify_stable_registry", return_value={}):
            self.assertEqual(release.verify_stable_release(data, None)["release"], self.url)
            self.record["name"] = "other"
            with self.assertRaises(ValueError):
                release.verify_stable_release(data, None)
