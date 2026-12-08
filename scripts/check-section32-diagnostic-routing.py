#!/usr/bin/env python3
"""Fail closed on new or unclear Actions routes for the diagnostic branch."""
import argparse
import json
from pathlib import Path
import re
import subprocess

BRANCH = "ci/section32-diag-20261208"
WORKFLOW = "section32-targeted-diagnostic.yml"
SLOTS = {
    "package": ("ubuntu-24.04", 10, ()),
    "windows": ("windows-11-arm", 55, ("package",)),
    "linux": ("ubuntu-24.04", 60, ("package",)),
}
GATE = "github.repository == 'AresJef/verysync-sidecar' && github.run_attempt == 1 && github.event.created && !github.event.deleted"


def parse(path):
    data = subprocess.check_output([
        "/usr/bin/ruby", "-rpsych", "-rjson", "-e",
        "h=Psych.safe_load(File.read(ARGV[0])); h['on']=h.delete(true) if h.key?(true); print JSON.generate(h)",
        str(path),
    ])
    return json.loads(data)


def glob_regex(pattern):
    # The frozen repository uses literal branch names and slash-aware star globs.
    if any(c in pattern for c in ("?", "+", "[", "{", "\\")):
        raise ValueError(f"unsupported Actions route pattern {pattern!r}")
    parts = re.split(r"(\*\*|\*)", pattern)
    return re.compile("".join(".*" if bit == "**" else "[^/]*" if bit == "*" else re.escape(bit)
                              for bit in parts))


def matches(branch, patterns):
    allowed = False
    for entry in patterns:
        excluding = entry.startswith("!")
        if glob_regex(entry[1:] if excluding else entry).fullmatch(branch):
            allowed = not excluding
    return allowed


def could_push(events, branch):
    if isinstance(events, str):
        events = [events]
    if isinstance(events, list):
        events = dict.fromkeys(events)
    if not isinstance(events, dict):
        raise ValueError("unrecognized Actions event syntax")
    if {"workflow_run", "create", "check_suite", "repository_dispatch"} & events.keys():
        raise ValueError("potential secondary trigger needs explicit review")
    if "push" not in events:
        return False
    event = events["push"] or {}
    if not isinstance(event, dict):
        raise ValueError("unrecognized push route")
    if set(event) - {"branches", "branches-ignore", "tags", "tags-ignore", "paths", "paths-ignore"}:
        raise ValueError("unsupported push filter")
    if "branches" in event:
        return matches(branch, event["branches"])
    if "branches-ignore" in event:
        return not matches(branch, event["branches-ignore"])
    if {"tags", "tags-ignore"} & event.keys():
        return False
    # Path constraints cannot grant a safely excluded branch.
    return True


def audit(workflows):
    admitted = {}
    rejected = {}
    for file in sorted(list(workflows.glob("*.yml")) + list(workflows.glob("*.yaml"))):
        workflow = parse(file)
        jobs = workflow["jobs"]
        if not could_push(workflow["on"], BRANCH):
            rejected[file.name] = {
                "event_excludes_branch": True,
                "static_or_dynamic_matrix_jobs_excluded_before_evaluation": [
                    job for job, options in jobs.items() if "strategy" in options
                ],
            }
            continue
        if file.name != WORKFLOW:
            raise ValueError(f"unexpected workflow can claim this push: {file.name}")
        if workflow["on"] != {"push": {"branches": [BRANCH]}} or set(jobs) != set(SLOTS):
            raise ValueError("the diagnostic workflow does not have the sole approved route and three jobs")
        for name, (runner, minutes, predecessors) in SLOTS.items():
            job = jobs[name]
            needs = job.get("needs", [])
            if isinstance(needs, str):
                needs = [needs]
            condition = GATE if name == "package" else "github.run_attempt == 1"
            if (job["runs-on"], job["timeout-minutes"], tuple(needs), job["if"]) != (
                    runner, minutes, predecessors, condition):
                raise ValueError(f"runner, cap, dependency or attempt gate differs for {name}")
            if {"strategy", "uses", "continue-on-error"} & job.keys():
                raise ValueError(f"job {name} has an extra execution route")
            for step in job["steps"]:
                use = step.get("uses")
                if use and not re.fullmatch(r"actions/(checkout|setup-python)@[0-9a-f]{40}", use):
                    raise ValueError(f"unexpected nested action in {name}")
            admitted[name] = {"runner": runner, "maximum_minutes": minutes, "needs": needs}
    if set(admitted) != set(SLOTS):
        raise ValueError("the diagnostic workflow is missing")
    return {"branch": BRANCH, "admitted": admitted, "excluded": rejected, "first_created_push_minutes": 125,
            "deleted_branch_minutes": 0, "later_or_ordinary_same_branch_push_minutes": 0,
            "re_run_attempt_minutes": 0, "reusable_workflow_enrollment": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.directory), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
