#!/usr/bin/env python3
"""Fail closed on new or unclear Actions routes for the diagnostic branch."""
import argparse
import json
from pathlib import Path
import re
import subprocess

BRANCH = "ci/section32-diag-20261208"
WORKFLOW = "section32-targeted-diagnostic.yml"
PARENT = "19702374e2c0111d2e3454bcc9bfc10140ab3e22"
REPO = "AresJef/verysync-sidecar"
REF = f"refs/heads/{BRANCH}"
SLOTS = {
    "package": ("ubuntu-24.04", 10, ()),
    "windows_handshake": ("windows-11-arm", 10, ("package",)),
    "linux_handshake": ("ubuntu-24.04", 10, ("package",)),
    "verify": ("ubuntu-24.04", 10, ("package", "windows_handshake", "linux_handshake")),
    "windows": ("windows-11-arm", 55, ("package", "verify")),
    "linux": ("ubuntu-24.04", 60, ("package", "verify")),
}
ATTEMPT = "github.run_attempt == 1"
GATE = (
    f"github.repository == '{REPO}' && github.ref == '{REF}' && {ATTEMPT} && "
    f"!github.event.created && !github.event.deleted && !github.event.forced && github.event.before == '{PARENT}'"
)
VERIFY = (
    f"always() && !cancelled() && {ATTEMPT} && needs.package.result == 'success' && "
    "needs.windows_handshake.result == 'failure' && needs.linux_handshake.result == 'success'"
)
PRODUCT = (
    f"always() && !cancelled() && {ATTEMPT} && needs.package.result == 'success' && "
    "needs.verify.result == 'success' && needs.verify.outputs.admitted == 'true'"
)
ACTIONS = {
    "actions/checkout": "d23441a48e516b6c34aea4fa41551a30e30af803",
    "actions/setup-python": "ece7cb06caefa5fff74198d8649806c4678c61a1",
    "actions/upload-artifact": "b7c566a772e6b6bfb58ed0dc250532a479d7789f",
    "actions/download-artifact": "37930b1c2abaa49bbe596cd826c3c89aef350131",
}
ARTIFACT_PREFIX = "k5-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}-"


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


def scenarios():
    base = {"repo": REPO, "ref": REF, "attempt": 1, "before": PARENT,
            "created": False, "deleted": False, "forced": False}
    good = {"package": "success", "windows_handshake": "failure", "linux_handshake": "success",
            "verify": "success", "admitted": True, "cancelled": False}
    cases = {
        "ordinary_fast_forward": (base, good, 155),
        "wrong_repo": ({**base, "repo": "example/fork"}, good, 0),
        "wrong_ref": ({**base, "ref": "refs/heads/main"}, good, 0),
        "subsequent_push": ({**base, "before": "0" * 40}, good, 0),
        "created": ({**base, "created": True}, good, 0),
        "deleted": ({**base, "deleted": True}, good, 0),
        "forced": ({**base, "forced": True}, good, 0),
        "rerun": ({**base, "attempt": 2}, good, 0),
        "prepare_failed": (base, {**good, "package": "failure"}, 10),
        "linux_handshake_failed": (base, {**good, "linux_handshake": "failure"}, 30),
        "windows_handshake_unexpected_success": (base, {**good, "windows_handshake": "success"}, 30),
        "cancelled_before_verification": (base, {**good, "cancelled": True}, 30),
        "missing_or_bad_receipt": (base, {**good, "verify": "failure", "admitted": False}, 40),
        "missing_approval_output": (base, {**good, "admitted": False}, 40),
    }
    results = {}
    for name, (event, observed, limit) in cases.items():
        jobs = []
        if event == base:
            jobs.append("package")
            if observed["package"] == "success":
                jobs.extend(("windows_handshake", "linux_handshake"))
                if (observed["windows_handshake"] == "failure"
                        and observed["linux_handshake"] == "success" and not observed["cancelled"]):
                    jobs.append("verify")
                    if observed["verify"] == "success" and observed["admitted"]:
                        jobs.extend(("windows", "linux"))
        minutes = sum(SLOTS[job][1] for job in jobs)
        if minutes != limit:
            raise ValueError(f"incorrect approved runner budget for {name}")
        results[name] = {"jobs": jobs, "maximum_minutes": minutes}
    return results


def audit(workflows):
    admitted, excluded = {}, {}
    files = sorted(list(workflows.glob("*.yml")) + list(workflows.glob("*.yaml")))
    for file in files:
        workflow = parse(file)
        jobs = workflow["jobs"]
        if not could_push(workflow["on"], BRANCH):
            excluded[file.name] = {
                "event_excludes_branch": True,
                "matrix_jobs_excluded_before_evaluation": [
                    job for job, options in jobs.items() if "strategy" in options
                ],
            }
            continue
        if file.name != WORKFLOW:
            raise ValueError(f"unexpected workflow can claim this push: {file.name}")
        if workflow["on"] != {"push": {"branches": [BRANCH]}} or set(jobs) != set(SLOTS):
            raise ValueError("the dedicated workflow does not have the approved route and six jobs")
        if workflow.get("permissions") != {"contents": "read"}:
            raise ValueError("the dedicated workflow requests unexpected token permissions")
        for name, (runner, minutes, predecessors) in SLOTS.items():
            job = jobs[name]
            needs = job.get("needs", [])
            if isinstance(needs, str):
                needs = [needs]
            condition = {"package": GATE, "verify": VERIFY, "windows": PRODUCT, "linux": PRODUCT}.get(name, ATTEMPT)
            if (job["runs-on"], job["timeout-minutes"], tuple(needs), job["if"]) != (
                    runner, minutes, predecessors, condition):
                raise ValueError(f"runner, cap, dependency or attempt gate differs for {name}")
            if {"strategy", "uses", "continue-on-error"} & job.keys():
                raise ValueError(f"job {name} has an extra execution route")
            for step in job["steps"]:
                uses = step.get("uses")
                if not uses:
                    continue
                action, _, pin = uses.partition("@")
                if action not in ACTIONS or pin != ACTIONS[action]:
                    raise ValueError(f"unexpected nested action in {name}")
                config = step["with"]
                if action == "actions/checkout" and config != {"ref": "${{ github.sha }}", "persist-credentials": False}:
                    raise ValueError(f"checkout is not bound to the exact event SHA in {name}")
                if action in ("actions/download-artifact", "actions/upload-artifact"):
                    if not config.get("name", "").startswith(ARTIFACT_PREFIX):
                        raise ValueError(f"artifact name is not bound to the event in {name}")
                if action == "actions/download-artifact" and set(config) != {"name", "path"}:
                    raise ValueError(f"artifact may access a different run in {name}")
                if action == "actions/upload-artifact" and (config["retention-days"] != 1
                        or config["if-no-files-found"] != "error"):
                    raise ValueError(f"artifact retention or failure handling differs in {name}")
            admitted[name] = {"runner": runner, "maximum_minutes": minutes, "needs": needs}
    if set(admitted) != set(SLOTS):
        raise ValueError("the diagnostic workflow is missing")
    return {"branch": BRANCH, "parent": PARENT, "admitted": admitted, "excluded": excluded,
            "scenarios": scenarios(), "reusable_workflow_enrollment": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.directory), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
