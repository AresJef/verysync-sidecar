#!/usr/bin/env python3
"""Fail closed on new or unclear Actions routes for the diagnostic branch."""
import argparse
import json
from pathlib import Path
import re
import subprocess

BRANCH = "ci/section32-diag-20261208"
WORKFLOW = "section32-targeted-diagnostic.yml"
PARENT = "857f25096465b7e3f84b220aa1d5228ca96d9a21"
REPO = "AresJef/verysync-sidecar"
REF = f"refs/heads/{BRANCH}"
SLOTS = {
    "package": ("ubuntu-24.04", 10, ()),
    "windows_handshake": ("windows-11-arm", 10, ("package",)),
    "linux_handshake": ("ubuntu-24.04", 10, ("package",)),
    "verify": ("ubuntu-24.04", 10, ("package", "windows_handshake", "linux_handshake")),
    "windows_witness": ("windows-11-arm", 55, ("package", "verify")),
}
ATTEMPT = "github.run_attempt == 1"
GATE = (
    f"github.repository == '{REPO}' && github.ref == '{REF}' && {ATTEMPT} && "
    f"!github.event.created && !github.event.deleted && !github.event.forced && github.event.before == '{PARENT}'"
)
VERIFY = (
    f"always() && !cancelled() && {ATTEMPT} && needs.package.result == 'success' && "
    "needs.windows_handshake.result == 'failure' && needs.linux_handshake.result == 'success' && "
    "needs.windows_handshake.outputs.handshake_outcome == 'failure' && "
    "needs.linux_handshake.outputs.handshake_outcome == 'success' && "
    "needs.windows_handshake.outputs.upload_outcome == 'success' && "
    "needs.linux_handshake.outputs.upload_outcome == 'success'"
)
WITNESS = (
    f"always() && !cancelled() && {ATTEMPT} && needs.package.result == 'success' && "
    "needs.verify.result == 'success' && needs.verify.outputs.admitted == 'true'"
)
UPLOAD = ("always() && !cancelled() && steps.admit.outcome == 'success' && "
          "steps.admit.outputs.upload_allowed == 'true'")
RECHECK = "always() && !cancelled()"
UPLOAD_NAMES = {"package": "crate", "windows_handshake": "windows-handshake",
                "linux_handshake": "linux-handshake", "windows_witness": "windows-witness"}
ACTIONS = {
    "actions/checkout": "d23441a48e516b6c34aea4fa41551a30e30af803",
    "actions/setup-python": "ece7cb06caefa5fff74198d8649806c4678c61a1",
    "actions/upload-artifact": "b7c566a772e6b6bfb58ed0dc250532a479d7789f",
    "actions/download-artifact": "37930b1c2abaa49bbe596cd826c3c89aef350131",
}
ARTIFACT_PREFIX = "k5-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}-"


WITNESS_COMMAND = "scripts/section32-windows-witness-probe.py"
WITNESS_RUN = r'''mkdir -p "$RUNNER_TEMP/section32-a/evidence"
code=0
(
  rustup toolchain install "$TOOLCHAIN" --profile minimal &&
  cargo +"$TOOLCHAIN" fetch --locked &&
  python -B scripts/section32-windows-witness-probe.py \
    "$RUNNER_TEMP/k3-package/verysync-sidecar-0.1.2.crate" \
    "$RUNNER_TEMP/section32-a/private-witness" \
    "$RUNNER_TEMP/section32-a/evidence" "$TOOLCHAIN"
) || code=$?
printf '{"stage":"windows-witness","exit":%s}\n' "$code" >"$RUNNER_TEMP/section32-a/evidence/exit-windows-witness.json"
exit "$code"
'''


def witness_route_controls(job):
    steps = job["steps"]
    index, = [index for index, step in enumerate(steps) if WITNESS_COMMAND in step.get("run", "")]
    consumer = steps[index]
    step_variants = {
        "probe_skipped_by_if": {**consumer, "if": "${{ false }}"},
        "probe_exit_hardcoded": {**consumer, "run": consumer["run"].replace(
            '"$code" >', '0 >', 1)},
    }
    variants = {name: {**job, "steps": [*steps[:index], variant, *steps[index + 1:]]}
                for name, variant in step_variants.items()}
    variants.update({f"job_default_shell_{shell}": {**job, "defaults": {"run": {"shell": shell}}}
                     for shell in ("pwsh", "cmd")})
    for name, variant in variants.items():
        try:
            audit_job_overrides("windows_witness", variant)
            audit_artifact_step("windows_witness", variant)
        except ValueError:
            continue
        raise ValueError(f"Windows witness route mutation was accepted: {name}")
    return sorted(variants)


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
            "verify": "success", "admitted": True, "cancelled": False,
            "windows_step": "failure", "linux_step": "success", "uploads": True}
    cases = {
        "ordinary_fast_forward": (base, good, 95),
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
        "windows_failed_before_handshake": (base, {**good, "windows_step": "skipped"}, 30),
        "handshake_upload_refused": (base, {**good, "uploads": False}, 30),
    }
    results = {}
    for name, (event, observed, limit) in cases.items():
        jobs = []
        if event == base:
            jobs.append("package")
            if observed["package"] == "success":
                jobs.extend(("windows_handshake", "linux_handshake"))
                if (observed["windows_handshake"] == "failure"
                        and observed["linux_handshake"] == "success" and not observed["cancelled"]
                        and observed["windows_step"] == "failure" and observed["linux_step"] == "success"
                        and observed["uploads"]):
                    jobs.append("verify")
                    if observed["verify"] == "success" and observed["admitted"]:
                        jobs.append("windows_witness")
        minutes = sum(SLOTS[job][1] for job in jobs)
        if minutes != limit:
            raise ValueError(f"incorrect approved runner budget for {name}")
        results[name] = {"jobs": jobs, "maximum_minutes": minutes}
    return results



def audit_artifact_step(name, job):
    steps = job["steps"]
    uploads = [i for i, step in enumerate(steps)
               if step.get("uses", "").startswith("actions/upload-artifact@")]
    if name == "verify":
        final = steps[-1]
        if (uploads or job["outputs"] != {"admitted": "${{ steps.receipts.outputs.admitted }}"}
                or final.get("id") != "receipts"
                or "section32-diagnostic-package.py verify " not in final.get("run", "")):
            raise ValueError("independent prerequisite for the Windows witness differs")
        return
    if len(uploads) != 1 or uploads[0] < 2:
        raise ValueError(f"expected one bounded upload in {name}")
    index = uploads[0]
    upload = steps[index]
    seal_step, admission = steps[index - 2:index]
    upload_config = {
        "name": ARTIFACT_PREFIX + UPLOAD_NAMES[name],
        "path": "${{ steps.admit.outputs.upload_path }}",
        "compression-level": 0, "retention-days": 1, "if-no-files-found": "error",
    }
    if name.endswith("_handshake"):
        steps_by_id = {step.get("id"): step for step in steps if step.get("id")}
        expected = {"handshake_outcome": "${{ steps.handshake.outcome }}",
                    "upload_outcome": "${{ steps.upload.outcome }}"}
        if (job["outputs"] != expected or steps_by_id.get("upload") != upload
                or "section32-diagnostic-package.py handshake " not in steps_by_id.get("handshake", {}).get("run", "")
                or "continue-on-error" in steps_by_id["handshake"]):
            raise ValueError(f"actual step outcomes are not bound in {name}")
    if name == "windows_witness":
        consumers = [(position, step) for position, step in enumerate(steps)
                     if WITNESS_COMMAND in step.get("run", "")]
        if len(consumers) != 1:
            raise ValueError("the Windows witness must run one owned consumer driver")
        position, consumer = consumers[0]
        if (position != index - 3 or {"if", "uses", "continue-on-error", "shell"} & consumer.keys()
                or consumer["run"] != WITNESS_RUN):
            raise ValueError("the Windows witness does not retain its Bash exit status")
    if upload.get("if") != UPLOAD or upload.get("with") != upload_config:
        raise ValueError(f"upload is not limited to one admitted file in {name}")
    raw_path = ("k3-crate" if name == "package" else
                "k3-handshake" if name.endswith("_handshake") else "section32-a")
    lane = "windows" if name == "windows_witness" else name
    seal_command = (f'python -B scripts/section32-diagnostic-evidence.py seal {lane} '
                    f'"$RUNNER_TEMP/{raw_path}" "$RUNNER_TEMP/k5-upload"')
    admit_command = (f'python -B scripts/section32-diagnostic-evidence.py admit {lane} '
                     '"$RUNNER_TEMP/k5-upload"')
    if (seal_step.get("id"), seal_step.get("if"), seal_step.get("run")) != (
            "seal_artifact", RECHECK, seal_command):
        raise ValueError(f"sealing step differs in {name}")
    if (admission.get("id"), admission.get("if"), admission.get("run")) != (
            "admit", RECHECK, admit_command):
        raise ValueError(f"last-byte admission step differs in {name}")
    if admission.get("env") != {
        "SECTION32_SEALED_SHA256": "${{ steps.seal_artifact.outputs.sealed_sha256 }}",
        "SECTION32_SEAL_OUTCOME": "${{ steps.seal_artifact.outcome }}",
    } or {"continue-on-error", "uses", "shell"} & (set(seal_step) | set(admission)):
        raise ValueError(f"admission does not verify its own sealing result in {name}")


def audit_job_overrides(name, job):
    if {"strategy", "uses", "continue-on-error", "defaults"} & job.keys():
        raise ValueError(f"job {name} has an extra execution route")
    if any("shell" in step for step in job["steps"]):
        raise ValueError(f"job {name} overrides the workflow Bash shell")


def audit(workflows):
    admitted, excluded = {}, {}
    witness_mutations = []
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
            raise ValueError("the dedicated workflow does not have the five-job independent diagnostic route")
        if workflow.get("concurrency") != {
                "group": "section32-targeted-diagnostic", "cancel-in-progress": False}:
            raise ValueError("the diagnostic route changes in-progress run cancellation")
        if workflow.get("permissions") != {"contents": "read"}:
            raise ValueError("the dedicated workflow requests unexpected token permissions")
        if workflow.get("defaults") != {"run": {"shell": "bash"}}:
            raise ValueError("the diagnostic workflow must retain the Bash shell")
        for name, (runner, minutes, predecessors) in SLOTS.items():
            job = jobs[name]
            needs = job.get("needs", [])
            if isinstance(needs, str):
                needs = [needs]
            condition = {"package": GATE, "verify": VERIFY, "windows_witness": WITNESS}.get(name, ATTEMPT)
            if (job["runs-on"], job["timeout-minutes"], tuple(needs), job["if"]) != (
                    runner, minutes, predecessors, condition):
                raise ValueError(f"runner, cap, dependency or attempt gate differs for {name}")
            audit_job_overrides(name, job)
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
            audit_artifact_step(name, job)
            if name == "windows_witness":
                witness_mutations = witness_route_controls(job)
            admitted[name] = {"runner": runner, "maximum_minutes": minutes, "needs": needs}
    if set(admitted) != set(SLOTS):
        raise ValueError("the diagnostic workflow is missing")
    return {"branch": BRANCH, "parent": PARENT, "admitted": admitted, "excluded": excluded,
            "scenarios": scenarios(), "reusable_workflow_enrollment": 0,
            "rejected_witness_mutations": witness_mutations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.directory), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
