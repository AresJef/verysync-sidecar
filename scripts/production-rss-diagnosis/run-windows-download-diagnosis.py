"""Exercise fresh original hosted warm-ups and stop before formal collection."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time


def read_journal(path):
    if not path.is_file():
        return []
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        raw = raw.rpartition(b"\n")[0]
    return [json.loads(line) for line in raw.splitlines()]


def recorded_diagnostics(path):
    problems = []
    conflicts = []
    allowed_prefixes = {"", "test production_reliability::production_reliability_continuous ... "}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        prefix, separator, detail = line.partition("section32_pre_body_failure ")
        if separator and prefix in allowed_prefixes:
            problems.append({"sdk_line": number, "report": json.loads(detail)})
        prefix, separator, detail = line.partition("section32_register_conflict ")
        if separator and prefix in allowed_prefixes:
            matched = re.fullmatch(r"([a-z-]+) (empty|small|medium|large) (32)", detail)
            if matched is None:
                raise ValueError(f"invalid private staging marker at SDK line {number}")
            stage, fixture, error = matched.groups()
            conflicts.append({"sdk_line": number, "stage": stage, "file": fixture, "code": int(error)})
    return problems, conflicts


def run_warmup(source, build, root, log):
    arguments = [
        sys.executable, "-B", str(source / "scripts/run-production-reliability.py"),
        "--scope", "hosted", "--root", str(root), "--build-receipt", str(build),
    ]
    stop_reason = None
    max_wait = time.monotonic() + 970
    with log.open("xb") as raw_log:
        with subprocess.Popen(arguments, cwd=source, stdout=raw_log,
                              stderr=subprocess.STDOUT) as supervisor:
            while supervisor.poll() is None:
                events = read_journal(root / "instruments/events.jsonl")
                if any(row["event"] == "warmup_effects" and row["round"] == 6 for row in events):
                    stop_reason = "six-warmup-groups-completed"
                    break
                if time.monotonic() >= max_wait:
                    stop_reason = "diagnostic-time-limit"
                    break
                time.sleep(0.25)
            if stop_reason:
                (root / "stop").touch()
                try:
                    supervisor.wait(timeout=120)
                except subprocess.TimeoutExpired:
                    supervisor.terminate()
                    supervisor.wait(timeout=20)
                    raise RuntimeError("the owned supervisor did not exit after the warm-up stop")

    exit_record = json.loads((root / "execution.json").read_bytes())
    events = read_journal(root / "instruments/events.jsonl")
    problems, conflicts = recorded_diagnostics(root / "sdk.log")
    if (exit_record["forced"] or exit_record["cleanup_exit"] != 0
            or exit_record["rounds"] != 0 or not exit_record["driver_exit_records"]
            or not exit_record["driver_exit_records"][0]["clean"]
            or exit_record["sampler_exit"] != 0):
        raise RuntimeError("the diagnostic used a formal round or lacked owned cleanup")
    if problems and exit_record["sdk_exit"] == 101 and not exit_record["failure"]:
        outcome = "original-assertion-failed-with-cause"
    elif stop_reason == "six-warmup-groups-completed" and exit_record["sdk_exit"] == 0:
        outcome = "six-groups-completed-without-reproduction"
    else:
        outcome = "inconclusive"
    return {"outcome": outcome, "stop_reason": stop_reason, "sdk_exit": exit_record["sdk_exit"],
            "supervisor_exit": supervisor.returncode, "failures": problems, "registration_errors": conflicts,
            "completed_warmup_groups": sum(row["event"] == "warmup_effects" for row in events),
            "formal_rounds": exit_record["rounds"], "owned_cleanup": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--warmups", type=int, choices=(2, 3), default=2)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    build = args.build.resolve(strict=True)
    root = args.output.resolve()
    expected = runpy.run_path(str(Path(__file__).with_name("run-continuity-rss-diagnostic.py")))
    receipt = json.loads(build.read_bytes())
    git_objects = subprocess.check_output(
        ["git", "-C", str(source), "rev-parse", "HEAD", "HEAD^{tree}"], text=True, timeout=15,
    ).splitlines()
    if git_objects != [expected["CANDIDATE"], expected["CANDIDATE_TREE"]]:
        raise ValueError("wrong source for the Windows warm-up diagnostic")
    if (receipt["commit"], receipt["tree"], receipt["crate_sha256"]) != (
            expected["CANDIDATE"], expected["CANDIDATE_TREE"], expected["PACKAGE"]):
        raise ValueError("wrong candidate build for the Windows warm-up diagnostic")
    with Path(receipt["crate"]).open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != expected["PACKAGE"]:
            raise ValueError("wrong crate for the Windows warm-up diagnostic")
    if subprocess.check_output(["git", "-C", str(source), "status", "--porcelain"], timeout=15):
        raise ValueError("the candidate checkout is dirty")
    root.mkdir(mode=0o700)
    result = {"formal_eligible": False, "candidate_commit": receipt["commit"],
              "crate_sha256": receipt["crate_sha256"],
              "diagnostic_binary_sha256": receipt["sdk_binary_sha256"], "warmups": []}
    for number in range(1, args.warmups + 1):
        warmup = run_warmup(source, build, root / f"windows-download-{number}",
                            root / f"windows-download-{number}-supervisor.log")
        result["warmups"].append(warmup)
        if warmup["outcome"] == "inconclusive":
            break
    with (root / "windows-download-diagnostic.json").open("x", encoding="utf-8") as file:
        json.dump(result, file, indent=2, sort_keys=True)
        file.write("\n")
    print(json.dumps(result, sort_keys=True))
    return 0 if len(result["warmups"]) == args.warmups and all(
        row["outcome"] != "inconclusive" for row in result["warmups"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
