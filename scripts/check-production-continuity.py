#!/usr/bin/env python3
"""Independently reproduce the outcome of one monitored production reliability run."""

import argparse
import importlib.util
import json
from pathlib import Path
import sys


def read_module(name, filename):
    source = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(name, source)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


runner = read_module("production_runner", "run-production-reliability.py")
sampler = read_module("production_sampler", "sample-production-resources.py")
NS = 10**9


def check(condition, description):
    if not condition:
        raise ValueError(description)


def read_json(path):
    return json.loads(path.read_bytes())


def read_jsonl(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def run_facts(root):
    identity = read_json(root / "identity.json")
    result = read_json(root / "execution.json")
    processes = read_json(root / "processes.json")
    raw_events = read_jsonl(root / "instruments" / "events.jsonl")
    raw_samples = read_jsonl(root / "instruments" / "samples.jsonl")
    scope = identity["scope"]
    config = runner.MODES[scope]
    rounds, warm, normal, faults, idle, cool = config
    span = normal + faults + idle
    check(result["scope"] == scope, "supervisor scope differs from prepared identity")
    check(not result["forced"] and not result["failure"] and not result["stop_requests"],
          "continuous run was interrupted or reported an external failure")
    check(result["sdk_exit"] == result["cleanup_exit"] == result["sampler_exit"] == 0,
          "SDK, sampler, or exact executable cleanup returned nonzero")
    check(result["rounds"] == rounds and result["sampler_records"] == len(raw_samples),
          "execution summary differs from raw rounds or sample count")

    def events(name):
        return [row for row in raw_events if row["event"] == name]

    ready = events("ready")
    starts = events("warmup")
    stops = events("exit")
    end = events("cooldown")
    check(len(ready) == len(starts) == len(stops) == len(end) == 1,
          "owned readiness, warmup, cooldown or exit was not recorded once")
    check(not events("first_failure") and not events("stop_requested"), "SDK retained a first failure or stop")
    check(stops[0]["clean"] and stops[0]["complete"] and stops[0]["same_main_pid"],
          "the same SDK-run primary engine did not cleanly finish")
    check(ready[0]["scope"] == scope and bytes(ready[0]["sdk_image_sha256"]).hex() == identity["sdk_binary_sha256"]
          and ready[0]["engine_sha256"] == identity["engine_sha256"], "SDK/engine image mismatch")
    for role in ("sdk", "engine"):
        check(ready[0][role + "_pid"] == processes[role]["pid"], f"{role} PID mismatch")
    check(end[0]["elapsed_ms"] >= 1000 * (warm + rounds * span),
          "continuous elapsed time is shorter than requested")

    expected = dict(zip(ready[0]["files"], zip(ready[0]["sizes"], ready[0]["sha256"])))
    check(sorted(size for size, _ in expected.values()) == [0, 8192, 1048576, 16777216],
          "fixed data sizes differ")
    round_rows = {}
    for name in ("active", "active_effects", "faults", "fault_effects", "idle", "round_complete"):
        rows = events(name)
        check([row["round"] for row in rows] == list(range(1, rounds + 1)),
              f"{name} missing, duplicate or out of order")
        round_rows[name] = rows
    for number in range(rounds):
        stages = [rows[number]["elapsed_ms"] for rows in round_rows.values()]
        check(stages == sorted(stages), f"stage order differs in round {number+1}")
        start = (warm + number * span) * 1000
        check(stages[0] >= start and stages[-1] >= start + span*1000,
              f"fixed workload interval shortened in round {number+1}")
        check(stages[1] <= start + normal*1000 + 1000 and stages[3] <= start + (normal+faults)*1000 + 1000,
              f"work ran outside its scheduled phase in round {number+1}")
        operations = round_rows["active_effects"][number]["result"]
        actual = operations["files"]
        check(len(actual) == 4 and {row["file"]: (row["bytes"], row["sha256"]) for row in actual} == expected
              and all(row["data_requests"] == 1 for row in actual), f"file bytes, digest or counts differ in round {number+1}")
        check((operations["status_reads"], operations["borrowed_reconnects"], operations["subscription_closes"])
              == (80, 4, 4), f"query or lifecycle counts differ in round {number+1}")
        cases = round_rows["fault_effects"][number]["result"]
        check([row["fault"] for row in cases] == ["cancel", "abort", "body_reply_interrupted", "mutation_reply_lost"],
              f"missing the measured fault paths in round {number+1}")
        for fault, custody in zip(cases, ("RetainedByCaller", "Abandoned")):
            check(fault["record_state"] == custody and fault["native_status"] == 200
                  and fault["verified_prefix"] == 1536 * 1024
                  and fault["data_requests"] == 1 and not fault["final_exists"],
                  f"cancellation or partial-data check differs in round {number+1}")
        check(cases[2]["suffix_status"] == 206 and cases[2]["data_requests"] == 2
              and cases[2]["modifying_requests"] == 0, f"lost-body recovery differs in round {number+1}")
        mutation = cases[3]
        check(mutation["modifying_requests"] == 1 and mutation["observed_reads"] == 7
              and mutation["native_status"] == 200 and not mutation["response_complete"]
              and mutation["current_effect_matches"], f"lost mutation reply or readback differs in round {number+1}")
        finish = round_rows["round_complete"][number]
        check(finish["staging_empty"] and finish["primary_identity_unchanged"],
              f"data ownership or primary identity failed in round {number+1}")

    expected_backup_rounds = [1] if scope == "smoke" else list(range(4, rounds + 1, 4))
    backups = events("backup")
    check([row["round"] for row in backups] == expected_backup_rounds, "expected backup round was missing")
    check([row["round"] for row in events("warmup_backup")] == ([] if scope == "smoke" else [0, 50]),
          "the calibrated two-copy backup footprint was not established")
    for backup in backups + events("warmup_backup"):
        facts = backup["result"]
        check(facts["normal_secondary_exit"] and facts["sentinel_equal"] and facts["verified_files"] > 0
              and facts["secondary_pid"] != processes["engine"]["pid"],
              "a backup did not restore and verify the separate native state")

    start_ns = starts[0]["unix_ns"]
    end_ns = end[0]["unix_ns"]
    limit = (5 if scope == "smoke" else 90) * NS
    sample_interval = (1 if scope == "smoke" else 30) * NS
    points = [row for row in raw_samples if start_ns <= row["wall_ns"] <= end_ns]
    check(bool(points), "no independent samples in the continuous interval")
    check(points[0]["wall_ns"] - start_ns <= 2*sample_interval
          and end_ns - points[-1]["wall_ns"] <= 2*sample_interval,
          "independent sample coverage misses the beginning or end")
    check(all(row["sequence"] == n for n, row in enumerate(raw_samples)), "raw sampler sequence is incomplete")
    previous = None
    first_sampler = None
    for point in points:
        check(not sampler.clock_discontinuities(previous, point, limit, 10*NS)
              and not point["clock_findings"], "sampler gap or clock discontinuity")
        check(point["volume_free_bytes"] >= identity["capacity_floor_bytes"] and "stop_reason" not in point,
              "disk safety guard reached")
        previous = point
        for role in ("sdk", "engine", "sampler"):
            observed = point["processes"][role]
            seen = (observed["pid"], observed.get("creation_time"))
            if role == "sampler":
                first_sampler = first_sampler or seen
                check(first_sampler == seen and seen[0] not in [p["pid"] for p in processes.values()],
                      "sampler identity was reused or shared with the tested workload")
            else:
                check(seen == (processes[role]["pid"], processes[role]["creation_time"]),
                      f"{role} PID or process creation time changed")
            check(observed.get("rss_bytes", 0) > 0 and ("fds" in observed or "handles" in observed),
                  f"{role} resource sample missing")
        for name in runner.BUCKETS:
            disk = point["disk"][name]
            check(disk["allocated_bytes"] is not None and not disk["errors"],
                  f"disk accounting missing in {name}")

    # The formal tail window starts after all scheduled transfers or recovery work.
    idle_windows = []
    for row in round_rows["round_complete"]:
        end_window = row["unix_ns"]
        width = (min(idle, 15) if scope == "smoke" else 300) * NS
        tail = [point for point in points if end_window - width <= point["wall_ns"] <= end_window]
        check(len(tail) >= (8 if scope == "smoke" else 9),
              f"insufficient samples in idle tail {row['round']}")
        idle_windows.append(tail)
    cooldown = [point for point in raw_samples if end_ns <= point["wall_ns"] < stops[0]["unix_ns"]
                and all("rss_bytes" in info for info in point["processes"].values())
                and all(not info["errors"] for info in point["disk"].values())]
    return identity, points, idle_windows, cooldown


def metrics(window):
    result = {}
    for item in window:
        for role, values in item["processes"].items():
            for name in ("rss_bytes", "fds", "handles"):
                if name in values:
                    result.setdefault(f"{role}.{name}", []).append(values[name])
        for bucket, values in item["disk"].items():
            for name in ("files", "logical_bytes", "allocated_bytes"):
                if values[name] is not None:
                    result.setdefault(f"{bucket}.{name}", []).append(values[name])
    return result


def compare(formal, baseline):
    identity, _, windows, cold = formal
    calibration, _, stable, _ = baseline
    for key in ("commit", "tree", "crate_sha256", "engine_sha256", "sdk_binary_sha256",
                "platform", "platform_release", "architecture"):
        check(identity[key] and identity[key] == calibration[key], f"formal/calibration {key} differs")
    check(calibration["scope"] == "calibration" and len(stable) >= 3,
          "resource comparison requires at least three correct calibration windows")
    check(len(cold) >= 8, "the cooldown did not capture the required final resource observations")
    data = [metrics(window) for window in stable]
    finish = [metrics(window) for window in windows[-3:]]
    cool = metrics(cold)
    comparisons = {}
    for name in data[0]:
        if name.startswith("instruments."):
            observed = max(value for row in finish for value in row[name])
            cap = 16 if name.endswith(".files") else 20 * 1024**2
            comparisons[name] = {"classification": "within-baseline" if observed <= cap else "hard-limit",
                                 "observed": observed, "instrument_limit": cap}
            continue
        resolution = 4096 if name.endswith(("rss_bytes", "allocated_bytes")) else 1
        comparisons[name] = sampler.assess_tail_windows(
            [row[name] for row in data], [row[name] for row in finish], cool.get(name, []),
            resolution, runner.MAX_GROWTH if name.endswith("allocated_bytes") else 2**63,
        )
    return comparisons


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("run", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    observed = run_facts(args.run)
    identity, points, windows, cooldown = observed
    scope = identity["scope"]
    if scope in {"hosted", "local"} and args.baseline is None:
        raise ValueError("formal verification requires its independent calibration root")
    comparison = compare(observed, run_facts(args.baseline)) if args.baseline else {}
    failures = [name for name, result in comparison.items() if result["classification"] not in
                {"within-baseline", "recovered"}]
    result = {
        "scope": scope, "commit": identity.get("commit"), "crate_sha256": identity.get("crate_sha256"),
        "rounds": len(windows), "samples": len(points), "cooldown_samples": len(cooldown),
        "tail_counts": [len(window) for window in windows], "resource_comparisons": comparison,
        "resource_failures": failures, "verdict": "failed" if failures else "verified",
    }
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")
    print(json.dumps(result, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, OSError, ValueError) as error:
        sys.exit(f"Production continuity check failed: {error}")
