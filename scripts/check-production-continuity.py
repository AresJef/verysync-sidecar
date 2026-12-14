#!/usr/bin/env python3
"""Independently reproduce the outcome of one monitored production reliability run."""

import argparse
import importlib.util
import json
from pathlib import Path
from statistics import median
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
MIB = 1024**2
RUST_METRICS = ("live_rust_allocations", "live_rust_requested_bytes")
ROLES = ("sdk", "engine", "sampler")
HISTORY_WAL = "c/history/recent.db-wal"
INDEX_WAL = "c/index-v2/main.db-wal"
INDEX_PERIOD = 3600 * NS
CORE_LOGS = ("c/.verysync-sidecar-core.log", "secondary/.verysync-sidecar-core.log")
SECONDARY_GENERATION = "secondary/.verysync-sidecar-generation"


def page_size(identity):
    apple_arm = identity.get("platform") == "Darwin" and identity.get("architecture") == "arm64"
    return runner.recorded_page_size(identity) or (16384 if apple_arm else 4096)


def check(condition, description):
    if not condition:
        raise ValueError(description)


def read_json(path):
    return json.loads(path.read_bytes())


def read_jsonl(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def wal_frames(logical, frame_size, label="history"):
    if logical == 0:
        return 0
    check(frame_size and logical >= 32 and (logical - 32) % frame_size == 0,
          f"{label} WAL length does not match the witnessed SQLite format")
    return (logical - 32) // frame_size


def account_storage(point, backups, warm_frames, frame_size, verified_writes, index_reference):
    core = point["disk"]["coredata"]
    copies = point["disk"]["backups"]
    core_parts = core["file_bytes"]
    backup_parts = copies["file_bytes"]
    check(set(core_parts) <= sampler.CORE_RESOURCE_FILES, "unexpected path used for core accounting")
    present = [row for row in backups if row["unix_ns"] <= point["wall_ns"]][-2:]
    expected_metadata = {}
    verified_payload = 0
    verified_files = 0
    for row in present:
        label = f"round-{row['round']:02d}"
        data = row["result"]
        expected_metadata[f"{label}/manifest.json"] = data["manifest_bytes"]
        expected_metadata[f"{label}/.verysync-sidecar-copy-owner"] = data["copy_owner_bytes"]
        verified_payload += data["verified_bytes"]
        verified_files += data["verified_files"]
    check({key: sizes[0] for key, sizes in backup_parts.items()} == expected_metadata,
          "quiet backup metadata does not belong to the actual verified replacements")
    check(copies["files"] == verified_files + len(backup_parts)
          and copies["logical_bytes"] == verified_payload + sum(expected_metadata.values()),
          "quiet backup inventory has missing files or unaccounted bytes")
    for name in CORE_LOGS:
        if name in core_parts:
            check(0 <= core_parts[name][0] <= 64 * 1024,
                  f"{name}: native capture remains above its maintenance threshold at idle")
    check(CORE_LOGS[0] in core_parts and (not present or CORE_LOGS[1] in core_parts),
          "quiet native capture size is missing")
    secondary = core_parts.get(SECONDARY_GENERATION)
    check((not present and secondary is None) or (secondary and 0 < secondary[0] <= 1024),
          "secondary generation record exceeds the stopped reader's verified limit")
    logical_wal = core_parts.get(HISTORY_WAL, (0, 0))[0]
    frames = wal_frames(logical_wal, frame_size)
    check(frames <= warm_frames + verified_writes,
          "history WAL grew by more than one frame per independently verified write")
    index_frame_size, index_warm_frames, run_started_ns = index_reference
    index_length, index_allocation = core_parts.get(INDEX_WAL, (0, 0))
    index_frames = wal_frames(index_length, index_frame_size, "index")
    check(point["wall_ns"] >= run_started_ns
          and index_frames <= index_warm_frames + (point["wall_ns"] - run_started_ns) // INDEX_PERIOD,
          "index WAL grew faster than one frame per elapsed hour")
    allocation_unit = 64 * 1024
    check(index_allocation <= ((index_length + allocation_unit - 1) // allocation_unit) * allocation_unit,
          "index WAL allocation exceeds the measured journal length and allocation rounding")
    result = {}
    for name, bucket, parts in (("coredata", core, core_parts), ("backups", copies, backup_parts)):
        for slot, metric in enumerate(("logical_bytes", "allocated_bytes")):
            value = bucket[metric] - sum(part[slot] for part in parts.values())
            check(value >= 0, "qualified resource parts exceed the original measured total")
            result[f"{name}.{metric}"] = value
    return result


def validate_samples(points, cooldown, processes, capacity_floor, limit):
    # A sample exactly at the boundary belongs to both windows. Validate it once.
    if cooldown and points[-1] is cooldown[0]:
        cooldown = cooldown[1:]
    previous = None
    first_sampler = None
    for point in points + cooldown:
        check(not sampler.clock_discontinuities(previous, point, limit, 10*NS)
              and not point["clock_findings"], "sampler gap or clock discontinuity")
        check(point["volume_free_bytes"] >= capacity_floor and "stop_reason" not in point,
              "disk safety guard reached")
        previous = point
        for role in ROLES:
            observed = point["processes"].get(role, {})
            check("pid" in observed and observed.get("creation_time") is not None, f"{role} identity missing")
            seen = (observed["pid"], observed["creation_time"])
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
            disk = point["disk"].get(name, {})
            check(disk.get("allocated_bytes") is not None and not disk.get("errors", True),
                  f"disk accounting missing in {name}")


def pre_drop_reference(points, last_effect, first_active, page=4096):
    """Use the preceding three samples only for a unique synchronized RSS drop."""
    quiet = [point["processes"] for point in points if last_effect < point["wall_ns"] < first_active]
    reference = None
    for index in range(3, len(quiet)):
        previous = {role: [row[role]["rss_bytes"] for row in quiet[index-3:index]] for role in ROLES}
        if all(min(values) - quiet[index][role]["rss_bytes"] > max(page, max(values) - min(values))
               for role, values in previous.items()):
            if reference is not None:
                return None
            reference = {role: median(values) for role, values in previous.items()}
    return reference


def heap_reference(active, completed, cooled, required):
    events = active + completed + cooled
    if not required and not any(key in event for event in events for key in RUST_METRICS):
        return {}
    check(len(cooled) == 1 or (not required and not cooled), "missing or duplicate cooldown_complete")
    check(all(type(event.get(key)) is int and event[key] > 0
              for event in events for key in RUST_METRICS), "incomplete live Rust allocation evidence")
    # Shutdown destroys workload state. Legacy runs have no comparable final sample.
    windows = [{key: event[key] for key in RUST_METRICS} for event in completed + cooled]
    if not cooled:
        windows.append(None)
    return {"warm_heap": {key: active[0][key] for key in RUST_METRICS}, "heap_windows": windows}


def validate_observations(identity, points):
    if runner.recorded_page_size(identity) is None:
        return
    if identity["scope"] != "smoke":
        check(all(type(point.get("sampler_allocated_blocks")) is int
                  and point["sampler_allocated_blocks"] > 0 for point in points),
              "incomplete sampler allocation evidence")
    if identity["platform"] == "Darwin":
        for point in points:
            for role in ROLES:
                value = point["processes"][role].get("phys_footprint_bytes")
                check(type(value) is int and value > 0, f"incomplete physical footprint evidence for {role}")


def run_facts(root):
    identity = read_json(root / "identity.json")
    result = read_json(root / "execution.json")
    processes = read_json(root / "processes.json")
    raw_events = read_jsonl(root / "instruments" / "events.jsonl")
    raw_samples = read_jsonl(root / "instruments" / "samples.jsonl")
    scope = identity["scope"]
    required = runner.recorded_page_size(identity) is not None
    config = runner.MODES[scope]
    rounds, warm, normal, faults, idle, cool = config
    span = normal + faults + idle
    timing = ("rounds", "warmup_s", "active_s", "faults_s", "idle_s", "cooldown_s")
    check(tuple(identity.get(field) for field in timing) == config,
          "the workload identity timing does not match the required scope")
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
    check(tuple(ready[0].get(field) for field in timing) == config,
          "the native workload timing does not match the required scope")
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

    cooled = events("cooldown_complete")
    heap = heap_reference(round_rows["active"], round_rows["round_complete"], cooled, required)
    if cooled:
        check(end[0]["unix_ns"] < cooled[0]["unix_ns"] < stops[0]["unix_ns"]
              and cooled[0]["elapsed_ms"] >= 1000 * (warm + rounds * span + cool),
              "cooldown_complete outside the pre-shutdown observation interval")

    def workload(operations, cases, number):
        actual = operations["files"]
        check(len(actual) == 4 and {row["file"]: (row["bytes"], row["sha256"]) for row in actual} == expected
              and all(row["data_requests"] == 1 for row in actual), f"file bytes, digest or counts differ in round {number+1}")
        check((operations["status_reads"], operations["borrowed_reconnects"], operations["subscription_closes"])
              == (80, 4, 4), f"query or lifecycle counts differ in round {number+1}")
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

    warmup_effects = events("warmup_effects")
    warm_offsets = () if scope == "smoke" else (60, 200, 340, 480, 620, 760)
    check([row["round"] for row in warmup_effects] == list(range(1, len(warm_offsets) + 1)),
          "the calibration and formal processes did not run the common warmup mix")
    for row, offset in zip(warmup_effects, warm_offsets):
        check(offset * 1000 <= row["elapsed_ms"] < (offset + 80) * 1000,
              "warmup operations ran outside their declared slot")
        workload(row["normal"], row["faults"], row["round"] - 1)
    for number in range(rounds):
        stages = [rows[number]["elapsed_ms"] for rows in round_rows.values()]
        check(stages == sorted(stages), f"stage order differs in round {number+1}")
        start = (warm + number * span) * 1000
        check(stages[0] >= start and stages[-1] >= start + span*1000,
              f"fixed workload interval shortened in round {number+1}")
        check(stages[1] <= start + normal*1000 + 1000 and stages[3] <= start + (normal+faults)*1000 + 1000,
              f"work ran outside its scheduled phase in round {number+1}")
        workload(round_rows["active_effects"][number]["result"], round_rows["fault_effects"][number]["result"], number)
        finish = round_rows["round_complete"][number]
        check(finish["staging_empty"] and finish["primary_identity_unchanged"],
              f"data ownership or primary identity failed in round {number+1}")
        check(finish["log_health"] and finish["log_health"]["failed"] == 0,
              f"native capture maintenance failed in round {number+1}")

    backup_every = {"smoke": 1, "calibration": 3, "hosted": 4, "local": 4}[scope]
    expected_backup_rounds = list(range(backup_every, rounds + 1, backup_every))
    backups = events("backup")
    check([row["round"] for row in backups] == expected_backup_rounds, "expected backup round was missing")
    warmup_backups = events("warmup_backup")
    check([row["round"] for row in warmup_backups] == ([] if scope == "smoke" else [0, 49, 50]),
          "the calibrated two-copy backup footprint was not established")
    rotations = warmup_backups + backups
    for number, backup in enumerate(rotations):
        facts = backup["result"]
        check(facts["normal_secondary_exit"] and facts["sentinel_equal"] and facts["verified_files"] > 0
              and facts["secondary_pid"] != processes["engine"]["pid"],
              "a backup did not restore and verify the separate native state")
        check(facts["backup_removals"] == int(number >= 2), "rotation did not retain exactly two verified backups")
        expected_retained = sorted(f"round-{row['round']:02d}" for row in rotations[max(0, number - 1):number + 1])
        check(facts["retained_snapshots"] == expected_retained,
              f"rotation retained a snapshot out of order after round {backup['round']}")
        check(0 < facts["manifest_bytes"] <= 16 * 1024**2 and facts["copy_owner_bytes"] > 0,
              "backup metadata sizing evidence is missing")
    if scope != "smoke":
        check(warmup_backups[-1]["elapsed_ms"] < 1000 * warm,
              "the comparable backup pair was not established before the first round")
        for backup in backups:
            round_end = (warm + backup["round"] * span) * 1000
            check(backup["elapsed_ms"] <= round_end - 300_000,
                  f"backup rotation crossed the start of idle tail {backup['round']}")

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
    cooldown = [point for point in raw_samples if end_ns <= point["wall_ns"] < stops[0]["unix_ns"]]
    validate_samples(points, cooldown, processes, identity["capacity_floor_bytes"], limit)
    validate_observations(identity, points + cooldown)
    if required:
        check(any(point["wall_ns"] < cooled[0]["unix_ns"] for point in cooldown), "no samples during cooldown")
    if scope != "smoke":
        check(len(cooldown) >= 8, "the cooldown did not capture the required final resource observations")

    # The formal tail window starts after all scheduled transfers or recovery work.
    idle_windows = []
    for row in round_rows["round_complete"]:
        end_window = row["unix_ns"]
        width = (min(idle, 15) if scope == "smoke" else 300) * NS
        tail = [point for point in points if end_window - width <= point["wall_ns"] <= end_window]
        check(len(tail) >= (8 if scope == "smoke" else 9),
              f"insufficient samples in idle tail {row['round']}")
        idle_windows.append(tail)
    if scope != "smoke":
        header_frames = {row["history_wal_frame_bytes"] for row in round_rows["round_complete"]
                         if row["history_wal_frame_bytes"] is not None}
        check(len(header_frames) <= 1, "the owned SQLite WAL format changed during collection")
        frame_size = next(iter(header_frames), None)
        index_frame_sizes = {row["index_wal_frame_bytes"] for row in round_rows["round_complete"]
                             if row["index_wal_frame_bytes"] is not None}
        check(len(index_frame_sizes) <= 1, "the owned index WAL format changed during collection")
        index_frame_size = next(iter(index_frame_sizes), None)
        first_active = round_rows["active"][0]["unix_ns"]
        before = [point for point in points if point["wall_ns"] < first_active][-3:]
        check(len(before) == 3, "missing pre-workload quiet WAL observations")
        warm_frames = max(wal_frames(point["disk"]["coredata"]["file_bytes"].get(HISTORY_WAL, (0, 0))[0], frame_size)
                          for point in before)
        index_warm_frames = max(wal_frames(point["disk"]["coredata"]["file_bytes"].get(INDEX_WAL, (0, 0))[0],
                                          index_frame_size, "index") for point in before)
        check(index_warm_frames <= 2, "index WAL did not reach its observed warmup range")
        index_reference = (index_frame_size, index_warm_frames, starts[0]["unix_ns"])
        write_events = [row["unix_ns"] for row in round_rows["fault_effects"]]
        warm_tail = [point for point in points if first_active - 300 * NS <= point["wall_ns"] < first_active]
        check(len(warm_tail) >= 9, "missing the five-minute RSS reference for these same processes")
        warm_rss = {role: median(point["processes"][role]["rss_bytes"] for point in warm_tail)
                    for role in ("sdk", "engine", "sampler")}
        pre_drop = pre_drop_reference(points, warmup_effects[-1]["unix_ns"], first_active, page_size(identity))
        warm_store = [account_storage(point, rotations, warm_frames, frame_size, 0, index_reference)
                      for point in warm_tail]
        warm_storage = {name: median(row[name] for row in warm_store) for name in warm_store[0]}
        attributed = {"warm_wal_frames": warm_frames, "frame_bytes": frame_size,
                      "index_warm_frames": index_warm_frames, "index_frame_bytes": index_frame_size,
                      "recorded_writes": len(write_events), "quiet_samples": 0,
                      "warm_rss_samples": len(warm_tail), "warm_rss_bytes": warm_rss,
                      "pre_drop_rss_bytes": pre_drop, "warm_storage_bytes": warm_storage,
                      "largest_quiet_core_parts": {}}
        descriptor = "handles" if identity["platform"] == "Windows" else "fds"
        attributed["warm_descriptors"] = {
            role: median(point["processes"][role][descriptor] for point in warm_tail) for role in ROLES}
        if any("sampler_allocated_blocks" in point for point in raw_samples):
            attributed["warm_sampler_allocated_blocks"] = median(
                point["sampler_allocated_blocks"] for point in warm_tail)
        if any("phys_footprint_bytes" in point["processes"][role]
               for point in points + cooldown for role in ROLES):
            check(all(point["processes"][role].get("phys_footprint_bytes", 0) > 0
                      for window in [warm_tail, *idle_windows, cooldown] for point in window for role in ROLES),
                  "incomplete physical footprint evidence")
            attributed["warm_phys_footprint"] = {
                role: median(point["processes"][role]["phys_footprint_bytes"] for point in warm_tail)
                for role in ROLES}
        attributed.update(heap)
        for point in {row["sequence"]: row for window in idle_windows + [cooldown] for row in window}.values():
            writes = sum(timestamp <= point["wall_ns"] for timestamp in write_events)
            storage = account_storage(point, rotations, warm_frames, frame_size, writes, index_reference)
            point["comparable_storage"] = {name: size - warm_storage[name] for name, size in storage.items()}
            point["warm_rss_bytes"] = warm_rss
            point["reference"] = attributed
            attributed["quiet_samples"] += 1
            for name, (logical, allocated) in point["disk"]["coredata"]["file_bytes"].items():
                limit = attributed["largest_quiet_core_parts"].get(name, [0, 0])
                attributed["largest_quiet_core_parts"][name] = [max(limit[0], logical), max(limit[1], allocated)]
        identity = {**identity, "resource_reference": attributed}
    return identity, points, idle_windows, cooldown


def metrics(window, comparable=False):
    result = {}
    for item in window:
        reference = item.get("reference", {})
        for role, values in item["processes"].items():
            for name in ("rss_bytes", "fds", "handles", "phys_footprint_bytes"):
                if name == "phys_footprint_bytes" and "warm_phys_footprint" not in reference:
                    continue
                if name in ("fds", "handles") and name not in values:
                    continue
                amount = values[name]
                if comparable:
                    if name == "rss_bytes":
                        amount -= item["warm_rss_bytes"][role]
                    elif name == "phys_footprint_bytes":
                        amount -= reference["warm_phys_footprint"][role]
                    else:
                        amount -= reference["warm_descriptors"][role]
                result.setdefault(f"{role}.{name}", []).append(amount)
        if "warm_sampler_allocated_blocks" in reference:
            blocks = item["sampler_allocated_blocks"]
            if comparable:
                blocks -= reference["warm_sampler_allocated_blocks"]
            result.setdefault("sampler.allocated_blocks", []).append(blocks)
        for bucket, values in item["disk"].items():
            for name in ("files", "logical_bytes", "allocated_bytes"):
                key = f"{bucket}.{name}"
                if values[name] is not None:
                    amount = item["comparable_storage"].get(key, values[name]) if comparable else values[name]
                    result.setdefault(key, []).append(amount)
    return result


def window_metrics(run, comparable):
    identity, _, windows, cold = run
    rows = [metrics(window, comparable) for window in windows + [cold]]
    reference = identity.get("resource_reference", {})
    if "heap_windows" in reference:
        for row, event in zip(rows, reference["heap_windows"], strict=True):
            for key in RUST_METRICS:
                offset = reference["warm_heap"][key] if comparable else 0
                row[f"sdk.{key}"] = [] if event is None else [event[key] - offset]
    return rows


def compare(formal, baseline, comparable):
    identity, _, _, cold = formal
    calibration, _, stable, _ = baseline
    runner.verify_calibration_identity(identity, calibration)
    check(len(stable) >= 3,
          "resource comparison requires at least three correct calibration windows")
    if identity["scope"] != "smoke":
        check(len(cold) >= 8, "the cooldown did not capture the required final resource observations")
    data = window_metrics(baseline, comparable)[:-1]
    *rounds, cool = window_metrics(formal, comparable)
    check(data[0].keys() == rounds[0].keys(), "calibration and formal resource metrics differ")
    comparisons = {}
    for name in data[0]:
        if name.startswith("instruments."):
            observed = max(value for row in rounds + [cool] for value in row[name])
            cap = 16 if name.endswith(".files") else 20 * 1024**2
            comparisons[name] = {"classification": "within-baseline" if observed <= cap else "hard-limit",
                                 "observed": observed, "instrument_limit": cap}
            continue
        resolution = 1
        if name.endswith(("rss_bytes", "phys_footprint_bytes")):
            resolution = page_size(identity)
        elif name.endswith(("allocated_bytes", "live_rust_requested_bytes")):
            resolution = 4096
        # The sampler checks the limit across all supplied values before taking the last three medians.
        comparisons[name] = sampler.assess_tail_windows(
            [row[name] for row in data], [row[name] for row in rounds], cool.get(name, []),
            resolution, runner.MAX_GROWTH if name.endswith("allocated_bytes") else 2**63,
        )
    return comparisons


def increasing(values):
    return all(left < right for left, right in zip(values, values[1:]))


def guard_rss(original, raw, rounds, cooldown, warm, pre_drop, page=4096):
    classification = original["classification"]
    for priority in ("hard-limit", "insufficient-windows"):
        if raw["classification"] == priority:
            return raw
        if classification == priority:
            return original

    baseline = original["baseline"]
    tolerance = original["tolerance"]
    raw_limit = raw["baseline"] + tolerance
    zero_floor_limit = warm + max(0, baseline) + tolerance
    tail = rounds[-3:]
    peak = max(tail + [cooldown])

    def guarded(result, reason):
        return {**original, "classification": result, "original_classification": classification,
                "rss_guard": reason, "warm_rss_bytes": warm, "raw_upper_bytes": raw_limit,
                "pre_drop_rss_bytes": pre_drop}

    # A large structured rise is material even under a noisy calibration.
    # For an existing failure, preserve small trends before considering relief.
    minimum = 0 if classification == "persistent-growth" else MIB
    rise = rounds[-1] - rounds[0]
    if len(rounds) >= 8 and increasing(rounds) and rise >= minimum and rise > page:
        return {**guarded("persistent-growth", "full-series-monotonic"), "rise_bytes": rise}
    for split in range(3, len(rounds) - 2):
        before = rounds[:split]
        after = rounds[split:] + [cooldown]
        jump = min(after) - max(before)
        if jump >= minimum and jump > max(page, max(before) - min(before), max(after) - min(after)):
            return {**guarded("persistent-growth", "clean-step-jump"), "rise_bytes": jump}

    climbs = increasing(tail)
    if classification == "persistent-growth" and not climbs:
        # A negative center can put the raw limit below both VMs' warm levels.
        calibration_warm = raw["baseline"] - baseline
        if baseline < 0 and peak <= warm and peak <= max(raw_limit, calibration_warm + tolerance):
            return guarded("within-baseline", "no-net-growth")
        if peak <= raw_limit and pre_drop is not None and peak <= pre_drop:
            return guarded("within-baseline", "synchronized-warmup-drop")

    earlier = rounds[:-3]
    upper = max(raw_limit, zero_floor_limit)
    if (classification == "within-baseline" and len(rounds) >= 8 and max(tail) > upper
            and max(earlier) <= upper and max(earlier) - min(earlier) <= page
            and cooldown <= min(raw_limit, zero_floor_limit)):
        return guarded("recovered", "late-spike-recovered")
    return original


def guard_counter(name, original, rounds, cool, raw):
    classification = original["classification"]
    if classification in ("hard-limit", "insufficient-windows"):
        return original
    descriptor = name.endswith((".handles", ".fds"))
    tail = rounds[-3:]
    key = "descriptor_guard" if descriptor else "counter_guard"
    if descriptor and original["baseline"] <= 0 and min(tail) >= 2 and cool is not None and cool >= 2:
        return {**original, "classification": "persistent-growth", key: "sustained-descriptor-growth"}
    if not descriptor and len(rounds) >= 8 and increasing(rounds):
        return {**original, "classification": "persistent-growth", key: "full-series-monotonic"}
    if (name == "sampler.allocated_blocks" and classification == "persistent-growth"
            and raw["classification"] == "within-baseline" and cool is not None
            and not increasing(tail)
            and max(tail + [cool]) <= 4):
        return {**original, "classification": "within-baseline", key: "raw-within-baseline-flat"}
    if (classification == "persistent-growth" and original["baseline"] < 0
            and cool is not None and not increasing(tail) and max(tail + [cool]) <= 0):
        return {**original, "classification": "within-baseline", key: "no-net-growth"}
    return original


def verify_retention(role, result, results, rounds, cool, warm, platform, *, is_footprint=False):
    if result["classification"] != "persistent-growth":
        return result
    peak = max(rounds[-3:] + [cool]) - warm
    limit = max(0, result["baseline"]) + result["tolerance"]
    allocator_limit = 2 * MIB if is_footprint else max(2 * MIB, limit)
    footprint = results.get(f"{role}.phys_footprint_bytes", {}).get("classification")
    structured = result.get("rise_bytes", 0) >= MIB
    if (not is_footprint and platform == "Darwin" and peak <= max(4 * MIB, limit)
            and (footprint == "within-baseline" or (footprint == "recovered" and not structured))):
        reason = "darwin-phys-footprint-verified"
    elif structured or (len(rounds) >= 8 and increasing(rounds)):
        return result
    elif (role == "sdk" and peak <= allocator_limit
          and all(results.get(f"sdk.{key}", {}).get("classification") == "within-baseline"
                  for key in RUST_METRICS)):
        reason = "allocator-verified-os-retention"
    elif (role == "sampler" and peak <= max(MIB, limit)
          and results.get("sampler.allocated_blocks", {}).get("classification") == "within-baseline"):
        reason = "sampler-blocks-verified-os-retention"
    else:
        return result
    return {**result, "classification": "within-baseline", "rss_guard": reason,
            "prior_rss_guard": result.get("rss_guard"), "warm_rss_bytes": warm,
            "original_classification": result.get("original_classification", "persistent-growth")}


def guarded_comparisons(observed, original, raw, calibration):
    identity = observed[0]
    reference = identity["resource_reference"]
    pre_drop = reference["pre_drop_rss_bytes"] or {}
    results = original.copy()
    rows = window_metrics(observed, True)
    rss_series = {}
    footprint_series = {}
    for name, result in original.items():
        role, metric = name.split(".", 1)
        if raw[name]["classification"] == "hard-limit":
            results[name] = raw[name]
        elif metric in ("fds", "handles", "allocated_blocks", *RUST_METRICS):
            rounds = [median(row[name]) for row in rows[:-1]]
            cool = median(rows[-1][name]) if rows[-1][name] else None
            results[name] = guard_counter(name, result, rounds, cool, raw[name])
        elif metric in ("rss_bytes", "phys_footprint_bytes"):
            rss = metric == "rss_bytes"
            warm = reference["warm_rss_bytes" if rss else "warm_phys_footprint"][role]
            *rounds, cool = [median(row[name]) + warm for row in rows]
            results[name] = guard_rss(result, raw[name], rounds, cool, warm,
                                      pre_drop.get(role) if rss else None, page_size(identity))
            if rss:
                rss_series[role] = rounds, cool, warm
            elif identity["platform"] == "Darwin":
                footprint_series[role] = rounds, cool, warm

    # Neither footprint exception supplies independent evidence for RSS.
    rss_evidence = results.copy()
    calibration_rows = None
    for role, (rounds, cool, warm) in footprint_series.items():
        name = f"{role}.phys_footprint_bytes"
        result = results[name]
        page = page_size(identity)
        if (result["classification"] == "persistent-growth" and len(rounds) >= 8
                and max(rounds + [cool]) == min(rounds + [cool]) and 0 <= cool - warm <= 4 * page):
            # Compare window medians, excluding calibration cooldown as in compare().
            if calibration_rows is None:
                calibration_rows = window_metrics(calibration, False)[:-1]
            calibration_max = max(median(row[name]) for row in calibration_rows)
            if cool <= calibration_max + page:
                results[name] = {**result, "classification": "within-baseline",
                                 "original_classification": result["classification"],
                                 "rss_guard": "stationary-single-page-offset",
                                 "calibration_max_bytes": calibration_max, "warm_rss_bytes": warm}
        if role == "sdk":
            results[name] = verify_retention(role, results[name], results, rounds, cool, warm,
                                             identity["platform"], is_footprint=True)
    for role, series in rss_series.items():
        name = f"{role}.rss_bytes"
        results[name] = verify_retention(role, results[name], rss_evidence, *series, identity["platform"])
    return results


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
    raw_comparison = {}
    original = {}
    comparison = {}
    if args.baseline:
        baseline = run_facts(args.baseline)
        raw_comparison = compare(observed, baseline, comparable=False)
        original = compare(observed, baseline, comparable=True)
        comparison = guarded_comparisons(observed, original, raw_comparison, baseline)
    failures = [name for name, result in comparison.items() if result["classification"] not in
                {"within-baseline", "recovered"}]
    result = {
        "scope": scope, "commit": identity.get("commit"), "crate_sha256": identity.get("crate_sha256"),
        "rounds": len(windows), "samples": len(points), "cooldown_samples": len(cooldown),
        "tail_counts": [len(window) for window in windows], "resource_comparisons": comparison,
        "resource_failures": failures, "verdict": "failed" if failures else "verified",
        "original_resource_comparisons": original,
        "raw_resource_comparisons": raw_comparison, "resource_reference": identity.get("resource_reference"),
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
