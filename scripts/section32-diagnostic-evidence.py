#!/usr/bin/env python3
"""Seal one size-bounded diagnostic artifact; admit only its verified file."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import zipfile

LARGE_LIMIT = 4 * 1024 * 1024
HANDSHAKE_LIMIT = 24 * 1024
CAPS = {"package": LARGE_LIMIT, "windows_handshake": HANDSHAKE_LIMIT,
        "linux_handshake": HANDSHAKE_LIMIT, "windows": LARGE_LIMIT, "linux": LARGE_LIMIT}
OUTER_ZIP_RESERVE = 4096
CRATE = "verysync-sidecar-0.1.2.crate"
PAYLOAD = "section32-payload.zip"
MANIFEST = "manifest.json"
FAILURE = "sealing-failure.json"
CHILD_STAGES = {"windows": {"windows-loopback", "windows-os-control", "windows-smoke", "windows-witness"},
                "linux": {"linux-diagnostic", "linux-engine-prepare", "linux-sdk-build"}}
EXIT_NAME = "exit-{}.json"
DOWNLOADS = frozenset({
    "missing-parent", "deadline-before-body", "deadline-during-body", "truncated-body",
    "normal-empty", "normal-bytes", "published-cleanup-error", "outer-validation",
    "native-windows-os32-before-body", "windows-witness-ordinary",
    "native-windows-same-call-recovery",
})
NATIVE_PREFIX = {"windows": "windows-smoke", "linux": "linux-diagnostic"}
NATIVE_FILES = {"identity.json": "engine-and-package",
                "execution.json": "execution", "processes.json": "owned-processes"}
NATIVE_RECEIPT = re.compile(r"download-(warmup|active)-[0-9]{2}-(empty|small|medium|large)\.jsonl")
PRIVATE_KEY = re.compile(r"^(?:auth|authorization|cookie|setcookie|apikey|(?:access|refresh|session)?token|"
                         r"password|passwd|secret|credentials?|privatekey|rawrequest|rawresponse|[a-z]*nonce|[a-z]*(?:coordinator|coord)port)$")
PRIVATE_TEXT = re.compile(r"https?://|[A-Za-z]:[\\/]|(?:^|\s)/(?:Users|home|private|tmp|runner)/|"
                          r"-----BEGIN |(?:Bearer|Basic)\s+\S+|gh[pousr]_[a-z0-9]{16,}|github_pat_[a-z0-9_]{16,}|"
                          r"(?:password|token|api[_-]?key)\s*[:=]", re.I)
ERRORS = {"file_set", "oversize", "unsafe_path", "sensitive_field", "invalid_schema",
          "archive_over_limit", "read_failed"}


class Rejected(ValueError):
    """A stable, non-sensitive rejection reason suitable for a failure receipt."""


def require(condition, code):
    if not condition:
        raise Rejected(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def event(lane):
    run = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    commit = os.environ["GITHUB_SHA"]
    require(bool(re.fullmatch(r"[0-9]{1,20}", run)) and attempt == "1"
            and bool(re.fullmatch(r"[0-9a-f]{40}", commit)), "invalid_schema")
    return {"run": run, "attempt": attempt, "commit": commit, "lane": lane}


def regular(info):
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def checked_dir(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            "unsafe_path")


def read_regular(path, cap):
    info = path.lstat()
    require(regular(info), "unsafe_path")
    require(0 < info.st_size <= cap, "oversize")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as file:
        initial = os.fstat(file.fileno())
        require(regular(initial) and os.path.samestat(info, initial), "unsafe_path")
        data = file.read(cap + 1)
        final = os.fstat(file.fileno())
        require(final.st_mtime_ns == initial.st_mtime_ns and final.st_size == initial.st_size
                and len(data) == final.st_size <= cap, "read_failed")
    return data


def public_fields(value):
    if isinstance(value, dict):
        for key, child in value.items():
            require(PRIVATE_KEY.fullmatch(re.sub(r"[^a-z]", "", key.lower())) is None
                    and not PRIVATE_TEXT.search(key), "sensitive_field")
            public_fields(child)
    elif isinstance(value, list):
        for child in value:
            public_fields(child)
    elif isinstance(value, str):
        require(len(value) <= 1024 and not PRIVATE_TEXT.search(value), "sensitive_field")


def reject_json(_):
    raise Rejected("invalid_schema")


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "invalid_schema")
    return result


def decoded(data):
    try:
        return json.loads(data, parse_constant=reject_json, object_pairs_hook=unique_fields)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Rejected("invalid_schema") from None


def json_records(name, data):
    if name.endswith(".jsonl"):
        require(data.endswith(b"\n"), "invalid_schema")
        rows = [decoded(line) for line in data.splitlines()]
    else:
        rows = [decoded(data)]
    require(bool(rows) and all(isinstance(row, dict) for row in rows), "invalid_schema")
    for row in rows:
        public_fields(row)
    return rows


def accepted_files(lane):
    if lane == "package":
        return {CRATE, "package.json"}
    if lane.endswith("_handshake"):
        return {"handshake.json"}
    names = {EXIT_NAME.format(stage) for stage in CHILD_STAGES[lane] | {"engine-cleanup"}}
    if lane == "windows":
        names.update(("windows-held-terminal.json", "windows-recovery-witness.json",
                      "windows-witness-hosted.json"))
        names |= {f"download-{label}.jsonl" for label in DOWNLOADS}
        names |= {f"wire-{label}.json" for label in DOWNLOADS}
    else:
        names.update(("linux-timeline.jsonl", "linux-engine-prepared.json"))
    return names


def is_native_name(lane, name):
    prefix = NATIVE_PREFIX[lane] + "-"
    return (name.startswith(prefix) and
            (name in {f"{prefix}{label}.json" for label in NATIVE_FILES.values()}
             or NATIVE_RECEIPT.fullmatch(name[len(prefix):]) is not None))


def child_summary(lane, raw_files):
    result = {}
    if lane in CHILD_STAGES:
        for stage in sorted(CHILD_STAGES[lane] | {"engine-cleanup"}):
            name = EXIT_NAME.format(stage)
            result[stage] = None
            if name in raw_files:
                row, = json_records(name, raw_files[name])
                code = row.get("exit")
                require(row.get("stage") == stage and (code is None or type(code) is int
                        and 0 <= code <= 255), "invalid_schema")
                require(set(row) == {"stage", "exit"} or
                        (row == {"stage": "engine-cleanup", "exit": None, "reason": "engine_not_prepared"}),
                        "invalid_schema")
                result[stage] = code
    return result


def normal_files(lane, source):
    checked_dir(source)
    raw = source / "evidence" if lane in CHILD_STAGES else source
    checked_dir(raw)
    listing = set(os.listdir(raw))
    allowed = accepted_files(lane)
    require(0 < len(listing) <= 128, "file_set")
    require(sum((raw / name).lstat().st_size for name in listing) <= CAPS[lane], "oversize")
    require(listing <= allowed, "file_set")
    if lane not in CHILD_STAGES:
        require(listing == allowed, "file_set")
    files = {name: read_regular(raw / name, CAPS[lane]) for name in sorted(listing)}
    if lane not in CHILD_STAGES:
        return files
    total = sum(len(data) for data in files.values())
    native = source / NATIVE_PREFIX[lane]
    if native.exists() or native.is_symlink():
        checked_dir(native)
        for name, label in NATIVE_FILES.items():
            path = native / name
            if not path.exists() and not path.is_symlink():
                continue
            data = read_regular(path, min(LARGE_LIMIT // 2, CAPS[lane] - total))
            if name == "execution.json":
                row = decoded(data)
                require(isinstance(row, dict), "invalid_schema")
                if row.get("failure") is not None:
                    row["failure"] = "reported_in_private_runner_log"
                # Retain code-like stop causes; omit arbitrary upstream exception strings.
                if isinstance(row.get("stop_requests"), list):
                    row["stop_requests"] = [reason if isinstance(reason, str) and re.fullmatch(
                        r"SIG(INT|TERM)|workload-deadline|supervisor-error|sampler-exited--?[0-9]{1,3}",
                        reason) else "other_stop_cause" for reason in row["stop_requests"]]
                data = encoded(row)
            total += len(data)
            files[f"{native.name}-{label}.json"] = data
        journal = native / "instruments"
        if journal.exists() or journal.is_symlink():
            checked_dir(journal)
            for path in sorted(journal.glob("download-*.jsonl")):
                require(NATIVE_RECEIPT.fullmatch(path.name), "file_set")
                data = read_regular(path, min(LARGE_LIMIT // 2, CAPS[lane] - total))
                total += len(data)
                files[f"{native.name}-{path.name}"] = data
    return files


START = {"kind", "operation", "phase", "file", "unix_ns", "budget_ms"}
TERMINAL = START | {
    "elapsed_ms", "remaining_ms", "source_digest_ready", "outer_error", "initial_error",
    "error", "cleanup_error", "sdk_body_attempts", "service_body_arrivals", "service_responses",
    "client_body_observation", "modifying_reply", "staged_bytes", "staging_retained", "published",
    "completion", "sdk_diagnostics", "sentinel_preserved", "destination",
}
SAFE_VARIANT = {"typed_cause", "sdk_variant", "stage_or_reason", "chain", "chain_truncated"}


HELD_WITNESS = "windows-held-terminal.json"
RECOVERY_WITNESS = "windows-recovery-witness.json"
HOSTED_WITNESS = "windows-witness-hosted.json"
SAMPLE_SHA256 = digest(b"abc")
WITNESS_TESTS = {
    "ordinary": "download_receipt_controls::download_receipt_witness_ordinary_baseline",
    "held": "download_receipt_controls::download_receipt_windows_real_handle_refusal_before_body",
    "recover": "download_receipt_controls::download_receipt_windows_same_call_recovery_after_rollback",
}


def bounded(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def uint64(value):
    return bounded(value, 1, 2**64 - 1)


def pid(value):
    return bounded(value, 1, 2**32 - 1)


def process_status(value):
    return bounded(value, -(2**31), 2**32 - 1)


def boolean(value):
    return type(value) is bool


def fixed(expected):
    return lambda value: type(value) is type(expected) and value == expected


def hex_of(length):
    return lambda value: isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is not None


def safe_code(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,79}", value) is not None


def platform_text(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9 ._+()-]{1,96}", value) is not None


def matches_fields(row, required, optional=None):
    optional = optional or {}
    checks = required | optional
    return (isinstance(row, dict) and required.keys() <= row.keys() <= checks.keys()
            and all(checks[key](value) for key, value in row.items()))


def witnessed_download(row, recover):
    body = int(recover)
    common = {
        "fixture_pid": pid, "fixture_birth_filetime": uint64, "sdk_operation_id": uint64,
        "first_staging_id": hex_of(32), "first_failure_sequence": uint64,
        "failed_attempts": lambda value: bounded(value, 1, 8 if recover else 9),
        "sdk_body_attempts": fixed(body), "service_body_arrivals": fixed(body),
        "published": fixed(recover), "sentinel_preserved": fixed(True),
    }
    if recover:
        specific = {
            "kind": fixed("same_call_recovery_witness"), "holder_handle_label": hex_of(32),
            "sdk_operation_id": fixed(1),
            "final_staging_id": hex_of(32), "ready_sequence": uint64,
            "ready_attempt": lambda value: bounded(value, 2, 9),
            "all_failed_rolled_back": fixed(True), "recovery_signal_sent": fixed(True),
            "recovery_released": fixed(True), "output_bytes": fixed(3),
            "output_sha256": fixed(SAMPLE_SHA256),
            "files_remaining": fixed(2),
        }
        return (matches_fields(row, common | specific) and row["first_staging_id"] != row["final_staging_id"]
                and row["first_failure_sequence"] < row["ready_sequence"]
                and row["ready_attempt"] == row["failed_attempts"] + 1)
    specific = {
        "kind": fixed("held_terminal_witness"), "receipt_operation": fixed("native-windows-os32-before-body"),
        "holder_handle_label": lambda value: value is None or hex_of(32)(value),
        "external_holder": boolean, "synthetic_target": fixed("out"),
        "reported_source_sha256": fixed(SAMPLE_SHA256), "initial_registration_observed": fixed(True),
        "same_operation_rollback_observed": fixed(True), "first_os_code": fixed(32),
        "files_remaining": lambda value: value is None or fixed(1)(value),
        "directory_read_blocked_os_code": lambda value: value is None or fixed(32)(value),
    }
    return (matches_fields(row, common | specific)
            and row["external_holder"] is (row["holder_handle_label"] is not None)
            and (row["files_remaining"], row["directory_read_blocked_os_code"])
            == ((None, 32) if row["external_holder"] else (1, None)))


def witness_outcome(row, stage):
    if not matches_fields(row, {
        "test": fixed(WITNESS_TESTS[stage]), "expected_test_passed": boolean,
        "consumer_exit": lambda value: value is None or process_status(value),
        "admitted": boolean, "reason": lambda value: value is None or safe_code(value),
    }):
        return False
    code = row["consumer_exit"]
    if code is None:
        reason = "consumer_exit_unconfirmed"
    elif code != 0:
        reason = "consumer_exit_nonzero"
    elif not row["expected_test_passed"]:
        reason = "expected_test_pass_missing"
    else:
        reason = None
    return row["reason"] == reason and row["admitted"] is (reason is None)


def recovery_prefix(row):
    return matches_fields(row, {
        "pid": pid, "birth_filetime": uint64, "operation_id": fixed(1), "handle_label": hex_of(32),
        "attempt": fixed(1), "staging_id": hex_of(32), "cause": fixed("local_io"),
        "os_code": fixed(32), "rollback_complete": fixed(True), "will_retry": fixed(True),
        "sequence": uint64, "remaining_millis": lambda value: bounded(value, 1, 8000),
        "sdk_body_attempts": fixed(0), "service_body_arrivals": fixed(0),
    })


def release_order(row):
    return (matches_fields(row, dict.fromkeys(("observed_before_close_ns", "closed_ns", "deadline_ns"), uint64))
            and row["observed_before_close_ns"] <= row["closed_ns"] < row["deadline_ns"])


def witness_observation(row, stage, passed):
    common = {"consumer_pid": pid, "consumer_reaped": boolean,
              "outcome": lambda value: witness_outcome(value, stage)}
    checks = common.copy()
    if stage != "ordinary":
        checks.update(holder_pid=pid, holder_birth_filetime=uint64, holder_handle_label=hex_of(32),
                      consumer_birth_filetime=uint64,
                      cleanup_release_confirmed=boolean, holder_exit=process_status,
                      still_held_after_test=lambda value: value is None or boolean(value),
                      destination_absent=boolean, sentinel_preserved=boolean,
                      owned_entries_before_cleanup=lambda value: bounded(value, 0, 2**32 - 1),
                      target_root_removed=boolean, cleanup_issue=safe_code,
                      recovery_signals=lambda value: bounded(value, 0, int(stage == "recover")))
    if stage == "recover":
        checks.update(recovery_journal_issue=safe_code,
                      release_order=release_order, recovery_prefix=recovery_prefix,
                      output_bytes=fixed(3), output_sha256=hex_of(64))
    if not matches_fields(row, {}, checks):
        return False
    if ("release_order" in row) != ("recovery_prefix" in row):
        return False
    if "recovery_prefix" in row:
        prefix = row["recovery_prefix"]
        if (row.get("recovery_signals") != 1 or prefix["pid"] != row.get("consumer_pid")
                or prefix["birth_filetime"] != row.get("consumer_birth_filetime")
                or prefix["handle_label"] != row.get("holder_handle_label")):
            return False
    if not passed:
        return True
    required = {"consumer_pid", "consumer_reaped", "outcome"}
    if not required <= row.keys() or not row["consumer_reaped"] or not row["outcome"]["admitted"]:
        return False
    if stage == "ordinary":
        return True
    recover = stage == "recover"
    required = {"holder_pid", "holder_birth_filetime", "holder_handle_label", "consumer_birth_filetime"}
    return (required <= row.keys() and row.get("cleanup_release_confirmed") is True
            and row.get("holder_exit") == 0 and row.get("still_held_after_test") is (not recover)
            and row.get("destination_absent") is (not recover) and row.get("sentinel_preserved") is True
            and row.get("owned_entries_before_cleanup") == (2 if recover else 1)
            and row.get("target_root_removed") is True and row.get("recovery_signals") == int(recover)
            and "cleanup_issue" not in row
            and (not recover or ("recovery_prefix" in row and row.get("output_bytes") == 3
                                 and row.get("output_sha256") == SAMPLE_SHA256
                                 and "recovery_journal_issue" not in row)))


def hosted_witness(row):
    stages = tuple(WITNESS_TESTS)
    required = {stage: lambda value: value in ("not_run", "failed", "passed") for stage in stages}
    required.update(shell_exit=lambda value: bounded(value, 0, 255),
                    raw_failure_exit=lambda value: value is None or process_status(value) and value != 0,
                    shell_exit_mapped=boolean)
    optional = dict.fromkeys(("platform", "architecture", "os_release"), platform_text)
    optional.update(os_version=lambda value: value is None or platform_text(value),
                    stop_reason=safe_code, private_cleanup_issue=safe_code,
                    consumer_image_preflight=lambda value: matches_fields(value, {
                        "exe_sha256": hex_of(64), "machine": lambda item: bounded(item, 0, 65535),
                    }))
    if not isinstance(row, dict):
        return False
    for stage in stages:
        optional[f"{stage}_observation"] = lambda value, name=stage: witness_observation(
            value, name, row.get(name) == "passed")
    if not matches_fields(row, required, optional):
        return False

    states = tuple(row[stage] for stage in stages)
    active = tuple(state for state in states if state != "not_run")
    if states[:len(active)] != active or "failed" in active[:-1]:
        return False
    if any((f"{stage}_observation" in row) != (row[stage] != "not_run") for stage in stages):
        return False
    platform_keys = {"platform", "architecture", "os_release", "os_version"}
    if platform_keys & row.keys() and not platform_keys <= row.keys():
        return False
    if "consumer_image_preflight" in row or active:
        if row.get("platform") != "Windows" or row.get("architecture", "").lower() not in ("arm64", "aarch64"):
            return False
    if active and row.get("consumer_image_preflight", {}).get("machine") != 0xAA64:
        return False
    code, raw, mapped = row["shell_exit"], row["raw_failure_exit"], row["shell_exit_mapped"]
    complete = states == ("passed", "passed", "passed")
    if code == 0:
        return complete and raw is None and not mapped and not {"stop_reason", "private_cleanup_issue"} & row.keys()
    if "stop_reason" not in row or complete and "private_cleanup_issue" not in row:
        return False
    last = row[f"{stages[len(active) - 1]}_observation"] if active else {}
    consumer_exit = last.get("outcome", {}).get("consumer_exit")
    if consumer_exit and consumer_exit != raw:
        return False
    if raw is None:
        return code == 2 and not mapped
    in_range = 1 <= raw <= 255
    if (code, mapped) != (raw if in_range else 86, not in_range):
        return False
    return not active or consumer_exit == raw


def download_trace_matches_witness(end, witness, recover):
    diagnostics = end.get("sdk_diagnostics")
    require(isinstance(diagnostics, dict) and fixed(1)(diagnostics.get("schema"))
            and fixed(witness["sdk_operation_id"])(diagnostics.get("operation_id")), "invalid_schema")
    events = diagnostics.get("events")
    require(isinstance(events, list) and 0 < len(events) <= 32, "invalid_schema")

    def staging_events(name):
        for event in events:
            require(isinstance(event, dict) and isinstance(event.get("kind"), dict), "invalid_schema")
            kind = event["kind"]
            if kind.get("event") == name:
                detail = kind.get("detail")
                require(isinstance(detail, dict), "invalid_schema")
                yield event.get("sequence"), detail

    first = next((item for item in staging_events("download_staging_setup_failed")
                  if fixed(1)(item[1].get("attempt"))), None)
    require(first is not None, "invalid_schema")
    sequence, detail = first
    require(fixed(witness["first_failure_sequence"])(sequence)
            and detail.get("staging_id") == witness["first_staging_id"]
            and fixed(32 if recover else witness["first_os_code"])(detail.get("raw_os_error"))
            and detail.get("cause") == {"cause": "local_io"}
            and detail.get("rollback_complete") is True, "invalid_schema")
    if recover:
        require(detail.get("will_retry") is True, "invalid_schema")
        ready = list(staging_events("download_staging_ready"))
        require(len(ready) == 1, "invalid_schema")
        sequence, detail = ready[0]
        require(fixed(witness["ready_sequence"])(sequence)
                and fixed(witness["ready_attempt"])(detail.get("attempt"))
                and detail.get("staging_id") == witness["final_staging_id"], "invalid_schema")


def crosscheck_windows_witness(files, exits):
    exit_present = "exit-windows-witness.json" in files
    hosted = decoded(files[HOSTED_WITNESS]) if HOSTED_WITNESS in files else None
    code = exits["windows-witness"]
    recovery_label = "native-windows-same-call-recovery"
    hosted_markers = {HELD_WITNESS, RECOVERY_WITNESS, f"download-{recovery_label}.jsonl",
                      f"wire-{recovery_label}.json"}
    if hosted is not None:
        require(exit_present and hosted["shell_exit"] == code, "invalid_schema")
    elif exit_present or hosted_markers & files.keys():
        require(exit_present and bounded(code, 1, 255), "invalid_schema")
    else:
        return  # Legacy or ordinary-only evidence without a hosted driver.

    for stage, label, name, expected_body in (
        ("ordinary", "windows-witness-ordinary", None, 1),
        ("held", "native-windows-os32-before-body", HELD_WITNESS, 0),
        ("recover", recovery_label, RECOVERY_WITNESS, 1),
    ):
        journal = f"download-{label}.jsonl"
        wire_name = f"wire-{label}.json"
        stage_files = {journal, wire_name}
        if name is not None:
            stage_files.add(name)
        rows = json_records(journal, files[journal]) if journal in files else []
        end = rows[1] if len(rows) == 2 else None
        wire = decoded(files[wire_name]) if wire_name in files else None
        witness = decoded(files[name]) if name in files else None
        state = hosted[stage] if hosted is not None else None
        if state == "passed":
            require(stage_files <= files.keys() and end is not None, "invalid_schema")
            body_count = fixed(expected_body)
            require(body_count(wire["body_gets"]), "invalid_schema")
            for row in (end,) if witness is None else (end, witness):
                require(body_count(row["sdk_body_attempts"])
                        and body_count(row["service_body_arrivals"])
                        and row["published"] is bool(expected_body)
                        and row["sentinel_preserved"] is True, "invalid_schema")
        elif state == "not_run":
            require(not stage_files & files.keys(), "invalid_schema")
        elif end is not None and wire is not None:
            arrivals, gets = end["service_body_arrivals"], wire["body_gets"]
            if arrivals is not None and gets is not None:
                require(type(arrivals) is int and arrivals >= 0 and fixed(arrivals)(gets), "invalid_schema")

        if witness is None:
            continue
        if hosted is not None:
            observation = hosted[f"{stage}_observation"]
            for source, target in (("consumer_pid", "fixture_pid"), ("consumer_birth_filetime", "fixture_birth_filetime"),
                                   ("holder_handle_label", "holder_handle_label")):
                require(source in observation and observation[source] == witness[target], "invalid_schema")
            if stage == "recover":
                prefix = observation.get("recovery_prefix")
                require(prefix is not None, "invalid_schema")
                for source, target in (("pid", "fixture_pid"), ("birth_filetime", "fixture_birth_filetime"),
                                       ("handle_label", "holder_handle_label"), ("operation_id", "sdk_operation_id"),
                                       ("staging_id", "first_staging_id"), ("sequence", "first_failure_sequence")):
                    require(prefix[source] == witness[target], "invalid_schema")
        if end is not None:
            download_trace_matches_witness(end, witness, stage == "recover")


def shape_specialty(lane, name, rows):
    if name in (HELD_WITNESS, RECOVERY_WITNESS):
        require(len(rows) == 1 and witnessed_download(rows[0], name == RECOVERY_WITNESS), "invalid_schema")
    elif name == HOSTED_WITNESS:
        require(len(rows) == 1 and hosted_witness(rows[0]), "invalid_schema")
    elif name.startswith("wire-"):
        row, = rows
        require(set(row) == {"operation", "all_requests", "non_body_requests", "body_gets",
                            "fixture_server_cleanup"}
                and row["operation"] == name[len("wire-"):-len(".json")], "invalid_schema")
    elif name.endswith(".jsonl") and name != "linux-timeline.jsonl":
        label = name.removeprefix(NATIVE_PREFIX[lane] + "-")[len("download-"):-len(".jsonl")]
        require(len(rows) in (1, 2) and set(rows[0]) == START
                and rows[0]["kind"] == "download_start"
                and all(row["operation"] == label for row in rows if "operation" in row),
                "invalid_schema")
        if len(rows) == 2:
            end = rows[1]
            require(set(end) == TERMINAL and end["kind"] == "download_end", "invalid_schema")
            for field in ("outer_error", "initial_error", "error", "cleanup_error"):
                error = end[field]
                require(error is None or isinstance(error, dict) and set(error) == SAFE_VARIANT,
                        "invalid_schema")
    elif name == "linux-engine-prepared.json":
        row, = rows
        require(set(row) == {"package", "version", "archive_sha256", "binary_sha256"}
                and row["package"] == "linux-amd64-standard" and row["version"] == "v2.33.2"
                and all(isinstance(row[name], str) and re.fullmatch("[a-f0-9]{64}", row[name])
                        for name in ("archive_sha256", "binary_sha256")), "invalid_schema")
    elif name == "linux-timeline.jsonl":
        require(all(set(row) == {"kind", "payload"} and row["kind"] in {"event", "sample", "supervisor"}
                    and isinstance(row["payload"], dict) for row in rows), "invalid_schema")



def check_normal(lane, files):
    allowed = accepted_files(lane)
    require(bool(files) and all(name in allowed or lane in CHILD_STAGES
                                and is_native_name(lane, name) for name in files), "file_set")
    if lane not in CHILD_STAGES:
        require(set(files) == allowed, "file_set")
    for name, data in files.items():
        if name != CRATE:
            rows = json_records(name, data)
            if lane in CHILD_STAGES:
                shape_specialty(lane, name, rows)
    if lane in CHILD_STAGES:
        exits = child_summary(lane, files)
        if lane == "windows":
            crosscheck_windows_witness(files, exits)
        return exits
    if lane.endswith("_handshake"):
        row = decoded(files["handshake.json"])
        identity = event(lane)
        code = 37 if lane == "windows_handshake" else 0
        marker = ("section32-intentional-failure-after-write" if code
                  else "section32-success-after-write")
        require({key: row.get(key) for key in ("commit", "attempt", "run")}
                == {key: identity[key] for key in ("commit", "attempt", "run")}
                and row.get("job") == lane and type(row.get("child_exit")) is int and row["child_exit"] == code
                and row.get("child_stdout") == marker
                and row.get("effect_bytes") == len(marker)
                and row.get("effect_sha256") == digest(marker.encode())
                and row.get("sentinel_preserved") is True
                and row.get("owned_directory_removed") is True, "invalid_schema")
        return {"handshake": code}
    row = decoded(files["package.json"])
    identity = {key: value for key, value in event(lane).items() if key != "lane"}
    source = {key: row.get(key) for key in ("tree", "cargo_lock_sha256")}
    require(all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{%d}" % length, value)
                for value, length in zip(source.values(), (40, 64)))
            and row == {**identity, **source, "job": "package", "file": CRATE,
                        "bytes": len(files[CRATE]), "sha256": digest(files[CRATE])}, "invalid_schema")
    return {}


def zip_bytes(files, header, exits):
    result = io.BytesIO()
    manifest = {**header, "exits": exits, "files": {
        name: {"bytes": len(data), "sha256": digest(data)} for name, data in sorted(files.items())}}
    with zipfile.ZipFile(result, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in sorted({**files, MANIFEST: encoded(manifest)}.items()):
            entry = zipfile.ZipInfo(name)
            # A Windows producer and a Linux verifier must encode identical metadata.
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o400) << 16
            archive.writestr(entry, data)
    return result.getvalue()


def validate(lane, payload):
    require(0 < len(payload) <= CAPS[lane], "archive_over_limit")
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            entries = archive.infolist()
            names = {entry.filename for entry in entries}
            require(len(names) == len(entries) <= 128 and MANIFEST in names, "file_set")
            total = 0
            for entry in entries:
                require(bool(re.fullmatch(r"[a-z0-9._-]{1,99}", entry.filename))
                        and entry.filename not in {".", ".."} and entry.compress_type == zipfile.ZIP_STORED
                        and not entry.is_dir() and 0 < entry.file_size <= CAPS[lane]
                        and entry.compress_size == entry.file_size, "unsafe_path")
                total += entry.file_size
            require(total <= CAPS[lane], "archive_over_limit")
            files = {entry.filename: archive.read(entry) for entry in entries}
    except (zipfile.BadZipFile, RuntimeError, OSError):
        raise Rejected("invalid_schema") from None
    manifest = decoded(files.pop(MANIFEST))
    require(isinstance(manifest, dict), "invalid_schema")
    kind = manifest.get("kind")
    if kind == "failure":
        require(lane in CHILD_STAGES and set(files) == {FAILURE} and len(payload) <= 4096, "file_set")
        row, = json_records(FAILURE, files[FAILURE])
        exits = row.get("exits")
        require(row.get("reason") in ERRORS and isinstance(exits, dict)
                and row == {"reason": row.get("reason"), "exits": exits}
                and set(exits) == CHILD_STAGES[lane] | {"engine-cleanup"}
                and all(code is None or type(code) is int and 0 <= code <= 255
                        for code in exits.values()), "invalid_schema")
    else:
        require(kind == "evidence", "invalid_schema")
        exits = check_normal(lane, files)
    # Require the physical archive, member set, member bytes, and manifest to agree.
    require(payload == zip_bytes(files, {**event(lane), "kind": kind}, exits), "invalid_schema")
    return manifest, files


def rescue_exits(lane, source):
    known = {}
    for stage in CHILD_STAGES[lane] | {"engine-cleanup"}:
        name = EXIT_NAME.format(stage)
        try:
            checked_dir(source)
            checked_dir(source / "evidence")
            data = read_regular(source / "evidence" / name, 1024)
            child_summary(lane, {name: data})
            known[name] = data
        except (OSError, Rejected):
            continue
    return child_summary(lane, known)


def seal(lane, source, destination):
    require(os.environ["GITHUB_JOB"] in ({"windows", "windows_witness"} if lane == "windows" else {lane}),
            "invalid_schema")
    header = event(lane)
    try:
        files = normal_files(lane, source)
        exits = check_normal(lane, files)
        payload = zip_bytes(files, {**header, "kind": "evidence"}, exits)
        validate(lane, payload)
        code = 0
    except (Rejected, OSError, RecursionError) as error:
        reason = str(error) if isinstance(error, Rejected) else "read_failed"
        if lane not in CHILD_STAGES:
            raise Rejected(reason) from None
        exits = rescue_exits(lane, source)
        payload = zip_bytes({FAILURE: encoded({"reason": reason, "exits": exits})},
                            {**header, "kind": "failure"}, exits)
        validate(lane, payload)
        print(f"Section 32 evidence sealing failed: {reason}. Retained a bounded failure receipt.",
              file=sys.stderr)
        code = 1
    destination.mkdir(mode=0o700, parents=True)
    with (destination / PAYLOAD).open("xb") as file:
        file.write(payload)
    (destination / PAYLOAD).chmod(0o400)
    publish("sealed_sha256", digest(payload))
    return code


def payload_at(lane, source):
    checked_dir(source)
    require(set(os.listdir(source)) == {PAYLOAD}, "file_set")
    data = read_regular(source / PAYLOAD, CAPS[lane])
    manifest, files = validate(lane, data)
    return data, manifest, files


def publish(key, value):
    value = str(value)
    require("\n" not in value and "\r" not in value, "unsafe_path")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"{key}={value}", file=output)


def admit(lane, source):
    require(os.environ["GITHUB_JOB"] in ({"windows", "windows_witness"} if lane == "windows" else {lane}),
            "invalid_schema")
    data, manifest, _ = payload_at(lane, source)
    require(digest(data) == os.environ["SECTION32_SEALED_SHA256"], "invalid_schema")
    outcome = os.environ["SECTION32_SEAL_OUTCOME"]
    require((manifest["kind"], outcome) in {("evidence", "success"), ("failure", "failure")},
            "invalid_schema")
    path = (source.resolve(strict=True) / PAYLOAD).as_posix()
    require(not any(character in path for character in "*?[]\r\n"), "unsafe_path")
    publish("upload_path", path)
    publish("upload_allowed", "true")
    print(encoded({"archive_bytes": len(data), "archive_sha256": digest(data), **manifest}).decode().strip())


def receive(lane, source, destination):
    _, manifest, files = payload_at(lane, source)
    require(manifest["kind"] == "evidence", "invalid_schema")
    destination.mkdir(mode=0o700, parents=True)
    for name, data in files.items():
        with (destination / name).open("xb") as file:
            file.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("seal", "admit", "receive"))
    parser.add_argument("lane", choices=CAPS)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, nargs="?")
    args = parser.parse_args()
    if args.command == "admit":
        admit(args.lane, args.source)
    elif args.destination is None:
        parser.error("the output directory is required")
    elif args.command == "receive":
        receive(args.lane, args.source, args.destination)
    else:
        return seal(args.lane, args.source, args.destination)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyError, OSError, Rejected, RecursionError) as error:
        # Avoid printing paths or contents from a rejected input.
        reason = str(error) if isinstance(error, Rejected) else "read_failed"
        print(f"Section 32 artifact rejected: {reason}.", file=sys.stderr)
        raise SystemExit(2)
