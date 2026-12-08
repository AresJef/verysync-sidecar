#!/usr/bin/env python3
"""Check the ordering and ownership of one held-handle download."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

CASES = {
    "held": ("start", "registration_failed", "rollback_complete", "terminal_while_held", "cleanup"),
    "recover": ("start", "registration_failed", "rollback_complete", "handle_released",
                "registration_succeeded", "body_transfer", "published", "cleanup"),
}
BINDING = ("run", "operation", "pid", "process_start", "target", "handle")
REGISTER = "register the private download before receiving data"
SAMPLE = hashlib.sha256(b"abc").hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def bound_events(record, order):
    binding = record.get("binding")
    require(isinstance(binding, dict) and set(binding) == set(BINDING), "incomplete operation binding")
    for field in ("run", "operation", "target", "handle"):
        require(isinstance(binding[field], str)
                and re.fullmatch(r"[A-Za-z0-9_-]{1,96}", binding[field]), "invalid operation binding")
    for field in ("pid", "process_start"):
        require(type(binding[field]) is int and binding[field] > 0, "invalid process binding")
    timeline = record.get("events")
    require(isinstance(timeline, list) and all(isinstance(row, dict) for row in timeline)
            and tuple(row.get("event") for row in timeline) == order, "missing or out-of-order event")
    require(all(row.get("binding") == binding for row in timeline), "operation binding changed")
    stamps = [row.get("monotonic_ns") for row in timeline]
    require(all(type(stamp) is int and stamp >= 0 for stamp in stamps)
            and all(earlier < later for earlier, later in zip(stamps, stamps[1:])),
            "monotonic order changed")
    return timeline


def registration_prefix(timeline):
    start, error, rollback = timeline[:3]
    require(start.get("handle_held") is True and start.get("source_sha256") == SAMPLE,
            "held handle or source digest missing")
    require(error.get("sdk_variant") == "LocalIo" and error.get("stage") == REGISTER
            and type(error.get("os_code")) is int and error["os_code"] == 32
            and error.get("attempt") == 1 and error.get("handle_held") is True,
            "expected registration LocalIo with OS 32")
    stage = error.get("staging_id")
    require(isinstance(stage, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,96}", stage)
            and rollback.get("staging_id") == stage and rollback.get("attempt") == 1
            and rollback.get("owned_staging_removed") is True and rollback.get("handle_held") is True
            and rollback.get("sentinel_preserved") is True and rollback.get("target_published") is False,
            "matching completed rollback missing")
    require((rollback.get("sdk_body_attempts"), rollback.get("service_body_arrivals")) == (0, 0),
            "body arrived before the registration was safe")
    return stage


def check(record):
    require(isinstance(record, dict) and record.get("kind") == "synthetic-sequence",
            "this validator accepts local synthetic controls only")
    kind = record.get("case")
    require(kind in CASES, "unknown handle-control case")
    timeline = bound_events(record, CASES[kind])
    first_stage = registration_prefix(timeline)
    if kind == "held":
        terminal = timeline[3]
        require(terminal.get("handle_held") is True and terminal.get("target_published") is False
                and terminal.get("deadline_remaining_ns", 0) > 0
                and terminal.get("sentinel_preserved") is True
                and (terminal.get("sdk_body_attempts"), terminal.get("service_body_arrivals")) == (0, 0),
                "held terminal missing zero requests, remaining deadline, or file protection")
    else:
        release, registered, transfer, publication = timeline[3:7]
        require(release.get("released_original_handle") is True
                and registered.get("attempt") == 2 and registered.get("staging_id") not in (first_stage, None, ""),
                "original handle release or subsequent registration missing")
        require((transfer.get("sdk_body_attempts"), transfer.get("service_body_arrivals")) == (1, 1),
                "expected exactly one SDK attempt and one arrived GET")
        require(publication.get("length") == 3 and publication.get("sha256") == SAMPLE
                and publication.get("sentinel_preserved") is True
                and publication.get("extra_writes") == 0, "published file or write accounting differs")
    require(timeline[-1].get("owned_staging_removed") is True
            and timeline[-1].get("sentinel_preserved") is True, "owned cleanup incomplete")
    return {"case": kind, "events": len(timeline), "synthetic_sequence_valid": True,
            "native_release_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("readiness", "check"))
    parser.add_argument("record", nargs="?", type=Path)
    args = parser.parse_args()
    if args.command == "readiness":
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            print("ready=false", file=output)
        print("The frozen public download has no same-operation observation of the first OS 32 and completed rollback.")
        return 0
    if args.record is None:
        parser.error("provide a synthetic record")
    try:
        print(json.dumps(check(json.loads(args.record.read_text())), sort_keys=True))
    except (ValueError, TypeError) as error:
        print(f"Windows witness rejected: {error}.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
