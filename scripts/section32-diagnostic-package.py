#!/usr/bin/env python3
"""Relay a built public source crate through retained Actions job logs."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

CHUNK = 24 * 1024
MAX = 4 * 1024 * 1024
REPO = "AresJef/verysync-sidecar"
MARKER = re.compile(rb"SECTION32_PUBLIC_CRATE (\d+) (\d+) ([A-Za-z0-9+/=]+)\s*$")


def emit(package):
    data = package.read_bytes()
    if not data or len(data) > MAX:
        raise ValueError("the public source crate is outside the relay size limit")
    digest = hashlib.sha256(data).hexdigest()
    parts = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]
    for index, part in enumerate(parts):
        print(f"SECTION32_PUBLIC_CRATE {index} {len(parts)} {base64.b64encode(part).decode('ascii')}", flush=True)
    print(f"SECTION32_PACKAGE_SHA256 {digest}")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"sha256={digest}", file=output)


def extract(data, digest):
    received = {}
    counts = set()
    for line in data.splitlines():
        match = MARKER.search(line)
        if not match:
            continue
        i, total, raw = match.groups()
        idx, count = int(i), int(total)
        if not 0 <= idx < count <= (MAX + CHUNK - 1) // CHUNK or idx in received:
            raise ValueError("incorrect or repeated public crate segment")
        counts.add(count)
        received[idx] = base64.b64decode(raw, validate=True)
    if len(counts) != 1 or len(received) != next(iter(counts)):
        raise ValueError("incomplete public crate in job log")
    size = sum(map(len, received.values()))
    result = b"".join(received[i] for i in range(len(received)))
    if size > MAX or hashlib.sha256(result).hexdigest() != digest:
        raise ValueError("public crate SHA-256 differs")
    return result


def get_log(run, attempt):
    def get(path):
        return subprocess.run(["gh", "api", path], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True, timeout=45).stdout

    endpoint = f"repos/{REPO}/actions"
    deadline = time.monotonic() + 150
    while True:
        try:
            jobs = json.loads(get(f"{endpoint}/runs/{run}/attempts/{attempt}/jobs?per_page=100"))["jobs"]
            package, = (job for job in jobs if job["name"] == "Section 32 source crate")
            if package["conclusion"] != "success":
                raise ValueError("package job has no verified success")
            return get(f"{endpoint}/jobs/{int(package['id'])}/logs")
        except (subprocess.SubprocessError, ValueError, KeyError):
            if time.monotonic() >= deadline:
                raise RuntimeError("the same attempt's prepare job log is unavailable") from None
            time.sleep(5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_subparsers(required=True, dest="command")
    sending = command.add_parser("emit")
    sending.add_argument("package", type=Path)
    receiving = command.add_parser("receive")
    receiving.add_argument("package", type=Path)
    receiving.add_argument("--sha256", required=True)
    args = parser.parse_args()
    if args.command == "emit":
        emit(args.package)
    else:
        run, attempt = (int(os.environ[name]) for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
        payload = extract(get_log(run, attempt), args.sha256)
        args.package.parent.mkdir(parents=True, exist_ok=True)
        with args.package.open("xb") as package:
            package.write(payload)
        print(f"SECTION32_CANONICAL_PACKAGE bytes={len(payload)} sha256={args.sha256}")


if __name__ == "__main__":
    main()
