#!/usr/bin/env python3
"""Copy only the named resource receipts, with a fixed ceiling on public logs."""

import argparse
import hashlib
from pathlib import Path
import shutil


FILES = ("identity.json", "processes.json", "execution.json", "cleanup.log",
         "sdk.log", "sampler.log", "instruments/events.jsonl", "instruments/samples.jsonl",
         "attribution.log", "instruments/attribution.jsonl")
MAX_BYTES = 20 * 1024 * 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", action="append", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    total = 0
    for root in args.input:
        if not root.is_dir():
            continue
        destination = args.output / root.name
        destination.mkdir()
        for key in FILES:
            source = root / key
            if not source.is_file() or source.is_symlink():
                continue
            if not source.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
                raise ValueError("production evidence file escaped its run directory")
            total += source.stat().st_size
            if total > MAX_BYTES:
                raise ValueError("raw production evidence exceeds its fixed per-job limit")
            target = destination / key
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(source, target)
    with (args.output / "SHA256SUMS").open("x", encoding="utf-8") as manifest:
        for path in sorted(args.output.rglob("*")):
            if not path.is_file() or path.name == "SHA256SUMS":
                continue
            with path.open("rb") as source:
                checksum = hashlib.file_digest(source, "sha256").hexdigest()
            manifest.write(f"{checksum}  {path.relative_to(args.output).as_posix()}\n")


if __name__ == "__main__":
    main()
