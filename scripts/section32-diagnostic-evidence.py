#!/usr/bin/env python3
"""Retain only the small diagnostic allowlist, including partial failures."""
import json
from pathlib import Path
import re
import shutil
import sys

MAX = 4 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
# The source is a private fixture directory; these are its fixed, synthetic records.
TRACKED = {
    "identity.json": "engine-and-package",
    "execution.json": "execution",
    "processes.json": "owned-processes",
}
NATIVE_DOWNLOAD = re.compile(r"download-(warmup|active)-[0-9]{2}-(empty|small|medium|large)\.jsonl")


def collect(root, evidence):
    missing, copied, rejected = [], [], []
    total = sum(item.stat().st_size for item in evidence.iterdir() if item.is_file())
    for lane in ("windows-smoke", "linux-diagnostic"):
        directory = root / lane
        if not directory.is_dir():
            continue
        sources = {directory / file: f"{lane}-{label}.json" for file, label in TRACKED.items()}
        for path in (directory / "instruments").glob("download-*.jsonl"):
            if not NATIVE_DOWNLOAD.fullmatch(path.name):
                # The native journal name is fixed and limited to a synthetic route.
                rejected.append(f"{lane}/instruments/{path.name}")
                continue
            sources[path] = f"{lane}-{path.name}"
        for path, name in sources.items():
            if not path.exists():
                missing.append(name)
            elif (path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE
                  or total + path.stat().st_size + 64 * 1024 > MAX):
                rejected.append(name)
            else:
                with path.open("rb") as src, (evidence / name).open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                total += (evidence / name).stat().st_size
                copied.append(name)
    result = {"copied": sorted(copied), "missing": sorted(missing), "rejected": sorted(rejected),
              "retained_bytes_before_manifest": total}
    (evidence / "evidence-export.json").write_text(json.dumps(result, sort_keys=True) + "\n")
    if rejected or total + 4096 > MAX:
        raise SystemExit("diagnostic evidence exceeds its file allowlist or byte ceiling")


if __name__ == "__main__":
    collect(*map(Path, sys.argv[1:]))
