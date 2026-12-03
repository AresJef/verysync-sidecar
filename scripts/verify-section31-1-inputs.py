#!/usr/bin/env python3
"""Check the Section 31.1 navigation and explicit checkout inputs with bad controls."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def run(command, expected, diagnostic, *, cwd, label):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=180)
    if result.returncode != expected or diagnostic not in result.stderr:
        raise ValueError(f"{label}: unexpected exit {result.returncode}: {result.stderr}")
    message = next((line for line in result.stderr.splitlines() if diagnostic in line), "")
    return {"case": label, "exit": result.returncode, "diagnostic": message}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--replay", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    candidate = args.candidate.resolve(strict=True)
    replay = args.replay.resolve(strict=True)
    output = args.output.resolve()
    source = replay / "source"
    index = replay / "operation-navigation.json"
    results = []

    with tempfile.TemporaryDirectory(prefix="s311-inputs-", dir=output.parent) as scratch:
        root = Path(scratch)
        wrong_checkout = root / "different-repository"
        subprocess.run(["git", "clone", "-q", "--no-hardlinks", source, wrong_checkout], check=True)
        subprocess.run(["git", "-C", wrong_checkout, "checkout", "-q", "HEAD^"], check=True)

        args_common = [sys.executable, "-B", source / "scripts/prepare-upgrade-receipt-consumer.py",
                       "--identity", candidate / "candidate.json", "--toolchain", "1.85.0"]
        package = candidate / "package-a/candidate.crate"
        results.append(run([*args_common, "--source", source, "--crate", package,
                            "--work", root / "right"], 0, "",
                           cwd=wrong_checkout, label="explicit source overrides ambient Git repo"))
        wrong_source_output = root / "bad-source-work"
        results.append(run([*args_common, "--source", wrong_checkout, "--crate", package,
                            "--work", wrong_source_output], 1, "wrong candidate checkout",
                           cwd=root, label="wrong valid source"))
        bad_package = root / "wrong.crate"
        bad_package.write_bytes(package.read_bytes() + b"invalid")
        wrong_package_output = root / "bad-package-work"
        results.append(run([*args_common, "--source", source, "--crate", bad_package,
                            "--work", wrong_package_output], 1, "wrong candidate crate SHA-256",
                           cwd=root, label="wrong crate bytes"))
        if wrong_source_output.exists() or wrong_package_output.exists():
            raise ValueError("A rejected input reached extraction.")

        nav_command = [sys.executable, "-B", source / "scripts/build-operation-navigation.py",
                       "--source", source, "--candidate", candidate,
                       "--coverage", replay / "coverage-74.json", "--strengthened",
                       replay / "strengthened-25.json", "--output", root / "navigation.json"]
        results.append(run([*nav_command, "--verify", index], 0, "", cwd=root,
                           label="all 74 declarations match"))
        for op, name, field, wrong in (
            ("09", "open", "signature", "pub async fn open( directory: impl Into<PathBuf>, expected: [u8;"),
            ("37", "subscribe_index_events", "nearby_impl", "crate"),
        ):
            rows = json.loads(index.read_bytes())
            row = next(row for row in rows if row["id"] == op)
            declarations = [entry for key, entries in row["published_declarations"].items()
                            if key.split("::")[-1] == name for entry in entries]
            if len(declarations) != 1:
                raise ValueError(f"Operation {op} does not have one declaration to test.")
            declarations[0][field] = wrong
            broken = root / f"wrong-{op}.json"
            broken.write_text(json.dumps(rows), encoding="utf-8")
            results.append(run([*nav_command, "--verify", broken], 1, f"Operation {op} disagrees",
                               cwd=root, label=f"historical operation {op} {field}"))
    output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
