"""Compile every public guide example offline with the selected Rust toolchain."""
import argparse
from collections import Counter
import json
from pathlib import Path
import posixpath
import re
import subprocess
import tempfile
import tomllib

from guide_fences import FORMER, HISTORY, MIGRATION, RUST, discover
from release_domains import CLOSE, literal, tokens


ROOT = Path(__file__).resolve().parents[2]


def check_embeds(source):
    items = list(tokens(source))
    for index, item in enumerate(items):
        if item != "include_str" or items[index + 1:index + 2] != ["!"]:
            continue
        args = items[index + 2:index + 5]
        if len(args) != 3 or CLOSE.get(args[0]) != args[2]:
            raise ValueError("include_str! requires a single literal")
        path = posixpath.normpath(literal(args[1]))
        if "/docs/public/" in "/" + path:
            raise ValueError("public guides must remain external")


def verify(output, expected):
    counts = re.findall(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored", output)
    if not expected or sum(map(int, counts)) != expected:
        raise ValueError(f"expected {expected} tests, got {counts}")


def run_tests(command, work, expected):
    result = subprocess.run(command, cwd=work, stdout=subprocess.PIPE, text=True)
    print(result.stdout)
    result.check_returncode()
    verify(result.stdout, expected)
    with (ROOT / "Cargo.toml").open("rb") as manifest:
        package = tomllib.load(manifest)["package"]
    version = package.get("version")
    if package.get("name") != "verysync-sidecar" or not isinstance(version, str) or not version.strip():
        raise ValueError("expected a versioned verysync-sidecar package")
    print(f"{version} expected={expected} executed={expected}")


EVIDENCE = (
    "OperationSummary<'_, ()>",
    "operation::PreparedControlOperation",
    "managed::UpgradeReceipt",
    "managed::ManagedRestartReport",
    "admin::PreferenceReport",
)


def verify_discard(result, expected):
    hits = []
    for line in result.stderr.splitlines():
        diagnostic = json.loads(line)
        if diagnostic["level"] != "error":
            continue
        code = diagnostic.get("code")
        if not code and not diagnostic["spans"]:  # rustc's final error count
            continue
        if not code or code["code"] != "unused_must_use":
            raise ValueError(line)
        span, = [s for s in diagnostic["spans"] if s["is_primary"]]
        hits.append(span["line_start"])
    if result.returncode != 1 or sorted(hits) != expected:
        raise ValueError(f"expected unused_must_use on {expected}, got {result.returncode}: {result.stderr}")


def probe_evidence(tool, work, library):
    command = ["rustc", tool, "--edition=2021", "--crate-type=lib", "--emit=metadata",
               "--error-format=json", "-D", "unused_must_use", "--extern",
               f"verysync_sidecar={library}", "-L", f"dependency={ROOT}/target/debug/deps", "-"]
    for consume in (True, False):
        prefix = "let _ = " if consume else ""
        source = "".join(
            f"pub fn probe{i}(value: verysync_sidecar::{kind}) {{ {prefix}pass(value); }}\n"
            for i, kind in enumerate(EVIDENCE)
        )
        source += "fn pass<T>(value: T) -> T { value }"
        result = subprocess.run(command, input=source, cwd=work, text=True, capture_output=True)
        if consume:
            if result.returncode:
                raise ValueError(result.stderr)
        else:
            verify_discard(result, list(range(1, len(EVIDENCE) + 1)))
    print(f"consumed={len(EVIDENCE)} discarded=unused_must_use {EVIDENCE}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--toolchain", required=True)
    tool = "+" + parser.parse_args().toolchain
    check_embeds((ROOT / "src/lib.rs").read_text())
    counts = {group: Counter() for group in ("former", "other", "migration")}
    blocks = []
    guides = sorted((ROOT / "docs/public").glob("*.md"))
    if FORMER - {path.stem for path in guides}:
        raise ValueError("missing former guide")
    for path in guides:
        for group, tag, line, body in discover(path, path.read_text()):
            counts[group][tag] += 1
            if tag in HISTORY:
                continue
            if 'cfg(feature = "download")' in body:
                counts[group]["download_subset"] += 1
            blocks.append(f"# {path.stem} at {line}\n\n```{tag}\n{body}\n```\n")
    for group in counts.values():
        for tag in RUST:
            group.setdefault(tag, 0)
        group["rust_total"] = sum(group[tag] for tag in RUST)
    print(json.dumps(counts, sort_keys=True), flush=True)
    if not all(counts["migration"][tag] for tag in HISTORY):
        raise ValueError("missing historical examples")
    for group, minimum in (("former", 77), ("other", 4), ("migration", 2)):
        if counts[group]["rust_total"] < minimum:
            raise ValueError(f"missing examples in {group}")
    build = subprocess.check_output(
        ["cargo", tool, "build", "--locked", "--offline", "--lib", "--features",
         "download", "--message-format=json"], cwd=ROOT, text=True)
    libraries = {}
    for line in build.splitlines():
        item = json.loads(line)
        for file in item.get("filenames", []):
            if file.endswith(".rlib"):
                libraries[item["target"]["name"]] = file
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
        probe_evidence(tool, work, libraries["verysync_sidecar"])
        guide = Path(work) / "examples.md"
        guide.write_text("\n".join(blocks))
        command = ["rustdoc", tool, "--test", "--edition", "2021", str(guide),
                   "--cfg", 'feature="download"', "-L", f"dependency={ROOT}/target/debug/deps"]
        for name in ("verysync_sidecar", "tokio", "serde_json", "url", "sha2"):
            command.extend(["--extern", f"{name}={libraries[name]}"])
        run_tests(command, work, len(blocks))


if __name__ == "__main__":
    main()
