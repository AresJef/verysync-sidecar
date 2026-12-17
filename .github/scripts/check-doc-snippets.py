"""Compile every public guide example offline with the selected Rust toolchain."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FORMER = set("""
getting-started first-success operation-results reopen-receipts operation-diagnostics
managed-instances events long-running-operations sharing devices invitations network
transports relay sync-observation scan-control ignore-patterns scheduling selective-sync
recovery three-node-relay program-sources program-preparation program-cache
program-upgrades file-resources file-transfers file-history configuration
management-authentication official-accounts licenses remote-management
management-transport gui-listener control-observation control-preview control-preflight
target-directories native-helpers native-hardware native-gui-resources
""".split())
MIGRATION = "migration-0.1-to-0.2"
OTHER = {"sh", "toml", "text", "console", "json"}
RUST = {"rust", "rust,no_run", "no_run", "rust,compile_fail", "compile_fail"}


def discover(path, text):
    group = "other"
    if path.stem in FORMER:
        group = "former"
    elif path.stem == MIGRATION:
        group = "migration"
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        match = re.fullmatch(r"\s*(`{3,}|~{3,})(.*)", line)
        if not match:
            if fence:
                body.append(line)
            continue
        marker, tag = match.groups()
        tag = tag.strip()
        if fence:
            if marker != fence or tag:
                raise ValueError(f"{path}:{number} mismatched fence")
            if language in RUST or language == "text,0.1":
                if not any(line.strip() for line in body):
                    raise ValueError(f"{path}:{start} empty block")
                yield group, language, start, "\n".join(body)
            fence = None
        else:
            if tag not in RUST | OTHER and not (tag == "text,0.1" and group == "migration"):
                raise ValueError(f"{path}:{number} unrecognized fence {tag!r}")
            fence, language, start, body = marker, tag, number, []
    if fence:
        raise ValueError(f"{path}:{start} unclosed fence")


def verify(output, expected):
    counts = re.findall(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored", output)
    if not expected or sum(map(int, counts)) != expected:
        raise ValueError(f"expected {expected} tests, got {counts}")


def run_tests(command, work, expected):
    result = subprocess.run(command, cwd=work, stdout=subprocess.PIPE, text=True)
    print(result.stdout)
    result.check_returncode()
    verify(result.stdout, expected)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--toolchain", required=True)
    tool = "+" + parser.parse_args().toolchain
    if re.search(r'include_str\s*!\s*\([^)]*docs/public/', (ROOT / "src/lib.rs").read_text()):
        raise ValueError("public guides must remain external")
    counts = {group: Counter() for group in ("former", "other", "migration")}
    blocks = []
    guides = sorted((ROOT / "docs/public").glob("*.md"))
    if FORMER - {path.stem for path in guides}:
        raise ValueError("missing former guide")
    for path in guides:
        for group, tag, line, body in discover(path, path.read_text()):
            counts[group][tag] += 1
            if tag == "text,0.1":
                continue
            if 'cfg(feature = "download")' in body:
                counts[group]["download_subset"] += 1
            blocks.append(f"# {path.stem} at {line}\n\n```{tag}\n{body}\n```\n")
    for group in counts.values():
        for tag in RUST:
            group.setdefault(tag, 0)
        group["rust_total"] = sum(group[tag] for tag in RUST)
    print(json.dumps(counts, sort_keys=True), flush=True)
    if not counts["migration"]["text,0.1"]:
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
        guide = Path(work) / "examples.md"
        guide.write_text("\n".join(blocks))
        command = ["rustdoc", tool, "--test", "--edition", "2021", str(guide),
                   "--cfg", 'feature="download"', "-L", f"dependency={ROOT}/target/debug/deps"]
        for name in ("verysync_sidecar", "tokio", "serde_json", "url", "sha2"):
            command.extend(["--extern", f"{name}={libraries[name]}"])
        run_tests(command, work, len(blocks))


if __name__ == "__main__":
    main()
