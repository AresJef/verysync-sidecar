"""Reconcile the published 0.1.1 API with the 0.2 migration appendix."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from guide_fences import HISTORY, MIGRATION, discover

PROFILES = {"minimal": "--only-explicit-features", "default": "--default-features",
            "all": "--all-features"}


def surface(document):
    """Follow public exports, including re-exports of private modules' items."""
    index = document["index"]
    paths = set()

    def item(key):
        return index[str(key)]

    def add_fields(prefix, shape, public):
        for key in shape.get("plain", {}).get("fields", []) + shape.get("struct", {}).get("fields", []):
            field = item(key)
            if not public or field["visibility"] == "public":
                paths.add(prefix + "::" + field["name"])

    def visit(module, prefix):
        for key in module["inner"]["module"]["items"]:
            entry = item(key)
            if entry["visibility"] != "public":
                continue
            name = entry["name"]
            if "use" in entry["inner"]:
                export = entry["inner"]["use"]
                entry = item(export["id"])
                if export["is_glob"]:
                    visit(entry, prefix)
                    continue
                name = export["name"]
            path = prefix + name
            paths.add(path)
            kind, data = next(iter(entry["inner"].items()))
            if kind == "module":
                visit(entry, path + "::")
            if kind == "struct" and isinstance(data["kind"], dict):
                add_fields(path, data["kind"], True)
            if kind == "enum":
                for variant_id in data["variants"]:
                    variant = item(variant_id)
                    member = path + "::" + variant["name"]
                    paths.add(member)
                    shape = variant["inner"]["variant"]["kind"]
                    if isinstance(shape, dict):
                        add_fields(member, shape, False)
            if kind in ("struct", "enum", "union"):
                for impl_id in data["impls"]:
                    block = item(impl_id)["inner"]["impl"]
                    if block["trait"] is None:
                        for member in block["items"]:
                            method = item(member)
                            if method["visibility"] == "public":
                                paths.add(path + "::" + method["name"])

    visit(item(document["root"]), "")
    return paths


def findings(output):
    checked = re.findall(r"Checked\s+\[[^\]]+\]\s+(\d+) checks: (\d+) pass, (\d+) fail, (\d+) warn, (\d+) skip", output)
    if len(checked) != 1:
        raise ValueError("missing check counts")
    total, passed, failed, warnings, skipped = map(int, checked[0])
    sections = output.split("--- failure ")[1:]
    if (not total or not failed or warnings or passed + failed != total or total + skipped != 260
            or len(sections) != failed or f"{failed} major and 0 minor checks failed" not in output
            or not re.search(r"Finished +\[.*?\] verysync-sidecar\s*\Z", output)):
        raise ValueError("incomplete patch comparison")
    result = set()
    for section in sections:
        rows = section.split("Failed in:\n", 1)[-1].split("\n\n", 1)[0].splitlines()
        if not rows or "Failed in:\n" not in section:
            raise ValueError("missing findings")
        for row in rows:
            match = re.fullmatch(
                r"  (?:(?:enum|struct|function|constant|type) )?(?:verysync_sidecar::)?"
                r"(\w+(?:::\w+)*)(?:, previously in file | takes \d+ parameters in ).+", row)
            if not match:
                raise ValueError(f"unparsed finding {row}")
            result.add(match[1])
    return result


def mapping(text):
    table = {}
    for line in text.splitlines():
        if line.startswith("| `"):
            match = re.fullmatch(r"\| `([\w:]+)` \| `([\w:]+)` \| ([^|]+) \| ([^|]+) \|", line)
            if not match or not re.fullmatch(r"[ABCD]+", match[3]):
                raise ValueError(f"invalid migration row {line}")
            previous, target, _, detail = match.groups()
            fields, separator, note = detail.partition(" — ")
            if separator and (fields != "Keep" or not note or "`" in note):
                raise ValueError(f"invalid migration note {detail}")
            action, *members = fields.split()
            if action not in {"Keep", "Move", "Borrow", "Rename", "Consolidate", "Members"}:
                raise ValueError(f"unknown migration action {action}")
            suffixes = [] if action == "Members" else [""]
            for member in members:
                if not re.fullmatch(r"`\w+(?:::\w+)*`", member):
                    raise ValueError(f"invalid member {member}")
                suffixes.append("::" + member.strip("`"))
            for suffix in suffixes:
                if previous + suffix in table:
                    raise ValueError(f"duplicate migration path {previous + suffix}")
                table[previous + suffix] = target + suffix
    return table


def reconcile(required, table, targets):
    missing = required - table.keys()
    stale = set(table.values()) - targets
    if not required or missing or stale:
        raise ValueError(f"unmapped {sorted(missing)}, stale {sorted(stale)}")


def unpack(source, root, version):
    if source.is_dir():
        shutil.copytree(source, root, ignore=shutil.ignore_patterns("target", ".git", ".env*"))
        return root
    with tarfile.open(source, "r:gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.startswith(f"verysync-sidecar-{version}/"):
                raise ValueError("unexpected archive member")
            archive.extract(member, root, filter="data")
    return root / f"verysync-sidecar-{version}"


def rustdoc(root):
    [path] = (root / "target/semver-checks").glob("*/target/doc/verysync_sidecar.json")
    return surface(json.loads(path.read_text()))


def historical_blocks(text):
    blocks = {tag: [] for tag in sorted(HISTORY)}
    for _, tag, line, body in discover(Path(MIGRATION + ".md"), text):
        if tag in blocks:
            blocks[tag].append((line, body))
    if not any(blocks.values()):
        raise ValueError("missing historical Before snippets")
    return blocks


def compile_history(text, baseline, dev_baseline, evidence):
    blocks = historical_blocks(text)
    if blocks["text,0.1.2-dev"] and not dev_baseline:
        raise ValueError("36160dde snippets require --dev-baseline")
    for tag, examples in blocks.items():
        if not examples:
            continue
        version = tag.removeprefix("text,")
        source = baseline if version == "0.1.1" else dev_baseline
        with tempfile.TemporaryDirectory(dir=evidence) as directory:
            root = unpack(source, Path(directory) / "sdk", version)
            # Declare an example explicitly because the published manifest disables discovery.
            with (root / "Cargo.toml").open("a") as manifest:
                manifest.write('\n[[example]]\nname = "migration_before"\npath = "before.rs"\n')
            wrappers = ["//! Type-check historical guide fragments.", "fn main() {}"]
            params = "client: &verysync_sidecar::Client"
            if version == "0.1.2-dev":
                wrappers.append("use verysync_sidecar::{GuiSession, ManagedInstance};")
                params = "login: verysync_sidecar::GuiLoginOptions, settings: verysync_sidecar::ManagedOptions"
            for line, body in examples:
                wrappers.append(f"/// Historical example at line {line}.\npub async fn before_{line}({params}) -> Result<(), Box<dyn std::error::Error>> {{\n"
                                f"{body}\nOk(())\n}}")
            (root / "before.rs").write_text("\n".join(wrappers))
            subprocess.run(["cargo", "+1.99.1", "check", "--locked", "--offline",
                            "--example", "migration_before"], cwd=root, check=True)
            print(f"{version} expected={len(examples)} executed={len(examples)}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    for name in ("baseline", "candidate", "checker", "guide", "evidence"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--dev-baseline", type=Path)
    args = parser.parse_args()
    checker = args.checker.resolve()
    if subprocess.check_output([checker, "--version"], text=True).strip() != "cargo-semver-checks 0.51.0":
        raise ValueError("expected cargo-semver-checks 0.51.0")
    guide = args.guide.read_text()
    table = mapping(guide)
    args.evidence.mkdir(parents=True, exist_ok=True)
    compile_history(guide, args.baseline, args.dev_baseline, args.evidence.resolve())
    required, targets = set(), set()
    for profile, flag in PROFILES.items():
        with tempfile.TemporaryDirectory(dir=args.evidence.resolve()) as directory:
            work = Path(directory)
            old = unpack(args.baseline, work / "old", "0.1.1")
            new = unpack(args.candidate, work / "new", "0.2.0")
            command = [checker, "--manifest-path", new / "Cargo.toml", "--baseline-root", old,
                       "--release-type", "patch", "--color", "never", flag]
            result = subprocess.run(command, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=360, env=dict(os.environ, RUSTUP_TOOLCHAIN="1.99.1",
                                                                   CARGO_NET_OFFLINE="true"))
            (args.evidence / f"{profile}.log").write_text(result.stdout)
            if result.returncode != 100 or "v0.1.1 -> v0.2.0 (assume patch change)" not in result.stdout:
                raise ValueError(f"{profile} unexpected comparison, exit {result.returncode}")
            broken = findings(result.stdout)
            current = rustdoc(new)
            removed = rustdoc(old) - current
            required.update(broken | removed)
            targets.update(current)
            print(f"{profile}: {len(broken)} reported, {len(removed)} removed paths")
    reconcile(required, table, targets)
    print(f"Verified {len(table)} mappings against {len(targets)} public paths")


if __name__ == "__main__":
    main()
