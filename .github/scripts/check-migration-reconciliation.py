"""Reconcile pinned API comparisons with the corresponding migration appendix."""
import argparse
from importlib import import_module
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from guide_fences import HISTORY, MIGRATION, discover

compatibility = import_module("check-control-candidate-compatibility")


def type_name(value, *, short=False):
    """Spell common normalized rustdoc types as Rust and retain uncommon forms losslessly."""
    if "resolved_path" in value:
        return path_name(value["resolved_path"], short=short)
    for kind in ("primitive", "generic", "lifetime"):
        if kind in value:
            return value[kind]
    if "borrowed_ref" in value:
        ref = value["borrowed_ref"]
        lifetime = ref["lifetime"] + " " if ref["lifetime"] else ""
        return "&" + lifetime + ("mut " if ref["is_mutable"] else "") + type_name(ref["type"], short=short)
    if short and "slice" in value:
        return "[" + type_name(value["slice"], short=True) + "]"
    if short and "tuple" in value:
        members = [type_name(member, short=True) for member in value["tuple"]]
        return "(" + ", ".join(members) + ("," if len(members) == 1 else "") + ")"
    return json.dumps(value, sort_keys=True).replace("|", r"\u007c").replace("`", r"\u0060")


def path_name(path, *, short=False):
    name = path["path"].split("::")[-1] if short else path["path"]
    args = path.get("args")
    if not args:
        return name
    angle = args.get("angle_bracketed")
    if angle is None or angle["constraints"]:
        return name + "<" + type_name(args) + ">"
    parts = [type_name(arg.get("type", arg), short=short) for arg in angle["args"]]
    return name + ("<" + ", ".join(parts) + ">" if parts else "")


def surface(document, detailed=False):
    """Follow public exports, including re-exports of private modules' items."""
    index = document["index"]
    paths = {}

    def normalize(value):
        # Rustdoc IDs are local to a single build. Resolve type and trait references.
        if isinstance(value, list):
            return [normalize(part) for part in value]
        if not isinstance(value, dict):
            return value
        result = {key: normalize(part) for key, part in value.items() if key != "id"}
        if "id" in value and "path" in value:
            key = str(value["id"])
            result["path"] = names.get(key) or "::".join(document["paths"][key]["path"])
        return result

    def record(path, kind, shape):
        if detailed and path in paths and paths[path] != (kind, shape):
            raise ValueError(f"ambiguous rustdoc entry {path}")
        paths[path] = (kind, shape)

    def add(path, entry, context=None):
        kind, data = next(iter(entry["inner"].items()))
        shape = None
        if detailed and kind == "function":
            sig = data["sig"]
            inputs = [ty for _, ty in sig["inputs"]]
            shape = normalize([dict(sig, inputs=inputs), data["header"], data["generics"]])
        elif detailed and kind in ("struct_field", "type_alias"):
            shape = normalize(data)
        if context is not None:
            shape = [context, shape]
        record(path, kind, shape)

    def payload(shape):
        if isinstance(shape, str):
            return shape
        if "tuple" in shape:
            return [normalize(item(key)["inner"]["struct_field"]) for key in shape["tuple"]]
        return {item(key)["name"]: normalize(item(key)["inner"]["struct_field"])
                for key in shape["struct"]["fields"]}

    def item(key):
        return index[str(key)]

    def add_fields(prefix, shape, public):
        if detailed and public and "tuple" in shape:
            for position, key in enumerate(shape["tuple"]):
                if key is not None and item(key)["visibility"] == "public":
                    add(f"{prefix}::{position}", item(key))
        for key in shape.get("plain", {}).get("fields", []) + shape.get("struct", {}).get("fields", []):
            field = item(key)
            if not public or field["visibility"] == "public":
                add(prefix + "::" + field["name"], field)

    def exports(module_id, prefix, ancestors):
        if module_id in ancestors:
            return
        module = item(module_id)
        ancestors = ancestors | {module_id}
        for key in module["inner"]["module"]["items"]:
            entry = item(key)
            if entry["visibility"] != "public":
                continue
            name = entry["name"]
            if "use" in entry["inner"]:
                export = entry["inner"]["use"]
                key = export["id"]
                entry = item(key)
                if export["is_glob"]:
                    yield from exports(key, prefix, ancestors)
                    continue
                name = export["name"]
            path = prefix + name
            yield str(key), path, entry
            if "module" in entry["inner"]:
                yield from exports(key, path + "::", ancestors)

    # Resolve references only after collecting every alias, including later re-exports.
    public = list(exports(document["root"], "", set()))
    names = {}
    for key, path, _ in public:
        names[key] = min(path, names.get(key, path))

    seen_impls = set()
    for _, path, entry in public:
        add(path, entry)
        kind, data = next(iter(entry["inner"].items()))
        if kind == "struct" and isinstance(data["kind"], dict):
            add_fields(path, data["kind"], True)
        if kind == "enum":
            for variant_id in data["variants"]:
                variant = item(variant_id)
                member = path + "::" + variant["name"]
                shape = variant["inner"]["variant"]["kind"]
                record(member, "variant", payload(shape) if detailed else None)
                if isinstance(shape, dict):
                    add_fields(member, shape, False)
        if kind not in ("struct", "enum", "union"):
            continue
        for impl_id in data["impls"]:
            # Rustdoc indexes a conversion under both its argument and its implementer.
            if detailed and impl_id in seen_impls:
                continue
            seen_impls.add(impl_id)
            block = item(impl_id)["inner"]["impl"]
            if block["trait"] is None:
                owner, context = path, None
                if detailed:
                    context = normalize([block["for"], block["generics"]])
                    owner = type_name(context[0])
                for member in block["items"]:
                    method = item(member)
                    if method["visibility"] == "public":
                        add(owner + "::" + method["name"], method, context)
            elif detailed and not (block["is_negative"] or block["is_synthetic"]
                                   or block["blanket_impl"] is not None):
                receiver = normalize(block["for"])
                trait = normalize(block["trait"])
                key = type_name(receiver) + " as " + path_name(trait)
                record(key, "impl", [receiver, trait, normalize(block["generics"])])

    return paths if detailed else set(paths)


def findings(output, detailed=False):
    counts = compatibility.check_counts(output)
    failed = counts["failed"]
    sections = output.split("--- failure ")[1:]
    if (counts["warnings"] or counts["total"] + counts["skipped"] != 260
            or len(sections) != failed or not re.search(r"Finished +\[.*?\] verysync-sidecar\s*\Z", output)):
        raise ValueError("incomplete patch comparison")
    if detailed and not failed:
        return set()
    summary = re.findall(r"(\d+) major and (\d+) minor checks failed", output)
    if (not failed or len(summary) != 1 or sum(map(int, summary[0])) != failed
            or not detailed and int(summary[0][1])):
        raise ValueError("inconsistent patch comparison summary")
    result = set()
    for section in sections:
        rows = section.split("Failed in:\n", 1)[-1].split("\n\n", 1)[0].splitlines()
        if not rows or "Failed in:\n" not in section:
            raise ValueError("missing findings")
        for row in rows:
            if detailed:
                lint = re.match(r"(\w+):", section)
                if not lint or not row.startswith("  ") or not row.strip():
                    raise ValueError(f"unparsed finding {row}")
                # Keep distinct diagnostics even when several refer to the same path.
                diagnostic = re.split(r",? (?:previously )?(?:in|at) (?:file )?[^ ]+:[0-9]+", row.strip())[0]
                result.add(("lint:" + lint[1], diagnostic.removeprefix("verysync_sidecar::")))
                continue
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
            fields, separator, note = detail.partition(" \u2014 ")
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
    return compatibility.unpack_baseline(source, root, version)


def rustdoc(root, detailed=False):
    [path] = (root / "target/semver-checks").glob("*/target/doc/verysync_sidecar.json")
    return surface(json.loads(path.read_text()), detailed)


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


def profile_mapping(guide):
    """Rows use | minimal,default,all | change | `previous` | `replacement` |."""
    profiles = {name: {} for name in compatibility.CHECKER_PROFILES}
    for line in guide.splitlines():
        if not line.startswith("| ") or " | `" not in line:
            continue
        match = re.fullmatch(r"\| ([a-z,]+) \| ([\w:]+) \| `([^`|]+)` \| `([^`|]+)` \|", line)
        if not match:
            raise ValueError(f"invalid migration row {line}")
        names, change, previous, target = match.groups()
        for name in names.split(","):
            key = (change, previous)
            if name not in profiles or key in profiles[name]:
                raise ValueError(f"unknown profile or duplicate migration row {line}")
            profiles[name][key] = target
    if not any(profiles.values()):
        raise ValueError("missing profile migration rows")
    return profiles


def reconcile_profile(profile, previous, current, broken, table):
    required = set(broken)
    for path, (kind, shape) in previous.items():
        if kind == "impl":
            if current.get(path) != (kind, shape):
                required.add(("trait", path))
        elif path not in current:
            required.add(("field" if kind == "struct_field" else "removed", path))
        elif (kind, shape) != current[path]:
            required.add(("payload" if kind == "variant" else "signature", path))
    missing = required - table.keys()
    extra = table.keys() - required
    stale = set(table.values()) - current.keys()
    if not previous or not current or missing or extra or stale:
        raise ValueError(f"{profile}: unmapped {sorted(missing)}, extra {sorted(extra)}, stale {sorted(stale)}")


def main():
    parser = argparse.ArgumentParser()
    for name in ("baseline", "candidate", "identity", "checker", "guide", "evidence"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--dev-baseline", type=Path)
    args = parser.parse_args()
    identity = compatibility.candidate_identity(args)
    compare(args, identity)


def compare(args, identity, *, control=False):
    candidate_version = identity["version"]
    plan = compatibility.comparison_plan(candidate_version)
    if plan.compatibility_line == "0.3" and not plan.migration_guide:
        raise ValueError("0.3.x patch candidates require a zero-break patch comparison")
    detailed = plan.migration_guide is not None
    baseline = plan.baseline if detailed else "0.1.1"
    guide_path = Path(plan.migration_guide) if control and detailed else args.guide
    if detailed and guide_path.resolve() != Path(compatibility.MIGRATION_GUIDE).resolve():
        raise ValueError(f"expected {compatibility.MIGRATION_GUIDE}")
    if not args.baseline.is_file():
        raise ValueError(f"expected the published {baseline} crate")
    checker = args.checker.resolve()
    if subprocess.check_output([checker, "--version"], text=True).strip() != compatibility.CHECKER_VERSION:
        raise ValueError("expected cargo-semver-checks 0.51.0")
    guide = guide_path.read_text(encoding="utf8")
    table = profile_mapping(guide) if detailed else mapping(guide)
    args.evidence.mkdir(mode=0o700, parents=True, exist_ok=not control)
    env = dict(os.environ, RUSTUP_TOOLCHAIN=compatibility.RUSTUP_TOOLCHAIN, CARGO_NET_OFFLINE="true")
    if control:
        env["PATH"] = str(args.cargo.parent) + os.pathsep + env.get("PATH", "")
    results = []
    if not detailed:
        compile_history(guide, args.baseline, args.dev_baseline, args.evidence.resolve())
    required, targets = set(), set()
    for profile, flag in compatibility.CHECKER_PROFILES.items():
        with tempfile.TemporaryDirectory(dir=args.parent.resolve() if control else args.evidence.resolve()) as directory:
            work = Path(directory)
            old = compatibility.unpack_baseline(args.baseline, work / "old", baseline)
            new = compatibility.unpack_clean(args.candidate, work / "new", identity)
            command = [checker, "--manifest-path", new / "Cargo.toml", "--baseline-root", old,
                       "--release-type", "patch", "--color", "never", flag]
            result = subprocess.run(command, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=360, env=env)
            log = args.evidence / f"{profile}.log"
            log.write_text(result.stdout)
            if f"v{baseline} -> v{candidate_version} (assume patch change)" not in result.stdout:
                raise ValueError(f"{profile} unexpected comparison banner")
            if detailed:
                broken = findings(result.stdout, detailed=True)
                if result.returncode != (100 if broken else 0):
                    raise ValueError(f"{profile} unexpected comparison, exit {result.returncode}")
                reconcile_profile(profile, rustdoc(old, True), rustdoc(new, True), broken, table[profile])
                results.append({"checks": compatibility.check_counts(result.stdout), "profile": profile,
                                "flags": [flag], "exit": result.returncode, "log": log.name,
                                "log_sha256": compatibility.sha256(log), "mappings": len(table[profile])})
                print(f"{profile}: verified {len(table[profile])} mappings", file=sys.stderr)
                continue
            if result.returncode != 100:
                raise ValueError(f"{profile} unexpected comparison, exit {result.returncode}")
            broken = findings(result.stdout)
            current = rustdoc(new)
            removed = rustdoc(old) - current
            required.update(broken | removed)
            targets.update(current)
            print(f"{profile}: {len(broken)} reported, {len(removed)} removed paths")
    if not detailed:
        reconcile(required, table, targets)
        print(f"Verified {len(table)} mappings against {len(targets)} public paths")
    return results


if __name__ == "__main__":
    main()
