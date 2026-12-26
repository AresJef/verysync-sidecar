"""Check consumer instructions as data and compile public Rust examples offline."""
import argparse
from collections import Counter
import json
from pathlib import Path
import posixpath
import re
import subprocess
import tempfile
import tomllib

from guide_fences import FORMER, HISTORY, MIGRATION, RUST, discover, discover_all
from release_domains import CLOSE, literal, tokens


ROOT = Path(__file__).resolve().parents[2]


CRATE = {"verysync-sidecar": "0.2.0"}
TOKIO = ["macros", "rt-multi-thread"]
MANIFESTS = {
    "README": CRATE,
    "getting-started": CRATE,
    "first-success": {**CRATE, "tokio": {"version": "1.54", "features": TOKIO}},
    "host-integration": {
        **CRATE,
        "serde": {"version": "1", "features": ["derive"]},
        "serde_json": "1",
        "tokio": {"version": "1.54", "features": TOKIO + ["time", "sync"]},
    },
}


COPY_SOURCES = {
    "first-success": {
        "examples/connect_existing.rs", "examples/first_owned.rs", "examples/first_delivery.rs",
    },
    "host-integration": {
        "examples/common/host_connection.rs", "examples/diagnose_instance.rs",
        "examples/desktop_events.rs", "examples/owned_service.rs",
    },
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key == "folders().get":
            raise ValueError("expected the folder field")
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def check_preview(body):
    if "\n" in body:
        raise ValueError("expected one JSON line")
    preview = json.loads(body, object_pairs_hook=unique_object)
    if not isinstance(preview, dict) or set(preview) != {
        "connection", "folder", "folders", "listener", "readback"
    }:
        raise ValueError("invalid preview fields")
    for name in ("connection", "readback"):
        connection = preview[name]
        if not isinstance(connection, dict) or set(connection) != {"endpoint", "api_key", "expected_device_id"}:
            raise ValueError(f"invalid {name} fields")
        if connection["api_key"] != "<api-key>" or not all(
            isinstance(value, str) and value for value in connection.values()
        ):
            raise ValueError(f"invalid {name} placeholders")
    listener = preview["listener"]
    if not isinstance(listener, dict) or set(listener) != {"bind"}:
        raise ValueError("expected listener bind")
    if not isinstance(listener["bind"], str) or not listener["bind"]:
        raise ValueError("invalid listener bind")
    folders = preview["folders"]
    if not isinstance(folders, list) or not folders:
        raise ValueError("expected additional folders")
    for folder in [preview["folder"], *folders]:
        if not isinstance(folder, dict) or not isinstance(folder.get("id"), str) or not folder["id"]:
            raise ValueError("expected folder ID")
        fields = set(folder) - {"id"}
        if not fields or not fields <= {"label", "paused"}:
            raise ValueError("expected label or paused")
        if not isinstance(folder.get("paused", False), bool) or not isinstance(folder.get("label", ""), str):
            raise ValueError("invalid folder patch")


STALE = re.compile(
    r"/v?0\.1\.[01](?:/|[)#])|(?:unreleased|unpublished)\s+(?:version\s+)?`?0\.2\b|"
    r"0\.2(?:\.0)?\b[^.\n]*(?:once published|not (?:yet )?(?:been )?published|unreleased|unpublished)|"
    r"(?<![\w./])(?:\./)?scripts/[\w.-]+\.py|(?:--example\s+|examples/)folders\(\)\.",
    re.IGNORECASE,
)


def check_guide(path, text):
    blocks = list(discover_all(path, text))
    historical_lines = set()
    for _, tag, start, body in blocks:
        if tag in HISTORY:
            historical_lines.update(range(start + 1, start + 1 + len(body.splitlines())))
    for number, line in enumerate(text.splitlines(), 1):
        if number in historical_lines:
            continue
        if STALE.search(line) or (path.stem == "getting-started" and "`folders().create`" in line):
            raise ValueError(f"{path}:{number} outdated consumer guidance")
        if path.stem in {"control-preview", "events"} and "`folders().get`" in line:
            raise ValueError(f"{path}:{number} expected the folder field")
    if path.stem in COPY_SOURCES:
        commands = "\n".join(body for _, tag, _, body in blocks if tag == "sh")
        sources = re.findall(r'\$VSS_SOURCE/([^"\s]+)', commands)
        if set(sources) != COPY_SOURCES[path.stem]:
            raise ValueError(f"{path} incorrect example source paths")
    if path.stem in MANIFESTS or path.stem == "control-preview":
        required = "toml" if path.stem in MANIFESTS else "json"
        matches = [(line, body) for _, tag, line, body in blocks if tag == required]
        if len(matches) != 1:
            raise ValueError(f"{path} expected exactly one {required} block")
        line, body = matches[0]
        try:
            if required == "json":
                check_preview(body)
            elif tomllib.loads(body) != {"dependencies": MANIFESTS[path.stem]}:
                raise ValueError("incorrect consumer dependencies")
        except ValueError as error:
            raise ValueError(f"{path}:{line} {error}") from error
    return blocks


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
    counts = {group: Counter() for group in ("former", "other", "migration", "readme")}
    blocks = []
    guides = [ROOT / "README.md", *sorted((ROOT / "docs/public").glob("*.md"))]
    if (FORMER | MANIFESTS.keys()) - {path.stem for path in guides}:
        raise ValueError("missing required guide")
    for path in guides:
        for group, tag, line, body in check_guide(path, path.read_text()):
            if tag not in RUST and tag not in HISTORY:
                continue
            if path == ROOT / "README.md":
                group = "readme"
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
    for group, minimum in (("former", 77), ("other", 4), ("migration", 2), ("readme", 3)):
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
