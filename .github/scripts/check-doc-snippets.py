"""Check consumer instructions as data and compile public Rust examples offline."""
import argparse
from collections import Counter
from importlib import import_module
import json
from pathlib import Path
import posixpath
import re
import subprocess
import tempfile
import tomllib

from guide_fences import CURRENT_MIGRATION, FORMER, HISTORY, MIGRATION, RUST, current_text, discover, discover_all
from release_domains import CLOSE, literal, tokens


ROOT = Path(__file__).resolve().parents[2]


CRATE = {"verysync-sidecar": "0.3.0"}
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


# These examples use one command per line and no arguments with embedded spaces.
# Keep quotes on variable references. Never expand or execute guide input.
COMMANDS = {
    "first-success": [
        "cargo new --bin --edition 2021 first-verysync-task",
        "cd first-verysync-task",
        "cargo update -p verysync-sidecar --precise 0.3.0",
        'cp "$VSS_SOURCE/examples/connect_existing.rs" src/main.rs',
        "cargo run -- --help",
        'cargo run -- http "$TEST_URL" "$TEST_DEVICE"',
        'cp "$VSS_SOURCE/examples/first_owned.rs" src/main.rs',
        'cargo run -- "$TEST_PROGRAM" "$TEST_STATE" http://127.0.0.1:28384',
        'cp "$VSS_SOURCE/examples/first_delivery.rs" src/main.rs',
        'cargo run -- copy "$TEST_URL" "$TEST_DEVICE" "$DELIVERY_WORKSPACE"',
        'cargo run -- observe "$TEST_URL" "$TEST_DEVICE" "$DELIVERY_WORKSPACE"',
    ],
    "host-integration": [
        "mkdir -p examples/common",
        'cp "$VSS_SOURCE/examples/common/host_connection.rs" examples/common/',
        'cp "$VSS_SOURCE/examples/diagnose_instance.rs" examples/',
        'cp "$VSS_SOURCE/examples/desktop_events.rs" examples/',
        'cp "$VSS_SOURCE/examples/owned_service.rs" examples/',
        "cargo generate-lockfile",
        "cargo update -p verysync-sidecar --precise 0.3.0",
        "cargo build --locked --examples",
        "cargo run --locked --example diagnose_instance -- --help",
        "cargo run --locked --example desktop_events -- --help",
        "cargo run --locked --example owned_service -- --help",
        "cargo run --locked --example diagnose_instance",
        "cargo run --locked --example desktop_events",
        'cargo run --locked --example owned_service -- "$PROGRAM" "$PROGRAM_SHA256" "$PRIVATE_STATE" "$LOOPBACK_URL"',
    ],
    "reopen-receipts": [
        'cargo run --example reopen_receipt -- listener "$RECEIPT" "$TRUSTED_URL" "$EXPECTED_DEVICE"',
        'cargo run --example reopen_receipt -- device "$RECEIPT" "$TRUSTED_URL" "$EXPECTED_DEVICE"',
        'cargo run --example reopen_receipt -- local-sync "$RECEIPT" "$TRUSTED_URL" "$EXPECTED_DEVICE"',
        'cargo run --example reopen_receipt -- current-program before-upload '
        '"$RECEIPT" "$PROGRAM" "$PRIVATE_STATE" "$ORIGINAL_LOOPBACK_URL"',
    ],
}


def check_commands(path, blocks):
    expected = COMMANDS[path.stem]
    count = 0
    for _, tag, start, body in blocks:
        if tag != "sh":
            continue
        for line, command in enumerate(body.splitlines(), start + 1):
            if not command.strip():
                continue
            if count >= len(expected) or command.split() != expected[count].split():
                raise ValueError(f"{path}:{line} unexpected command or arguments at position {count + 1}")
            count += 1
    if count != len(expected):
        raise ValueError(f"{path} expected {len(expected)} commands, found {count}")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key == "folders().get":
            raise ValueError("expected the folder field")
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def check_connection(connection):
    if not isinstance(connection, dict) or set(connection) != {"endpoint", "api_key", "expected_device_id"}:
        raise ValueError("invalid connection fields")
    if connection["api_key"] != "<api-key>" or not all(
        isinstance(value, str) and value.strip() for value in connection.values()
    ):
        raise ValueError("invalid connection placeholders")


def check_preview(preview):
    if not isinstance(preview, dict) or set(preview) != {
        "connection", "folder", "folders", "listener", "readback"
    }:
        raise ValueError("invalid preview fields")
    for name in ("connection", "readback"):
        check_connection(preview[name])
    listener = preview["listener"]
    if not isinstance(listener, dict) or set(listener) != {"bind"}:
        raise ValueError("expected listener bind")
    if not isinstance(listener["bind"], str) or not listener["bind"]:
        raise ValueError("invalid listener bind")
    folders = preview["folders"]
    if not isinstance(folders, list) or not folders:
        raise ValueError("expected additional folders")
    seen = set()
    for folder in [preview["folder"], *folders]:
        if not isinstance(folder, dict) or not isinstance(folder.get("id"), str) or not folder["id"]:
            raise ValueError("expected folder ID")
        if folder["id"] in seen:
            raise ValueError("duplicate preview folder ID")
        seen.add(folder["id"])
        fields = set(folder) - {"id"}
        if not fields or not fields <= {"label", "paused"}:
            raise ValueError("expected label or paused")
        if not isinstance(folder.get("paused", False), bool) or not isinstance(folder.get("label", ""), str):
            raise ValueError("invalid folder patch")


STALE = re.compile(
    r"/v?0\.1\.[01](?:/|[)#])|(?:unreleased|unpublished)\s+(?:version\s+)?`?0\.2\b|"
    r"0\.2(?:\.0)?\b[^.\n]*(?:once published|not (?:yet )?(?:been )?published|unreleased|unpublished)|"
    r"(?:^|[.!?]\s+|\b(?:sdk|verysync-sidecar|current release|current crate)\s+)"
    r"(?:version\s+)?`?v?0\.3(?:\.0)?\b`?\s+"
    r"(?:is\s+(?:unreleased|unpublished|not (?:yet )?published)|has not (?:yet )?been published)|"
    r"(?<![\w./])(?:\./)?scripts/[\w.-]+\.py|(?:--example\s+|examples/)folders\(\)\.",
    re.IGNORECASE,
)


OLD_VERSION = r"\bv?0\.2(?:\.(?:\d+|x))?(?!\w|\.\w)"
CONSUMER_PREFIX = re.compile(
    r"(?<!\w)(?:compatible with|compatibility (?:with|for)|supports?|works with|runs on|"
    r"use|install|add|select|choose|pin|target|depends? on|start with|upgrade to|stick with|"
    r"compatible|reproduce|lock|cargo\.lock (?:for|to|contains|lists|pins)|examples? for|"
    r"requires?|prerequisites?|minimum|current|latest|recommended|verysync-sidecar =|--precise):?"
    r"(?: (?:the|published|crate|package|sdk|release|versions?|series|verysync-sidecar|is|to|of))*"
    r"\s*[:=@^~]?\s*$"
)
CONSUMER_SUFFIX = re.compile(
    r"^[ -](?:series |release |version |crate |sdk )?(?:is |remains |are )?(?:still )?(?:the )?"
    r"(?:compatible|compatibility|supported|required|recommended|current|latest|for new (?:users|projects|consumers))\b"
)


SDK_DOWNLOAD = re.compile(
    r"https://(?:crates\.io/api/v1/crates/verysync-sidecar/([^/\s]+)/download|"
    r"static\.crates\.io/crates/verysync-sidecar/verysync-sidecar-([^/\s]+)\.crate)"
)
COMPATIBILITY_PROMISE = re.compile(
    r"^ (?:series |patches |updates )?(?:will )?(?:maintain|preserve|guarantee|retain)s? "
    r"(?:(?:semver|backward|api) )?compatibility\b"
)
EXAMPLE_SOURCE = re.compile(
    r"\b(?:vss_source|examples?|sample code|source files|copy|download|unpack)\b"
)
BASELINE = re.compile(
    r"^ (?:archive |release |package |crate )?(?:as|for) (?:the |a |an )?"
    r"(?:(?:migration|historical|compatibility|external) )?baseline\b"
)


def consumer_link(match):
    # An old SDK download overrides even a current archive label.
    label, target = match.groups()
    target = re.split(r"\s", target.strip(), maxsplit=1)[0]
    download = SDK_DOWNLOAD.fullmatch(target.partition("?")[0].partition("#")[0])
    if download and re.fullmatch(OLD_VERSION, download[1] or download[2]):
        prefix = "current " if re.search(r"\b0\.3\b", label) else ""
        return f"{prefix}{download[1] or download[2]} archive"
    return label


def stale_consumer_version(before, after):
    if re.search(r"\b(?:not|never|cannot|no longer) (?:[\w-]+ ){0,5}$", before):
        return False
    if after.startswith((" to 0.3", " migration")) or BASELINE.match(after):
        return False
    if re.search(r"\bif you use $", before) and re.match(r"^, migrate to 0\.3(?:\.0)?(?![\w.])", after):
        return False
    if re.search(r"\b(?:previous|past) (?:release|version|sdk|crate) was compatible with $", before):
        return False
    package = re.search(r"(?:-p |--package[ =])([\w-]+) --precise $", before)
    if package and package[1] != "verysync-sidecar":
        return False
    if CONSUMER_PREFIX.search(before) or CONSUMER_SUFFIX.match(after):
        return True
    if re.search(r"\bfor (?:the )?$", before) and re.match(r"^ examples?\b", after):
        return True
    if re.search(r"\b(?:verify|check|confirm) (?:version )?$", before) and "cargo.lock" in after:
        return True
    if COMPATIBILITY_PROMISE.match(after):
        return True
    if re.match(r"^ (?:archive|crate|package|source)\b", after) and EXAMPLE_SOURCE.search(before + " " + after):
        return True
    if before.strip() in {"", "for", "on", "with"}:
        return bool(re.match(r"[:,] (?:use|install|add|pin|choose|start|run)\b", after))
    return False


def check_consumer_versions(path, text):
    # Keep soft wraps within sentences and dots within versions.
    for sentence in re.finditer(r"[^\s.!?].*?(?=[.!?](?:\s|$)|\n\s*\n|$)", text, re.S):
        prose = re.sub(r"\[([^\]]*)\]\(([^()]*(?:\([^()]*\))?)\)", consumer_link, sentence[0].lower())
        prose = SDK_DOWNLOAD.sub(lambda match: f"{match[1] or match[2]} archive", prose)
        prose = " ".join(re.sub(r"[`*\"'\[\]]", "", prose).split())
        for version in re.finditer(OLD_VERSION, prose):
            if stale_consumer_version(prose[:version.start()], prose[version.end():]):
                line = text.count("\n", 0, sentence.start()) + 1
                raise ValueError(f"{path}:{line} outdated consumer guidance")


public = import_module("check-public-inputs")
errors = import_module("check-error-contracts")
OBSOLETE = re.compile(
    r"\b(?:native_random_string|local_api_enabled|from_local_archive|EventFilter::new|LocalSyncEventOptions::resume|LocalApiClient::raw)\b")
CALL = re.compile(r"\b([A-Z]\w*)::([a-z]\w*)\b(?:\(([^()]*)\))?")


def signatures(profiles):
    methods = {}
    for data in profiles.values():
        for path, item in data["symbols"].items():
            if item["kind"] not in {"function", "struct_field"} or "::" not in path:
                continue
            owner, method = path.rsplit("::", 1)
            name = owner.split("<")[0].split("::")[-1]
            if item["kind"] == "struct_field":
                if item["visibility"] == "public":
                    # A field can be referenced by path but never called as a method.
                    methods.setdefault(name, {}).setdefault(method, set())
                continue
            inputs = item["signature"]["sig"]["inputs"]
            types = tuple(public.type_name(ty, short=True) for arg, ty in inputs if arg != "self")
            methods.setdefault(name, {}).setdefault(method, set()).add(types)
    return methods


TYPE = re.compile(
    r"(?:&(?:'\w+\s+)?(?:mut\s+)?)?(?:\w+::)*(?:[A-Z]\w*|str|bool|char|[iu](?:8|16|32|64|128|size)|f32|f64)\b")


def inline_arguments(args):
    """Split generic arguments only at top-level commas and retain explicit types."""
    depth = start = 0
    for index, char in enumerate(args + ","):
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
            if depth < 0:
                raise ValueError(f"unbalanced signature {args}")
        elif char == "," and depth == 0:
            value = args[start:index].strip()
            start = index + 1
            if not value and index == len(args):
                break
            label = re.match(r"\w+\s*:(?!:)\s*", value)
            if label:
                value = value[label.end():]
            # Unannotated examples can contain variable names or literals.
            if not label and re.fullmatch(r"[A-Z]\w*::[A-Z]\w*", value):
                value = value.split("::")[0]
            yield value if label or TYPE.match(value) or value.startswith("&[") else None
    if depth:
        raise ValueError(f"unbalanced signature {args}")


def compact_type(value):
    return re.sub(r"\s+", "", value)


def check_inline(path, text, methods):
    for number, line in enumerate(text.splitlines(), 1):
        match = OBSOLETE.search(line) or errors.RETIRED.search(line)
        if match:
            raise ValueError(f"{path}:{number} retired API {match[0]}")
        for code in re.findall(r"(?<!`)`([^`\n]+)`(?!`)", line):
            if re.search(r"\brotate_api_key\b", code) and "ManagedInstance::rotate_api_key" not in code:
                raise ValueError(f"{path}:{number} use the typed ManagedInstance::rotate_api_key signature")
            for call in CALL.finditer(code):
                owner, method, args = call.groups()
                if owner == "Self" or (owner, method) == ("Path", "join") or not methods:
                    continue
                if owner not in methods:
                    # Nested variant fields are not inherent methods.
                    if args is None and code[:call.start()].endswith("::"):
                        continue
                    raise ValueError(f"{path}:{number} unknown API owner {owner}")
                if method in {"default", "from", "try_from", "from_str", "clone"}:
                    continue
                choices = methods[owner].get(method)
                called = args is not None or re.match(r"\s*\(", code[call.end():])
                if choices is None or (not choices and called):
                    raise ValueError(f"{path}:{number} unknown API {owner}::{method}")
                if args is None or any(token in args for token in ("...", "\u2026")):
                    continue
                values = list(inline_arguments(args))
                if not any(len(types) == len(values) and all(
                        value is None or compact_type(value) == compact_type(ty)
                        for value, ty in zip(values, types)) for types in choices):
                    raise ValueError(f"{path}:{number} invalid signature {owner}::{method}({args})")


def check_guide(path, text, methods=None):
    text = current_text(path, text)
    check_inline(path, text, methods or {})
    blocks = list(discover_all(path, text))
    if path.stem != CURRENT_MIGRATION:
        check_consumer_versions(path, text)
    for number, line in enumerate(text.splitlines(), 1):
        if STALE.search(line) or (path.stem == "getting-started" and "`folders().create`" in line):
            raise ValueError(f"{path}:{number} outdated consumer guidance")
        if path.stem in {"control-preview", "events"} and "`folders().get`" in line:
            raise ValueError(f"{path}:{number} expected the folder field")
    if path.stem in COMMANDS:
        check_commands(path, blocks)
    if path.stem in MANIFESTS:
        line, body = required_block(path, blocks, "toml")
        try:
            manifest = tomllib.loads(body)
        except tomllib.TOMLDecodeError as error:
            raise ValueError(f"{path}:{line} invalid consumer manifest") from error
        if manifest != {"dependencies": MANIFESTS[path.stem]}:
            raise ValueError(f"{path}:{line} incorrect consumer dependencies")
    if path.stem in {"host-integration", "control-preview"}:
        line, body = required_block(path, blocks, "json")
        if "\n" in body:
            raise ValueError(f"{path}:{line} expected one JSON line")
        try:
            value = json.loads(body, object_pairs_hook=unique_object)
            if path.stem == "host-integration":
                check_connection(value)
            else:
                check_preview(value)
        except ValueError as error:
            raise ValueError(f"{path}:{line} {error}") from error
    return blocks


def required_block(path, blocks, language):
    matches = [(line, body) for _, tag, line, body in blocks if tag == language]
    if len(matches) != 1:
        raise ValueError(f"{path} expected exactly one {language} block")
    return matches[0]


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


def verify_frozen_guide(root, guide):
    """Type-check the historical After examples inside the verified 0.2.0 source."""
    blocks = list(discover(guide, guide.read_text(encoding="utf-8")))
    examples = [body for _, tag, _, body in blocks if tag in RUST]
    if len(examples) < 2 or not HISTORY <= {tag for _, tag, _, _ in blocks}:
        raise ValueError("missing historical migration examples")
    with (root / "Cargo.toml").open("a", encoding="utf-8") as manifest:
        manifest.write('\n[[example]]\nname = "migration_after"\npath = "after.rs"\n')
    modules = [f"mod example{index} {{\n{body}\n}}" for index, body in enumerate(examples)]
    source = "\n".join(["//! Historical migration examples.", "fn main() {}", *modules])
    (root / "after.rs").write_text(source, encoding="utf-8")
    subprocess.run(["cargo", "+1.99.1", "check", "--offline", "--locked", "--example", "migration_after"],
                   cwd=root, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--public-index", type=Path)
    args = parser.parse_args()
    tool = "+" + args.toolchain
    profiles = {}
    if args.public_index is not None or args.toolchain == public.TOOLCHAIN:
        profiles = public.load_index(args.public_index)
    methods = signatures(profiles)
    for profile, data in profiles.items():
        for name, item in data["symbols"].items():
            check_inline(f"{profile} {name}", item["docs"], methods)
    check_embeds((ROOT / "src/lib.rs").read_text())
    counts = {group: Counter() for group in ("former", "other", "readme")}
    blocks = []
    guides = [ROOT / "README.md", *sorted((ROOT / "docs/public").glob("*.md"))]
    if (FORMER | MANIFESTS.keys()) - {path.stem for path in guides}:
        raise ValueError("missing required guide")
    for path in guides:
        if path.stem == MIGRATION:
            continue
        for group, tag, line, body in check_guide(path, path.read_text(), methods):
            if tag not in RUST:
                continue
            if path == ROOT / "README.md":
                group = "readme"
            counts[group][tag] += 1
            if 'cfg(feature = "download")' in body:
                counts[group]["download_subset"] += 1
            blocks.append(f"# {path.stem} at {line}\n\n```{tag}\n{body}\n```\n")
    for group in counts.values():
        for tag in RUST:
            group.setdefault(tag, 0)
        group["rust_total"] = sum(group[tag] for tag in RUST)
    print(json.dumps(counts, sort_keys=True), flush=True)
    for group, minimum in (("former", 77), ("other", 4), ("readme", 3)):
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
