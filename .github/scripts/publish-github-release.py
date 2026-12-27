#!/usr/bin/env python3
"""Verify an uploaded crate and accepted source before an explicit GitHub release."""

import argparse
import hashlib
import html
from importlib import import_module
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.parse
import urllib.request

from release_domains import CROSS_OS_WORKFLOW, compute_release_digest

compat = import_module("check-control-candidate-compatibility")
NATIVE_TARGETS = frozenset(f"{system}-{arch}-standard" for system in ("macos", "windows", "linux")
                           for arch in ("amd64", "arm64"))
QUALITY_JOBS = frozenset(("Minimum Rust 1.89", "Format, build, lint and docs"))
ACTION_WORKFLOWS = {
    "quality": "quality.yml",
    "contracts": CROSS_OS_WORKFLOW,
    "hygiene": "repo-hygiene.yml",
    "package": "package-compatibility.yml",
    "release_contracts": "release-contracts.yml",
    "engine": "engine-tests.yml",
    "resources": "resource-collection.yml",
    "platform": "platform-matrix.yml",
    "windows_amd64_packets": "windows-sdk-wire.yml",
    "windows_arm64_packets": "windows-arm64-sdk-wire.yml",
}
LIGHT = ("quality", "contracts", "hygiene", "package", "release_contracts")
HEAVY = tuple(lane for lane in ACTION_WORKFLOWS if lane not in LIGHT)
STABLE = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"
PLATFORM_CLEANUP_STEP = "Require exact owned-executable cleanup"
CANDIDATE_ACTION_JOBS = {
    "release_contracts": {
        "Release metadata contracts": ("Run release metadata and repository contract tests",),
    },
    "contracts": {
        f"Offline contracts ({runner})": ("Verify offline platform contracts",)
        for runner in ("ubuntu-latest", "macos-15", "windows-2025")
    },
    "quality": {
        "Minimum Rust 1.89": ("Install MSRV",),
        "Format, build, lint and docs": ("Install Rust", "Audit locked dependencies against current RustSec advisories",),
    },
    "hygiene": {
        "hygiene": (
            "Test repository checks",
            "Check test inventory",
            "Check test hygiene",
            "Check repository tree",
            "Check commit history",
        ),
    },
    "package": {
        "Package, SemVer, clean consumer and 32-bit guard": (
            "Freeze and bound the candidate archive",
            "Prepare and self-test the pinned API checker",
            "Require detection of controlled API removals",
            "Compare candidate API against pinned 0.2.0 baseline and fetch migration inputs",
            "Build clean MSRV consumers and exercise packaged examples",
            "Verify packaged upgrade receipt contracts",
            "Verify consumer storage order and cancellation on the frozen default consumer",
            "Compile the 32-bit library including native TLS dependencies",
        ),
    },
    "platform": {
        **{f"Link legacy Windows Rust examples ({target}-win7-windows-msvc)":
           ("Link the default TLS managed and attached examples",
            "Record the linked architecture and bytes without executing the examples",)
           for target in ("i686", "x86_64")},
        **{name: (
            "Compile all public targets and execute synthetic contracts in 32-bit Rust",
            "Verify real management and synthetic file effects",
            "Verify actual startup, cancellation, shutdown and state reuse",
            "Verify real owned-host exit and exact process containment",
            "Verify actual peer pause, resume and removal effects",
            "Verify actual synthetic key-based sharing",
            PLATFORM_CLEANUP_STEP, "Require every compatibility execution outcome",
        )
           for name in ("linux-386-standard (x86 on x64 Linux)", "windows-386-standard (WOW64)")},
        **{f"linux-{arch}-standard (QEMU user emulation)":
           (
               ("Require exact cleanup immediately after version calibration",
                "Verify real public Rust management and synthetic file effects under emulation",
                "Verify actual owned startup, cancellation, shutdown and state reuse under emulation",
                "Require positive owned-core inventory and actual public host-exit effects")
               if arch.startswith("arm") else
               ("Verify actual management and synthetic file effects",
                "Verify actual startup, cancellation, shutdown and state reuse",
                "Require positive core inventory and actual owned host-exit effects")
           ) + (PLATFORM_CLEANUP_STEP, "Require all selected emulated outcomes and positive-inventory cases")
           for arch in ("arm", "armv6", "armhf", "loong64", "ppc64le", "riscv64", "s390x",
                        "mips", "mipsle", "mips64", "mips64le")},
    },
    "resources": {
        **{f"Resource coverage ({name})": (
            "Verify frozen preparation inputs before preparing the engine",
            "Retain actual counter resolution and balanced timer wakeup calibration",
            "Require complete fresh-process preparation on this actual profile",
            "Collect four formal and two independent original-order cycles",
            "Require frozen resource limits and exact candidate identity",
            "Confirm no exact task-owned test core remains",
            "Preserve sanitized raw measurements and immutable group records",
        ) + ((
            "Calibrate the Intel resident peak bounds against owned synthetic processes",
            "Remove the exact Intel observer build directory",
        ) if name == "macos-amd64-standard" else ()) for name in NATIVE_TARGETS},
    },
    "windows_amd64_packets": {
        "Build exact diskless Linux SDK peer and separate capture": (
            "Verify the receiver drains queued traffic and rejects kernel drops",
            "Build guest counterpart with Rust 1.89 and the locked SDK tree",
            "Produce the private-test-application-only ISO and record its exact bytes",
        ),
        "Observe the socket control and SDK on one owned Windows link": (
            "Build the same SDK source on native Windows AMD64",
            "Explicitly prepare both fixed official images without publishing either",
            "Require the independent socket control and all six scoped AMD64 packet cases",
            "Confirm actual sender image has no live owned processes",
        ),
    },
    "windows_arm64_packets": {
        "Observe the socket control and SDK on one owned Windows ARM64 link": (
            "Build the exact native Rust receiver and SDK harness",
            "Explicitly prepare the pinned native ARM64 VerySync",
            "Require independent qWAVE controls and all six scoped ARM64 packet cases",
            "Confirm exact native program cleanup",
        ),
    },
}
PACKAGE_LIMIT = 2 * 1024 * 1024
PACKAGE_UNPACKED_LIMIT = 8 * 1024 * 1024
PACKAGE_MEMBER_LIMIT = 998
PACKAGE_ROOT_FILES = frozenset((
    ".cargo_vcs_info.json", "Cargo.toml", "Cargo.toml.orig", "Cargo.lock",
    "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "LICENSE-MIT", "LICENSE-APACHE",
))
PACKAGE_REQUIRED = frozenset((
    ".cargo_vcs_info.json", "Cargo.toml", "Cargo.toml.orig", "Cargo.lock",
    "README.md", "LICENSE-MIT", "LICENSE-APACHE", "src/lib.rs",
))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_package_binding(metadata):
    require(metadata["repository"] == "AresJef/verysync-sidecar", "unexpected repository")
    require(metadata["crate"] == "verysync-sidecar", "unexpected crate")
    require(re.fullmatch(STABLE, metadata["version"]), "invalid version")
    for field, length in (("source", 40), ("tree", 40), ("package_sha256", 64)):
        require(re.fullmatch(f"[0-9a-f]{{{length}}}", metadata[field]), f"invalid {field}")


def validate_publisher(metadata):
    require(metadata.get("publisher") == "AresJef" and type(metadata.get("publisher_id")) is int
            and metadata["publisher_id"] == 448021,
            "unexpected publisher")


def validate_registry(metadata, version):
    require(version["num"] == metadata["version"], "registry version differs")
    require(version["checksum"] == metadata["package_sha256"], "registry checksum differs")
    publisher = version.get("published_by") or {}
    require(publisher.get("login") == metadata["publisher"]
            and publisher.get("id") == metadata["publisher_id"], "registry publisher differs")


def public_package_member(relative):
    if len(relative.parts) == 1:
        return relative.name in PACKAGE_ROOT_FILES
    if any(part.startswith(".") for part in relative.parts):
        return False
    root = relative.parts[0]
    name = relative.as_posix()
    if root in ("src", "examples", "tests"):
        return relative.suffix == ".rs" or name == "tests/fixtures/resource-protocol.json"
    if root == "docs":
        return relative.parts[1] == "public" and len(relative.parts) > 2 and relative.suffix == ".md"
    return root == "releases" and len(relative.parts) == 2 and relative.suffix == ".json"


def archive_members(content, metadata=None):
    require(len(content) < PACKAGE_LIMIT, "archive input exceeds limit")
    if metadata is not None:
        require(hashlib.sha256(content).hexdigest() == metadata["package_sha256"], "archive checksum differs")
    seen = set()
    total_size = 0
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
        for member in archive:
            total_size += member.size
            require(len(seen) + 1 <= PACKAGE_MEMBER_LIMIT and total_size < PACKAGE_UNPACKED_LIMIT,
                    "unpacked archive exceeds limit")
            filename = PurePosixPath(member.name)
            require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    and member.size >= 0 and filename.parts and not filename.is_absolute() and filename.as_posix() == member.name
                    and ".." not in filename.parts and "\\" not in member.name
                    and ":" not in member.name and not any(ord(ch) < 32 for ch in member.name),
                    "unexpected archive member")
            folded = member.name.casefold()
            require(folded not in seen, "duplicate or nonportable archive path")
            seen.add(folded)
            yield archive, member


def markdown_prose(source):
    """Remove container prefixes and fenced examples before inline parsing."""
    fence = None
    for line in source.splitlines():
        prefix = re.match(r"^(?:[ \t]*(?:>[ \t]?|(?:[-*+]|\d+[.)])[ \t]+))*", line)[0]
        line = line[len(prefix):].lstrip()
        depth = prefix.count(">")
        if fence and depth < quote_depth:
            fence = None
        if fence:
            if depth == quote_depth and fence.fullmatch(line):
                fence = None
            continue
        opening = re.match(r"^(`{3,}|~{3,})", line)
        if opening and (opening[1][0] == "~" or "`" not in line[opening.end():]):
            marker = opening[1]
            quote_depth = depth
            fence = re.compile(rf"{marker[0]}{{{len(marker)},}}[ \t]*")
            yield ""
        else:
            yield line


def inline_destination(text, start):
    """Read through balanced parentheses, stopping before an optional title."""
    while start < len(text) and text[start].isspace():
        start += 1
    if text.startswith("<", start):
        end = text.find(">", start)
        require(end >= 0 and "\n" not in text[start:end], "invalid package link destination")
        return text[start + 1:end], end + 1
    depth = 0
    end = start
    while end < len(text) and not text[end].isspace():
        if text[end] == "(":
            depth += 1
        elif text[end] == ")":
            if not depth:
                break
            depth -= 1
        end += 1
    require(not depth, "invalid package link parentheses")
    return text[start:end], end


HTML_TAG = re.compile(r"""<([a-z][\w:-]*)\b((?:[^<>"']|"[^"]*"|'[^']*')*)>""", re.I)


def html_links(prose):
    targets = []
    anchors = set()
    # Parse quoted attributes as units so text within another attribute cannot
    # masquerade as a destination. Reject unsupported or incomplete link tags.
    attribute = re.compile(r"""\s+([\w:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\x60]+)))?""")
    for opening in re.finditer(r"<(?:a|img)(?=[\s/>]|$)", prose, re.I):
        require(HTML_TAG.match(prose, opening.start()), "invalid package link tag")
    for match in HTML_TAG.finditer(prose):
        element = match[1].lower()
        destination = {"a": "href", "img": "src"}.get(element)
        attributes = match[2].rstrip().removesuffix("/")
        position = 0
        seen = set()
        while attributes[position:].strip():
            field = attribute.match(attributes, position)
            if not field:
                require(not destination, "invalid package link attributes")
                break
            position = field.end()
            key = field[1].lower()
            value = next((part for part in field.groups()[1:] if part is not None), "")
            if key == destination:
                require(value and key not in seen, "invalid package link attribute")
                targets.append(html.unescape(value))
            if key in ("id", "name") and value:
                anchors.add(html.unescape(value))
            seen.add(key)
        require(element != "img" or "src" in seen, "invalid package link image")
    return anchors, targets


def heading_anchors(prose, code):
    headings = set()
    counts = {}
    previous = ""
    for line in prose.splitlines():
        atx = re.fullmatch(r"#{1,6}[ \t]+(.+)", line)
        if atx:
            title = re.sub(r"\s+#+\s*$", "", atx[1])
        elif previous and re.fullmatch(r"(?:=+|-+)\s*", line):
            title = previous
        else:
            previous = line
            continue
        previous = ""
        title = re.sub(r"</[a-zA-Z][\w:-]*\s*>", "", HTML_TAG.sub("", title))
        title = re.sub(r"!?\[([^\]]*)\]\[[^\]]*\]", r"\1", title)
        title = re.sub(r"(?<!\w)(_+)(.+?)\1(?!\w)", r"\2", title)
        title = re.sub(r"\0(\d+)\0", lambda m: code[int(m[1])], title)
        base = re.sub(r"[^\w -]", "", html.unescape(title).strip().lower()).replace(" ", "-")
        slug = base
        index = counts.get(base, 0)
        while slug in headings:
            index += 1
            slug = f"{base}-{index}"
        counts[base] = index
        headings.add(slug)
    return headings


def markdown_document(source):
    code = []

    def hide_code(match):
        code.append(match[2])
        return f"\0{len(code) - 1}\0"

    prose = "\n".join(markdown_prose(source))
    span = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.DOTALL)
    prose = "\n\n".join(span.sub(hide_code, block) for block in prose.split("\n\n"))
    targets = []
    visible = []
    cursor = 0

    title = re.compile(r'''\s*(?:(?:"[^"]*"|'[^']*'|\([^)]*\))\s*)?\)''')
    for match in re.finditer(r"\]\(|^\[[^\]\n]+\]:", prose, re.MULTILINE):
        target, end = inline_destination(prose, match.end())
        if match[0] == "](":
            closing = title.match(prose, end)
            require(closing, "invalid package link title or closing parenthesis")
            # Keep the label for heading slugs, but omit destinations and titles.
            visible.append(prose[cursor:match.start() + 1])
            cursor = closing.end()
        targets.append(html.unescape(target))

    visible.append(prose[cursor:])
    text = "".join(visible)
    anchors, raw_links = html_links(text)
    return anchors | heading_anchors(text, code), targets + raw_links


def check_package_links(files):
    documents = {path: markdown_document(content.decode("utf-8"))
                 for path, content in files.items() if path.endswith(".md")}
    links = 0
    for path, (_, targets) in documents.items():
        for target in targets:
            if target.lower().startswith(("https://", "http://", "mailto:")):
                continue
            links += 1
            error = f"invalid package link in {path}: {target}"
            require(not re.search(r"%(?![0-9a-fA-F]{2})", target), error)
            location, separator, fragment = target.partition("#")
            name = urllib.parse.unquote(location.partition("?")[0], errors="strict")
            require(name or (not location and separator), error)
            require(not name.startswith("/") and "\\" not in name, error)
            parts = list(PurePosixPath(path).parent.parts)
            for part in PurePosixPath(name).parts:
                if part == "..":
                    require(parts, error)
                    parts.pop()
                else:
                    parts.append(part)
            resolved = "/".join(parts) if name else path
            require(resolved in files, error)
            if separator:
                anchor = urllib.parse.unquote(fragment, errors="strict")
                require(anchor and resolved in documents and anchor in documents[resolved][0], error)
    return {"checked_markdown_files": len(documents), "checked_relative_links": links}


def engine_test_paths():
    with (Path(__file__).resolve().parents[2] / "Cargo.toml").open("rb") as source:
        manifest = tomllib.load(source)
    paths = set()
    for test in manifest["test"]:
        if "engine-tests" in test.get("required-features", []):
            path = PurePosixPath(test.get("path", f'tests/{test["name"]}.rs'))
            paths.add(path.as_posix().casefold())
            paths.add(path.with_suffix("").as_posix().casefold())
    require(paths, "missing engine test targets")
    return paths


def package_files(content, metadata=None):
    excluded = engine_test_paths()
    prefix = f'{metadata["crate"]}-{metadata["version"]}/' if metadata else None
    files = {}
    for archive, member in archive_members(content, metadata):
        if prefix is None:
            prefix = member.name.partition("/")[0] + "/"
        require(member.name.startswith(prefix), "unexpected archive member")
        raw = member.name.removeprefix(prefix)
        relative = PurePosixPath(raw.casefold())
        require(relative.as_posix() not in excluded
                and all(parent.as_posix() not in excluded for parent in relative.parents),
                "archive contains an engine test target")
        require(public_package_member(PurePosixPath(raw)), "archive member is outside the public package")
        with archive.extractfile(member) as file:
            data = file.read()
        require(b"\0" not in data, "archive member contains binary data")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("archive member is not UTF-8 public source or documentation") from None
        files[raw] = data
    require(files, "empty archive")
    return files, check_package_links(files)


def check_archive_bounds(path: Path) -> dict:
    with path.open("rb") as source:
        content = source.read(PACKAGE_LIMIT)
    files, counts = package_files(content)
    return {"compressed_bytes": len(content), "unpacked_bytes": sum(map(len, files.values())),
            "members": len(files), **counts}


def validate_package(metadata, content):
    files, _ = package_files(content, metadata)
    if metadata["version"].startswith("0.3."):
        require(files.get(compat.MIGRATION_GUIDE, b"").strip(), "missing 0.3 migration guide")
    require(PACKAGE_REQUIRED <= files.keys(), "required source, manifest or license is missing from the archive")
    vcs = json.loads(files[".cargo_vcs_info.json"])
    require(vcs["git"]["sha1"] == metadata["source"] and vcs["git"].get("dirty", False) is False
            and vcs.get("path_in_vcs", "") == "",
            "archive source differs or is dirty")
    manifest = tomllib.loads(files["Cargo.toml"].decode())
    require(manifest["package"]["name"] == metadata["crate"]
            and manifest["package"]["version"] == metadata["version"], "archive manifest differs")
    return files


def verify_local_package(metadata, path):
    # Cargo rewrites Cargo.toml; Cargo.toml.orig and every other source input
    # retain the exact bytes checked into the candidate tree.
    def git(*arguments):
        return subprocess.check_output(("git", "--no-replace-objects", *arguments), timeout=30)

    root = Path(git("rev-parse", "--show-toplevel").decode().rstrip("\r\n"))
    require(Path.cwd() == root, "verify the local archive from the exact candidate checkout root")
    source, tree = git("rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
    require((source, tree) == (metadata["source"], metadata["tree"]), "checkout source or tree differs")
    require(not git("status", "--porcelain"), "candidate checkout is dirty")
    with path.open("rb") as local:
        files = validate_package(metadata, local.read(PACKAGE_LIMIT + 1))
    package_name = f'{metadata["crate"]}-{metadata["version"]}'
    Path("target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="target", prefix="verysync-package-reference-") as target:
        subprocess.run(
            ("cargo", "package", "--no-verify", "--locked", "--offline", "--target-dir", target),
            timeout=60, check=True,
        )
        reference = Path(target) / "package" / (package_name + ".crate")
        with tarfile.open(reference, mode="r:gz") as generated:
            prefix = package_name + "/"
            names = [name.removeprefix(prefix) for name in generated.getnames()]
            manifest = generated.extractfile(prefix + "Cargo.toml").read()
    require(len(names) == len(set(names)) and files.keys() == set(names),
            "archive members differ from the candidate's Cargo package list")
    require(files["Cargo.toml"] == manifest, "packaged manifest differs from Cargo's normalized candidate")
    tracked = {}
    for record in git("ls-tree", "-r", "-z", source).split(b"\0"):
        if record:
            header, name = record.split(b"\t", 1)
            mode, kind, digest = header.split()
            if kind == b"blob" and mode in (b"100644", b"100755"):
                tracked[name.decode("utf-8")] = digest.decode("ascii")
    for name, data in files.items():
        if name in (".cargo_vcs_info.json", "Cargo.toml"):
            continue
        lookup = "Cargo.toml" if name == "Cargo.toml.orig" else name
        blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        require(tracked.get(lookup) == blob, "packaged file differs from the candidate Git blob")
    original = tomllib.loads(files["Cargo.toml.orig"].decode())
    normalized = tomllib.loads(files["Cargo.toml"].decode())
    require(normalized.get("features", {}) == original.get("features", {}), "packaged feature policy differs")
    require(normalized["package"].get("license") == original["package"].get("license"),
            "packaged license differs")
    require(normalized["package"].get("publish") == original["package"].get("publish") == ["crates-io"],
            "packaged registry policy differs")
    return len(files)


def validate_metadata(metadata, require_fresh="none"):
    validate_package_binding(metadata)
    validate_publisher(metadata)
    fields = {"repository", "crate", "version", "source", "tree", "package_sha256",
              "publisher", "publisher_id", "candidate_runs", "reuse_baseline"}
    require(metadata.keys() <= fields, "unexpected release metadata fields")
    baseline = metadata.get("reuse_baseline")
    if baseline is not None:
        require(require_fresh != "all", "fresh runs required for all lanes")
        require(isinstance(baseline, dict) and baseline.keys() == {"source", "tree", "version"}
                and all(re.fullmatch("[0-9a-f]{40}", baseline[key]) for key in ("source", "tree"))
                and re.fullmatch(STABLE, baseline["version"])
                and baseline["version"].rsplit(".", 1)[0] == metadata["version"].rsplit(".", 1)[0]
                and baseline["source"] != metadata["source"], "invalid reuse baseline")
    runs = metadata["candidate_runs"]
    require(isinstance(runs, dict) and runs.keys() == ACTION_WORKFLOWS.keys(), "candidate workflow roster differs")
    for lane, ref in runs.items():
        require(isinstance(ref, dict) and ref.keys() - {"origin"} == {"id", "attempt"}
                and all(type(ref[k]) is int and ref[k] > 0 for k in ("id", "attempt")),
                "invalid run reference")
        origin = ref.get("origin", "fresh")
        require(origin == "fresh" or (origin == "reused" and lane in HEAVY and baseline is not None),
                f"invalid origin for {lane}")
    require(len({ref["id"] for ref in runs.values()}) == len(runs), "duplicate run ID")
    return runs


def plan(repo, baseline, candidate="HEAD", require_fresh="none"):
    current = compute_release_digest(repo, candidate, candidate=True)
    prior = compute_release_digest(repo, baseline)
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(repo), "merge-base",
                             "--is-ancestor", prior["source"], current["source"]])
    require(result.returncode in (0, 1), "cannot check ancestry")
    checks = {
        "unstable_version": not all(re.fullmatch(STABLE, item["version"]) for item in (current, prior)),
        "fresh_required": require_fresh == "all",
        "same_commit": prior["source"] == current["source"],
        "not_ancestor": result.returncode != 0,
        "major_minor_changed": prior["version"].rsplit(".", 1)[0] != current["version"].rsplit(".", 1)[0],
        "input_digest_changed": prior["input_digest"] != current["input_digest"],
        "resource_input_digest_changed": prior["resource_input_digest"] != current["resource_input_digest"],
    }
    reasons = [key for key, failed in checks.items() if failed]
    waves = [[*LIGHT, "engine"], list(HEAVY[1:])] if reasons else [list(LIGHT)]
    fresh = [lane for wave in waves for lane in wave]
    commands = {lane: f"gh workflow run {ACTION_WORKFLOWS[lane]} --repo AresJef/verysync-sidecar --ref <candidate-branch>"
                + (" -f tier=full" if lane == "platform" else "") for lane in fresh}
    return {"tier": "tier1" if reasons else "tier0", "reasons": reasons,
            "candidate": current, "baseline": prior, "fresh_lanes": fresh,
            "reused_lanes": [] if reasons else list(HEAVY), "waves": waves, "commands": commands}


def engine_jobs(repo, source):
    raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), "show",
                                   f"{source}:.github/native-shards.json"])
    manifest = json.loads(raw)
    expand = runpy.run_path(str(Path(__file__).with_name("run-native-shard.py")))["expected_jobs"]
    jobs = expand(manifest)
    require(manifest["schema_version"] == 1 and manifest["workflow"] == ".github/workflows/engine-tests.yml" and len(jobs) == 29
            and all(jobs.values()), "invalid native job roster")
    return jobs


def validate_candidate_run(metadata, lane, workflow, reference, run, source):
    path = ".github/workflows/" + ACTION_WORKFLOWS[lane]
    require(workflow["path"] == path and run["workflow_id"] == workflow["id"]
            and run["path"].split("@", 1)[0] == path, "wrong registered workflow")
    push = (lane in LIGHT and run["event"] == "push"
            and re.fullmatch("main|ci/release/.+", run.get("head_branch") or ""))
    require((run["event"] == "workflow_dispatch" or push)
            and type(run["id"]) is int and type(run["run_attempt"]) is int
            and run["id"] == reference["id"] and run["run_attempt"] == reference["attempt"]
            and run["head_sha"] == source and run["repository"]["full_name"] == metadata["repository"]
            and (run.get("head_repository") or {}).get("full_name") == metadata["repository"]
            and run["status"] == "completed" and run["conclusion"] == "success",
            f"invalid candidate run for {lane}")


MAX_JOB_PAGES = 5
CATALOG = "Fixed archive catalog (static, no engine execution)"
SHARDS = {"core-lifecycle", "files-storage-p2p", "config-sync", "external-egress"}
MACOS_TARGETS = {target for target in NATIVE_TARGETS if target.startswith("macos-")}
UNEXPANDED_NATIVE = "${{ matrix.package }} / ${{ matrix.shard }}"
MATRICES = {
    "native": {f"{target} / {shard}" for target in NATIVE_TARGETS - MACOS_TARGETS for shard in SHARDS},
    **{f"native-macos-{arch}": {f"macos-{arch}-standard / {shard}" for shard in SHARDS}
       for arch in ("amd64", "arm64")},
}
SKIP_EDGES = {
    "engine": {name: CATALOG for names in MATRICES.values() for name in names},
    "windows_amd64_packets": {
        "Observe the socket control and SDK on one owned Windows link":
            "Build exact diskless Linux SDK peer and separate capture",
    },
}
CANCEL = re.compile(
    r"manual|concurren|supersed|newer (?:run|request)|higher priority|"
    r"cancel(?:l?ed|lation)?\s+by\b|user.{0,30}cancel|cancel.{0,30}user", re.I)


def github_page(path, page):
    headers = {}
    data = github(f"{path}?per_page=100&page={page}", headers=headers)
    more = re.search(r'\brel\s*=\s*"?next\b', headers.get("link", ""), re.I)
    return data, bool(more)


def counted_items(path, *, max_jobs=None, total=None):
    items = []
    for page in range(1, MAX_JOB_PAGES + 1):
        data, more = github_page(path, page)
        if max_jobs is not None:
            require(isinstance(data, dict), "invalid job response")
            count = data.get("total_count")
            require(type(count) is int and 0 < count <= max_jobs and total in (None, count),
                    "unexpected job count")
            total = count
            data = data.get("jobs")
        require(isinstance(data, list) and len(data) == min(100, total - len(items))
                and all(isinstance(item, dict) for item in data), f"incomplete page for {path}")
        items.extend(data)
        if len(items) == total:
            require(not more, f"unexpected extra page for {path}")
            return items
    raise ValueError(f"pagination limit exceeded for {path}")


def candidate_attempt_jobs(run_path, attempt, max_jobs=29):
    jobs = counted_items(f"{run_path}/attempts/{attempt}/jobs", max_jobs=max_jobs)
    require(all(type(job.get("id")) is int and job["id"] > 0 for job in jobs)
            and len({job["id"] for job in jobs}) == len(jobs), "invalid or duplicate job ID")
    return jobs


def unallocated(job):
    runner = job.get("runner_id", False)
    return ((runner is None or type(runner) is int and runner == 0)
            and job.get("runner_name", False) in (None, "")
            and job.get("steps") == [] and job.get("status") == "completed")


def hosted_capacity_failure(repository, job, source, checks):
    match = re.fullmatch(r"https://api\.github\.com/" + re.escape(repository)
                         + r"/check-runs/([1-9][0-9]*)", job.get("check_run_url") or "")
    require(match, "invalid check-run URL")
    cid = match[1]
    if cid in checks:
        checked_source, result = checks[cid]
        require(checked_source == source, "check run belongs to another source")
        return result
    path = f"{repository}/check-runs/{cid}"
    check = github(path)
    require(isinstance(check, dict) and str(check.get("id")) == cid and check.get("head_sha") == source
            and isinstance(check.get("app"), dict) and check["app"].get("slug") == "github-actions"
            and check.get("status") == "completed" and check.get("conclusion") == "cancelled"
            and isinstance(check.get("output"), dict), "invalid cancelled check run")
    count = check["output"].get("annotations_count")
    require(type(count) is int and count >= 0, "invalid annotation count")
    annotations = counted_items(path + "/annotations", total=count)
    matched = False
    rejected = False
    for item in annotations:
        level = item.get("annotation_level")
        message = item.get("message")
        require(level in ("notice", "warning", "failure") and isinstance(message, str)
                and isinstance(item.get("path"), str)
                and all(item.get(key) is None or isinstance(item[key], str) for key in ("title", "raw_details")),
                "invalid check-run annotation")
        text = " ".join((message, item.get("title") or "", item.get("raw_details") or ""))
        if CANCEL.search(text):
            rejected = True
        if level != "notice":
            if item["path"] != ".github" or "not acquired by runner of type hosted" not in message.lower():
                rejected = True
            elif level == "failure":
                matched = True
    result = matched and not rejected
    checks[cid] = source, result
    return result


def historical_exemption(lane, jobs, placeholders, repository, source, checks):
    unavailable = {name for name, job in jobs.items()
                   if job.get("conclusion") == "cancelled" and unallocated(job)
                   and hosted_capacity_failure(repository, job, source, checks)}
    edges = SKIP_EDGES.get(lane, {})
    if placeholders:
        # All three matrices share a display name. Reserve named matrices first.
        remaining = {name for name, shards in MATRICES.items() if shards.isdisjoint(jobs)}
        literal_count = 0
        for job in placeholders:
            require(unallocated(job) and job.get("labels") == []
                    and job.get("conclusion") in ("skipped", "cancelled"), "invalid matrix placeholder")
            name = job["name"]
            if name == UNEXPANDED_NATIVE:
                literal_count += 1
            else:
                require(name in remaining, "duplicate or expanded matrix placeholder")
                remaining.remove(name)
        require(literal_count <= len(remaining), "too many matrix placeholders")
        if CATALOG not in unavailable or any(job["conclusion"] != "skipped" for job in placeholders):
            return False, len(unavailable)
    for name, job in jobs.items():
        if name in unavailable or (job.get("status") == "completed" and job.get("conclusion") == "success"):
            continue
        if job.get("conclusion") == "skipped" and unallocated(job) and edges.get(name) in unavailable:
            continue
        return False, len(unavailable)
    return bool(unavailable), len(unavailable)


def candidate_job_audit(run_path, reference, source, tree, expected, catalog=None, *,
                        lane=None, job_ids=None, checks=None):
    latest = {}
    winners = {}
    seen_ids = job_ids if job_ids is not None else set()
    initial_count = len(seen_ids)
    rerun = set()
    if checks is None:
        checks = {}
    exempt_attempts = non_exempt_failures = exempt_no_runner_jobs = 0
    for attempt in range(1, reference["attempt"] + 1):
        historical = attempt < reference["attempt"]
        if historical:
            run = github(f"{run_path}/attempts/{attempt}")
            require(isinstance(run, dict) and type(run.get("id")) is int and run["id"] == reference["id"]
                    and type(run.get("run_attempt")) is int and run["run_attempt"] == attempt
                    and run.get("head_sha") == source and run.get("status") == "completed"
                    and isinstance(run.get("conclusion"), str), "invalid historical run")
        listed = candidate_attempt_jobs(run_path, attempt)
        for job in listed:
            require(job["id"] not in seen_ids and type(job["run_id"]) is int and type(job["run_attempt"]) is int
                    and job["run_id"] == reference["id"] and job["run_attempt"] == attempt
                    and job["head_sha"] == source and job.get("tree_sha", tree) == tree,
                    "candidate job identity differs")
            seen_ids.add(job["id"])
        jobs = {}
        placeholders = []
        for job in listed:
            name = job["name"]
            placeholder = historical and lane == "engine" and (name in MATRICES or name == UNEXPANDED_NATIVE)
            require((name in expected) != placeholder and name not in jobs,
                    "unknown, ambiguous or duplicate candidate job")
            if placeholder:
                placeholders.append(job)
            else:
                jobs[name] = job
        if historical:
            eligible, unavailable = historical_exemption(
                lane, jobs, placeholders, run_path.split("/actions/runs/")[0], source, checks)
            if eligible and run["conclusion"] in ("failure", "cancelled"):
                exempt_attempts += 1
                exempt_no_runner_jobs += unavailable
            elif run["conclusion"] != "success" or any(
                    job.get("status") != "completed" or job.get("conclusion") != "success" for job in listed):
                non_exempt_failures += 1
        for name, job in jobs.items():
            # GitHub can copy a successful execution into a partial rerun
            # with a new job ID and attempt number. Keep its original attempt.
            previous = latest.get(name)
            carried = (
                previous is not None
                and previous["status"] == "completed" and previous["conclusion"] == "success"
                and previous.get("runner_id") == job.get("runner_id")
                and all(isinstance(job.get(key), str) and job[key] and job[key] == previous.get(key)
                        for key in ("started_at", "completed_at"))
            )
            if not carried:
                if previous is not None:
                    rerun.add(name)
                winners[name] = attempt
            latest[name] = job
    non_exempt_attempts = reference["attempt"] - exempt_attempts
    require(non_exempt_failures <= 2 and non_exempt_attempts <= 3, "candidate attempt budget exceeded")
    require(latest.keys() == expected.keys(), "job roster differs")
    # A re-created catalog freezes a new archive. No shard from a previous
    # generation can attest to that archive, even on the same commit.
    if catalog:
        require(catalog in latest, "missing artifact catalog")
        generation = winners[catalog]
        require(all(win_attempt >= generation for win_attempt in winners.values()),
                "candidate jobs span different artifact catalogs")
    for name, job in latest.items():
        require(job["status"] == "completed" and job["conclusion"] == "success",
                f"candidate job did not complete successfully: {name}")
        require(type(job["runner_id"]) is int and job["runner_id"] > 0,
                f"candidate job runner differs: {name}")
        for step in expected[name]:
            matching = [entry for entry in job["steps"] if entry["name"] == step]
            require(len(matching) == 1 and matching[0]["status"] == "completed"
                    and matching[0]["conclusion"] == "success",
                    f"candidate job did not complete a required step: {name} / {step}")

    audit = {"attempts_used": sorted(set(winners.values())), "rerun_jobs": sorted(rerun),
             "job_attempts": winners, "tree_sha": tree, "listed_jobs": len(seen_ids) - initial_count,
             "exempt_attempts": exempt_attempts, "non_exempt_attempts": non_exempt_attempts,
             "non_exempt_failures": non_exempt_failures, "exempt_no_runner_jobs": exempt_no_runner_jobs}
    if catalog:
        audit["artifact_catalog_job_id"] = latest[catalog]["id"]
    return audit


def verify_candidate_actions(metadata, repo="."):
    runs = validate_metadata(metadata)
    repository = f'repos/{metadata["repository"]}'
    baseline = metadata.get("reuse_baseline")
    source = metadata["source"]
    if baseline:
        proof = plan(repo, baseline["source"], source)
        require(proof["tier"] == "tier0", f'reuse refused: {proof["reasons"]}')
        for identity, actual in ((metadata, proof["candidate"]), (baseline, proof["baseline"])):
            require(all(identity[k] == actual[k] for k in ("source", "tree", "version")),
                    "local Git identity differs")
        previous = baseline["source"]
        compare = github(f"{repository}/compare/{previous}...{source}")
        require(compare["status"] == "ahead" and compare["behind_by"] == 0
                and compare["ahead_by"] > 0 and compare["merge_base_commit"]["sha"] == previous,
                "GitHub ancestry differs")
    for identity in (metadata, baseline):
        if identity:
            commit = github(f'{repository}/git/commits/{identity["source"]}')
            require(commit["sha"] == identity["source"] and commit["tree"]["sha"] == identity["tree"],
                    "repository source or tree differs")
    counts = {}
    job_ids = set()
    checks = {}
    rechecks = []
    for lane, filename in ACTION_WORKFLOWS.items():
        reference = runs[lane]
        origin = reference.get("origin", "fresh")
        tested = baseline["source"] if origin == "reused" else source
        workflow = github(f"{repository}/actions/workflows/{filename}")
        run_path = f'{repository}/actions/runs/{reference["id"]}'
        run = github(run_path)
        validate_candidate_run(metadata, lane, workflow, reference, run, tested)
        required = engine_jobs(repo, tested) if lane == "engine" else CANDIDATE_ACTION_JOBS[lane]
        if lane == "package" and metadata["version"].startswith("0.3."):
            pin = compat.comparison_baseline(metadata["version"])
            required = {job: tuple(step.replace("pinned 0.2.0 baseline", f"pinned {pin} baseline")
                                   for step in steps) for job, steps in required.items()}
        tree = (baseline if origin == "reused" else metadata)["tree"]
        catalog = CATALOG if lane == "engine" else None
        audit = candidate_job_audit(run_path, reference, tested, tree, required, catalog,
                                    lane=lane, job_ids=job_ids, checks=checks)
        print(f"{lane} run {reference['id']} attempts used {audit['attempts_used']}, "
              f"rerun jobs {audit['rerun_jobs']}, winning attempts {audit['job_attempts']}", file=sys.stderr)
        rechecks.append((lane, workflow, reference, run_path, tested))
        counts[lane] = {**reference, "origin": origin, "head_sha": tested,
                        "required_jobs": len(required), **audit,
                        "tested_at": run.get("run_started_at")}
    for lane, workflow, reference, run_path, tested in rechecks:
        validate_candidate_run(metadata, lane, workflow, reference, github(run_path), tested)
    return counts


def verify_candidate_preflight(metadata, package):
    """Bind a local Cargo archive and hosted validation to one candidate."""
    validate_metadata(metadata)
    count = verify_local_package(metadata, package)
    checked = verify_candidate_actions(metadata)
    return {
        "local_package_verified": True,
        "candidate_actions_verified": True,
        "source": metadata["source"],
        "tree": metadata["tree"],
        "package_sha256": metadata["package_sha256"],
        "packaged_files": count,
        "runs": checked,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def public_bytes(url):
    request = urllib.request.Request(url, headers={
        "User-Agent": "verysync-sidecar release verifier (https://github.com/AresJef/verysync-sidecar)"
    })
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
        data = response.read(2 * 1024 * 1024 + 1)
    require(len(data) <= 2 * 1024 * 1024, "public response exceeds limit")
    return data


def github_response(output):
    response = output.replace("\r\n", "\n")
    for _ in range(2):
        head, separator, response = response.partition("\n\n")
        status, *lines = head.split("\n")
        match = re.fullmatch(r"HTTP/(?:1\.1|2(?:\.0)?) ([0-9]{3})(?: [^\r\n]*)?", status)
        require(separator and match, "invalid GitHub HTTP response")
        headers = {}
        for line in lines:
            key, colon, value = line.partition(":")
            require(colon and key.strip(), "invalid GitHub HTTP header")
            key = key.lower().strip()
            headers[key] = ", ".join(filter(None, (headers.get(key), value.strip())))
        code = int(match[1])
        if code != 100:
            return code, headers, response
    raise ValueError("missing final GitHub HTTP status")


def github(path, payload=None, optional=False, *, headers=None):
    args = ["gh", "api", "-i", "--method", "POST" if payload is not None else "GET", path]
    if payload is not None:
        args.extend(("--input", "-"))
    for delay in (0, 1, 2):
        if delay:
            time.sleep(delay)
        result = subprocess.run(args, input=json.dumps(payload) if payload is not None else None,
                                capture_output=True, text=True, timeout=45, check=False)
        code, fields, body = github_response(result.stdout)
        if optional and code == 404:
            return None
        if payload is None and code in (502, 503, 504):
            continue
        if result.returncode or not 200 <= code < 300:
            break
        if headers is not None:
            headers.update(fields)
        try:
            data = json.loads(body)
        except ValueError as error:
            raise RuntimeError(f"invalid GitHub JSON for {path}") from error
        require(isinstance(data, (dict, list)), f"unexpected GitHub JSON for {path}")
        return data
    raise RuntimeError(f"GitHub API request failed for {path} (HTTP {code})")


def verify_published_registry(metadata):
    crate, version = metadata["crate"], metadata["version"]
    observed = json.loads(public_bytes(f"https://crates.io/api/v1/crates/{crate}/{version}"))["version"]
    validate_registry(metadata, observed)
    owners = json.loads(public_bytes(f"https://crates.io/api/v1/crates/{crate}/owners"))["users"]
    require(any(owner.get("login") == metadata["publisher"] and owner.get("id") == metadata["publisher_id"]
                for owner in owners), "intended publisher is not a current crate owner")
    content = public_bytes(f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate")
    Path("target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="target") as folder:
        package = Path(folder) / "registry.crate"
        package.write_bytes(content)
        verify_local_package(metadata, package)
    require(observed.get("yanked") is False, "registry version unavailable")
    return observed


def verify_sparse_index(metadata):
    crate, version = metadata["crate"], metadata["version"]
    index = public_bytes(f"https://index.crates.io/{crate[:2]}/{crate[2:4]}/{crate}")
    records = (json.loads(line) for line in index.splitlines() if line.strip())
    matching = [record for record in records if record["vers"] == version]
    require(len(matching) == 1, "Cargo sparse index must contain one exact version")
    record = matching[0]
    require(record["name"] == crate and record["cksum"] == metadata["package_sha256"]
            and record["yanked"] is False, "Cargo sparse index name, checksum or availability differs")


def verify_stable_registry(metadata, package):
    """Check the accepted source, hosted work and actual public registry bytes."""
    candidate = verify_candidate_preflight(metadata, package)
    verify_published_registry(metadata)
    verify_sparse_index(metadata)
    return {**candidate, "registry_verified": True, "sparse_index_verified": True,
            "version": metadata["version"]}


def tag_target(repository, tag):
    ref = github(f"repos/{repository}/git/ref/tags/{tag}", optional=True)
    if ref is None:
        return None
    target = ref["object"]
    for _ in range(4):
        if target["type"] == "commit":
            return target["sha"]
        require(target["type"] == "tag", "unexpected tag target type")
        target = github(f'repos/{repository}/git/tags/{target["sha"]}')["object"]
    require(target["type"] == "commit", "tag nesting exceeds limit")
    return target["sha"]


def validate_release(release, repository, tag, prerelease):
    url = f"https://github.com/{repository}/releases/tag/{tag}"
    require(isinstance(release, dict) and release.get("tag_name") == tag and release.get("name") == tag
            and release.get("html_url") == url and release.get("draft") is False
            and release.get("prerelease") is prerelease and isinstance(release.get("published_at"), str)
            and release["published_at"].strip(), "published GitHub release differs or is unavailable")
    return url


def verify_stable_release(metadata, package):
    """Bind the published GitHub record and the actual tag target to the registry candidate."""
    receipt = verify_stable_registry(metadata, package)
    repository = metadata["repository"]
    tag = "v" + metadata["version"]
    require(tag_target(repository, tag) == metadata["source"], "GitHub tag source differs")
    release = github(f"repos/{repository}/releases/tags/{tag}", optional=True)
    url = validate_release(release, repository, tag, False)
    return {**receipt, "release": url, "tag": tag}


def check_release_absent(repository, tag):
    for page in range(1, 21):
        releases, more = github_page(f"repos/{repository}/releases", page)
        require(isinstance(releases, list) and len(releases) <= 100, "invalid release list")
        for entry in releases:
            require(isinstance(entry, dict) and isinstance(entry.get("tag_name"), str)
                    and entry["tag_name"] != tag, "conflicting release or draft")
        if not more and len(releases) < 100:
            return
    raise ValueError("release list pagination limit exceeded")


def publish(metadata):
    validate_metadata(metadata)
    repository, source = metadata["repository"], metadata["source"]
    require(os.environ.get("GITHUB_REPOSITORY") == repository
            and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch",
            "publication requires the explicit trusted main-branch workflow")
    checkout = subprocess.check_output(["git", "--no-replace-objects", "rev-parse", "HEAD", "HEAD^{tree}"],
                                       text=True).splitlines()
    require(checkout == [source, metadata["tree"]], "checkout differs")
    runs = verify_candidate_actions(metadata)
    verify_published_registry(metadata)
    verify_sparse_index(metadata)
    lines = [f"Source `{source}`", f'Package SHA-256 `{metadata["package_sha256"]}`', "",
             f'[crates.io](https://crates.io/crates/{metadata["crate"]}/{metadata["version"]})', ""]
    for lane, run in runs.items():
        link = f'https://github.com/{repository}/actions/runs/{run["id"]}/attempts/{run["attempt"]}'
        lines.append(f'- [{lane}]({link}) {run["origin"]} on `{run["head_sha"]}`')
        if run["origin"] == "reused" and lane in ("platform", "windows_amd64_packets"):
            environment = "QEMU" if lane == "platform" else "Alpine"
            require(run["tested_at"], "missing historical run date")
            lines.append(f'  {environment} host system packages reflect the baseline '
                         f'`{run["head_sha"]}` run on {run["tested_at"][:10]}.')
    notes = "\n".join(lines)
    tag = "v" + metadata["version"]
    release = github(f"repos/{repository}/releases/tags/{tag}", optional=True)
    target = tag_target(repository, tag)
    require(target in (None, source), "existing tag points to another source; never move it")
    prerelease = "-" in metadata["version"]
    if release is None:
        check_release_absent(repository, tag)
    else:
        validate_release(release, repository, tag, prerelease)
        require(release.get("body") == notes, "existing release notes differ")
    if target is None:
        require(release is None, "existing release has no matching tag")
        github(f"repos/{repository}/git/refs", {"ref": "refs/tags/" + tag, "sha": source})
    require(tag_target(repository, tag) == source, "tag source verification failed")
    if release is None:
        desired = {"tag_name": tag, "target_commitish": source, "name": tag, "body": notes,
                   "draft": False, "prerelease": prerelease, "make_latest": "false"}
        github(f"repos/{repository}/releases", desired)
    canonical = github(f"repos/{repository}/releases/tags/{tag}")
    url = validate_release(canonical, repository, tag, prerelease)
    require(canonical.get("body") == notes, "published release notes differ")
    require(tag_target(repository, tag) == source, "published tag source differs")
    print(json.dumps({"release": url, "tag": tag, "source": source}))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--require-fresh", choices=("all", "none"), default="none")
    if sys.argv[1:2] == ["plan"]:
        parser.add_argument("--baseline", required=True)
        parser.add_argument("--candidate", default="HEAD")
        args = parser.parse_args(sys.argv[2:])
        print(json.dumps(plan(args.repo, args.baseline, args.candidate, args.require_fresh)))
        return
    parser.add_argument("--metadata", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-archive-bounds", type=Path, metavar="LOCAL_CRATE")
    mode.add_argument("--check-metadata", action="store_true", help="check this release metadata locally")
    mode.add_argument("--check-package", type=Path, metavar="LOCAL_CRATE", help="verify the local package contents and checksum")
    mode.add_argument("--check-actions", action="store_true", help="check the acceptance jobs recorded for this source")
    mode.add_argument("--check-candidate", type=Path, metavar="LOCAL_CRATE",
                      help="check the local package and hosted runs for one candidate")
    mode.add_argument("--verify-stable-registry", type=Path, metavar="LOCAL_CRATE",
                      help="read the public stable crate, sparse index and bound candidate runs")
    mode.add_argument("--verify-stable-release", type=Path, metavar="LOCAL_CRATE",
                      help="also verify the published stable GitHub tag and release")
    mode.add_argument("--publish", action="store_true", help="create the recorded GitHub release from the authorized main-branch workflow")
    args = parser.parse_args()
    if args.check_archive_bounds:
        bounds = check_archive_bounds(args.check_archive_bounds)
        print(f"Unpacked archive uses {bounds['unpacked_bytes'] / PACKAGE_UNPACKED_LIMIT:.1%} of 8 MiB",
              file=sys.stderr)
        print(json.dumps(bounds))
        return
    if args.metadata:
        metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    elif args.publish:
        metadata = json.loads(os.environ["RELEASE_METADATA_JSON"])
    else:
        parser.error("--metadata is required")
    if not args.check_package:
        validate_metadata(metadata, args.require_fresh)
    if args.check_package is not None:
        validate_package_binding(metadata)
        count = verify_local_package(metadata, args.check_package)
        print(json.dumps({"local_package_verified": True, "source": metadata["source"],
                          "tree": metadata["tree"], "package_sha256": metadata["package_sha256"],
                          "packaged_files": count}))
        return
    if args.check_actions:
        checked = verify_candidate_actions(metadata, args.repo)
        print(json.dumps({"candidate_actions_verified": True, "source": metadata["source"],
                          "tree": metadata["tree"], "runs": checked}))
        return
    if args.check_candidate is not None:
        print(json.dumps(verify_candidate_preflight(metadata, args.check_candidate)))
        return
    if args.verify_stable_registry is not None:
        print(json.dumps(verify_stable_registry(metadata, args.verify_stable_registry)))
        return
    if args.verify_stable_release is not None:
        print(json.dumps(verify_stable_release(metadata, args.verify_stable_release)))
        return
    if args.check_metadata:
        print(json.dumps({"metadata_verified": True}))
    else:
        publish(metadata)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, tarfile.TarError,
            subprocess.SubprocessError) as error:
        sys.exit(f"Release verification failed: {error}")
