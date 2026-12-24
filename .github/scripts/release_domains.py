"""Compute release and measurement identities from one immutable Git commit."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import posixpath
import re
import subprocess
import tomllib

PACKAGE = "verysync-sidecar"
HUMAN = {"README.md", "CHANGELOG.md", "CONTRIBUTING.md", "AGENTS.md", "CLAUDE.md"}
REQUIRED = {
    "Cargo.toml", "Cargo.lock", "src/lib.rs", "tests/fixtures/resource-protocol.json",
    "releases/verysync-v2.33.2-standard-binaries.json",
    ".github/workflows/resource-collection.yml", ".github/scripts/release_domains.py",
}
RESOURCE = REQUIRED | {
    "releases/verysync-v2.33.2.json",  # Also consumed directly by engine preparation.
    "tests/resource_usage_engine.rs",
    "tests/common/managed_fixture.rs",
    "tests/common/env.rs",
    "tests/common/lifecycle.rs",
    "tests/common/net.rs",
    "tests/common/resource_faults.rs",
    "tests/common/resource_fixture.rs",
    ".github/scripts/measure-native-resources.py", ".github/scripts/collect-native-resources.py",
    ".github/scripts/preflight-native-resources.py", ".github/scripts/report-native-resources.py",
    ".github/scripts/check-native-resource-profile.py", ".github/scripts/darwin-owned-sample.c",
    ".github/scripts/darwin_owned_reader.py", ".github/scripts/macos-observer-activity.py",
    ".github/scripts/verify-owned-processes.py", ".github/scripts/run-isolated-engine-tests.py",
    ".github/scripts/libtest_verify.py", ".github/scripts/run-python-tests.py",
    ".github/scripts/resource-test-requirements.txt",
    "tests/fixtures/prepare_engine.rs", "releases/verysync-upgrade-test-source-v2.33.1.json",
}
CROSS_OS_WORKFLOW = "cross-os-contracts.yml"
RESOURCE_PREFIXES = ("src/", ".github/resource-intel-bounds/")


def snapshot(root, ref):
    def git(*args, data=None):
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(root), *args],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if result.returncode:
            raise ValueError(f"Git {args[0]} failed: {result.stderr.decode(errors='replace')}")
        return result.stdout

    def resolve(spec):
        oid = git("rev-parse", "--verify", "--end-of-options", spec).strip()
        if not re.fullmatch(b"[0-9a-f]{40}", oid):
            raise ValueError("Expected a SHA-1 Git object")
        return oid.decode()

    source = resolve(ref + "^{commit}")
    tree = resolve(source + "^{tree}")
    entries = []
    for row in git("ls-tree", "-r", "-z", tree).split(b"\0"):
        if not row:
            continue
        header, raw = row.split(b"\t", 1)
        mode, kind, oid = header.split()
        path = raw.decode()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError(f"Expected a regular file at {path}")
        if posixpath.basename(path) == "build.rs" or ".cargo" in path.split("/"):
            raise ValueError(f"Unsupported build input: {path}")
        entries.append((path, mode, oid))

    batch = git("cat-file", "--batch", data=b"".join(oid + b"\n" for _, _, oid in entries))
    files = {}
    offset = 0
    for path, mode, oid in entries:
        end = batch.index(b"\n", offset)
        fields = batch[offset:end].split()
        if len(fields) != 3 or fields[:2] != [oid, b"blob"] or path in files:
            raise ValueError(f"Invalid or duplicate blob: {path}")
        offset = end + 1 + int(fields[2])
        if batch[offset:offset + 1] != b"\n":
            raise ValueError(f"Truncated blob: {path}")
        files[path] = mode, batch[end + 1:offset]
        offset += 1
    missing = REQUIRED.difference(files)
    if missing:
        raise ValueError(f"Missing release inputs: {sorted(missing)}")
    return source, tree, files


def canonical(value):
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except TypeError as error:
        raise ValueError("Unsupported Cargo metadata type") from error
    return sha256(encoded.encode()).hexdigest()


def manifests(files):
    cargo = tomllib.loads(files["Cargo.toml"][1].decode())
    package = cargo.get("package")
    if not isinstance(package, dict) or package.get("name") != PACKAGE:
        raise ValueError("Expected package verysync-sidecar")
    if package.get("build", False) is not False:
        raise ValueError("Custom package build is forbidden")
    version = package.pop("version", None)
    if not isinstance(version, str) or not version:
        raise ValueError("Missing package version")
    for key in ("description", "documentation", "readme", "keywords", "categories", "homepage"):
        package.pop(key, None)

    lock = tomllib.loads(files["Cargo.lock"][1].decode())
    packages = lock.get("package")
    if not isinstance(packages, list) or not all(isinstance(p, dict) for p in packages):
        raise ValueError("Invalid lockfile package list")
    roots = [p for p in packages if p.get("name") == PACKAGE and "source" not in p]
    if len(roots) != 1 or roots[0].pop("version", None) != version:
        raise ValueError("Expected one matching root package version in Cargo.lock")
    return version, canonical(cargo), canonical(lock)


# Keep macro bodies visible. Consume strings and characters before interpreting
# comment delimiters, and handle arbitrarily nested Rust block comments.
TOKEN = re.compile(
    r'\s+|//[^\n]*|/\*|(?:b|c)?r(?P<hashes>\#*)".*?"(?P=hashes)'
    r'|[bc]?"(?:\\.|[^"\\])*"|b?\'(?:\\(?:u\{[\da-fA-F_]+\}|x\w\w|.)|[^\'\\])\''
    r'|(?:r#)?\w+|.', re.DOTALL
)
BLOCK = re.compile(r"/\*|\*/")


def tokens(text):
    return (word for word, _ in tokens_with_lines(text))


def tokens_with_lines(text):
    line = 1
    offset = 0
    while offset < len(text):
        match = TOKEN.match(text, offset)
        item = match[0]
        offset = match.end()
        if item == "/*":
            depth = 1
            while depth:
                marker = BLOCK.search(text, offset)
                if not marker:
                    raise ValueError("Unterminated Rust block comment")
                depth += 1 if marker[0] == "/*" else -1
                offset = marker.end()
        elif not item.isspace() and not item.startswith("//"):
            word = item.removeprefix("r#") if '"' not in item else item
            yield word, line
        line += text.count("\n", match.start(), offset)


def literal(token):
    raw = re.fullmatch(r'r(#*)"(.*)"\1', token, re.DOTALL)
    if raw:
        return raw[2]
    if token.startswith('"') and token.endswith('"') and "\\" not in token:
        return token[1:-1]
    raise ValueError("Expected a single unescaped Rust string literal")


SITE_LAYOUTS = ({
    "src/client.rs": ['.', 'user_agent', '(', 'concat', '!', '(', '"verysync-sidecar/"', ','],
    "src/capabilities.rs": ['library_version', ':'],
}, {
    "src/client/mod.rs": ['.', 'user_agent', '(', 'concat', '!', '(', '"verysync-sidecar/"', ','],
    "src/core/capabilities.rs": ['library_version', ':'],
},)
CLOSE = {"(": ")", "[": "]", "{": "}"}


def resource_path(path):
    return path in RESOURCE or path.startswith(RESOURCE_PREFIXES)


def rust_inputs(files):
    # Only literal historical Rustdoc embeds leave the full input domain.
    # External guides still affect release inputs, never resource compilation.
    docs = HUMAN.intersection(files)
    docs.update(p for p in files if p.startswith("docs/agents-md-refs/") and p.endswith(".md"))
    included = set()
    test_filenames = set()
    sites = set()
    layouts = SITE_LAYOUTS
    resource_includes = set()
    # Visit resource roots first. Follow include! as Rust code even when the
    # fragment has another extension or lives outside the normal source tree.
    roots = [path for path in files
             if path.startswith(("src/", "tests/", "examples/")) and path.endswith(".rs")]
    pending = [(path, resource_path(path)) for path in sorted(roots, key=resource_path)]
    visited = set()
    while pending:
        path, resource_unit = pending.pop()
        if path in visited:
            continue
        visited.add(path)
        items = list(tokens(files[path][1].decode()))
        if path.startswith("tests/"):
            # Also retain fixtures assembled with Path::join across several literals.
            for item in items:
                if ".md" in item:
                    test_filenames.update(re.findall(r'[^/\\"]+\.md', item))
        for i, name in enumerate(items):
            if name not in ("include", "include_str", "include_bytes", "env", "option_env"):
                continue
            if items[i + 1:i + 2] != ["!"]:
                continue
            environment = name in ("env", "option_env")
            args = items[i + 2:i + 5]
            if len(args) != 3 or args[0] not in CLOSE or CLOSE[args[0]] != args[2]:
                raise ValueError(f"{path}: {name}! requires a single literal")
            value = literal(args[1])
            if environment:
                if value.startswith("CARGO_PKG_"):
                    layouts = [
                        layout for layout in layouts
                        if path in layout and items[i - len(layout[path]):i] == layout[path]
                    ]
                    if not layouts or path in sites or name != "env" or value != "CARGO_PKG_VERSION":
                        raise ValueError(f"{path}: unaudited package environment macro")
                    sites.add(path)
                continue

            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), value))
            if target not in files or "\\" in value:
                raise ValueError(f"{path}: unresolved include target {value}")
            if (path == "src/lib.rs" and name == "include_str"
                    and re.fullmatch(r"\.\./docs/public/[^/]+\.md", value)
                    and (items[i-5:i] == ["#", "!", "[", "doc", "="]
                         or items[i-4:i] == ["#", "[", "doc", "="])
                    and items[i+5:i+6] == ["]"]):
                docs.add(target)
            else:
                included.add(target)
                if resource_unit:
                    resource_includes.add(target)
                if name == "include":
                    pending.append((target, resource_unit))
    if sum(sites == layout.keys() for layout in layouts) != 1:
        raise ValueError("Expected one complete audited CARGO_PKG_VERSION layout")
    if docs & included:
        raise ValueError(f"Non-documentation includes reference stripped files: {sorted(docs & included)}")
    stripped = {path for path in docs if posixpath.basename(path) not in test_filenames}
    return stripped, included, resource_includes


def compute_release_digest(repo_root: str | Path, ref: str = "HEAD", *, candidate=False) -> dict[str, str]:
    source, tree, files = snapshot(repo_root, ref)
    # Historical baselines may predate the offline gate. Its introduction
    # changes the full input digest, so they cannot provide reused evidence.
    if candidate and ".github/workflows/" + CROSS_OS_WORKFLOW not in files:
        raise ValueError("Missing cross-OS candidate workflow")
    version, cargo, lock = manifests(files)
    stripped, included, resource_includes = rust_inputs(files)
    normalized = {"Cargo.toml": cargo, "Cargo.lock": lock}
    full = sha256()
    resource = sha256()
    for path in sorted(files, key=str.encode):
        if path in stripped:
            continue
        mode, blob = files[path]
        # A macro sees original bytes. Keep normalization independent for each
        # domain so a test-only manifest read cannot change measurement identity.
        raw = sha256(blob).hexdigest()
        canonical_digest = normalized.get(path, raw)
        prefix = path.encode() + b"\0" + mode + b"\0"
        digest = raw if path in included else canonical_digest
        full.update(prefix + digest.encode() + b"\n")
        if resource_path(path) or path in resource_includes:
            digest = raw if path in resource_includes else canonical_digest
            resource.update(prefix + digest.encode() + b"\n")
    return {
        "source": source, "tree": tree, "version": version,
        "canonical_cargo_sha256": cargo, "canonical_lock_sha256": lock,
        "input_digest": full.hexdigest(), "resource_input_digest": resource.hexdigest(),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--ref", default="HEAD")
    args = parser.parse_args()
    print(json.dumps(compute_release_digest(args.repo, args.ref), sort_keys=True))
