"""Build independent consumers of a frozen VerySync package."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tomllib


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


REPOSITORY = Path(__file__).resolve().parents[2]


def checkout(root=REPOSITORY, commit=None, tree=None):
    def git(*args):
        return subprocess.check_output(["git", "-C", root, *args], text=True, timeout=20).strip()

    head, actual_tree = git("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
    if (Path(git("rev-parse", "--show-toplevel")).resolve() != root.resolve()
            or commit is not None and head != commit
            or tree is not None and actual_tree != tree
            or git("status", "--porcelain", "--untracked-files=all")):
        raise ValueError("expected the exact clean candidate checkout")
    return head, actual_tree


def relative(name):
    path = PurePosixPath(name)
    if (not path.parts or path.is_absolute() or ".." in path.parts or str(path) != name
            or "\\" in name or ":" in name):
        raise ValueError(f"unsafe relative path: {name}")
    return path


def copy_tests(root, commit, destination, names):
    # Read regular Git blobs so ignored files and filesystem links cannot redirect a copy.
    hashes = {}
    for name in sorted(names):
        path = relative(name)
        source = f"tests/{path}"
        entry = subprocess.check_output(
            ["git", "-C", root, "--literal-pathspecs", "ls-tree", "-z", commit, "--", source],
            timeout=20,
        )
        if not entry.startswith((b"100644 blob ", b"100755 blob ")):
            raise ValueError(f"expected a tracked regular file: {source}")
        data = subprocess.check_output(
            ["git", "-C", root, "cat-file", "blob", f"{commit}:{source}"], timeout=20,
        )
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    return hashes


def unpack(archive, destination, identity):
    with archive.open("rb") as stream:
        data = stream.read(2**21)
    if (len(data) >= 2**21 or len(data) != identity["candidate_crate_bytes"]
            or hashlib.sha256(data).hexdigest() != identity["candidate_crate_sha256"]):
        raise ValueError("wrong candidate crate size or SHA-256")
    prefix = f'verysync-sidecar-{identity["version"]}'
    destination.mkdir(mode=0o700)
    names = set()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as package:
        for member in package:
            path = relative(member.name)
            key = member.name.casefold()
            total += member.size
            if (len(path.parts) < 2 or path.parts[0] != prefix or not member.isfile()
                    or key in names or len(names) >= 998 or total >= 2**23 or member.size < 0):
                raise ValueError(f"unsafe or oversized package member: {member.name}")
            names.add(key)
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                output.write(package.extractfile(member).read())
    if not names:
        raise ValueError("empty candidate archive")
    candidate = destination / prefix
    stamp = json.loads((candidate / ".cargo_vcs_info.json").read_bytes())["git"]
    manifest = tomllib.loads((candidate / "Cargo.toml").read_text(encoding="utf-8"))
    if (stamp["sha1"] != identity["source"] or stamp.get("dirty", False)
            or manifest["package"]["name"] != "verysync-sidecar"
            or manifest["package"]["version"] != identity["version"]
            or sha256(candidate / "Cargo.lock") != identity["locked_source_dependencies_sha256"]):
        raise ValueError("unpacked candidate differs from the clean source")
    return candidate


def locked_versions(root):
    packages = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    # Cargo qualifies ambiguous direct dependencies, e.g. two locked SHA-2 versions.
    sdk, = [item for item in packages if item["name"] == "verysync-sidecar"]
    versions = {}
    for dependency in sdk["dependencies"]:
        name, _, version = dependency.partition(" ")
        matches = [item["version"] for item in packages if item["name"] == name
                   and (not version or item["version"] == version)]
        versions[name], = matches
    return versions


def write_manifest(root, consumer, candidate, name, dependencies, *, features=None, options=""):
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    version = manifest["package"]["version"]
    versions = locked_versions(root)
    lines = [
        "[package]", f'name = "{name}"', 'version = "0.0.0"', 'edition = "2021"',
        'rust-version = "1.89"', 'resolver = "3"', "", "[dependencies]",
        f'verysync-sidecar = {{ path = {json.dumps(candidate.resolve().as_posix(), ensure_ascii=False)}, '
        f'version = "={version}"{options} }}',
    ]

    def add_dependency(crate, spec):
        fields = [f'version = "={versions[crate]}"']
        if isinstance(spec, dict):
            for key in ("default-features", "features"):
                if key in spec:
                    fields.append(f"{key} = {json.dumps(spec[key])}")
        lines.append(f"{crate} = {{ {', '.join(fields)} }}")

    if features is not None:
        lines.extend(["", "[features]"])
        for feature, enabled in features.items():
            lines.append(f"{feature} = {json.dumps(enabled)}")
        lines.extend(["", "[dev-dependencies]"])
    specs = manifest["dependencies"] | manifest["dev-dependencies"]
    for crate in dependencies:
        add_dependency(crate, specs[crate])
    if features is not None:
        for platform in ("cfg(unix)", "cfg(windows)"):
            lines.extend(["", f"[target.'{platform}'.dev-dependencies]"])
            for crate, spec in manifest["target"][platform]["dependencies"].items():
                add_dependency(crate, spec)
    (consumer / "Cargo.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")
