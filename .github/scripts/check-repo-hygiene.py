"""Check the public repository surface, commit range and optional build paths."""

import argparse
import fnmatch
from functools import cache
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tomllib
from types import ModuleType


def is_link(info):
    return (stat.S_ISLNK(info.st_mode)
            or bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))


def checked_entry(path, expected):
    info = path.lstat()
    if is_link(info) or not expected(info.st_mode):
        raise ValueError("invalid path component")
    return info


def read_verified(path, info):
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("file changed")
        return stream.read()


def load_markdown_links():
    scripts = Path(__file__).absolute().parent
    helper = scripts / "markdown_links.py"
    try:
        for path in (scripts.parent, scripts, helper):
            info = checked_entry(path, stat.S_ISREG if path == helper else stat.S_ISDIR)
        source = read_verified(helper, info)
    except (OSError, ValueError):
        relative = path.relative_to(scripts.parent.parent).as_posix()
        sys.exit(f"{relative}:1 [link] invalid Markdown helper path")
    module = ModuleType(helper.stem)
    module.__file__ = str(helper)
    exec(compile(source, str(helper), "exec"), vars(module))
    return module


markdown_links = load_markdown_links()


ENV_NAMES = (".env", ".env.*", ".envrc", ".envrc.*")
FORBIDDEN = (
    *ENV_NAMES, "*.pem", "*.key", "id_rsa", "id_ed25519",
    "id_ecdsa", "*.p12", "*.pfx", "setting.dat*", "*.sock", "verysync",
    "verysync.exe", "*.crate", "*.bundle", ".ds_store", "*.pyc", "*.rsls",
    "*.rslsd", ".worktreeinclude", "__pycache__", ".archify", ".cargo", ".orca",
)
ROOT_TEXT = {"AGENTS.md", "CLAUDE.md", "orca.yaml", ".gitignore", ".gitattributes",
             ".github/workflows/repo-hygiene.yml"}
ORCA_KEYS = {"scripts", "setupAgentStartupPolicy", "issueCommand", "defaultTabs",
             "environmentRecipes", "worktree"}
PRIVATE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:\s+|\\n[A-Za-z0-9+/=]{16,})|"
    rb"\b(?:gh[pousr]_|github_pat_|sk-)[\w-]{20,}"
)
ASSIGNMENT = re.compile(
    rb"""(?ix)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|password|passwd|
    secret(?:[_-]?key)?|private[_-]?key|client[_-]?secret|aws_secret_access_key)
    ["']?[ \t]*(?::[ \t]*[&\w.<>\[\]]+[ \t]*(?==))?([:=])[ \t]*
    (?:(?:b?r?\#*)?(["'])([^"'\r\n]+)\2|([a-z0-9_+./=-]+)(?=[\s,;}"']|$))"""
)
# Type names, redactions and descriptive fixture labels. Strong token and
# PEM signatures take precedence over the placeholder grammar.
PLACEHOLDER = re.compile(
    rb"(?i:string|str|bool|null|none|true|false|required|retained|wrong|different)|"
    rb"<[^>]+>|\$[\w{}]+|[*x]+|private-key\.pem|must-not-\w+|"
    rb"(?:[a-z0-9]+[- ])?synthetic[- ][a-z /?=\x80-\xff-]+|retained secret|"
    rb"(?:[a-z]+-)*(?:canary|fixture|dummy|redacted|fake)(?:-[a-z]+)*|"
    rb"(?:private|hidden|sensitive)(?:-[a-z]+)*-(?:pem|value|password|secret)"
)
MACHINE = re.compile(rb"/(?:Users|home)/|[a-zA-Z]:[\\/]Users[\\/]", re.I)


def governance(path):
    p = PurePosixPath(path)
    return (path in ROOT_TEXT or
            (str(p.parent) == "docs/agents-md-refs" and p.suffix == ".md") or
            (str(p.parent) == ".github/scripts" and p.suffix == ".py"))


@cache
def forbidden(path):
    parts = path.lower().split("/")
    return (parts[0] in {"tasks", "tools"} or parts[:2] in
            (["docs", "internal"], ["docs", "archive"]) or
            any(fnmatch.fnmatchcase(part, pattern) for part in parts for pattern in FORBIDDEN))


def command(root, *args):
    result = subprocess.run(args, cwd=root, capture_output=True)
    if result.returncode != 0:
        raise ValueError(f"{args[0]} {args[1]} failed (exit {result.returncode})")
    return result.stdout


def parse_yaml(text):
    """Accept a small block YAML subset. Reject ambiguous syntax, aliases and merges."""
    lines = []
    block = None
    for raw in text.split("\n"):
        if not raw.strip():
            continue
        depth = len(raw) - len(raw.lstrip(" "))
        if block is not None and depth > block:
            continue
        block = None
        if "\t" in raw:
            raise ValueError("yaml-syntax")
        value = re.sub(r"(^|\s)#.*", "", raw.strip()).strip()
        if not value:
            continue
        if value.startswith("- "):
            lines.append((depth, "-"))
            depth += len(value) - len(value[1:].lstrip())
            value = value[1:].lstrip()
        if re.search(r":\s+[|>][-+]?$", value):
            block = depth
        lines.append((depth, value))

    def scalar(value):
        if value == "{}":
            return {}
        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            return [scalar(v.strip()) for v in inner.split(",")] if inner else []
        if value.startswith(("'", '"')):
            if len(value) < 2 or value[-1] != value[0] or value[0] in value[1:-1]:
                raise ValueError("yaml-syntax")
            return value[1:-1]
        if not value or value[0] in "{[!&*%@" or ": " in value:
            raise ValueError("yaml-syntax")
        return value

    def group(i, depth):
        sequence = lines[i][1] == "-"
        result = [] if sequence else {}
        while i < len(lines) and lines[i][0] == depth:
            _, line = lines[i]
            i += 1
            if sequence:
                if line != "-":
                    raise ValueError("yaml-sequence")
                value = ""
            else:
                match = re.fullmatch(r"""(["']?)([\w.-]+)\1:(?:\s+(.*))?""", line)
                if not match:
                    raise ValueError("yaml-key")
                key, value = match[2], match[3]
                if key in result:
                    raise ValueError("yaml-duplicate-key")
                if key in {"secrets", "sharedDirectories", "include"}:
                    raise ValueError("yaml-forbidden-key")
            if value:
                item = scalar(value)
            elif i < len(lines) and lines[i][0] > depth:
                child_depth, child = lines[i]
                if sequence and child != "-" and not re.search(r":(?:\s|$)", child):
                    item = scalar(child)
                    i += 1
                else:
                    item, i = group(i, child_depth)
            else:
                item = None
            if sequence:
                result.append(item)
            else:
                result[key] = item
        return result, i

    if not lines or lines[0][0] != 0:
        raise ValueError("yaml-root")
    data, end = group(0, 0)
    if end != len(lines) or not isinstance(data, dict) or data.keys() - ORCA_KEYS:
        raise ValueError("yaml-root")
    if data.get("setupAgentStartupPolicy", "start-immediately") not in (
            "start-immediately", "wait-for-setup"):
        raise ValueError("yaml-startup-policy")
    if "defaultTabs" in data:
        tabs = data["defaultTabs"]
        if not isinstance(tabs, list) or not tabs or not all(isinstance(t, dict) for t in tabs):
            raise ValueError("yaml-default-tabs")
        if "command" in tabs[0]:
            raise ValueError("yaml-first-tab-command")


def has_credential(path, raw):
    if PRIVATE.search(raw):
        return True
    for match in ASSIGNMENT.finditer(raw):
        operator, quote, literal, bare = match.groups()
        value = literal if quote else bare
        if len(value) < 4 or PLACEHOLDER.fullmatch(value):
            continue
        # Descriptive labels in test fixtures are weak evidence on their own.
        if (PurePosixPath(path).name.startswith("test_")
                and re.fullmatch(rb"[a-z]+-password", value)):
            continue
        if quote:
            return True
        # A bare source identifier or member access is a reference, not a literal.
        # Plain configuration assignments can carry unquoted token values.
        if re.fullmatch(rb"[a-zA-Z_]\w*(?:\.\w+)*", value):
            if path.endswith((".rs", ".py", ".md")):
                continue
            if operator == b":" and not path.endswith((".yaml", ".yml", ".ini", ".conf")):
                continue
        if operator == b"=" and value.startswith(b"="):
            continue
        return True
    return False


def check_content(path, raw, report):
    if has_credential(path, raw):
        report("credential")
    if MACHINE.search(raw):
        report("machine-path")
    if not governance(path):
        return
    if b"\0" in raw:
        report("binary-nul")
    if b"\r" in raw:
        report("lf-only")
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        report("utf-8")
        return
    if re.search(r"[\u4e00-\u9fff]", text):
        report("english-only")
    if path == "orca.yaml":
        if len(raw) > 256 * 1024:
            report("yaml-size")
        else:
            try:
                parse_yaml(text)
            except ValueError as error:
                report(str(error))
            except RecursionError:
                report("yaml-depth")
    return text


def check_manifest(root, tracked, report):
    try:
        manifest = tomllib.loads((root / "Cargo.toml").read_bytes().decode())
    except (ValueError, OSError):
        report("package-include", "Cargo.toml")
        return
    try:
        unsafe_code = manifest["lints"]["rust"]["unsafe_code"]
    except (KeyError, TypeError):
        unsafe_code = None
    if unsafe_code != "deny":
        report("unsafe-code", "Cargo.toml")
    try:
        rules = manifest["package"]["include"]
        if not isinstance(rules, list) or not rules or not all(isinstance(r, str) for r in rules):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        report("package-include", "Cargo.toml")
        return
    protected = ROOT_TEXT | {"docs/agents-md-refs", ".github"}
    protected.update(p for p in tracked if p.startswith((".github/", "docs/agents-md-refs/")))
    protected.update({"docs/agents-md-refs/example.md", ".github/scripts/check-repo-hygiene.py"})
    for rule in rules:
        if rule.startswith("!"):
            continue
        pattern = rule.removeprefix("./").strip("/")
        # A rule targeting either protected directory is unsafe even before
        # the corresponding files have landed in this checkout.
        components = pattern.split("/")
        if components[0] != "**" and (fnmatch.fnmatchcase(".github", components[0]) or
                (len(components) >= 2 and fnmatch.fnmatchcase("docs", components[0])
                 and fnmatch.fnmatchcase("agents-md-refs", components[1]))):
            report("package-include", "Cargo.toml")
            continue
        for path in protected:
            parts = path.split("/")
            for end in range(1, len(parts) + 1):
                candidate = "/".join(parts[:end])
                if "/" not in rule:
                    candidate = parts[end - 1]
                if any(fnmatch.fnmatchcase(candidate, glob) for glob in
                       (pattern, pattern.replace("**/", ""))):
                    report("package-include", path)
                    break


def link_target(root, tracked, target):
    if target not in tracked or forbidden(target):
        raise ValueError("invalid document target")
    path = root
    parts = target.split("/")
    for part in parts[:-1]:
        path = path / part
        checked_entry(path, stat.S_ISDIR)
    path = path / parts[-1]
    return path, checked_entry(path, stat.S_ISREG)


def check_docs(root, tracked, path, text, documents, report):
    if path == "AGENTS.md" and len(text.splitlines()) > 150:
        report("agents-lines", path)
    if path == "CLAUDE.md" and text != "@AGENTS.md\n":
        report("claude-pointer", path)
    if "\0" in text:
        return  # Already reported by check_content. NUL is reserved for code spans.
    try:
        if path not in documents:
            documents[path] = markdown_links.markdown_document(text)
        _, links = documents[path]
        definitions, references = markdown_links.reference_labels(text)
    except ValueError:
        report("invalid-markdown", path)
        return
    if not references <= definitions:
        report("undefined-reference", path)
    for link in links:
        if link.lower().startswith(("http://", "https://", "mailto:")):
            continue
        try:
            target, fragment = markdown_links.relative_destination(path, link, "relative-link")
            file, info = link_target(root, tracked, target)
        except (ValueError, OSError):
            report("relative-link", path)
            continue
        if fragment is None:
            continue
        try:
            anchor = markdown_links.decode_fragment(fragment)
            if not anchor or not target.endswith(".md"):
                raise ValueError
            if target not in documents:
                source = read_verified(file, info).decode()
                if "\0" in source:
                    raise ValueError
                documents[target] = markdown_links.markdown_document(source)
            if anchor not in documents[target][0]:
                report("broken-anchor", path)
        except (ValueError, OSError):
            report("broken-anchor", path)


def audit(root, args, report):
    def git(*args):
        return command(root, "git", *args)

    def records(*args):
        return git(*args).split(b"\0")[:-1]

    if os.path.lexists(root / ".worktreeinclude"):
        report("worktreeinclude", ".worktreeinclude")
    try:
        tools = os.lstat(root / "tools")
    except FileNotFoundError:
        tools = None
    else:
        report("private-tools-in-worktree", "tools")

    def walk_error(error):
        report(type(error).__name__, Path(error.filename).relative_to(root).as_posix())

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        relative = Path(directory).relative_to(root)
        dirs[:] = sorted(name for name in dirs if name not in {".git", "target"})
        if not relative.parts and tools is not None:
            # The filesystem may preserve a different spelling of the rejected entry.
            dirs[:] = [name for name in dirs if not os.path.samestat(tools, os.lstat(root / name))]
        for name in sorted(dirs + files):
            if any(fnmatch.fnmatchcase(name.lower(), pattern) for pattern in ENV_NAMES):
                report("plaintext-env", (relative / name).as_posix())

    for path in records("ls-files", "-ci", "--exclude-standard", "-z"):
        report("tracked-ignored", os.fsdecode(path))
    # Git's quiet mode requires exactly one pathname per invocation.
    for path in (
        "tools/", ".worktreeinclude",
        ".env", "src/.env", ".env.local", "src/.env.local",
        ".envrc", "src/.envrc", ".envrc.local", "src/.envrc.local",
        "CLAUDE.local.md", "src/CLAUDE.local.md",
        ".claude/settings.local.json", "src/.claude/settings.local.json",
    ):
        try:
            git("check-ignore", "-q", "--", path)
        except ValueError as error:
            report(str(error), path)

    seen = set()

    def inspect(entries, location, changed=None):
        paths = set()
        for entry in entries:
            meta, name = entry.split(b"\t", 1)
            mode, second, third = meta.split()
            path = os.fsdecode(name)
            paths.add(path)
            where = f"{location}:{path}"
            if mode == b"120000":
                report("tracked-symlink", where)
            if forbidden(path):
                report("forbidden-path", where)
                continue
            if not mode.startswith(b"100"):
                continue
            public = governance(path)
            if not public and (changed is None or name not in changed):
                continue
            oid = second if location == "index" else third
            key = (oid, path if public else None)
            if key in seen:
                continue
            seen.add(key)
            raw = git("cat-file", "blob", oid.decode())
            check_content(path, raw, lambda rule: report(rule, where))
        return paths

    tracked = inspect(records("ls-files", "-s", "-z"), "index")
    inspect(records("ls-tree", "-r", "-z", "HEAD"), "HEAD")
    if args.range is not None:
        ends = args.range.split("..")
        if len(ends) != 2 or not all(ends) or ends[1].startswith("."):
            raise ValueError("invalid-range")
        base, head = [git("rev-parse", "--verify", "--end-of-options", rev + "^{commit}")
                      .decode().strip() for rev in ends]
        commits = git("rev-list", f"{base}..{head}").decode().splitlines()
        if not commits and not args.allow_empty_range:
            report("empty-range", "history")
        for commit in commits:
            changed = set(records("diff-tree", "--root", "-m", "-r", "--no-renames",
                                  "--diff-filter=AMT", "--no-commit-id", "--name-only", "-z", commit))
            inspect(records("ls-tree", "-r", "-z", commit), commit, changed)
            # Apply the current checkout's ignore rules uniformly to historical
            # additions and modifications. Deleted paths belong to earlier trees.
            if changed:
                result = subprocess.run(
                    ["git", "check-ignore", "--no-index", "--stdin", "-z"], cwd=root,
                    input=b"\0".join(sorted(changed)) + b"\0", capture_output=True)
                if result.returncode == 0:
                    for name in result.stdout.split(b"\0")[:-1]:
                        report("tracked-ignored", f"{commit}:{os.fsdecode(name)}")
                elif result.returncode != 1:
                    raise ValueError(f"git check-ignore failed (exit {result.returncode})")

    for folder in ("docs", ".github", "docs/agents-md-refs", ".github/scripts",
                   ".github/workflows", "Cargo.toml"):
        try:
            info = (root / folder).lstat()
        except FileNotFoundError:
            continue
        if is_link(info):
            report("workspace-symlink", folder)
            return
    for directory, dirs, files in os.walk(root / "docs"):
        for name in dirs + files:
            p = Path(directory) / name
            if p.is_symlink() and not p.exists():
                report("dangling-link", str(p.relative_to(root)))
    paths = ROOT_TEXT | {p.relative_to(root).as_posix() for pattern in
                         ("docs/agents-md-refs/*.md", ".github/scripts/*.py")
                         for p in root.glob(pattern)}
    documents = {}
    for path in sorted(paths):
        p = root / path
        try:
            info = p.lstat()
        except FileNotFoundError:
            if path in tracked:
                report("missing-file", path)
            continue
        if is_link(info):
            report("workspace-symlink", path)
        elif stat.S_ISREG(info.st_mode):
            if forbidden(path):
                continue
            raw = read_verified(p, info)
            text = check_content(path, raw, lambda rule: report(rule, path))
            if path.endswith(".md") and text is not None:
                check_docs(root, tracked, path, text, documents, report)
        else:
            report("missing-file", path)
    check_manifest(root, tracked, report)
    if args.check_workspace:
        if args.primary_root and root == args.primary_root.resolve():
            report("primary-workspace", ".")
            return
        output = command(root, "cargo", "metadata", "--locked", "--offline", "--no-deps",
                         "--format-version", "1")
        try:
            metadata = json.loads(output)
        except ValueError:
            raise ValueError("cargo-metadata-json") from None
        for field in ("target_directory", "build_directory"):
            value = metadata.get(field) if isinstance(metadata, dict) else None
            if field == "build_directory" and value is None:
                continue
            if (not isinstance(value, str) or not Path(value).is_absolute()
                    or root not in Path(value).resolve().parents):
                report("build-isolation", field)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--range")
    parser.add_argument("--allow-empty-range", action="store_true")
    parser.add_argument("--check-workspace", action="store_true")
    parser.add_argument("--primary-root", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    errors = []

    def report(rule, path):
        errors.append({"rule": rule, "path": path})

    try:
        audit(args.repo_root.resolve(), args, report)
    except ValueError as error:
        report(str(error), "repository")
    except (OSError, RuntimeError) as error:
        report(type(error).__name__, "repository")
    if args.json:
        print(json.dumps({"ok": not errors, "errors": errors}))
    else:
        for error in errors:
            print(f"{error['rule']}: {ascii(error['path'])}", file=sys.stderr)
        if not errors:
            print("Repository hygiene passed.")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
