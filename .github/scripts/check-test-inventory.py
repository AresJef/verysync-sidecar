"""Reconcile current Rust tests, packaging, execution policy and CI selectors."""
import ast
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cache
from importlib import import_module
import json
from pathlib import Path
import posixpath
import re
import shlex
import stat
import subprocess
import sys
import tomllib

# Check the import chain before loading any repository code. Keep parent links visible.
ROOT = Path(__file__).absolute().parents[2]
SCRIPTS = ROOT / ".github/scripts"
for helper in (SCRIPTS.parent, SCRIPTS, SCRIPTS / "release_domains.py",
               SCRIPTS / "run-native-shard.py", SCRIPTS / "libtest_verify.py",
               SCRIPTS / "check-control-candidate-compatibility.py", SCRIPTS / "consumer_harness.py"):
    info = helper.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        sys.exit(f"{helper.relative_to(ROOT).as_posix()}:1 [link] linked guard input")

from release_domains import CLOSE, RESOURCE, literal, tokens

native = import_module("run-native-shard")
compatibility = import_module("check-control-candidate-compatibility")
GITHUB = ROOT / ".github"
HOST_PROBE = ".github/scripts/host_consumer_probe/managed_host.rs"
WIRE = ".github/diagnostics/hyperv-wire"
PEER = ".github/diagnostics/windows-arm64-tun-peer"
MANUAL = {
    "download_receipt_witness_ordinary_baseline":
        ((), "run the single-call witness baseline explicitly"),
    "download_receipt_windows_same_call_recovery_after_rollback":
        (("windows",), "run the Windows ARM64 same-call recovery witness explicitly"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def same(actual, expected, label):
    require(actual == expected, f"{label}: missing {expected - actual}, unexpected {actual - expected}")


def closing(items, i):
    stack = [CLOSE[items[i]]]
    for j in range(i + 1, len(items)):
        if items[j] in CLOSE:
            stack.append(CLOSE[items[j]])
        elif items[j] == stack[-1]:
            stack.pop()
            if not stack:
                return j
    raise ValueError("unbalanced Rust delimiters")


def attributes(parts, conditions=()):
    """Expand nested cfg_attr without losing the predicate of a test."""
    if parts[:2] != ["cfg_attr", "("]:
        text = "".join(parts)
        if parts[:1] == ["cfg"]:
            require(parts[1:2] == ["("] and closing(parts, 1) == len(parts) - 1, f"unsupported cfg: {text}")
        if conditions:
            if re.match(r"^(?:::)?(?:\w+::)*(?:ignore|path|cfg)\b", text):
                raise ValueError(f"unsupported conditional path, cfg or ignored tests: {text}")
            if re.match(r"^(?:::)?(?:\w+::)*test\b", text):
                yield from (f"cfg({condition})" for condition in conditions)
        yield text
        return
    start = 2
    i = start
    predicate = None
    while i < len(parts):
        if parts[i] in CLOSE:
            i = closing(parts, i)
        elif parts[i] in (",", ")"):
            if predicate is None:
                predicate = "".join(parts[start:i])
            elif start < i:
                yield from attributes(parts[start:i], conditions + (predicate,))
            start = i + 1
        i += 1


def ignored(attrs):
    for attr in attrs:
        if re.match(r"^(?:::)?(?:\w+::)*ignore(?:$|=|\()", attr):
            yield attr


@dataclass
class Source:
    items: list
    edges: list = field(default_factory=list)
    tests: list = field(default_factory=list)
    features: set = field(default_factory=set)
    crate_cfg: list = field(default_factory=list)


def managed_fixture_starts(items):
    """Allow one direct start per top-level synthetic fixture, across all cfgs."""
    required = {"startup_without_a_runtime_exposes_one_cause_and_never_dispatches", "output_fixture"}
    seen = set()
    approved = set()
    i = 0
    while i < len(items):
        if items[i] in CLOSE:
            i = closing(items, i) + 1
            continue
        if items[i] == "fn" and items[i + 1] in required:
            name = items[i + 1]
            require(name not in seen, f"managed_contract: duplicate fixture {name}")
            seen.add(name)
            body = i + 2
            while body < len(items) and items[body] not in ("{", ";"):
                body += 1
            require(items[body:body + 1] == ["{"], f"managed_contract: missing body for {name}")
            end = closing(items, body)
            starts = []
            # Both calls are in the outer block, one inside pin!(...). Never
            # grant an exemption to a nested item or another block.
            j = body + 1
            while j < end:
                if items[j] == "{":
                    j = closing(items, j) + 1
                    continue
                if items[j:j + 7] == ["ManagedInstance", ":", ":", "start", "(", "options", ")"]:
                    starts.append(j)
                j += 1
            require(len(starts) == 1, f"managed_contract: unexpected synthetic startup in {name}")
            approved.update(starts)
        i += 1
    same(seen, required, "managed_contract: synthetic fixtures")
    return approved


@cache
def parse(path, text):
    items = list(tokens(text))
    source = Source(items)
    attrs = defaultdict(list)
    modules = []
    depth = 0
    synthetic_starts = managed_fixture_starts(items) if path == "tests/managed_contract.rs" else set()
    for i, word in enumerate(items):
        if word == "{":
            depth += 1
        elif word == "}":
            depth -= 1
            if modules and modules[-1][0] == depth:
                modules.pop()
        elif word == "#":
            inner = items[i + 1] == "!"
            start = i + 1 + inner
            if items[start] != "[":
                continue
            stop = closing(items, start)
            expanded = list(attributes(items[start + 1:stop]))
            if inner:
                source.crate_cfg.extend(a[4:-1] for a in expanded if a.startswith("cfg("))
                continue
            j = stop + 1
            if items[j] == "pub":
                j += 1
                if items[j] == "(":
                    j = closing(items, j) + 1
            while items[j] in ("async", "unsafe", "const"):
                j += 1
            attrs[j].extend([*attrs.pop(i, []), *expanded])
            if list(ignored(attrs[j])):
                require(items[j] in ("#", "fn"), f"{path}: unbound ignore")
        elif word in ("mod", "fn", "include", "include_str", "include_bytes"):
            if word == "fn" and i not in attrs:
                continue
            names = tuple(m[1] for m in modules)
            cfg = tuple(c for m in modules for c in m[2])
            local_cfg = tuple(a[4:-1] for a in attrs[i] if a.startswith("cfg("))
            cfg += local_cfg
            if word == "fn":
                ignores = list(ignored(attrs[i]))
                test = any(re.match(r'^(?:::)?(?:\w+::)*test(?:$|\()', a) for a in attrs[i])
                require(not ignores or (test and len(ignores) == 1), f"{path}: invalid ignore")
                if test:
                    if items[i + 1] in MANUAL:
                        require(attrs[i].count("tokio::test") == 1 and items[i - 1] == "async"
                                and len(attrs[i]) == 2 + len(MANUAL[items[i + 1]][0]),
                                "manual witness attributes changed")
                    source.tests.append((names + (items[i + 1],), cfg, ignores, i))
            elif word == "mod":
                name = items[i + 1]
                if items[i + 2] == "{":
                    modules.append((depth, name, local_cfg))
                elif items[i + 2] == ";":
                    paths = [literal(a[5:]) for a in attrs[i] if a.startswith("path=")]
                    source.edges.append((names, cfg, name, paths[0] if paths else None, True))
            elif items[i + 1] == "!":
                args = items[i + 3:closing(items, i + 2)]
                if args[-1:] == [","]:
                    args.pop()
                require(len(args) == 1, f"{path}: dynamic inclusion")
                source.edges.append((names, cfg, None, literal(args[0]), word == "include"))
        elif word in ("ProgramCache", "CachePolicy", "DownloadOptions"):
            source.features.add("download")
        elif word in ("managed_fixture", "engine_fixture", "official_programs"):
            source.features.add(word)
        elif '"engine-tests"' in word:
            source.features.add("engine-tests")
        elif word == "ManagedInstance" and i not in synthetic_starts and items[i + 1:i + 4] == [":", ":", "start"]:
            source.features.add(word)
        elif "VERYSYNC_TEST_BINARY" in word or "VERYSYNC_TEST_ARCHIVE" in word:
            source.features.add("engine environment")
    return source


def source_mode(root, path, findings=None):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        relative = path.relative_to(root).as_posix()
        if findings is None:
            raise ValueError(f"{relative}:1 [link] expected a regular file or directory")
        findings.append((relative, 1, "link"))
        return None
    return info.st_mode


def source_files(root, path, findings=None):
    mode = source_mode(root, path, findings)
    if mode is None:
        return
    if stat.S_ISDIR(mode):
        for child in path.iterdir():
            yield from source_files(root, child, findings)
    elif stat.S_ISREG(mode):
        yield path


def test_sources(root, findings=None):
    for base in root.iterdir():
        if base.name not in ("src", "tests", "examples", ".github"):
            continue
        for path in source_files(root, base, findings):
            relative = path.relative_to(root).as_posix()
            if base.name == ".github" and path.match("test_*.py"):
                yield relative, path
            elif path.suffix == ".rs" and (
                    base.name != ".github" or relative.startswith(".github/diagnostics/")
                    or path.name == "managed_host.rs"):
                yield relative, path


def sources():
    return {relative: parse(relative, path.read_text("utf-8"))
            for relative, path in test_sources(ROOT) if path.suffix == ".rs"}


@dataclass
class Crate:
    files: set = field(default_factory=set)
    tests: dict = field(default_factory=dict)
    features: set = field(default_factory=set)


def graph(files, root):
    crate = Crate()

    def visit(path, prefix, inherited, ancestors, via_path=False):
        require(path not in ancestors, f"recursive module {path}")
        source = files[path]
        crate.files.add(path)
        features = source.features.copy()
        # These offline tests only inspect fixed metadata or use a synthetic origin.
        if path in {"tests/cache.rs", "tests/download.rs", "tests/input_validation_contract.rs",
                    "tests/managed_contract.rs", "tests/admin_contract/releases.rs",
                    "tests/admin_contract/upgrades_contract.rs", "tests/upgrade_receipt_contract.rs"}:
            features.discard("official_programs")
        if root in ("tests/cache.rs", "tests/download.rs") or path == "tests/input_validation_contract.rs":
            features.discard("download")
        crate.features.update(features)
        inherited += tuple(source.crate_cfg)
        for names, cfg, ignores, index in source.tests:
            name = "::".join(prefix + names)
            require(name not in crate.tests, f"{root}: duplicate test {name}")
            crate.tests[name] = (path, inherited + cfg, ignores, index)
        for names, cfg, module, explicit, rust in source.edges:
            base = Path(path).parent
            # A #[path] file owns its containing directory, as do mod.rs and crate roots.
            if (module and (not explicit or names) and not via_path
                    and path != root and Path(path).name != "mod.rs"):
                base /= Path(path).stem
            if module:
                base = base.joinpath(*names)
            if explicit:
                child = posixpath.normpath((base / explicit).as_posix())
            else:
                candidates = [(base / f"{module}.rs").as_posix(), (base / module / "mod.rs").as_posix()]
                matches = [p for p in candidates if p in files]
                require(len(matches) == 1, f"{path}: unresolved module {module}")
                child = matches[0]
            require(not child.startswith(("../", "/")), f"{path}: external input {child}")
            if rust:
                require(child in files, f"{path}: missing Rust input {child}")
                suffix = names + ((module,) if module else ())
                visit(child, prefix + suffix, inherited + cfg, ancestors | {path},
                      via_path=module is not None and explicit is not None)
            else:
                require((ROOT / child).is_file(), f"{path}: missing input {child}")
                crate.files.add(child)

    visit(root, (), (), set())
    return crate


@dataclass
class Step:
    name: str
    lines: list
    options: list


def yaml_string(value):
    if value.startswith("'"):
        match = re.fullmatch(r"'((?:[^']|'')*)'(?: +#.*)?", value)
        require(match, "unsupported quoted scalar")
        return match[1].replace("''", "'")
    if value.startswith('"'):
        result, end = json.JSONDecoder().raw_decode(value)
        require(re.fullmatch(r"(?: +#.*)?", value[end:]), "invalid quoted scalar")
        return result
    return re.split(r"\s+#", value, maxsplit=1)[0].rstrip()


def fold_block(lines):
    """Fold adjacent ordinary lines, retaining paragraphs and indented script lines."""
    result = []
    previous = None
    for i, line in enumerate(lines):
        if not line:
            continue
        if previous is not None:
            breaks = i - previous - 1
            if line.startswith((" ", "\t")) or lines[previous].startswith((" ", "\t")):
                breaks += 1
            result.append("\n" * breaks if breaks else " ")
        result.append(line)
        previous = i
    return "".join(result)


def reject_continuation(fields, start, key):
    for line in fields[start:]:
        if line.strip() and not line.lstrip().startswith("#"):
            require(not line.startswith((" ", "\t")), f"unsupported multiline plain {key} scalar")
            break


def steps(text, action=False):
    """Read the repository's indented step lists, literal and folded run scalars."""
    job = "action" if action else None
    indent = 4 if action else 6
    lines = text.splitlines()
    i = 0
    in_steps = False
    while i < len(lines):
        line = lines[i]
        i += 1
        if not action and re.fullmatch(r"  [\w-]+:", line):
            job = line.strip()[:-1]
            in_steps = False
        if re.fullmatch(" " * (indent - 2) + r"steps:(?: +#.*)? *", line):
            in_steps = True
        if not in_steps or not re.match(" " * indent + r"-(?:\s|$)", line):
            continue
        # Replace the dash with a space so inline and bare items use the same key column.
        i -= 1
        lines[i] = " " * (indent + 1) + line[indent + 1:]
        column = None
        fields = []
        while i < len(lines):
            sub = lines[i]
            content = sub.lstrip(" ")
            width = len(sub) - len(content)
            require(not content.startswith("\t"), "tab in step indentation")
            if not content:
                fields.append("")
            elif content.startswith("#"):
                if column is not None and width >= column:
                    fields.append(sub[column:])
            elif width <= indent:
                break
            else:
                if column is None:
                    column = width
                require(width >= column, "misaligned step field")
                fields.append(sub[column:])
            i += 1
        name = ""
        commands = []
        options = []
        for j, field_line in enumerate(fields):
            if re.match(r"name:(?:\s|$)", field_line):
                value = field_line[5:].strip()
                require(value and not value.startswith(("|", ">", "#")), "unsupported step name")
                reject_continuation(fields, j + 1, "name")
                name = yaml_string(value)
            elif field_line.startswith("run: "):
                run = field_line[5:].strip()
                if run.startswith(("'", '"')):
                    run = yaml_string(run)
                elif run.startswith(("|", ">")):
                    require(re.fullmatch(r"([|>])[-+]?(?:\s+#.*)?", run), f"unsupported run scalar {run}")
                    width = None
                    body = []
                    for sub in fields[j + 1:]:
                        if not sub.strip():
                            body.append("")
                            continue
                        spaces = len(sub) - len(sub.lstrip(" "))
                        if not spaces:
                            break
                        if width is None:
                            width = spaces
                        require(spaces >= width, "invalid run indentation")
                        body.append(sub[width:])
                    require(width, "empty run block")
                    run = fold_block(body) if run.startswith(">") else "\n".join(body)
                else:
                    reject_continuation(fields, j + 1, "run")
                run = re.sub(r"[\\`]\n\s*", " ", run)
                commands.extend(s.strip() for s in run.splitlines()
                                if s.strip() and not s.lstrip().startswith("#"))
            elif field_line and not field_line.startswith((" ", "#")):
                options.append(field_line)
        yield job, Step(name, commands, options)


def shell_commands(line):
    # Split command lists before interpreting Cargo's end-of-options marker.
    lexer = shlex.shlex(line.replace(" 2>&1 |", " |"), posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    command = []
    for token in lexer:
        if token in (";", "&&", "||", "|", "&"):
            if command:
                yield command
            command = []
        else:
            command.append(token)
    if command:
        yield command


def executable(args, label):
    require(not {"--no-run", "--list", "--skip", "--ignored", "--help", "-h"} & set(args)
            and not any(a.startswith("--skip=") for a in args), f"{label}: inactive test command")


CONDITION_KEY = r"""(['"]?)(?:if|continue-on-error)\1\s*:"""


def active_step(workflow, step):
    conditions = [opt for opt in step.options if re.match(CONDITION_KEY, opt)]
    if workflow == "action.yml" and any("run-python-tests.py" in line for line in step.lines):
        return conditions == ["if: inputs.storage_peer == 'true' && inputs.test_examples == 'true'"]
    if not conditions:
        return True
    if workflow == "upstream-live-probes.yml":
        if any("run-official-tracker-test.py" in line for line in step.lines):
            return conditions == ["if: inputs.probe_official_tracker"]
        return conditions == ["if: inputs.probe_ldap_public_ca"]
    return False


PRODUCTION_PLATFORM = "production-continuity-platform.yml"
CALIBRATION_ARGS = (
    ("--manifest-path", "$RUNNER_TEMP/pr-build/unpacked/verysync-sidecar-${{ inputs.version }}/Cargo.toml"),
    ("--target-dir", "$RUNNER_TEMP/pr-build/target"),
    ("--lib", "$case"),
)


def production_continuity(workflows, platforms):
    caller = workflows.get("production-continuity.yml", "")
    callee = workflows.get(PRODUCTION_PLATFORM, "")
    require("\non:\n  workflow_dispatch:\n" in caller, "missing production dispatch")
    inputs = "".join(f"      {key}:\n        required: true\n        type: string\n"
                     for key in ("package", "runner", "rust", "version"))
    require("\non:\n  workflow_call:\n    inputs:\n" + inputs in callee, "invalid production inputs")

    def job_bodies(text):
        body = text.partition("\njobs:\n")[2]
        parts = re.split(r"^  ([\w-]+):\n", body, flags=re.M)
        jobs = dict(zip(parts[1::2], parts[2::2]))
        require(not parts[0] and len(jobs) == len(parts) // 2, "invalid production jobs")
        allowed = {"name", "outputs", "needs", "runs-on", "timeout-minutes", "defaults", "env", "permissions", "steps"}
        for job, mapping in jobs.items():
            if job in ("package", "calibration", "hosted"):
                for field in re.findall(r"^    ([^ #\n].*)$", mapping, re.M):
                    key, colon, _ = field.partition(":")
                    require(colon and key in allowed, f"{job}: unsupported production job field")
        return jobs

    calls = job_bodies(caller)
    expected = {p["package"].removesuffix("-standard"): p for p in platforms}
    require(len(expected) == 6 and set(calls) == {"package", *expected}, "missing production platforms")
    require("      version: ${{ steps.version.outputs.value }}" in calls["package"].splitlines(),
            "missing production package version")
    for job, profile in expected.items():
        require(calls[job].rstrip().splitlines() == [
            "    needs: package",
            f"    uses: ./.github/workflows/{PRODUCTION_PLATFORM}",
            "    with:",
            *(f"      {key}: {profile[key]}" for key in ("package", "runner", "rust")),
            "      version: ${{ needs.package.outputs.version }}",
        ], f"{job}: invalid production call")

    jobs = job_bodies(callee)
    require(set(jobs) == {"calibration", "hosted"}, "missing production jobs")
    for job, body in jobs.items():
        header = body.partition("    steps:")[0].splitlines()
        require("    runs-on: ${{ inputs.runner }}" in header and
                "      TEST_TOOLCHAIN: 1.89.0-${{ inputs.rust }}" in header, f"{job}: invalid production runner")
        if job == "hosted":
            require("    needs: calibration" in header, "missing calibration dependency")
    windows = [line for job, step in steps(callee)
               if job == "calibration" and step.options == ["if: runner.os == 'Windows'"]
               for line in step.lines if line.startswith('cargo +"$TEST_TOOLCHAIN" test ')]
    require(len(windows) == 1, "missing packaged Windows calibration tests")
    args = shlex.split(windows[0])
    executable(args, "Windows calibration")
    for flag, value in CALIBRATION_ARGS:
        require(args.count(flag) == 1 and (flag, value) in zip(args, args[1:]),
                f"invalid Windows calibration {flag}")


def check_variables(args, key, start, isolated):
    workflow, job = key
    for i in range(start + 1, len(args)):
        value = args[i]
        if value == "--":
            break
        if "$" not in value:
            continue
        flag = args[i - 1]
        if isolated:
            if (flag, value) in {("--toolchain", "$TEST_TOOLCHAIN"), ("--cargo", "$VERYSYNC_CARGO"),
                                 ("--cargo", "$VERYSYNC_HOST_TEST_CARGO_SHIM")}:
                continue
            if flag == "--evidence-dir" and re.fullmatch(r"(?:\$RUNNER_TEMP|\$\{\{ runner\.temp \}\})/[\w-]+", value):
                continue
        elif i == start + 1 and value in ("+$TEST_TOOLCHAIN", "+$toolchain", "+$env:TEST_TOOLCHAIN"):
            continue
        elif flag == "--manifest-path" and value in (
                "$peer", "$dev/Cargo.toml", "$RUNNER_TEMP/upgrade/consumer/Cargo.toml"):
            continue
        elif key == ("production-continuity.yml", "package") and flag == "--target-dir" and value in (
                "$RUNNER_TEMP/pr-package-a", "$RUNNER_TEMP/pr-package-b"):
            continue
        elif key == (PRODUCTION_PLATFORM, "calibration") and (flag, value) in CALIBRATION_ARGS:
            continue
        elif workflow == "platform-matrix.yml" and flag == "--target" and value == "$env:LEGACY_RUST_TARGET":
            continue
        raise ValueError(f"{key}: dynamic selector expansion {value}")


def validate_selectors(args, key, valid, copies, bound, step, selected):
    workflow, job = key
    if (args[0] == "python" and len(args) > 1
            and posixpath.normpath(args[1]) == ".github/scripts/verify-acceptance-node.py"):
        return False
    driver = ".github/scripts/run-isolated-engine-tests.py"
    commands = {"cargo", "$VERYSYNC_CARGO", "(cargo"}
    start = next((i for i, arg in enumerate(args) if (not i or args[i - 1] != "--cargo")
                  and (arg in commands or posixpath.normpath(arg) == driver)), None)
    isolated = start is not None and args[start] not in commands
    cargo = start is not None and not isolated
    if start is not None:
        if key == ("package-compatibility.yml", "package") and "$@" in args:
            require("run_consumer_test() {" in step.lines and args[:3] == ["cargo", "+1.89.0", "test"],
                    "invalid consumer dispatch")
            start = step.lines.index("run_consumer_test() {")
            body = step.lines[start + 1:step.lines.index("}", start)]
            expected = [
                'local target="$1" test_name="$2" log="$proof/$1.log"',
                "shift 2",
                "local selection=(--ignored --exact)",
                'if [[ "$target" == control_reliability_engine ]]; then',
                "selection=(--exact)",
                "fi",
                'cargo +1.89.0 test --locked --offline "$@" --test "$target" "$test_name" '
                '-- "${selection[@]}" --nocapture 2>&1 | tee "$log"',
                'python3 -B -S .github/scripts/run-native-shard.py --verify-libtest-log "$log" '
                '--exact-test "$test_name" --expect-test "$test_name" --expect-passed 1',
            ]
            require([shlex.split(line) for line in body] == [shlex.split(line) for line in expected],
                    "missing exact consumer verification")
            return True
        check_variables(args, key, start, isolated)
        require(not any("[@" in a or "[*" in a or a in ("$*", "$@") for a in args),
                f"{key}: dynamic selector expansion")
    for i, arg in enumerate(args):
        if arg == "--":
            break
        flag, equal, name = arg.partition("=")
        if flag not in ("--test", "--example", "--test-target"):
            continue
        require(isolated if flag == "--test-target" else cargo, f"{key}: unknown selector command {args}")
        if not equal:
            require(i + 1 < len(args), f"{key}: missing {flag} argument")
            name = args[i + 1]
        kind = "example" if flag == "--example" else "test"
        if kind == "example" and f"examples/{name}.rs" in copies:
            require(bound == copies, f"{key}: missing prior diagnostic copy")
        else:
            require(name in valid[kind], f"{key}: unresolved {flag} {name}")
        if args[0] != "cargo" or args[2:3] != ["test"]:
            continue
        if workflow == "resource-collection.yml":
            require(args[3:] == ["--release", "--no-run", "--features", "engine-tests,download",
                                 "--test", "resource_usage_engine", "--locked"], "resource prebuild")
        elif workflow == "platform-matrix.yml" and "--no-run" in args:
            continue
        else:
            executable(args, key)
        if kind == "test":
            if name in ("cache", "download", "download_catalog"):
                features = {"download"} if name != "download_catalog" else {"engine-tests", "download"}
                require("--features" in args and features <= set(args[args.index("--features") + 1].split(",")),
                        f"{name}: inactive download gate")
            if selected is not None:
                selected[key][name].append(args)
    return False


FAST = "-B -S .github/scripts/run-fast-checks.py cargo"
PYTHON_TESTS = ".github/scripts/run-python-tests.py"
REOPEN = "control_process_contracts::package_consumer_reopens_saved_receipts_read_only"
HELPERS = ["control_process_contracts::control_receipt_child",
           "download_receipt_controls::download_receipt_witness_ordinary_baseline",
           "private_receipt_observer_child",
           "download_staging_contracts::staging_process_fixture",
           REOPEN]
LAUNCHER = "managed::launcher::tests::fixture_process"
PREVIEW = "control_preview_contract::package_consumer_requires_approval_before_one_scoped_write"
UPGRADE = "package_consumer_reopen_receipt_observes_current_program_read_only"
PACKAGE_TESTS = {("control_contract", PREVIEW), ("transport_contract", REOPEN),
                 ("upgrade_receipt_contract", UPGRADE)}


def fast_command(line, key):
    workflow, job = key
    cross = workflow == "cross-os-contracts.yml"
    python = "python" if cross else "python3"
    version = "1.89.0" if job == "msrv" else "1.99.1"
    prefix, separator, command = line.partition(" -- cargo ")
    require(separator and not re.search(r"[|;&<>#`]", line), f"{key}: unsupported test control flow")
    args = shlex.split("cargo " + command)
    require(args[:3] == ["cargo", "+" + version, "test"] and "--offline" in args and "--locked" in args,
            f"{key}: invalid fast test command")
    options = ""
    if "--example" in args:
        # Check names and counts against the Rust graph below.
        require(prefix.startswith(f"{python} {FAST} --expect-passed "), f"{key}: missing example verifier")
        return "cargo " + command
    if "--doc" in args:
        require(not cross and args[3:] == ["--doc", "--features", "download", "--locked", "--offline"],
                f"{key}: invalid doctest command")
    elif cross:
        if "--lib" in args:
            options = ' "${helpers[@]}"'
        elif "transport_contract" in args:
            options = ' "${ignored[@]}"'
    else:
        require("--lib" in args, f"{key}: missing --lib")
        helpers = [*HELPERS, LAUNCHER, PREVIEW, UPGRADE] if "transport_contract" in args else [LAUNCHER]
        options = "".join(" --allow-ignored " + name for name in helpers)
        if "--features" in args and "download" in args:
            options += " --expect-test cache_and_archive_admission_share_mirror_and_inventory_limits"
    require(prefix == f"{python} {FAST}{options}", f"{key}: missing fast verifier or wrong ignored helpers")
    return "cargo " + command


def selectors(workflows, manifest, policy, crates):
    valid = {}
    for kind in ("test", "example"):
        implicit = manifest["package"].get(f"auto{kind}s", True)
        valid[kind] = {p.stem for p in (ROOT / (kind + "s")).glob("*.rs")} if implicit else set()
        for target in manifest[kind]:
            name = target["name"]
            path = target.get("path", f"{kind}s/{name}.rs")
            require((ROOT / path).is_file(), f"missing {kind} {path}")
            valid[kind].add(name)
    selected = defaultdict(lambda: defaultdict(list))
    jobs = defaultdict(list)
    bindings = {}
    for workflow, text in workflows.items():
        if workflow in ("quality.yml", "cross-os-contracts.yml", "repo-hygiene.yml",
                        "engine-tests.yml", "windows-sdk-wire.yml", "release-contracts.yml"):
            require(not re.search("^    " + CONDITION_KEY, text, re.M),
                    f"{workflow}: conditional or optional job")
        if workflow == "cross-os-contracts.yml":
            matrix = text.partition("  cross-os-offline:\n")[2].partition("    steps:")[0]
            require(matrix.endswith("    strategy:\n      fail-fast: false\n      matrix:\n"
                                    "        runner: [ubuntu-latest, macos-15, windows-2025]\n")
                    and "    runs-on: ${{ matrix.runner }}" in matrix.splitlines(), "offline OS matrix")
        if workflow in ("resource-collection.yml", "windows-arm64-sdk-wire.yml",
                        "package-compatibility.yml", "upstream-live-probes.yml"):
            for condition in re.findall(r"^    (?:if|continue-on-error): (.*)$", text, re.M):
                require(condition in ("needs.plan.outputs.non_macos_matrix != ''",
                                      "needs.plan.outputs.macos_matrix != ''"),
                        f"{workflow}: unsupported job condition")
        for job, step in steps(text, workflow == "action.yml"):
            key = workflow, job
            active = active_step(workflow, step)
            if active:
                jobs[key].append(step)
            elif workflow in ("quality.yml", "cross-os-contracts.yml", "repo-hygiene.yml", "release-contracts.yml"):
                raise ValueError(f"{key}: conditional verification step")
            copies = policy["copies"].get(workflow, {}).get(job, {})
            consumer = False
            for line in step.lines:
                if workflow in ("quality.yml", "cross-os-contracts.yml") and (
                        "run-fast-checks.py" in line or re.search(r"\bcargo \+\S+ test\b", line)):
                    line = fast_command(line, key)
                    args = shlex.split(line)
                    if workflow == "quality.yml" and "--example" not in args:
                        require(len(step.lines) == 1 and not step.options,
                                f"{key}: require standalone Quality test step")
                    if "--lib" in args:
                        selected[key]["lib"].append(args)
                if line.startswith(("cp ", "Copy-Item ")) and "examples/" in line:
                    _, src, dst = shlex.split(line)
                    require(active and copies.get(dst) == src and (ROOT / src).is_file(), f"{key}: invalid copy {dst}")
                    bindings.setdefault(key, {})[dst] = src
                if line.startswith("run_consumer_test "):
                    args = shlex.split(line)
                    executable(args, key)
                    features = ["--features", "engine-tests"] if args[1] == "control_reliability_engine" else []
                    require(active and consumer and args[1] in crates and args[2] in crates[args[1]].tests
                            and args[3:] == features,
                            f"{key}: invalid consumer {line}")
                    selected[key][args[1]].append(args)
                    continue
                if not re.search(r"--test|--example|\bcargo\b|\$VERYSYNC_CARGO|run-isolated-engine-tests\.py", line):
                    continue
                if workflow in ("quality.yml", "cross-os-contracts.yml", "engine-tests.yml",
                                "package-compatibility.yml") and line.startswith("cargo "):
                    require("||" not in line, f"{key}: ignored failure")
                for args in shell_commands(line):
                    dispatch = validate_selectors(args, key, valid, copies, bindings.get(key), step,
                                                  selected if active else None)
                    consumer = consumer or dispatch
    expected = {(w, j): copies for w, spec in policy["copies"].items() for j, copies in spec.items()}
    require(bindings == expected, "missing diagnostic copies")
    same(set(selected["package-compatibility.yml", "package"]),
         {"control_reliability_engine", *(target for target, _ in PACKAGE_TESTS)}, "package consumers")
    package_consumers(jobs, policy["ignored"], manifest["package"]["version"])
    return jobs, selected


# This repository-only target also exercises download-specific validation.
INPUT_CONTRACT = "input_validation_contract"


def quality_groups(selected, policy):
    # Each build configuration must execute its own complete suite.
    download = {"download", "cache"}
    default = {name for name, spec in policy.items()
               if spec["layer"] in ("pure-logic", "cross-os-offline")} - download
    for job in ("quality", "msrv"):
        groups = {"default": default, "download": download | {INPUT_CONTRACT}}
        if job == "msrv":
            groups["no-default"] = default
        for args in selected["quality.yml", job]["lib"]:
            flags = args[3:]
            mode = "default"
            if flags[:2] == ["--features", "download"]:
                mode, flags = "download", flags[2:]
            elif flags[:1] == ["--no-default-features"]:
                mode, flags = "no-default", flags[1:]
            require(mode in groups and flags[:1] == ["--lib"] and flags[-2:] == ["--locked", "--offline"],
                    f"{job}: invalid or duplicate {mode} suite")
            targets = flags[1:-2]
            expected = groups.pop(mode)
            require(targets[::2] == ["--test"] * len(expected) and set(targets[1::2]) == expected,
                    f"{job}: incomplete {mode} suite")
        require(not groups, f"{job}: missing Quality suites {sorted(groups)}")


def mandatory(jobs, key, name, options):
    matches = [step for step in jobs[key] if step.name == name]
    require(len(matches) == 1 and matches[0].options == options, f"{key}: require one unconditional {name}")
    return matches[0].lines


def production_evidence(lines, expected):
    """Credit only standalone calls outside shell branches in the two production steps."""
    endings = {"if": "fi", "case": "esac", "for": "done", "while": "done", "until": "done"}
    stack = []
    pending = list(expected)
    for line in lines:
        word = line.split()[0]
        if word in endings:
            stack.append(endings[word])
        elif word in endings.values():
            require(stack and stack[-1] == word, "unbalanced production control flow")
            stack.pop()
        if not pending:
            continue
        if " ".join(line.split()) == pending[0]:
            require(not stack, "conditional production evidence")
            pending.pop(0)
            continue
        # Only the Windows interpreter selection may branch during setup.
        if line in ('if [[ "$RUNNER_OS" == "Windows" ]]; then', "else", "fi"):
            continue
        require(line.startswith(("set -e -o pipefail", "mkdir ", "python -m venv ", "echo ",
                                 "VERYSYNC_RESOURCE_TEST_PYTHON=", '"$VERYSYNC_RESOURCE_TEST_PYTHON" -m pip install ')),
                "unsupported command before production evidence")
        require(not re.search(r"[;&|()<`]|\b(?:exit|return)\b", line), "conditional production setup")
    require(not stack and not pending, "missing unconditional production evidence")


def package_consumers(jobs, entries, version):
    key = "package-compatibility.yml", "package"
    registered = {(e["target"], e["name"]) for e in entries if e["caller_kind"] == "package_consumer"}
    same(registered, PACKAGE_TESTS, "ignored package consumers")
    plan = compatibility.comparison_plan(version)
    step_name = f"Compare candidate API against pinned {plan.baseline} baseline and fetch migration inputs"
    comparison = mandatory(jobs, key, step_name, [])
    # Historical replay still consumes 0.2.0 when the active comparison advances.
    setup = ['cd "$RUNNER_TEMP"']
    for pin in dict.fromkeys(("0.2.0", plan.baseline)):
        digest = compatibility.BASELINES[pin][1]
        setup.extend([
            'curl --fail --silent --show-error --location --max-time 40  '
            f'https://static.crates.io/crates/verysync-sidecar/verysync-sidecar-{pin}.crate -o {pin}.crate',
            f"echo '{digest}  {pin}.crate' | shasum -a 256 -c -",
            f"tar -xzf {pin}.crate",
            f"cargo +1.99.1 fetch --manifest-path verysync-sidecar-{pin}/Cargo.toml --locked",
        ])
    setup.append('cd "$GITHUB_WORKSPACE"')
    checker = "python3 -B .github/scripts/check-control-candidate-compatibility.py"
    # The step parser leaves two spaces at each continued shell line.
    command = "  ".join([
        checker,
        '--candidate "$RUNNER_TEMP/frozen/candidate.crate" --identity "$RUNNER_TEMP/frozen/package.json"',
        f'--baseline "$RUNNER_TEMP/{plan.baseline}.crate" --baseline-identity {plan.baseline} '
        f'--release-type {plan.release_type}',
        '--checker "$VERYSYNC_SEMVER_CHECKER"',
        '--cargo "$(command -v cargo)" --parent "$RUNNER_TEMP" --evidence "$RUNNER_TEMP/api-baseline"',
    ])
    setup.append(command)
    require(comparison[:len(setup)] == setup and sum(checker in line for line in comparison) == 1,
            "invalid package comparison or baseline inputs")

    lines = mandatory(jobs, key, "Build clean MSRV consumers and exercise packaged examples", [])
    host = 'python3 -B -S .github/scripts/check-host-consumers.py --toolchain 1.89.0 '
    if plan.host_mode == "B+C":
        host += f'--ci-baseline "$RUNNER_TEMP/{plan.baseline}.crate" '
    host += (
        '--candidate "$RUNNER_TEMP/frozen/candidate.crate" '
        '--identity "$RUNNER_TEMP/frozen/package.json" --evidence "$RUNNER_TEMP/host-consumers"'
    )
    require(lines[-1:] == [host], "missing unconditional host consumers")
    lines = lines[:-1]
    require(lines[:2] == ["set -euo pipefail", "for profile in minimal default all; do"]
            and lines[-2:] == [")", "done"],
            "invalid package profile loop")
    calls = [shlex.split(line) for line in lines if line.startswith("run_consumer_test ")]
    required = registered | {("control_reliability_engine",
                              "package_consumer_distinguishes_acknowledgement_loss_and_later_changes")}
    same({(args[1], args[2]) for args in calls}, required, "consumer calls")
    start = lines.index("run_consumer_test() {")
    end = lines.index("}", start) + 1
    # Only this straight-line setup may precede dispatch. Preserve shell quoting
    # so literal profile names cannot stand in for variable expansion.
    setup = [
        'settings="$RUNNER_TEMP/$profile.env"',
        'proof="$RUNNER_TEMP/proof-$profile"',
        'python3 -B .github/scripts/prepare-control-reliability-consumer.py --toolchain 1.89.0 '
        '--reopen-receipt --candidate "$RUNNER_TEMP/frozen/candidate.crate" '
        '--candidate-identity "$RUNNER_TEMP/frozen/package.json" --work "$RUNNER_TEMP/work-$profile" '
        '--evidence "$proof" --github-env "$settings" --profile "$profile"',
        "(", "set -a", 'source "$settings"', "set +a",
        'for program in "$VERYSYNC_TEST_RECOVERY_EXAMPLE" "$VERYSYNC_TEST_PREVIEW_EXAMPLE" '
        '"$VERYSYNC_TEST_MANAGED_EXAMPLE" "$VERYSYNC_TEST_OBSERVATION_EXAMPLE" '
        '"$VERYSYNC_TEST_PREFLIGHT_EXAMPLE" "$VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE"; do',
        '[[ -n "$program" && -f "$program" && -x "$program" ]]',
        '"$program" --help',
        "done",
    ]
    require([" ".join(line.split()) for line in lines[2:start]] == setup, "invalid package profile setup")
    require(len(calls) == len(required) and lines.count("run_consumer_test() {") == 1
            and [shlex.split(line) for line in lines[end:end + len(calls)]] == calls,
            "invalid package consumers")
    # Keep the remaining shell commands straight-line up to the outer loop terminator.
    checks = [
        """for expected in 'approval=false, modifying_requests=0' 'approval=true, modifying_requests=1'; do""",
        'grep -F "p4 package consumer: $expected, redacted_output=true" "$proof/control_contract.log"',
        "done",
        "for scenario in applied_unanswered unapplied_unanswered acknowledged_and_applied "
        "acknowledged_then_overwritten_independently acknowledged_with_failed_diagnostic_log; do",
        r'grep -Fq "\"scenario\":\"$scenario\"" "$proof/control_reliability_engine.log"',
        "done",
        'python3 -B .github/scripts/check-consumer-storage-order.py output --listener "$VERYSYNC_TEST_RECOVERY_EXAMPLE" '
        '--preview "$VERYSYNC_TEST_PREVIEW_EXAMPLE" | tee "$proof/output.jsonl"',
        'grep -F \'"case": "C-preview-only"\' "$proof/output.jsonl"',
    ]
    require([" ".join(line.split()) for line in lines[end + len(calls):-2]] == checks,
            "invalid package profile checks")
    lines = mandatory(jobs, key, "Verify packaged upgrade receipt contracts", ["shell: bash"])
    require(len(lines) == 3 and lines[0].startswith(
        "python3 -B -S .github/scripts/prepare-upgrade-receipt-consumer.py --toolchain 1.89.0 --sdk-completion ")
        and lines[1:] == [
        'cargo +1.89.0 test --manifest-path "$RUNNER_TEMP/upgrade/consumer/Cargo.toml" '
        '--locked --offline --test upgrade_receipt_contract | tee "$RUNNER_TEMP/upgrade.log"',
        'python3 -B -S .github/scripts/run-native-shard.py --verify-libtest-log "$RUNNER_TEMP/upgrade.log" '
        '--allow-ignored ' + UPGRADE,
    ], "missing independent upgrade verification")


def cross_prelude(lines, *, x86=False, input_contract=False):
    # These arrays apply only to the suites that contain the registered helpers.
    windows = 'if [[ "$RUNNER_OS" == Windows ]]; then'
    prefix = f"python {FAST}"
    cargo = " -- cargo +1.99.1 test "
    flags = " --locked --offline -- --test-threads=1"
    expected = [
        f"helpers=(--allow-ignored {LAUNCHER})", windows,
        "helpers+=(--allow-ignored managed::native::windows::tests::windows_rejects_the_foreign_owner_before_mutating_directory_or_file)",
    ]
    if x86:
        expected.append("fi")
    else:
        expected.extend([
            "helpers+=(--allow-ignored managed::cache::windows_system_creates_and_reopens_the_real_cache_lease)",
            "fi",
            prefix + ' "${helpers[@]}"' + cargo + "--lib --features download" + flags,
            prefix + cargo + "--test download --test cache --test input_validation_contract --features download" + flags,
        ])
    expected.extend([
        "ignored=(--allow-ignored " + HELPERS[0],
        *("--allow-ignored " + name for name in HELPERS[1:-1]),
        "--allow-ignored " + HELPERS[-1] + ")",
        windows,
        "ignored+=(--allow-ignored download_receipt_controls::download_receipt_windows_same_call_recovery_after_rollback)",
        "fi",
    ])
    if x86:
        expected.extend([
            "set -eo pipefail",
            'cargo +"$TEST_TOOLCHAIN" test --lib --test client_contract --test transport_contract '
            '--test managed_contract --test admin_contract --test sync_contract --test peer_contract'
            + flags + ' | tee "$RUNNER_TEMP/platform.log"',
            'python -B -S .github/scripts/run-native-shard.py --verify-libtest-log "$RUNNER_TEMP/platform.log" '
            '--expect-runs 7 "${helpers[@]}" "${ignored[@]}"',
        ])
    else:
        suite = "--test client_contract --test transport_contract --test managed_contract --test local_api_contract"
        if input_contract:
            suite += " --test " + INPUT_CONTRACT
        expected.append(prefix + ' "${ignored[@]}"' + cargo + suite + flags)
        check = "cargo +1.99.1 check --test browser_engine --test configuration_engine --test windows_lifetime_probes"
        expected.extend([
            windows,
            check + " --features engine-tests --locked --offline",
            check + " --all-features --locked --offline",
            "fi",
        ])
    require(lines == expected, "invalid cross-OS test execution or verification")


def examples(jobs, files):
    targets = {name: graph(files, f"examples/{name}.rs") for name in ("gui_listener_recovery", "receipt_retention")}
    for job, version in (("quality", "1.99.1"), ("msrv", "1.89.0"), ("cross-os-offline", "1.99.1")):
        cross = job == "cross-os-offline"
        workflow = "cross-os-contracts.yml" if cross else "quality.yml"
        name = "Verify offline platform contracts" if cross else "Verify example unit tests"
        lines = mandatory(jobs, (workflow, job), name, ["shell: bash"])
        require(lines[0] == "set -eo pipefail", f"{job}: require pipefail")
        expected = ["unset VERYSYNC_RECEIPT_TEST_STORE VERYSYNC_RECEIPT_TEST_ID"]
        python = "python" if cross else "python3"
        for target, crate in targets.items():
            tests = crate.tests
            require(len(tests) == 2, f"{target}: expected two unit tests")
            passed = sum(not attrs for _, _, attrs, _ in tests.values())
            names = "".join((" --allow-ignored " if attrs else " --expect-test ") + test
                            for test, (_, _, attrs, _) in tests.items())
            expected.append(f"{python} {FAST} --expect-passed {passed}{names} -- cargo +{version} test "
                            f"--example {target} --locked --offline -- --test-threads=1")
        require(lines[-len(expected):] == expected, f"{job}: invalid example execution or verification")
        if cross:
            cross_prelude(lines[1:-len(expected)], input_contract=f"tests/{INPUT_CONTRACT}.rs" in files)
        else:
            require(lines[1:] == expected, f"{job}: unexpected example commands")

    return targets.values()


def test_sites(crates):
    # Data includes contribute to package and resource inputs but compile no tests.
    return {(path, index) for crate in crates for path, _, _, index in crate.tests.values()}


def diagnostics(jobs, files, crates, workflows, runners, manifest):
    hygiene = ("repo-hygiene.yml", "hygiene")
    for kind in ("inventory", "hygiene"):
        lines = mandatory(jobs, hygiene, f"Check test {kind}", [])
        require(lines == [f"python3 -B -S .github/scripts/check-test-{kind}.py"], f"invalid {kind} step")
    contracts = mandatory(jobs, hygiene, "Check public input and error contracts", [])
    require(contracts == [
        "rustup toolchain install 1.99.1 --profile minimal",
        "cargo +1.99.1 fetch --locked",
        'python3 -B -S .github/scripts/check-public-inputs.py --export-index "$RUNNER_TEMP/public-index.json"',
        'python3 -B -S .github/scripts/check-error-contracts.py --index "$RUNNER_TEMP/public-index.json"',
    ], "invalid public input and error contracts step")
    checkout, first_check = jobs[hygiene][:2]
    actions = [option for option in checkout.options if option.startswith("uses:")]
    require(not checkout.lines and len(actions) == 1
            and re.fullmatch(r"uses: actions/checkout@\S+(?: +#.*)?", actions[0]),
            "repository hygiene must start with checkout")
    require(first_check.name == "Check test hygiene", "run test hygiene immediately after checkout")
    example_sites = test_sites(examples(jobs, files))
    platform = mandatory(jobs, ("platform-matrix.yml", "x86-compatibility"),
                         "Compile all public targets and execute synthetic contracts in 32-bit Rust", [])
    end = next((i for i, line in enumerate(platform) if "--expect-runs 7" in line), 0)
    cross_prelude(platform[1:end + 1], x86=True)

    def commands(workflow, job):
        return [line for step in jobs[workflow, job] for line in step.lines]

    stdlib = f"python3 -B -S {PYTHON_TESTS} --start-dir .github/scripts --pattern 'test_*.py' -v"
    for key, name in (
        (hygiene, "Test repository checks"),
        (("release-contracts.yml", "contracts"), "Run release metadata and repository contract tests"),
    ):
        require(mandatory(jobs, key, name, []) == [stdlib], f"{key}: invalid repository test step")
        require(commands(*key).count(stdlib) == 1, f"{key}: missing stdlib tests")
    private = f"-B {PYTHON_TESTS} --start-dir .github/scripts/venv_tests --pattern"
    storage = mandatory(jobs, ("action.yml", "action"), "Check LDAP certificate contracts with private peer tools",
                        ["if: inputs.storage_peer == 'true' && inputs.test_examples == 'true'", "shell: bash"])
    require(storage == [f'"$VERYSYNC_STORAGE_TEST_PYTHON" {private} {name}.py'
                        for name in ("test_ldap_tls_fixture", "test_management_tls")], "missing storage tests")
    resource = (f'"$VERYSYNC_RESOURCE_TEST_PYTHON" {private} ' + "'test_sample_production_resources.py' "
                '--allow-platform-skips --interpreter "$VERYSYNC_RESOURCE_TEST_PYTHON"')
    calibration = mandatory(jobs, (PRODUCTION_PLATFORM, "calibration"),
                            "Create the exact private official test program and build the packaged workload", [])
    production_evidence(calibration, [resource])
    hosted = mandatory(jobs, (PRODUCTION_PLATFORM, "hosted"),
                       "Run the same SDK host and main official engine through eight complete rounds", [])
    production_evidence(hosted, [
        'python .github/scripts/run-production-reliability.py --scope hosted --root "$RUNNER_TEMP/pr-hosted" '
        '--build-receipt "$RUNNER_TEMP/pr-build/build-receipt.json" '
        '--calibration-identity "$RUNNER_TEMP/pr-inputs/baseline/pr-calibration/identity.json"',
        'python .github/scripts/check-production-continuity.py "$RUNNER_TEMP/pr-hosted" '
        '--baseline "$RUNNER_TEMP/pr-inputs/baseline/pr-calibration" '
        '--output "$RUNNER_TEMP/production-evidence/hosted.json"',
    ])
    for job, version in (("quality", "1.99.1"), ("msrv", "1.89.0")):
        lines = commands("quality.yml", job)
        snippets = [step for step in jobs["quality.yml", job]
                    if any("check-doc-snippets.py" in line for line in step.lines)]
        command = f"python3 -B -S .github/scripts/check-doc-snippets.py --toolchain {version}"
        require(len(snippets) == 1 and not snippets[0].options and snippets[0].lines == [command],
                f"{job}: require one standalone documentation snippet check for {version}")
        require(sum(" --doc " in line and FAST in line for line in lines) == 1, f"{job}: missing doctests")
    for job in ("native", "native-macos-amd64", "native-macos-arm64"):
        require('python -B .github/scripts/run-native-shard.py --platform "${{ matrix.package }}" --shard "${{ matrix.shard }}"'
                in commands("engine-tests.yml", job), f"{job}: inactive native driver")
    require('python3 -B .github/scripts/run-native-shard.py --matrix >> "$GITHUB_OUTPUT"'
            in commands("engine-tests.yml", "artifact-catalog"), "missing native matrix expansion")
    catalog = commands("engine-tests.yml", "artifact-catalog")
    prepare = 'cargo +1.89.0 test --example prepare_engine --features engine-tests,download --locked | tee "$RUNNER_TEMP/catalog.log"'
    verify = 'python -B -S .github/scripts/run-native-shard.py --verify-libtest-log "$RUNNER_TEMP/catalog.log"'
    prepare_engine = graph(files, "tests/fixtures/prepare_engine.rs")
    require(len(prepare_engine.tests) == 2 and
            any(a == prepare and b == verify for a, b in zip(catalog, catalog[1:])), "missing preparation tests")
    platforms = workflow_platforms(workflows, ("engine-tests.yml", "artifact-catalog"), runners)
    features = cargo_features(manifest, shlex.split(prepare))
    configs = {(*platform, features) for platform in platforms}
    for test, (_, cfg, _, _) in prepare_engine.tests.items():
        matching_configs("prepare_engine", test, cfg, configs)
    require(f"python -B -S {PYTHON_TESTS} --start-dir .github/resource-intel-bounds --pattern test_gate.py" in commands("resource-collection.yml", "intel")
            and (GITHUB / "resource-intel-bounds/test_gate.py").is_file(), "missing resource test_gate")
    discovery = f"python3 -B -S {PYTHON_TESTS} --start-dir {WIRE} --pattern test_receive_headers.py"
    tree = ast.parse((ROOT / WIRE / "test_receive_headers.py").read_bytes())
    methods = {fn.name for cls in tree.body if isinstance(cls, ast.ClassDef)
               and any(ast.unparse(base) == "unittest.TestCase" for base in cls.bases)
               for fn in cls.body if isinstance(fn, ast.FunctionDef) and fn.name.startswith("test_")}
    require(len(methods) == 2 and discovery in commands("windows-sdk-wire.yml", "fixture"),
            "missing receive header tests")
    wire = graph(files, WIRE + "/paired_wire.rs")
    peer = graph(files, PEER + "/src/lib.rs")
    require(len(wire.tests) == 3 and len(peer.tests) == 2, "diagnostic test counts")
    integration_sites = test_sites([prepare_engine, *crates.values()])
    diagnostic_sites = test_sites([wire, peer])
    for path, source in files.items():
        if not source.tests:
            continue
        sites = {(path, index) for _, _, _, index in source.tests}
        if path.startswith("examples/"):
            require(sites <= example_sites, f"uncovered example tests {path}")
        elif path.startswith(("tests/", "src/")):
            require(sites <= integration_sites, f"uncovered test file {path}")
        elif path.startswith(".github/diagnostics/"):
            require(sites <= diagnostic_sites, f"uncovered diagnostic {path}")
    for job in ("native-wire", "fixture", "wire"):
        arm = job == "native-wire"
        lines = commands("windows-arm64-sdk-wire.yml" if arm else "windows-sdk-wire.yml", job)
        pending = set()
        verified = set()
        for line in lines:
            if line.startswith("cargo ") and " test " in line:
                require(not pending, f"{job}: unverified diagnostic log")
                executable(shlex.split(line), job)
                log = '"$RUNNER_TEMP/wire.log"' if job == "fixture" else '"$env:RUNNER_TEMP/wire.log"'
                tee = "tee" if job == "fixture" else "Tee-Object -FilePath"
                require(line.endswith(f" | {tee} {log}"), f"{job}: diagnostic log producer")
                if "--lib --manifest-path $peer" in line:
                    require(f"$peer = '{PEER}/Cargo.toml'" in lines, "unbound peer manifest")
                    pending = set(peer.tests)
                elif "--example paired_wire" in line:
                    pending = {n for n in wire.tests if arm or "::" not in n}
            if line.startswith(("python ", "python3 ")) and "--verify-libtest-log" in line:
                require(pending and re.fullmatch(
                    rf"python3? -B -S \.github/scripts/run-native-shard\.py --verify-libtest-log {re.escape(log)}"
                    r"(?: +--expect-test [\w:]+)+", line),
                        f"{job}: diagnostic log mismatch")
                actual = set(re.findall(r"--expect-test ([\w:]+)", line))
                same(actual, pending, f"{job} diagnostic tests")
                verified.update(actual)
                pending = set()
        require(not pending and len(verified) == (5 if arm else 1), f"{job}: incomplete wire evidence")


@cache
def isolated_download_targets():
    tree = ast.parse((GITHUB / "scripts/run-isolated-engine-tests.py").read_bytes())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "features":
            choice = node.value
            if isinstance(choice, ast.IfExp) and isinstance(choice.test, ast.Compare):
                require(ast.unparse(choice.test.left) == "args.test_target"
                        and isinstance(choice.test.ops[0], ast.In)
                        and ast.literal_eval(choice.body) == "engine-tests,download"
                        and ast.literal_eval(choice.orelse) == "engine-tests", "unknown driver features")
                return ast.literal_eval(choice.test.comparators[0])
    raise ValueError("missing isolated feature selection")


@cache
def cfg_matches(expression, config):
    """Consume every operand, including unreachable branches of any/all."""
    system, arch, features = config
    parts = iter(tokens(expression))
    error = f"unsupported cfg({expression})"

    def predicate(word):
        if word == "test":
            return True
        if word == "unix":
            return system in ("linux", "macos")
        if word == "windows":
            return system == "windows"
        if word in ("target_os", "target_arch", "feature"):
            require(next(parts, None) == "=", error)
            value = literal(next(parts, ""))
            if word == "feature":
                return value in features
            return value == (system if word == "target_os" else arch)
        require(word in ("all", "any", "not") and next(parts, None) == "(", error)
        results = []
        item = next(parts, None)
        while item != ")":
            results.append(predicate(item))
            item = next(parts, None)
            if item == ")":
                break
            require(item == ",", error)
            item = next(parts, None)
        if word == "not":
            require(len(results) == 1, error)
            return not results[0]
        return all(results) if word == "all" else any(results)

    result = predicate(next(parts, None))
    require(next(parts, None) is None, error)
    return result


def cargo_features(manifest, args):
    available = manifest["features"]
    if "--" in args:
        args = args[:args.index("--")]
    enabled = set() if "--no-default-features" in args else {"default"}
    for i, arg in enumerate(args):
        if arg == "--features":
            enabled.update(re.split(r"[, ]+", args[i + 1]))
    require(enabled <= available.keys(), f"unsupported Cargo features {enabled - available.keys()}")
    pending = list(enabled)
    while pending:
        for feature in available[pending.pop()]:
            if feature in available and feature not in enabled:
                enabled.add(feature)
                pending.append(feature)
    return frozenset(enabled)


def workflow_platforms(workflows, key, runners):
    workflow, job = key
    if workflow == "cross-os-contracts.yml":
        return {runners[r] for r in ("ubuntu-latest", "macos-15", "windows-2025")}
    if workflow == "upstream-live-probes.yml":
        return {platform for platform in runners.values() if (platform[0] == "macos") == (job == "probe-macos")}
    body = workflows[workflow].partition(f"  {job}:\n")[2]
    body = re.split(r"^  [\w-]+:", body, maxsplit=1, flags=re.M)[0]
    labels = re.findall(r"^ +(?:runs-on|(?:- )?runner): ([\w.-]+)$", body, re.M)
    require(labels and all(label in runners for label in labels), f"{key}: unknown runner")
    return {runners[label] for label in labels}


def check_targets(crates, files, policy, manifest, cases, selected):
    same(set(policy), set(crates), "test targets")
    declared = {t["name"]: t for t in manifest["test"]}
    require(len(declared) == len(manifest["test"]), "duplicate Cargo test")
    for target in manifest["example"]:
        if target["name"] in ("prepare_engine", "native_folder_opener"):
            features = {"engine-tests"}
            if target["name"] == "prepare_engine":
                features.add("download")
            require(set(target.get("required-features", [])) == features and
                    target["path"] == f"tests/fixtures/{target['name']}.rs", "fixture feature or path")
    require({"prepare_engine", "native_folder_opener"} <= {t["name"] for t in manifest["example"]},
            "missing fixture examples")
    download_targets = isolated_download_targets()
    native_targets = {case["target"] for case, _ in cases
                      if case["kind"] in ("isolated_cargo_test", "bounded_disk_full")}
    for target in native_targets:
        require(target in crates and policy[target]["layer"] == "live-engine",
                f"invalid native shard target {target}")
    for name, crate in crates.items():
        spec = policy[name]
        path = f"tests/{name}.rs"
        engine = bool(crate.features)
        require(spec["packaged"] == (not engine and name not in {"admission_fixture", INPUT_CONTRACT}), f"{name}: packaging policy")
        if engine:
            require(name in declared and declared[name]["path"] == path and
                    "engine-tests" in declared[name].get("required-features", []), f"{name}: engine-tests required")
        else:
            require(name not in declared, f"{name}: offline test cannot be feature gated in Cargo")
        require(crate.tests and type(spec["packaged"]) is bool, f"{name}: empty or missing packaging policy")
        cfg = files[path].crate_cfg
        expected_cfg = ['feature="download"'] if name in {"cache", "download"} else []
        if name == "managed_lifetime":
            expected_cfg = ['any(target_os="macos",target_os="linux",windows)']
        require(cfg == expected_cfg, f"{name}: download crate gate or unsupported whole-crate feature")
        if engine:
            required = set(declared[name]["required-features"])
            enabled = {"engine-tests"}
            if name in download_targets or name == "download_catalog":
                enabled.add("download")
            if name == "control_reliability_engine":
                require("tls" in manifest["features"]["default"], "consumer needs default TLS")
                enabled.add("tls")
            same(required, enabled, f"{name}: driver features")
            require("download" not in crate.features or "download" in required,
                    f"{name}: download API requires download")
        if name == INPUT_CONTRACT:
            require(spec["layer"] == "cross-os-offline" and
                    name in selected["cross-os-contracts.yml", "cross-os-offline"],
                    f"{name}: missing cross-platform execution")
        if not engine:
            for job in ("quality", "msrv"):
                require(name in selected["quality.yml", job], f"{name}: missing {job} execution")
            cross = name in selected["cross-os-contracts.yml", "cross-os-offline"]
            require(spec["layer"] == ("cross-os-offline" if cross else "pure-logic"),
                    f"{name}: offline layer mismatch")
            continue
        driver = spec.get("driver")
        if name == "download_catalog":
            require(spec["layer"] == "fixed-artifact" and not spec["packaged"] and driver == "engine-tests.yml:artifact-catalog"
                    and name in selected["engine-tests.yml", "artifact-catalog"], "missing static catalog")
            continue
        require(spec["layer"] == "live-engine", f"{name}: wrong layer")
        if name in ("lifetime_probes", "windows_lifetime_probes"):
            require(driver == "native-shards.json:lifetime_probe",
                    f"{name}: missing lifetime driver")
        elif name == "resource_usage_engine":
            require(driver == "resource-collection.yml" and all(
                name in selected[driver, job] for job in ("collect", "intel")), "resource driver")
        else:
            require(name in native_targets, f"{name}: no native shard")
            if name == "network":
                require(spec["additional_driver"] == "run-official-tracker-test.py", "tracker driver")
            if name == "ldap_trusted_ca_engine":
                require(spec["additional_driver"] == "upstream-live-probes.yml", "LDAP live driver")
        if name == "control_reliability_engine":
            require(spec["consumer"] == "package-compatibility.yml" and
                    name in selected[spec["consumer"], "package"], "missing offline package consumer")
        if name == "configuration_engine":
            require(spec["offline_module"] == "gui_write_tests" and
                    any(test.startswith("gui_write_tests::") for test in crate.tests), "missing GUI controls")
    same(set(declared), {n for n, c in crates.items() if c.features}, "Cargo engine targets")


def dedicated_drivers(jobs):
    tracker = "run-official-tracker-test.py"
    commands = python_commands((GITHUB / "scripts" / tracker).read_text("utf-8"))
    selectors = [match[1] for cmd in commands if cmd.startswith("command = [")
                 if (match := re.search(r"'--test', 'network', '([\w:]+)'", cmd))]
    require(len(selectors) == 1, "missing tracker selector")
    live = set()
    isolated = "python .github/scripts/run-isolated-engine-tests.py "
    for key, group in jobs.items():
        workflow, _ = key
        lines = (line for step in group for line in step.lines)
        if workflow == "upstream-live-probes.yml":
            for line in lines:
                if line.startswith(f"python .github/scripts/{tracker} "):
                    live.add("network")
                    yield key, "network", selectors[0], False
                elif (line.startswith(isolated) and "--test-target ldap_trusted_ca_engine " in line
                      and "--test-filter live_public_ca_ " in line):
                    live.add("ldap_trusted_ca_engine")
                    yield key, "ldap_trusted_ca_engine", "live_public_ca_", False
        elif key == ("engine-tests.yml", "windows-browser-integration"):
            browser = "subprocess.run([sys.executable, '.github/scripts/run-windows-browser-tests.py',"
            if any(line.startswith(browser) for line in lines):
                yield key, "browser_engine", "actual_windows_native_browser", False
        elif key == ("engine-tests.yml", "linux-host-privileged") or workflow == "packet-qos-validation.yml":
            for line in lines:
                if not line.startswith(isolated):
                    continue
                args = shlex.split(line)
                require("--cargo $VERYSYNC_HOST_TEST_CARGO_SHIM --test-target host_control_engine" in " ".join(args)
                        and "--test-filter" in args, f"{key}: invalid host driver")
                name = args[args.index("--test-filter") + 1]
                if workflow == "packet-qos-validation.yml":
                    directory = args[args.index("--evidence-dir") + 1].replace("${{ runner.temp }}", "$RUNNER_TEMP")
                    verify = (f'python -B -S .github/scripts/run-native-shard.py --verify-libtest-log '
                              f'"{directory}/host-control-engine.log" --expect-passed 1 '
                              f'--exact-test {name} --expect-test {name}')
                    require(any(step.lines[:1] == [verify] for step in group),
                            f"{key}: missing exact packet verification")
                yield key, "host_control_engine", name, True
    same(live, {"network", "ldap_trusted_ca_engine"}, "live workflows")


def matching_configs(target, test, cfg, configs):
    matches = {config for config in configs if all([cfg_matches(expr, config) for expr in cfg])}
    require(matches, f"{target}: uncovered {test} cfg={cfg}")
    return matches


def cargo_filter(key, target, args):
    """Accept only modeled filters on commands credited with execution."""
    if args[0] == "run_consumer_test":
        return args[2]
    if key == ("engine-tests.yml", "linux-host-privileged") and target == "host_control_engine":
        require(args[3:-1] == ["--locked", "--offline", "--features", "host-configuration-tests",
                               "--test", target] and not args[-1].startswith("-"), "invalid host controls")
        return args[-1]
    i = 3
    while i < len(args):
        value = args[i]
        if value == "--":
            expected = ["--nocapture"] if key == ("engine-tests.yml", "artifact-catalog") else ["--test-threads=1"]
            require(args[i + 1:] == expected, f"{key}: unsupported libtest flags")
            break
        if value in ("--test", "--features") or (key == ("package-compatibility.yml", "package")
                                                  and value == "--manifest-path"):
            require(i + 1 < len(args) and not args[i + 1].startswith("-"), f"{key}: missing {value} value")
            i += 2
            continue
        require(value in ("--lib", "--locked", "--offline", "--no-default-features")
                or value.startswith("--test="), f"{key}: unsupported Cargo test filter {value}")
        i += 1
    return ""


def coverage(crates, files, manifest, cases, jobs, selected, workflows, runners, entries):
    # Keep each filter attached to the configurations that actually execute it.
    runs = defaultdict(lambda: defaultdict(set))

    def record(target, selector, platforms, features, *, exact=False):
        tests = crates[target].tests
        if exact:
            matches = [selector] if selector in tests else []
        else:
            matches = [test for test in tests if selector in test]
        require(matches, f"{target}: stale filter {selector}")
        for test in matches:
            runs[target][test].update((*platform, features) for platform in platforms)

    download_targets = isolated_download_targets()
    engine_features = cargo_features(manifest, ["--features", "engine-tests"])
    download = cargo_features(manifest, ["--features", "engine-tests,download"])
    host = cargo_features(manifest, ["--features", "host-configuration-tests"])
    for case, (system, arch) in cases:
        if case["kind"] == "lifetime_probe":
            target = "windows_lifetime_probes" if system == "windows" else "lifetime_probes"
            record(target, f"{system}_lifetime_case", [(system, arch)], engine_features)
        elif case["kind"] in ("isolated_cargo_test", "bounded_disk_full"):
            target = case["target"]
            features = download if target in download_targets else engine_features
            record(target, case.get("test_filter", ""), [(system, arch)], features)

    # The collection drivers run the isolated resource suite with default features.
    # Their separate --no-run prebuilds only establish the prerequisites.
    for job in ("collect", "intel"):
        key = "resource-collection.yml", job
        lines = [line for step in jobs[key] for line in step.lines]
        if job == "collect":
            active = any(line.startswith("python .github/scripts/collect-native-resources.py --stage all ")
                         for line in lines)
        else:
            active = "bash .github/resource-intel-bounds/run.sh collect" in lines
        require(active, f"{job}: missing resource collection")
        record("resource_usage_engine", "", workflow_platforms(workflows, key, runners), download)

    for key, targets in selected.items():
        workflow, _ = key
        if workflow not in ("quality.yml", "cross-os-contracts.yml", "engine-tests.yml", "package-compatibility.yml"):
            continue
        platforms = workflow_platforms(workflows, key, runners)
        for target, commands in targets.items():
            for args in commands:
                selector = cargo_filter(key, target, args)
                features = cargo_features(manifest, args)
                record(target, selector, platforms, features, exact=args[0] == "run_consumer_test")

    for key, target, selector, exact in dedicated_drivers(jobs):
        features = host if target == "host_control_engine" else engine_features
        record(target, selector, workflow_platforms(workflows, key, runners), features, exact=exact)

    example = "example:receipt_retention"
    record(example, "", workflow_platforms(workflows, ("cross-os-contracts.yml", "cross-os-offline"), runners),
           cargo_features(manifest, []))

    # Only the dedicated invocations run these ignored library tests.
    lib_drivers = {
        ".github/scripts/run-isolated-engine-tests.py": ("managed_repair", "engine-tests"),
        ".github/scripts/run-windows-managed-permissions.ps1": ("windows_managed_permissions", "download"),
    }
    for entry in entries:
        if entry["target"] == "lib" and entry["caller_kind"] == "driver":
            name = entry["name"]
            caller = entry["caller"]
            require(caller in lib_drivers, f"{name}: unsupported library driver")
            kind, feature = lib_drivers[caller]
            features = cargo_features(manifest, ["--features", feature])
            runs["lib"][name] = {(*platform, features) for case, platform in cases if case["kind"] == kind}

    # The Windows lifetime case starts this exact test in its own binary.
    target = "windows_lifetime_probes"
    source = "".join(files[f"tests/{target}.rs"].items)
    require('.args(["--exact","windows::windows_probe_host","--nocapture","--test-threads=1",])' in source
            and "Owner::start(" in source, "missing Windows lifetime child")
    runs[target]["windows::windows_probe_host"].update(runs[target]["windows::windows_lifetime_case"])

    # The root lifetime tests intentionally fail when a driver targets the wrong OS.
    guards = {
        ("windows_lifetime_probes", "windows_lifetime_case"): ('not(windows)',),
        ("lifetime_probes", "linux_lifetime_case"): ('not(target_os="linux")',),
        ("lifetime_probes", "macos_lifetime_case"): ('not(target_os="macos")',),
    }
    covered = defaultdict(dict)
    for target, crate in crates.items():
        for test, (_, cfg, _, _) in crate.tests.items():
            if guards.get((target, test)) == cfg:
                continue
            covered[target][test] = matching_configs(target, test, cfg, runs[target][test])
    return covered


def projections(crates, policy, includes, resource_workflow):
    resource = crates["resource_usage_engine"].files - {"tests/resource_usage_engine.rs"}
    trigger = re.search(r"^on:\n(?:  .+\n)*?  pull_request:\n    paths:\n",
                        resource_workflow, re.M)
    require(trigger, "missing resource pull_request.paths")
    paths = set()
    for line in resource_workflow[trigger.end():].splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith("      "):
            break
        require(line.startswith("      - "), "unsupported resource path")
        pattern = yaml_string(line[8:].strip())
        require(not pattern.startswith("!"), "unsupported resource exclusion")
        paths.add(pattern)
    require("tests/resource_usage_engine.rs" in paths, "missing resource pull_request.paths")
    for script in (".github/scripts/libtest_verify.py", PYTHON_TESTS):
        require(script in paths and script in RESOURCE, f"missing resource input {script}")
    paths = {p for p in paths if p.startswith("tests/common/") and p.endswith(".rs")}
    same(resource, {p for p in RESOURCE if p.startswith("tests/common/")}, "resource inputs")
    same(resource, paths, "resource workflow")
    expected = set()
    for name, spec in policy.items():
        if spec["packaged"]:
            expected.update(crates[name].files)
    packaged = set()
    patterns = []
    for pattern in includes:
        require(".." not in pattern.split("/"), "unsupported package traversal")
        pattern = posixpath.normpath(pattern.lstrip("/"))
        require(not pattern.startswith("!"), "unsupported package exclusion")
        patterns.append(pattern)
        if pattern.startswith("tests/") or pattern == "tests":
            for path in ROOT.glob(pattern):
                matches = path.rglob("*") if path.is_dir() else [path]
                packaged.update(p.relative_to(ROOT).as_posix() for p in matches if p.is_file())
        else:
            require(not re.search(r"[*?\[]", pattern.split("/")[0]), "unbounded package root")
    same(packaged, {p for p in expected if p.startswith("tests/")}, "packaged tests")
    for path in expected - packaged:
        require(any(ROOT / path in ROOT.glob(pattern) for pattern in patterns),
                f"missing packaged dependency {path}")


def statement_starts(items, block):
    """Only consider the first statement or a statement after a top-level semicolon."""
    i = block + 1
    while items[i] != "}":
        if i == block + 1 or items[i - 1] == ";":
            yield i
        i = closing(items, i) + 1 if items[i] in CLOSE else i + 1


def direct_bindings(items, block):
    """Locate initializers of simple, unconditional let bindings."""
    for start in statement_starts(items, block):
        if items[start] == "let":
            name = start + 2 if items[start + 1] == "mut" else start + 1
            if items[name + 1] == "=":
                yield name + 2


def direct_await(items, block, helper):
    for i in statement_starts(items, block):
        if items[i:i + 2] == [helper, "("]:
            end = closing(items, i + 1) + 1
            if items[end:end + 4] == [".", "await", "?", ";"]:
                return True
    return False


def launcher_calls(items, parents, fixture):
    root = list(tokens('LauncherProcess::spawn(command(root.path(), "root")?, io())?;'))
    descendant = list(tokens('command(&root, "descendant")?.spawn()?;'))
    if not any(items[i:i + len(root)] == root for parent in parents for i in direct_bindings(items, parent)):
        return False
    # Only the root role may start the descendant. Do not descend into other
    # branches, closures, cfg blocks or nested functions looking for evidence.
    branch = list(tokens('if mode == "root" {'))
    for i in statement_starts(items, fixture):
        if items[i:i + len(branch)] == branch:
            return any(items[j:j + len(descendant)] == descendant
                       for j in direct_bindings(items, i + len(branch) - 1))
    return False


def subprocess_caller(source, name, caller, crate, configs):
    items = source.items
    short = name.split("::")[-1]
    quoted = f'"{name}"'
    parents = []
    for parent, (path, _, ignores, index) in crate.tests.items():
        if path == caller and not ignores and parent != name and configs[parent] & configs[name]:
            start = items.index("{", index)
            parents.append(start)
    cache_child = name == "persistent_cache_test_child"
    if name == LAUNCHER or cache_child:
        helper = "command" if name == LAUNCHER else "verify_cache_after_owner_exit"
        definitions = [i for i in range(len(items)) if items[i:i + 3] == ["fn", helper, "("]]
        if len(definitions) != 1:
            return False
        index = definitions[0]
        # A conditional or nested definition cannot establish this fixed launch path.
        depth = items[:index].count("{") - items[:index].count("}")
        if name == LAUNCHER:
            if depth != 1 or items[index - 1] == "]":
                return False
        elif depth != 0 or items[index - 1] != "async" or items[index - 2] == "]":
            return False
        helper_start = items.index("{", index)
        if name == LAUNCHER:
            child = items.index("{", crate.tests[name][3])
            body = "".join(items[helper_start:closing(items, helper_start)])
            statements = list(statement_starts(items, helper_start))
            constructor = list(tokens("let mut command = Command::new(std::env::current_exe()?);"))
            args = list(tokens('command.args(["--ignored", "--exact", FIXTURE, "--test-threads=1"])'))
            return (caller == "src/managed/launcher.rs"
                    and f"constFIXTURE:&str={quoted};" in "".join(items[:index])
                    and any(items[i:i + len(constructor)] == constructor for i in statements)
                    and any(items[i:i + len(args)] == args for i in statements)
                    and body.count(".args(") == 1 and ".arg(" not in body and body.endswith("Ok(command)")
                    and launcher_calls(items, parents, child))
        if caller != "tests/cache_engine.rs" or not any(direct_await(items, p, helper) for p in parents):
            return False
    parent_bodies = ["".join(items[start:closing(items, start)]) for start in parents]
    for i, item in enumerate(items):
        if item != "Command" or items[i + 1:i + 5] != [":", ":", "new", "("]:
            continue
        start = closing(items, i + 4) + 1
        if items[start:start + 4] != [".", "args", "(", "["]:
            continue
        stop = closing(items, start + 2)
        args = items[start + 4:stop - 1]
        arguments = [arg for arg in args if arg != ","]
        if len(arguments) != 4 or not {'"--ignored"', '"--exact"', '"--nocapture"'}.issubset(arguments):
            continue
        if quoted not in args and not ("CHILD" in args and
                f"constCHILD:&str={quoted};" in "".join(items[:i])):
            continue
        chain = "".join(items[i:items.index(";", stop)])
        if cache_child:
            owner = list(tokens("Owner(std::process::"))
            return (any(items[j:i] == owner
                        for j in direct_bindings(items, helper_start))
                    and arguments == ['"--ignored"', '"--exact"', quoted, '"--nocapture"']
                    and chain.startswith("Command::new(std::env::current_exe()?).args(")
                    and ".arg(" not in chain and chain.count(".args(") == 1 and ".spawn()?" in chain)
        if "--list" in chain or not re.search(r"\.(?:spawn|output)\(\)", chain):
            continue
        if "current_exe()" not in chain and "lettest_binary=std::env::current_exe()?;" not in "".join(items[:i]):
            continue
        if any(chain.split(".output()")[0] in body for body in parent_bodies):
            return True
        helper = {"control_receipt_child": "Actor::start", "upgrade_receipt_child": "UpgradeActor::new"}.get(short)
        if helper:
            owner, method = helper.split("::")
            if not any(helper + "(" in body for body in parent_bodies):
                continue
            for j in range(i):
                if items[j:j + 6] == ["impl", owner, "{", "fn", method, "("]:
                    body = items.index("{", j + 6)
                    if body < i < closing(items, body):
                        return True
    return False


@cache
def python_commands(text):
    tree = ast.parse(text)
    return [ast.unparse(node) for node in ast.walk(tree) if isinstance(node, (ast.Assign, ast.If, ast.Call))]


def driver(entry, cases):
    name = entry["name"]
    selector = entry.get("filter", name)
    if entry["match"] == "exact":
        require(name == selector or name.endswith("::" + selector), f"{name}: wrong exact selector")
    else:
        require(entry["match"] == "prefix" and ("::" + selector) in ("::" + name), f"{name}: wrong prefix")
    caller = entry["caller"]
    require(caller.startswith(".github/scripts/") and ".." not in caller, "invalid driver path")
    text = (ROOT / caller).read_text("utf-8")
    if caller.endswith(".ps1"):
        return re.search(r"^\s*& \$\w+ " + re.escape(selector) + r" --ignored\b", text, re.M)
    commands = python_commands(text)
    if selector == "stopped_cli_blocked_check":
        return any(c["kind"] == "upgrade_blocked_cli" and c["target"] == entry["target"]
                   and c["test_filter"] == selector and c["args"] == ["--blocked-upgrade-check"]
                   for c, _ in cases) and any(cmd.startswith("if args.blocked_upgrade_check:\n    command += ['--ignored']")
                                           for cmd in commands)
    prefix = "command = [" if entry["match"] == "prefix" else "isolate_child(["
    return any(cmd.startswith(prefix) and repr(selector) in cmd and "'--ignored'" in cmd for cmd in commands)


def check_ignored(files, crates, entries, cases, covered):
    found = {(target, name): (path, cfg, attrs[0]) for target, crate in crates.items()
             for name, (path, cfg, attrs, _) in crate.tests.items() if attrs}
    all_sites = {(path, index) for path, source in files.items()
                 for _, _, attrs, index in source.tests if attrs}
    reachable = {(path, index) for crate in crates.values()
                 for path, _, attrs, index in crate.tests.values() if attrs}
    same(reachable, all_sites, "ignored test reachability")
    same(set(found), {(e["target"], e["name"]) for e in entries}, "ignored tests")
    require(len(found) == len(entries), "duplicate ignored test")
    manual = set()
    for entry in entries:
        target, name = entry["target"], entry["name"]
        path, cfg, attr = found[target, name]
        require(path == entry["source"] and list(cfg) == entry["cfg"], f"{name}: source or cfg mismatch")
        caller = entry["caller"]
        if entry["caller_kind"] == "manual_witness":
            short = name.split("::")[-1]
            require(short in MANUAL and target == "transport_contract" and
                    name == "download_receipt_controls::" + short and caller is None and
                    entry["match"] == "exact" and (cfg, attr) == (MANUAL[short][0], f'ignore="{MANUAL[short][1]}"'),
                    f"{name}: unauthorized manual witness")
            manual.add(short)
        elif entry["caller_kind"] == "package_consumer":
            require(caller == ".github/workflows/package-compatibility.yml" and entry["match"] == "exact"
                    and not cfg, f"{name}: invalid package consumer")
        elif entry["caller_kind"] == "subprocess":
            require(caller in crates[target].files and entry["match"] == "exact"
                    and subprocess_caller(files[caller], name, caller, crates[target], covered[target]),
                    f"{name}: missing parent launch")
        else:
            require(entry["caller_kind"] == "driver" and driver(entry, cases), f"{name}: missing driver")
    same(manual, set(MANUAL), "manual witnesses")
    require(len(entries) == 23, "unexpected ignored test count")


def inventory(data):
    require(data.isascii() and b"\r" not in data and b"\0" not in data, "inventory requires English LF text")
    policy = json.loads(data.decode("utf-8"))
    require(json.dumps(policy, ensure_ascii=False).isascii(), "inventory requires English strings")
    return policy


def inputs():
    manifest = ROOT / "Cargo.toml"
    require(stat.S_ISREG(source_mode(ROOT, manifest)), "expected a regular Cargo.toml")
    stage = subprocess.check_output(["git", "ls-files", "--stage", "--", HOST_PROBE],
                                    cwd=ROOT, text=True, timeout=20)
    require(re.fullmatch(r"100(?:644|755) [0-9a-f]+ 0\t" + re.escape(HOST_PROBE) + r"\n", stage),
            "expected a tracked regular host probe")
    files = sources()
    workflows = {p.name: p.read_text("utf-8") for p in (GITHUB / "workflows").glob("*.yml")}
    workflows["action.yml"] = (GITHUB / "actions/prepare-native-shard/action.yml").read_text("utf-8")
    return (files, inventory((GITHUB / "test-inventory.json").read_bytes()),
            tomllib.loads(manifest.read_text("utf-8")),
            json.loads((GITHUB / "native-shards.json").read_bytes()), workflows)


def check(files, policy, manifest, shards, workflows):
    probes = [path for path in files if Path(path).name == "managed_host.rs"]
    require(probes == [HOST_PROBE] and not files[HOST_PROBE].tests, "missing, moved or test-bearing host probe")
    for path in files:
        require(not re.fullmatch(r"tests/[^/]+/main\.rs", path), f"unsupported directory test crate {path}")
    crates = {Path(path).stem: graph(files, path) for path in files
              if path.startswith("tests/") and path.count("/") == 1}
    runners = {p["runner"]: (p["os"], p["rust"].split("-")[0]) for p in shards["platforms"]}
    runners["ubuntu-latest"] = ("linux", "x86_64")
    cases = []
    platforms = defaultdict(set)
    for row in native.matrix(shards)["include"]:
        platform, active = native.select(shards, row["package"], row["shard"])
        for case in active:
            platforms[case["kind"]].add(platform["os"])
            cases.append((case, runners[platform["runner"]]))
    require({"managed_repair", "upgrade_blocked_cli"} <= platforms.keys(),
            "missing ignored test driver in native matrix")
    require("windows" in platforms["windows_managed_permissions"], "missing Windows permissions driver")
    require({"linux", "macos", "windows"} <= platforms["lifetime_probe"], "missing lifetime driver")
    for system in platforms["lifetime_probe"]:
        target = "windows_lifetime_probes" if system == "windows" else "lifetime_probes"
        script = GITHUB / "scripts" / f"run-{system}-lifetime-probes.py"
        selector = f"{system}_lifetime_case"
        require(selector in crates[target].tests and any(
            cmd.startswith("subprocess.run([") and "'test', '--locked', '--features', 'engine-tests'" in cmd
            and f"'--test', '{target}', '{selector}', '--', '--test-threads=1']" in cmd
            for cmd in python_commands(script.read_text("utf-8"))), f"{system}: inactive lifetime driver")
    for case, _ in cases:
        if case["target"] == "cache_engine":
            require(case.get("allowed_ignored_helpers") == ["persistent_cache_test_child"],
                    "invalid cache helper list")
    production_continuity(workflows, shards["platforms"])
    jobs, selected = selectors(workflows, manifest, policy, crates)
    check_targets(crates, files, policy["targets"], manifest, cases, selected)
    crates["lib"] = graph(files, "src/lib.rs")
    crates["example:receipt_retention"] = graph(files, "examples/receipt_retention.rs")
    covered = coverage(crates, files, manifest, cases, jobs, selected, workflows, runners, policy["ignored"])
    quality_groups(selected, policy["targets"])
    projections(crates, policy["targets"], manifest["package"]["include"], workflows["resource-collection.yml"])
    check_ignored(files, crates, policy["ignored"], cases, covered)
    diagnostics(jobs, files, crates, workflows, runners, manifest)


if __name__ == "__main__":
    try:
        check(*inputs())
    except (ValueError, KeyError, IndexError, OSError) as error:
        sys.exit(f"Test inventory failed: {error}")
