"""Reconcile current Rust tests, packaging, execution policy and CI selectors."""
import ast
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cache
import json
from pathlib import Path
import posixpath
import re
import shlex
import sys
import tomllib

from release_domains import CLOSE, RESOURCE, literal, tokens

ROOT = Path(__file__).resolve().parents[2]
GITHUB = ROOT / ".github"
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


def ignored(attrs):
    for attr in attrs:
        name = re.sub(r'^(?:\w+::)*', '', attr)
        if re.match(r'ignore(?:$|=|\()', name):
            yield name
        elif name.startswith("cfg_attr("):
            # Only top-level meta items after the predicate can introduce ignore.
            parts = list(tokens(name))[2:-1]
            start = None
            depth = 0
            for i, word in enumerate([*parts, ","]):
                if word == "," and depth == 0:
                    if start is not None:
                        yield from ignored(["".join(parts[start:i])])
                    start = i + 1
                depth += (word in CLOSE) - (word in CLOSE.values())


@dataclass
class Source:
    items: list
    edges: list = field(default_factory=list)
    tests: list = field(default_factory=list)
    features: set = field(default_factory=set)
    crate_cfg: list = field(default_factory=list)


@cache
def parse(path, text):
    # Skip leaf library files with no module, inclusion or ignore candidate.
    if path.startswith("src/") and not re.search(r'\b(?:mod|include|ignore)\b', text):
        return Source([])
    items = list(tokens(text))
    source = Source(items)
    attrs = defaultdict(list)
    modules = []
    depth = 0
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
            attr = "".join(items[start + 1:stop])
            if inner:
                if attr.startswith("cfg("):
                    source.crate_cfg.append(attr[4:-1])
                continue
            j = stop + 1
            if items[j] == "pub":
                j += 1
                if items[j] == "(":
                    j = closing(items, j) + 1
            while items[j] in ("async", "unsafe", "const"):
                j += 1
            attrs[j].extend([*attrs.pop(i, []), attr])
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
                test = any(re.match(r'^(?:\w+::)*test(?:$|\()', a) for a in attrs[i])
                require(not ignores or (test and len(ignores) == 1), f"{path}: invalid ignore")
                if test:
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
        elif word in ("managed_fixture", "engine_fixture", "official_programs"):
            source.features.add(word)
        elif '"engine-tests"' in word:
            source.features.add("engine-tests")
        elif word == "ManagedInstance" and items[i + 1:i + 4] == [":", ":", "start"]:
            source.features.add(word)
        elif "VERYSYNC_TEST_BINARY" in word or "VERYSYNC_TEST_ARCHIVE" in word:
            source.features.add("engine environment")
    return source


def sources():
    return {p.relative_to(ROOT).as_posix(): parse(p.relative_to(ROOT).as_posix(), p.read_text("utf-8"))
            for base in ("src", "tests", "examples", ".github/diagnostics")
            for p in (ROOT / base).rglob("*.rs")}


@dataclass
class Crate:
    files: set = field(default_factory=set)
    tests: dict = field(default_factory=dict)
    features: set = field(default_factory=set)


def graph(files, root):
    crate = Crate()

    def visit(path, prefix, inherited, ancestors):
        require(path not in ancestors, f"recursive module {path}")
        source = files[path]
        crate.files.add(path)
        features = source.features.copy()
        # These offline tests only inspect fixed metadata or use a synthetic origin.
        if path in {"tests/cache.rs", "tests/download.rs", "tests/admin_contract/releases.rs",
                    "tests/admin_contract/upgrades_contract.rs", "tests/upgrade_receipt_contract.rs"}:
            features.discard("official_programs")
        crate.features.update(features)
        inherited += tuple(source.crate_cfg)
        for names, cfg, ignores, index in source.tests:
            name = "::".join(prefix + names)
            crate.tests[name] = (path, inherited + cfg, ignores, index)
        for names, cfg, module, explicit, rust in source.edges:
            base = Path(path).parent
            if module and (not explicit or names) and path != root and Path(path).name != "mod.rs":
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
                visit(child, prefix + suffix, inherited + cfg, ancestors | {path})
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
        if line == " " * (indent - 2) + "steps:":
            in_steps = True
        if not in_steps or not line.startswith(" " * indent + "- "):
            continue
        fields = [line[indent + 2:]]
        while i < len(lines) and (not lines[i].strip() or lines[i].startswith(" " * (indent + 2))):
            fields.append(lines[i][indent + 2:])
            i += 1
        name = ""
        commands = []
        options = []
        for j, field_line in enumerate(fields):
            if field_line.startswith("name: "):
                name = field_line[6:]
            elif field_line.startswith("run: "):
                run = field_line[5:]
                if run in ("|", "|-", ">", ">-"):
                    body = []
                    for sub in fields[j + 1:]:
                        if sub and not sub.startswith("  "):
                            break
                        body.append(sub[2:])
                    run = (" " if run.startswith(">") else "\n").join(body)
                run = re.sub(r"[\\`]\n\s*", " ", run)
                commands.extend(s.strip() for s in run.splitlines()
                                if s.strip() and not s.lstrip().startswith("#"))
            elif field_line and not field_line.startswith((" ", "#")):
                options.append(field_line)
        yield job, Step(name, commands, options)


def selectors(workflows, manifest, policy, crates):
    valid = {}
    for kind in ("test", "example"):
        valid[kind] = {p.stem for p in (ROOT / (kind + "s")).glob("*.rs")}
        for target in manifest[kind]:
            name = target["name"]
            path = target.get("path", f"{kind}s/{name}.rs")
            require((ROOT / path).is_file(), f"missing {kind} {path}")
            valid[kind].add(name)
    selected = defaultdict(set)
    jobs = defaultdict(list)
    bindings = {}
    for workflow, text in workflows.items():
        if workflow in ("quality.yml", "cross-os-contracts.yml", "repo-hygiene.yml"):
            require(not re.search(r"^    (?:if|continue-on-error):", text, re.M),
                    f"{workflow}: conditional or optional job")
        if workflow == "cross-os-contracts.yml":
            require("        runner: [ubuntu-latest, macos-15, windows-2025]" in text.splitlines()
                    and "    runs-on: ${{ matrix.runner }}" in text.splitlines(), "offline OS matrix")
        for job, step in steps(text, workflow == "action.yml"):
            key = workflow, job
            jobs[key].append(step)
            copies = policy["copies"].get(workflow, {}).get(job, {})
            consumer = False
            for line in step.lines:
                if line.startswith(("cp ", "Copy-Item ")) and "examples/" in line:
                    _, src, dst = shlex.split(line)
                    require(copies.get(dst) == src and (ROOT / src).is_file(), f"{key}: invalid copy {dst}")
                    bindings.setdefault(key, {})[dst] = src
                if line.startswith("run_consumer_test "):
                    args = shlex.split(line)
                    require(consumer and args[1] in crates and args[2] in crates[args[1]].tests,
                            f"{key}: invalid consumer {line}")
                    selected[key].add(args[1])
                    continue
                if not re.search(r"\s--(?:test-target|test|example)(?:[=\s]|$)", line):
                    continue
                isolated = "run-isolated-engine-tests.py" in line
                if line.startswith("python .github/scripts/verify-acceptance-node.py "):
                    continue
                require(isolated or re.search(r'\bcargo\b|\$VERYSYNC_CARGO', line),
                        f"{key}: unresolved selector command {line}")
                args = shlex.split(line, comments=True)
                for i, arg in enumerate(args):
                    if arg == "--":
                        break
                    flag, equal, name = arg.partition("=")
                    if flag not in ("--test", "--example", "--test-target"):
                        continue
                    if not equal:
                        name = args[i + 1]
                    if name == "$target" and workflow == "package-compatibility.yml":
                        require(flag == "--test" and 'local target="$1" test_name="$2" log="$proof/$1.log"' in step.lines
                                and "run_consumer_test() {" in step.lines and args[i + 2] == "$test_name",
                                "invalid consumer dispatch")
                        consumer = True
                        continue
                    kind = "example" if flag == "--example" else "test"
                    if kind == "example" and f"examples/{name}.rs" in copies:
                        require(bindings.get(key) == copies, f"{key}: missing prior diagnostic copy")
                    else:
                        require(name in valid[kind], f"{key}: unresolved {flag} {name}")
                    if kind == "test" and "test" in args and line.startswith("cargo "):
                        if workflow in ("quality.yml", "cross-os-contracts.yml", "engine-tests.yml"):
                            require("--no-run" not in args and "||" not in args, f"{name}: inactive test")
                            if name in ("cache", "download"):
                                require("--features" in args and "download" in args[args.index("--features") + 1].split(","),
                                        f"{name}: inactive download gate")
                        selected[key].add(name)
    expected = {(w, j): copies for w, spec in policy["copies"].items() for j, copies in spec.items()}
    require(bindings == expected, "missing diagnostic copies")
    same(selected["package-compatibility.yml", "package"],
         {"control_contract", "control_reliability_engine", "upgrade_receipt_contract"}, "package consumers")
    return jobs, selected


def mandatory(jobs, key, name, options):
    matches = [step for step in jobs[key] if step.name == name]
    require(len(matches) == 1 and matches[0].options == options, f"{key}: require one unconditional {name}")
    return matches[0].lines


def examples(jobs, files):
    for job, version in (("quality", "1.99.1"), ("msrv", "1.89.0"), ("cross-os-offline", "1.99.1")):
        cross = job == "cross-os-offline"
        workflow = "cross-os-contracts.yml" if cross else "quality.yml"
        name = "Verify offline platform contracts" if cross else "Verify example unit tests"
        lines = mandatory(jobs, (workflow, job), name, ["shell: bash"])
        require(lines[0] == "set -eo pipefail", f"{job}: require pipefail")
        expected = ["unset VERYSYNC_RECEIPT_TEST_STORE VERYSYNC_RECEIPT_TEST_ID"]
        for var in ("gui", "receipt"):
            expected.append(var + '=$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/vs-examples.XXXXXX")')
            cleanup = '"$gui"' if var == "gui" else '"$gui" "$receipt"'
            expected.append(f"trap 'rm -f {cleanup}' EXIT")
        for target, var in (("gui_listener_recovery", "gui"), ("receipt_retention", "receipt")):
            tests = graph(files, f"examples/{target}.rs").tests
            require(len(tests) == 2, f"{target}: expected two unit tests")
            flags = " --offline" if cross else ""
            expected.append(f'cargo +{version} test --example {target} --locked{flags} '
                            f'-- --test-threads=1 | tee "${var}"')
            expected.append(f'python3 -B -S .github/scripts/run-native-shard.py --verify-libtest-log "${var}" '
                            '--expect-passed 2' + ''.join(f' --expect-test {test}' for test in tests))
        require(lines[-len(expected):] == expected, f"{job}: invalid example execution or verification")
        if cross:
            require(not any(line.startswith(("set +", "exit ", "return ")) for line in lines),
                    "cross-os: example checks bypassed")
        else:
            require(lines[1:] == expected, f"{job}: unexpected example commands")


def diagnostics(jobs, files):
    for kind in ("inventory", "hygiene"):
        lines = mandatory(jobs, ("repo-hygiene.yml", "hygiene"), f"Check test {kind}", [])
        require(lines == [f"python3 -B -S .github/scripts/check-test-{kind}.py"], f"invalid {kind} step")
    examples(jobs, files)

    def commands(workflow, job):
        return [line for step in jobs[workflow, job] for line in step.lines]

    catalog = commands("engine-tests.yml", "artifact-catalog")
    require(len(graph(files, "tests/fixtures/prepare_engine.rs").tests) == 2 and
            any(line.startswith("cargo +1.89.0 test --example prepare_engine --features engine-tests,download --locked | tee ")
                for line in catalog), "missing preparation tests")
    require("python -B .github/resource-intel-bounds/test_gate.py" in commands("resource-collection.yml", "intel")
            and (GITHUB / "resource-intel-bounds/test_gate.py").is_file(), "missing resource test_gate")
    discovery = f"python3 -B -m unittest discover -s {WIRE} -p test_receive_headers.py"
    tree = ast.parse((ROOT / WIRE / "test_receive_headers.py").read_bytes())
    methods = {fn.name for cls in tree.body if isinstance(cls, ast.ClassDef)
               and any(ast.unparse(base) == "unittest.TestCase" for base in cls.bases)
               for fn in cls.body if isinstance(fn, ast.FunctionDef) and fn.name.startswith("test_")}
    require(len(methods) == 2 and discovery in commands("windows-sdk-wire.yml", "fixture"),
            "missing receive header tests")
    wire = graph(files, WIRE + "/paired_wire.rs")
    peer = graph(files, PEER + "/src/lib.rs")
    require(len(wire.tests) == 3 and len(peer.tests) == 2, "diagnostic test counts")
    for path, source in files.items():
        if path.startswith(".github/diagnostics/") and source.tests:
            require(path in wire.files | peer.files, f"uncovered diagnostic {path}")
    for job in ("native-wire", "fixture", "sender"):
        arm = job == "native-wire"
        lines = commands("windows-arm64-sdk-wire.yml" if arm else "windows-sdk-wire.yml", job)
        pending = set()
        verified = set()
        for line in lines:
            if line.startswith("cargo ") and " test " in line:
                require(not pending, f"{job}: unverified diagnostic log")
                if "--lib --manifest-path $peer" in line:
                    require(f"$peer = '{PEER}/Cargo.toml'" in lines, "unbound peer manifest")
                    pending = set(peer.tests)
                elif "--example paired_wire" in line:
                    pending = {n for n in wire.tests if arm or "::" not in n}
            if line.startswith(("python ", "python3 ")) and "--verify-libtest-log" in line:
                actual = set(re.findall(r"--expect-test ([\w:]+)", line))
                same(actual, pending, f"{job} diagnostic tests")
                verified.update(actual)
                pending = set()
        require(not pending and len(verified) == (5 if arm else 1), f"{job}: incomplete wire evidence")


def check_targets(crates, files, policy, manifest, cases, jobs, selected):
    same(set(policy), set(crates), "test targets")
    declared = {t["name"]: t for t in manifest["test"]}
    require(len(declared) == len(manifest["test"]), "duplicate Cargo test")
    for target in manifest["example"]:
        if target["name"] in ("prepare_engine", "native_folder_opener"):
            require("engine-tests" in target.get("required-features", []) and
                    target["path"] == f"tests/fixtures/{target['name']}.rs", "fixture feature or path")
    require({"prepare_engine", "native_folder_opener"} <= {t["name"] for t in manifest["example"]},
            "missing fixture examples")
    filters = defaultdict(set)
    kinds = set()
    for case in cases:
        kinds.add(case["kind"])
        if case["kind"] in ("isolated_cargo_test", "bounded_disk_full"):
            target = case["target"]
            require(target in crates and policy[target]["layer"] == "live-engine",
                    f"invalid native shard target {target}")
            filters[target].add(case.get("test_filter", ""))
    for name, crate in crates.items():
        spec = policy[name]
        path = f"tests/{name}.rs"
        engine = bool(crate.features)
        require(spec["packaged"] == (not engine and name != "admission_fixture"), f"{name}: packaging policy")
        if engine:
            require(name in declared and declared[name]["path"] == path and
                    "engine-tests" in declared[name].get("required-features", []), f"{name}: engine-tests required")
        else:
            require(name not in declared, f"{name}: offline test cannot be feature gated in Cargo")
        require(crate.tests and type(spec["packaged"]) is bool, f"{name}: empty or missing packaging policy")
        download = 'feature="download"' in files[path].crate_cfg
        require(download == (name in {"cache", "download"}), f"{name}: download crate gate")
        if not engine:
            for job in ("quality", "msrv"):
                require(name in selected["quality.yml", job], f"{name}: missing {job} execution")
            cross = name in selected["cross-os-contracts.yml", "cross-os-offline"]
            require(spec["layer"] == ("cross-os-offline" if cross else "pure-logic"),
                    f"{name}: offline layer mismatch")
            continue
        driver = spec.get("driver")
        if name == "download_catalog":
            require(spec["layer"] == "pure-logic" and driver == "engine-tests.yml:artifact-catalog"
                    and name in selected["engine-tests.yml", "artifact-catalog"], "missing static catalog")
            continue
        require(spec["layer"] == "live-engine", f"{name}: wrong layer")
        if name in ("lifetime_probes", "windows_lifetime_probes"):
            require(driver == "native-shards.json:lifetime_probe" and "lifetime_probe" in kinds,
                    f"{name}: missing lifetime driver")
        elif name == "resource_usage_engine":
            require(driver == "resource-collection.yml" and all(
                name in selected[driver, job] for job in ("collect", "intel")), "resource driver")
        else:
            require(filters[name], f"{name}: no native shard")
            if name == "network":
                script = spec["additional_driver"]
                require(script == "run-official-tracker-test.py" and any(
                    line.startswith(f"python .github/scripts/{script} ")
                    for (w, _), group in jobs.items() if w == "upstream-live-probes.yml"
                    for step in group for line in step.lines), "missing tracker workflow")
                commands = python_commands((GITHUB / "scripts" / script).read_text("utf-8"))
                for cmd in commands:
                    if cmd.startswith("command = ["):
                        match = re.search(r"'--test', 'network', '([\w:]+)'", cmd)
                        if match:
                            filters[name].add(match[1])
            if name == "ldap_trusted_ca_engine":
                workflow = spec["additional_driver"]
                require(workflow == "upstream-live-probes.yml" and any(
                    line.startswith("python .github/scripts/run-isolated-engine-tests.py ")
                    and "--test-target ldap_trusted_ca_engine " in line and "--test-filter live_public_ca_ " in line
                    for (w, _), group in jobs.items() if w == workflow for step in group for line in step.lines
                ), "LDAP live filter")
                filters[name].add("live_public_ca_")
            for selector in filters[name]:
                require(any(selector in test for test in crate.tests), f"{name}: stale filter {selector}")
            for test in crate.tests:
                require(any(selector in test for selector in filters[name]), f"{name}: uncovered {test}")
        if name == "control_reliability_engine":
            require(spec["consumer"] == "package-compatibility.yml" and
                    name in selected[spec["consumer"], "package"], "missing offline package consumer")
        if name == "configuration_engine":
            require(spec["offline_module"] == "gui_write_tests" and
                    any(test.startswith("gui_write_tests::") for test in crate.tests), "missing GUI controls")
    same(set(declared), {n for n, c in crates.items() if c.features}, "Cargo engine targets")


def projections(crates, policy, includes, resource_workflow):
    resource = crates["resource_usage_engine"].files - {"tests/resource_usage_engine.rs"}
    require("      - tests/resource_usage_engine.rs" in resource_workflow.splitlines(), "resource workflow root")
    paths = set(re.findall(r"^      - (tests/common/.*\.rs)$", resource_workflow, re.M))
    same(resource, {p for p in RESOURCE if p.startswith("tests/common/")}, "resource inputs")
    same(resource, paths, "resource workflow")
    expected = set()
    for name, spec in policy.items():
        if spec["packaged"]:
            expected.update(crates[name].files)
    packaged = set()
    for pattern in includes:
        pattern = pattern.lstrip("/")
        if pattern.startswith("tests/") or pattern == "tests":
            for path in ROOT.glob(pattern):
                matches = path.rglob("*") if path.is_dir() else [path]
                packaged.update(p.relative_to(ROOT).as_posix() for p in matches if p.is_file())
        else:
            require(not re.search(r"[*?\[]", pattern.split("/")[0]), "unbounded package root")
    same(packaged, {p for p in expected if p.startswith("tests/")}, "packaged tests")
    for path in expected - packaged:
        require(any(ROOT / path in ROOT.glob(pattern.lstrip("/")) for pattern in includes),
                f"missing packaged dependency {path}")


def subprocess_caller(source, name):
    items = source.items
    short = name.split("::")[-1]
    quoted = f'"{name}"'
    parents = []
    for names, _, ignores, index in source.tests:
        if not ignores and names[-1] != short:
            start = items.index("{", index)
            parents.append("".join(items[start:closing(items, start)]))
    for i, item in enumerate(items):
        if item != "Command" or items[i + 1:i + 5] != [":", ":", "new", "("]:
            continue
        start = closing(items, i + 4) + 1
        if items[start:start + 4] != [".", "args", "(", "["]:
            continue
        stop = closing(items, start + 2)
        args = items[start + 4:stop - 1]
        if not {'"--ignored"', '"--exact"'}.issubset(args):
            continue
        if quoted not in args and not ("CHILD" in args and
                f"constCHILD:&str={quoted};" in "".join(items[:i])):
            continue
        chain = "".join(items[i:items.index(";", stop)])
        if not re.search(r"\.(?:spawn|output)\(\)", chain):
            continue
        if "current_exe()" not in chain and "lettest_binary=std::env::current_exe()?;" not in "".join(items[:i]):
            continue
        if any(chain.split(".output()")[0] in body for body in parents):
            return True
        helper = {"control_receipt_child": "Actor::start", "upgrade_receipt_child": "UpgradeActor::new"}.get(short)
        if helper:
            owner, method = helper.split("::")
            before = "".join(items[:i])
            if f"impl{owner}{{fn{method}(" in before and any(helper + "(" in body for body in parents):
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
                   for c in cases) and any(cmd.startswith("if args.blocked_upgrade_check:\n    command += ['--ignored']")
                                           for cmd in commands)
    prefix = "command = [" if entry["match"] == "prefix" else "isolate_child(["
    return any(cmd.startswith(prefix) and repr(selector) in cmd and "'--ignored'" in cmd for cmd in commands)


def check_ignored(files, crates, entries, cases):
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
        elif entry["caller_kind"] == "subprocess":
            require(caller in crates[target].files and entry["match"] == "exact"
                    and subprocess_caller(files[caller], name), f"{name}: missing parent launch")
        else:
            require(entry["caller_kind"] == "driver" and driver(entry, cases), f"{name}: missing driver")
    same(manual, set(MANUAL), "manual witnesses")


def inventory(data):
    require(data.isascii() and b"\r" not in data and b"\0" not in data, "inventory requires English LF text")
    policy = json.loads(data.decode("utf-8"))
    require(json.dumps(policy, ensure_ascii=False).isascii(), "inventory requires English strings")
    return policy


def inputs():
    workflows = {p.name: p.read_text("utf-8") for p in (GITHUB / "workflows").glob("*.yml")}
    workflows["action.yml"] = (GITHUB / "actions/prepare-native-shard/action.yml").read_text("utf-8")
    return (sources(), inventory((GITHUB / "test-inventory.json").read_bytes()),
            tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8")),
            json.loads((GITHUB / "native-shards.json").read_bytes()), workflows)


def check(files, policy, manifest, shards, workflows):
    crates = {Path(path).stem: graph(files, path) for path in files
              if path.startswith("tests/") and path.count("/") == 1}
    cases = [case for shard in shards["shards"] for case in shard["cases"]]
    jobs, selected = selectors(workflows, manifest, policy, crates)
    check_targets(crates, files, policy["targets"], manifest, cases, jobs, selected)
    projections(crates, policy["targets"], manifest["package"]["include"], workflows["resource-collection.yml"])
    check_ignored(files, dict(crates, lib=graph(files, "src/lib.rs")), policy["ignored"], cases)
    diagnostics(jobs, files)


if __name__ == "__main__":
    try:
        check(*inputs())
    except (ValueError, KeyError, IndexError, OSError) as error:
        sys.exit(f"Test inventory failed: {error}")
