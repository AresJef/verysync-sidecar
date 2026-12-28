"""Check the current Rust and Python test tree without executing fixtures."""
import ast
from dataclasses import replace
from importlib import import_module
from pathlib import Path
import re
import stat
import sys

# Check the import chain before loading any repository code. Keep parent links visible.
ROOT = Path(__file__).absolute().parents[2]
SCRIPTS = ROOT / ".github/scripts"
for helper in (SCRIPTS.parent, SCRIPTS, SCRIPTS / "check-test-inventory.py", SCRIPTS / "release_domains.py",
               SCRIPTS / "run-native-shard.py", SCRIPTS / "libtest_verify.py"):
    info = helper.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        sys.exit(f"{helper.relative_to(ROOT).as_posix()}:1 [link] linked guard input")

from release_domains import CLOSE, tokens, tokens_with_lines

inventory = import_module("check-test-inventory")
end = inventory.closing
TCP = "bind_loopback_excluding_default"
UDP = "bind_udp_loopback"
ALLOCATORS = {
    "tests/common/net.rs": (TCP, UDP),
    "src/internal/mod.rs": (TCP,),
    "examples/acceptance_node.rs": (TCP,),
    ".github/diagnostics/hyperv-wire/paired_wire.rs": (TCP,),
}
RULES = {
    "unsafe_code": "weakened unsafe_code lint -> keep exceptions inside src/managed/native/",
    "link": "linked source path -> use a regular file or directory inside the tree",
    "allocator": "unchecked socket allocation -> bind once per bounded iteration and reject both defaults",
    "port": "uncontrolled test port -> use a controlled loopback allocator",
    "channel": "ambiguous try_recv failure -> distinguish Empty from Disconnected",
    "empty": "empty test -> exercise and verify the contract",
    "environment": "environment bypasses the test -> require the fixture or register a dedicated caller",
    "skip": "unconditional skip -> run the test or register its platform prerequisite",
    "exception": "exception discarded -> check the expected error or propagate it",
    "syntax": "cannot inspect source -> fix the syntax or module graph",
}


def test_cfg(conditions):
    return any(re.search(r"(?:^|[(,])test(?:$|[,)])", c.replace("not(test)", "")) for c in conditions)


def external_tests(files):
    # Removing test edges also removes their transitive helper modules.
    normal = {path: replace(source, edges=[e for e in source.edges if not test_cfg(e[1])])
              for path, source in files.items()}
    return inventory.graph(files, "src/lib.rs").files - inventory.graph(normal, "src/lib.rs").files


def controlled_bindings(path, items, report):
    allowed = set()
    for name in ALLOCATORS.get(path, ()):
        functions = [i for i, word in enumerate(items) if word == "fn" and items[i + 1] == name]
        if len(functions) != 1:
            report(functions[-1] if functions else 0, "allocator")
            continue
        index = functions[0]
        if path == "src/internal/mod.rs":
            module = items.index("test_net")
            if items[module + 1] != "{" or not module < index < end(items, module + 1):
                report(index, "allocator")
                continue
        start = items.index("{", index)
        body = items[start + 1:end(items, start)]
        kind, variable = ("TcpListener", "listener") if name == TCP else ("std::net::UdpSocket", "socket")
        ip = "std::net::Ipv4Addr" if path == "examples/acceptance_node.rs" else "Ipv4Addr"
        loop = list(tokens(
            "for _ in 0..16 {"
            f"let {variable} = {kind}::bind(({ip}::LOCALHOST, 0))?;"
            f"if !matches!({variable}.local_addr()?.port(), 18886 | 21027) {{ return Ok({variable}); }}"
            "}"
        ))
        failure = body[len(loop):]
        if (body[:len(loop)] != loop or body.count("bind") != 1
                or failure[:2] != ["Err", "("] or end(failure, 1) != len(failure) - 1):
            report(index, "allocator")
        else:
            allowed.add(start + 1 + loop.index("bind"))
    return allowed


def arguments(items, start):
    stop = end(items, start)
    result = []
    i = first = start + 1
    while i < stop:
        if items[i] in CLOSE:
            i = end(items, i)
        elif items[i] == ",":
            result.append(items[first:i])
            first = i + 1
        i += 1
    if first < stop:
        result.append(items[first:stop])
    return result


def port_number(expr):
    while expr[:1] == ["("] and end(expr, 0) == len(expr) - 1:
        expr = expr[1:-1]
    if len(expr) == 1:
        return expr[0].replace("_", "").removesuffix("u16")
    return None


def unsafe_address(items, start):
    for i in range(start + 1, end(items, start)):
        if re.search(r':(?:0|18886|21027)(?:/[^"]*)?"#*$', items[i]):
            return True
        if items[i] != "(" or items[i - 1] not in ("(", ",", "[", "{", "&", "new"):
            continue
        if items[i - 1] == "new" and items[i - 4] != "SocketAddr":
            continue
        pair = arguments(items, i)
        if len(pair) == 2 and port_number(pair[1]) in {"0", "18886", "21027"}:
            return True
    return False


def unsafe_port(items, i, ports):
    word = items[i]
    endpoint = word == "http" and items[max(0, i - 3):i] == ["ManagementEndpoint", ":", ":"]
    if (endpoint or word in {"bind", "connect", "connect_timeout", "send_to"}) and items[i + 1:i + 2] == ["("]:
        return unsafe_address(items, i + 1)
    if word in {"SocketAddr", "SocketAddrV4", "SocketAddrV6"} and items[i + 1:i + 5] == [":", ":", "new", "("]:
        args = arguments(items, i + 4)
        port = port_number(args[1]) if len(args) >= 2 else None
        return port in {"18886", "21027"} or (port == "0" and word != "SocketAddr")
    if word == "assert_ne" and items[i + 1:i + 2] == ["!"]:
        args = arguments(items, i + 2)[:2]
        return (any(word in ports or "port" in word.split("_") for arg in args for word in arg)
                and any(port_number(arg) in {"18886", "21027"} for arg in args))
    return False


def cfg_blocks(items):
    for i, word in enumerate(items):
        if word != "#" or items[i + 1:i + 4] != ["[", "cfg", "("]:
            continue
        stop = end(items, i + 1)
        if not test_cfg(["".join(items[i + 4:stop - 1])]):
            continue
        j = stop + 1
        while j < len(items) and items[j] not in (";", "{"):
            if items[j] in CLOSE:
                j = end(items, j)
            j += 1
        if j < len(items) and items[j] == "{":
            yield range(j, end(items, j) + 1)


def reads_environment(items):
    return any(word in ("var", "var_os") and items[i - 3:i] == ["env", ":", ":"]
               and items[i + 1:i + 2] == ["("] for i, word in enumerate(items))


def expression_stop(items, start):
    while start < len(items) and items[start] not in (";", "{", "}"):
        start += 1
    return start


def assigned_name(items, index):
    if items[index + 1:index + 2] in (["="], [">"]):
        return None
    # An explicit type may separate the binding from its initializer.
    start = index - 1
    while start >= 0 and items[start] not in ("let", ";", "{", "}", "="):
        start -= 1
    if start >= 0 and items[start] == "let":
        name = start + 1
        if items[name] == "mut":
            name += 1
        if name < index and items[name].isidentifier() and items[name + 1] in (":", "="):
            return items[name]
    elif index and items[index - 1].isidentifier():
        return items[index - 1]
    return None


def environment_returns(items, index, bindings):
    start = expression_stop(items, index + 1)
    if start == len(items) or items[start] != "{":
        return
    condition = items[index + 1:start]
    if items[index] == "let" and condition[-1:] != ["else"]:
        return
    if not (reads_environment(condition) or bindings.intersection(condition)):
        return
    branches = [start]
    after = end(items, start) + 1
    if items[after:after + 2] == ["else", "{"]:
        branches.append(after + 1)
    for branch in branches:
        # Parent fixtures exercise the contract before returning.
        first = branch + 1
        while items[first] in ("println", "eprintln") and items[first + 1:first + 3] == ["!", "("]:
            semi = end(items, first + 2) + 1
            if items[semi] != ";":
                break
            first = semi + 1
        if items[first] == "return" and items[first + 1] in (";", "}", "Ok", "("):
            yield first


def rust_findings(path, text, external=False):
    source = inventory.parse(path, text)
    items = source.items
    lines = [line for _, line in tokens_with_lines(text)]
    findings = []

    def report(index, rule):
        findings.append((path, lines[index] if lines else 1, rule))

    parts = Path(path).parts
    if parts[:1] == ("src",) and parts[:3] != ("src", "managed", "native") and path.endswith(".rs"):
        for index, word in enumerate(items):
            if word != "#":
                continue
            start = index + 1 + (items[index + 1] == "!")
            if items[start] != "[":
                continue
            for attr in inventory.attributes(items[start + 1:end(items, start)]):
                if attr.startswith(("allow(", "warn(", "expect(")):
                    lints = attr.split("(", 1)[1][:-1].split(",reason=", 1)[0]
                    if {"unsafe_code", "rust::unsafe_code", "::rust::unsafe_code"}.intersection(lints.split(",")):
                        report(index, "unsafe_code")

    allowed = controlled_bindings(path, items, report)
    whole = path.startswith("tests/") or external or test_cfg(source.crate_cfg)
    context = set()
    if path.startswith("src/") and not whole:
        for block in cfg_blocks(items):
            context.update(block)
    test_body = set()
    for _, _, _, index in source.tests:
        start = items.index("{", index)
        stop = end(items, start)
        test_body.update(range(start, stop))
        if not any(item != ";" for item in items[start + 1:stop]):
            report(index, "empty")
    ports = set()
    environment = set()
    scopes = []
    for i, word in enumerate(items):
        if word == "{":
            scopes.append((ports.copy(), environment.copy()))
        elif word == "}" and scopes:
            ports, environment = scopes.pop()
        elif word == "=" and (name := assigned_name(items, i)):
            # Reassignment invalidates the old value in this scope.
            value = items[i + 1:expression_stop(items, i + 1)]
            ports.discard(name)
            environment.discard(name)
            if any(value[k:k + 4] == [".", "port", "(", ")"] for k in range(len(value))):
                ports.add(name)
            if reads_environment(value):
                environment.add(name)
        if i in test_body and word in ("if", "let"):
            for index in environment_returns(items, i, environment):
                report(index, "environment")
        active = whole or i in context or i in test_body
        if (active or not path.startswith("src/")) and i not in allowed and unsafe_port(items, i, ports):
            report(i, "port")
        if active and word == "try_recv" and items[i + 1:i + 4] == ["(", ")", "."]:
            if (items[i + 4] in ("is_err", "unwrap_err", "expect_err")
                    or items[i + 4:i + 10] == ["err", "(", ")", ".", "is_some", "("]):
                report(i, "channel")
    return findings


def empty(body):
    return all(isinstance(stmt, ast.Pass) or
               (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                and (stmt.value.value is Ellipsis or isinstance(stmt.value.value, str)))
               for stmt in body)


def python_environment(body, bindings):
    for stmt in body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    bindings.discard(target.id)
                    if stmt.value and python_env_read(stmt.value):
                        bindings.add(target.id)
        if isinstance(stmt, ast.If):
            names = {part.id for part in ast.walk(stmt.test) if isinstance(part, ast.Name)}
            if python_env_read(stmt.test) or names & bindings:
                for branch in (stmt.body, stmt.orelse):
                    for first in branch:
                        if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
                                and isinstance(first.value.func, ast.Name) and first.value.func.id == "print"):
                            continue
                        if isinstance(first, ast.Return):
                            value = first.value
                            if value is None or (isinstance(value, ast.Constant) and value.value is None):
                                yield first.lineno
                        break
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for field in ("body", "orelse", "finalbody"):
            if children := getattr(stmt, field, None):
                yield from python_environment(children, bindings.copy())
        for handler in getattr(stmt, "handlers", ()):
            yield from python_environment(handler.body, bindings.copy())
        for case in getattr(stmt, "cases", ()):
            yield from python_environment(case.body, bindings.copy())


def python_env_read(expr):
    return any(isinstance(part, (ast.Attribute, ast.Name))
               and ast.unparse(part) in ("os.getenv", "os.environ", "getenv", "environ")
               for part in ast.walk(expr))


def python_findings(path, text):
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.Raise) and node.exc:
            target = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            if ast.unparse(target) in ("SkipTest", "unittest.SkipTest"):
                yield path, node.lineno, "skip"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "skipTest":
            yield path, node.lineno, "skip"
        if isinstance(node, ast.ExceptHandler) and empty(node.body):
            if node.type is None or ast.unparse(node.type) in ("Exception", "BaseException"):
                yield path, node.lineno, "exception"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for decorator in node.decorator_list:
                target = decorator.func if isinstance(decorator, ast.Call) else decorator
                name = ast.unparse(target).removeprefix("unittest.")
                condition = decorator.args[0] if isinstance(decorator, ast.Call) and decorator.args else None
                if name == "skip" or (name in ("skipIf", "skipUnless") and isinstance(condition, ast.Constant)
                                      and bool(condition.value) == (name == "skipIf")):
                    yield path, decorator.lineno, "skip"
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith("test"):
            continue
        if empty(node.body):
            yield path, node.lineno, "empty"
        for line in python_environment(node.body, set()):
            yield path, line, "environment"


def main():
    findings = []
    library = {}
    rust = {}
    for path, file in inventory.test_sources(ROOT, findings):
        if file.suffix == ".py":
            try:
                findings.extend(python_findings(path, file.read_text(encoding="utf-8")))
            except SyntaxError as error:
                findings.append((path, error.lineno, "syntax"))
            continue
        rust[path] = file.read_text(encoding="utf-8")
        if not path.startswith("src/"):
            continue
        try:
            library[path] = inventory.parse(path, rust[path])
        except (ValueError, IndexError):
            findings.append((path, 1, "syntax"))
            del rust[path]
    try:
        external = external_tests(library)
    except (ValueError, KeyError):
        findings.append(("src/lib.rs", 1, "syntax"))
        external = set()
    for path, text in rust.items():
        try:
            findings.extend(rust_findings(path, text, path in external))
        except (ValueError, IndexError):
            findings.append((path, 1, "syntax"))
    for path, line, rule in sorted(findings):
        print(f"{path}:{line} [{rule}] {RULES[rule]}")
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
