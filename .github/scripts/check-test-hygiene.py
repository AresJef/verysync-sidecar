"""Check the current Rust and Python test tree without executing fixtures."""
import ast
from dataclasses import replace
from importlib import import_module
from pathlib import Path
import re
import sys

from release_domains import CLOSE, tokens, tokens_with_lines

inventory = import_module("check-test-inventory")
end = inventory.closing
ROOT = Path(__file__).resolve().parents[2]
TCP = "bind_loopback_excluding_default"
UDP = "bind_udp_loopback"
ALLOCATORS = {
    "tests/common/net.rs": (TCP, UDP),
    "src/internal/mod.rs": (TCP,),
    "examples/acceptance_node.rs": (TCP,),
    ".github/diagnostics/hyperv-wire/paired_wire.rs": (TCP,),
}
RULES = {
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


def unsafe_port(items, i):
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
        return (any("port" in arg for arg in args)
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


def rust_findings(path, text, external=False):
    source = inventory.parse(path, text)
    items = source.items
    lines = [line for _, line in tokens_with_lines(text)]
    findings = []

    def report(index, rule):
        findings.append((path, lines[index] if lines else 1, rule))

    allowed = controlled_bindings(path, items, report)
    whole = path.startswith("tests/") or external or test_cfg(source.crate_cfg)
    context = set()
    if path.startswith("src/") and not whole:
        for block in cfg_blocks(items):
            context.update(block)
    for _, _, _, index in source.tests:
        start = items.index("{", index)
        stop = end(items, start)
        context.update(range(start, stop))
        if not any(item != ";" for item in items[start + 1:stop]):
            report(index, "empty")
        for i in range(start, stop):
            if (items[i] not in ("var", "var_os") or items[i + 1] != "("
                    or items[i - 3:i] != ["env", ":", ":"]):
                continue
            j = end(items, i + 1) + 1
            while j < stop and items[j] not in (";", "{", "}"):
                j += 1
            if j < stop and items[j] == "{":
                body = items[j + 1:end(items, j)]
                # A missing role marker may run the parent fixture before returning.
                if body[:1] == ["return"] and body[1:2] in ([], [";"], ["Ok"], ["("]):
                    report(i, "environment")
    for i, word in enumerate(items):
        active = whole or i in context
        if (active or not path.startswith("src/")) and i not in allowed and unsafe_port(items, i):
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


def python_findings(path, text):
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "skipTest":
            yield path, node.lineno, "skip"
        if isinstance(node, ast.ExceptHandler) and empty(node.body):
            if node.type is None or ast.unparse(node.type) in ("Exception", "BaseException"):
                yield path, node.lineno, "exception"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for decorator in node.decorator_list:
                target = decorator.func if isinstance(decorator, ast.Call) else decorator
                if ast.unparse(target) in ("skip", "unittest.skip"):
                    yield path, decorator.lineno, "skip"
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith("test"):
            continue
        if empty(node.body):
            yield path, node.lineno, "empty"
        for child in ast.walk(node):
            if not isinstance(child, ast.If):
                continue
            if not any(isinstance(part, (ast.Attribute, ast.Name))
                       and ast.unparse(part) in ("os.getenv", "os.environ", "getenv", "environ")
                       for part in ast.walk(child.test)):
                continue
            for stmt in child.body:
                if not isinstance(stmt, ast.Return):
                    continue
                if stmt.value is None or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None):
                    yield path, stmt.lineno, "environment"


def main():
    findings = []
    library = {}
    rust = {}
    for base in ("src", "tests", "examples", ".github/diagnostics"):
        for file in (ROOT / base).rglob("*.rs"):
            path = file.relative_to(ROOT).as_posix()
            rust[path] = file.read_text(encoding="utf-8")
            if base != "src":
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
    for file in (ROOT / ".github").rglob("test_*.py"):
        path = file.relative_to(ROOT).as_posix()
        try:
            findings.extend(python_findings(path, file.read_text(encoding="utf-8")))
        except SyntaxError as error:
            findings.append((path, error.lineno, "syntax"))
    for path, line, rule in sorted(findings):
        print(f"{path}:{line} [{rule}] {RULES[rule]}")
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
