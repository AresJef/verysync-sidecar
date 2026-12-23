"""Check socket allocation and channel assertions in the current Rust test tree."""
from pathlib import Path
import re
import sys

from release_domains import CLOSE, tokens

ROOT = Path(__file__).resolve().parents[2]
ALLOCATORS = {
    "bind_loopback_excluding_default": ("TcpListener", "listener", "!= 18886"),
    "bind_udp_loopback": ("UdpSocket", "socket", ", 18886 | 21027"),
}


def end(items, start):
    stack = [CLOSE[items[start]]]
    for i in range(start + 1, len(items)):
        if items[i] in CLOSE:
            stack.append(CLOSE[items[i]])
        elif items[i] == stack[-1]:
            stack.pop()
            if not stack:
                return i
    raise ValueError(f"unclosed group at token {start}")


def controlled_bindings(items):
    allowed = set()
    seen = set()
    for i, word in enumerate(items):
        if word != "fn" or items[i + 1] not in ALLOCATORS:
            continue
        name = items[i + 1]
        if name in seen:
            raise ValueError(f"duplicate allocator {name}")
        seen.add(name)
        kind, variable, exclusion = ALLOCATORS[name]
        start = items.index("{", i)
        stop = end(items, start)
        prefix = "std::net::" if kind == "UdpSocket" else ""
        check = "if !matches!(" if kind == "UdpSocket" else "if "
        suffix = ")" if kind == "UdpSocket" else ""
        expected = list(tokens(
            f"let {variable} = {prefix}{kind}::bind((Ipv4Addr::LOCALHOST, 0))?;"
            f"{check}{variable}.local_addr()?.port() {exclusion}{suffix} {{ return Ok({variable}); }}"
        ))
        for j in range(start, stop):
            if items[j:j + len(expected)] == expected:
                allowed.add(j + expected.index(kind))
                break
        else:
            raise ValueError(f"{name} must exclude default ports before returning")
    return allowed


def ephemeral(args):
    for i, word in enumerate(args):
        if re.search(r':0"#*$', word):
            return True
        if word != "(" or i == 0 or args[i - 1] not in ("(", ",", "[", "{", "&"):
            continue
        # Only a tuple expression can supply an address pair. Constructor
        # argument lists can end in unrelated zeros (IPv6 flow and scope).
        stop = end(args, i)
        j = i + 1
        commas = []
        while j < stop:
            if args[j] in CLOSE:
                j = end(args, j)
            elif args[j] == "," and j != stop - 1:
                commas.append(j)
            j += 1
        if len(commas) != 1:
            continue
        port = args[commas[0] + 1:stop]
        if port[-1:] == [","]:
            port.pop()
        while port[:1] == ["("] and end(port, 0) == len(port) - 1:
            port = port[1:-1]
        if len(port) == 1 and port[0] in {"0", "0u16", "0_u16"}:
            return True
    return False


def check(path, source):
    items = list(tokens(source))
    allowed = controlled_bindings(items) if path == "tests/common/net.rs" else set()
    for i, word in enumerate(items):
        if word in ("TcpListener", "UdpSocket") and items[i + 1:i + 5] == [":", ":", "bind", "("]:
            if i not in allowed and ephemeral(items[i + 4:end(items, i + 4) + 1]):
                raise ValueError(f"{path}: use the controlled loopback allocator at token {i}")
        elif word == "assert_ne" and items[i + 1] == "!":
            args = items[i + 3:end(items, i + 2)]
            if any(value.replace("_", "") in ("18886", "18886u16") for value in args):
                raise ValueError(f"{path}: default port assertion at token {i}")
        elif word == "try_recv" and items[i + 1:i + 4] == ["(", ")", "."]:
            if items[i + 4] in ("is_err", "unwrap_err", "expect_err") and items[i + 5] == "(":
                raise ValueError(f"{path}: distinguish empty and disconnected at token {i}")


if __name__ == "__main__":
    try:
        for file in sorted((ROOT / "tests").rglob("*.rs")):
            check(file.relative_to(ROOT).as_posix(), file.read_text(encoding="utf-8"))
    except ValueError as error:
        sys.exit(str(error))
