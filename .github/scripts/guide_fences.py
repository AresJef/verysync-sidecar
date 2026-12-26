"""Shared public guide fence classification for both compiler gates."""
import re

FORMER = set("""
getting-started first-success operation-results reopen-receipts operation-diagnostics
managed-instances events long-running-operations sharing devices invitations network
transports relay sync-observation scan-control ignore-patterns scheduling selective-sync
recovery three-node-relay program-sources program-preparation program-cache
program-upgrades file-resources file-transfers file-history configuration
management-authentication official-accounts licenses remote-management
management-transport gui-listener control-observation control-preview control-preflight
target-directories native-helpers native-hardware native-gui-resources
""".split())
MIGRATION = "migration-0.1-to-0.2"
HISTORY = {"text,0.1.1", "text,0.1.2-dev"}
OTHER = {"sh", "toml", "text", "console", "json"}
RUST = {"rust", "rust,no_run", "no_run", "rust,compile_fail", "compile_fail"}


def discover(path, text):
    """Keep the compiler and migration gates limited to Rust and history."""
    for block in discover_all(path, text):
        if block[1] in RUST or block[1] in HISTORY:
            yield block


def discover_all(path, text):
    group = "other"
    if path.stem in FORMER:
        group = "former"
    elif path.stem == MIGRATION:
        group = "migration"
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        match = re.fullmatch(r"(`{3,}|~{3,})(.*)", line)
        if not match:
            if re.search(r"`{3,}|~{3,}", line):
                raise ValueError(f"{path}:{number} unsupported nested code fence")
            if fence:
                body.append(line)
            continue
        marker, tag = match.groups()
        tag = tag.strip()
        if fence:
            if marker != fence or tag:
                raise ValueError(f"{path}:{number} mismatched fence")
            if language in RUST or language in HISTORY:
                if not any(line.strip() for line in body):
                    raise ValueError(f"{path}:{start} empty block")
            yield group, language, start, "\n".join(body)
            fence = None
        else:
            if tag not in RUST | OTHER and not (tag in HISTORY and group == "migration"):
                raise ValueError(f"{path}:{number} unrecognized fence {tag!r}")
            fence, language, start, body = marker, tag, number, []
    if fence:
        raise ValueError(f"{path}:{start} unclosed fence")
