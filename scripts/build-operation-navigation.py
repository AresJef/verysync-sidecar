#!/usr/bin/env python3
"""Bind every operation ID to the frozen guide, exact public declarations and observed cases."""
import argparse
import csv
import json
from pathlib import Path
import re
import subprocess


RC20 = "53949e7d84957c40304d717bb3cc2d28c4e1ec46"
INDEX = "docs/public/sdk-operations.md"
DECLARATION = re.compile(r"^[ \t]*pub (?:(?:async|const|unsafe) )*fn ([a-zA-Z0-9_]+)\b",
                         re.MULTILINE)
IMPL_START = re.compile(r"^[ \t]*impl\b", re.MULTILINE)
TYPE_PATH = re.compile(r"\w+(?:::\w+)*")
NON_CODE = re.compile(r"""//[^\n]*|/\*|r(?P<hash>\#*)"(?s:.*?)"(?P=hash)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\n])'""")
BLOCK_COMMENT = re.compile(r"/\*|\*/")
ADDITIONS = {
    "01": ["observe_current_upgrade_program", "request_evidence"],
    "03": ["start_detailed"],
    "53": ["save_local_sync_receipt"],
}
ENTRY_CORRECTIONS = {"ManagedInstance::connect_existing": "ManagedOptions::connect_existing"}
ADDED_SUMMARIES = {
    "01": "src/managed/upgrade_installation.rs",
    "05": "src/managed/shutdown.rs",
    "07": "src/managed/restart.rs",
    "11": "src/gui_session.rs",
    "12": "src/gui_session.rs",
    "14": "src/client/gui_listener.rs",
    "16": "src/configuration/snapshot.rs",
    "18": "src/official_account.rs",
    "20": "src/folders.rs",
    "21": "src/folders.rs",
    "22": "src/folders.rs",
    "23": "src/folders.rs",
    "26": "src/client/device_recovery.rs",
    "30": "src/operations.rs",
    "31": "src/delivery.rs",
    "32": "src/selective.rs",
    "40": "src/file_transfers.rs",
    "42": "src/file_transfers.rs",
    "44": "src/file_mutations.rs",
    "45": "src/file_mutations.rs",
    "46": "src/file_mutations.rs",
    "48": "src/file_history.rs",
    "50": "src/local_sync_workflows.rs",
    "53": "src/local_sync_workflows.rs",
    "54": "src/local_sync_workflows.rs",
    "66": "src/delivery.rs",
}
SUMMARY_OWNERS = {
    "11": {"GuiLogoutReport"},
    "12": {"GuiCredentialWorkflowReport"},
    "20": {"FolderConfigurationReport"},
    "21": {"FolderConfigurationReport"},
    "22": {"FolderConfigurationReport"},
    "23": {"FolderUnregistrationReport"},
    "40": {"VerifiedDownloadReport"},
    "42": {"VerifiedUploadReport"},
    "44": {"ResourceRelocationReport"},
    "45": {"ResourceRelocationReport"},
    "46": {"ResourceRemovalReport"},
    "50": {"LocalSyncRegistrationReport", "LocalSyncRegistrationChangeReport"},
    "53": {"LocalSyncRunReport"},
    "54": {"LocalSyncRunControlReport"},
}
RELEVANT_OWNERS = {
    "set_gui_auth_mode": {"Client", "ManagedInstance"},
    "generate_share": {"Client", "LocalApiClient"},
    "validate_share_key": {"Client", "LocalApiClient"},
    "version": {"Client", "GuiSession", "LocalApiClient"},
    "system_status": {"Client", "GuiSession", "LocalApiClient"},
    "raw": {"LocalApiClient"},
}


def code_only(content):
    """Mask Rust comments and literals without shifting the source locations."""
    parts = []
    cursor = 0
    while match := NON_CODE.search(content, cursor):
        end = match.end()
        if match[0] == "/*":
            depth = 1
            while depth and (delimiter := BLOCK_COMMENT.search(content, end)):
                depth += 1 if delimiter[0] == "/*" else -1
                end = delimiter.end()
            if depth:
                raise ValueError("Unterminated Rust block comment")
        parts.append(content[cursor:match.start()])
        parts.append(re.sub(r"[^\n]", " ", content[match.start():end]))
        cursor = end
    parts.append(content[cursor:])
    return "".join(parts)


def header_end(code, start):
    """Find the declaration delimiter outside arguments and generic expressions."""
    stack = []
    closers = {"(": ")", "[": "]", "<": ">", "{": "}"}
    for offset in range(start, len(code)):
        char = code[offset]
        if not stack and char in "{;":
            return offset
        if char in closers:
            stack.append(closers[char])
        elif stack and char == stack[-1]:
            if char != ">" or code[offset - 1] != "-":
                stack.pop()
    raise ValueError("Unterminated Rust declaration")


def impl_owner(header):
    header = header.strip()
    if header.startswith("<"):
        depth = 0
        for index, char in enumerate(header):
            if char == "<":
                depth += 1
            elif char == ">" and header[index - 1] != "-":
                depth -= 1
                if depth == 0:
                    header = header[index + 1:].lstrip()
                    break
    # A trait impl cannot contribute public inherent methods. Avoid treating its
    # trait name as the type merely because a later declaration follows it.
    if re.search(r"\bfor\b", header.split("where", 1)[0]):
        return None
    path = TYPE_PATH.match(header)
    return path[0].split("::")[-1] if path else None


def impl_scopes(code):
    owners = {}
    for match in IMPL_START.finditer(code):
        open_brace = header_end(code, match.end())
        owner = impl_owner(code[match.end():open_brace])
        if owner and code[open_brace] == "{":
            owners[open_brace] = owner
    scopes = []
    stack = []
    for brace in re.finditer(r"[{}]", code):
        position = brace.start()
        if brace[0] == "{":
            stack.append(position)
        else:
            if not stack:
                raise ValueError("Unbalanced Rust closing brace")
            opener = stack.pop()
            if opener in owners:
                scopes.append((opener, position, owners[opener]))
    if stack:
        raise ValueError("Unbalanced Rust opening brace")
    return sorted(scopes, reverse=True)


def source_index(source):
    output = {}
    for file in sorted((source / "src").rglob("*.rs")):
        content = file.read_text(encoding="utf-8")
        code = code_only(content)
        path = file.relative_to(source).as_posix()
        owners = impl_scopes(code)
        for match in DECLARATION.finditer(code):
            start = match.start()
            end = header_end(code, match.end())
            signature = " ".join(content[start:end + (code[end] == ";")].split())
            row = {"path": path, "line": content.count("\n", 0, start) + 1,
                   "signature": signature}
            owner = next((owner for opening, closing, owner in owners
                          if opening < start < closing), None)
            if owner:
                row["nearby_impl"] = owner
            output.setdefault(match[1], []).append(row)
    relay = (source / "src/preferences.rs").read_text(encoding="utf-8").splitlines()
    variant = [(line, text.strip().rstrip(",")) for line, text in enumerate(relay, 1)
               if re.match(r"\s+RelayServer\(.*RelayServerPatch", text)]
    if len(variant) != 1:
        raise ValueError("Cannot authenticate the relay-server preference variant.")
    output["PreferenceChange::RelayServer"] = [{
        "path": "src/preferences.rs", "line": variant[0][0], "signature": variant[0][1],
    }]
    return output


def reference_sources(entries, definitions):
    resolved = {}
    for entry in entries:
        key = entry if entry in definitions else entry.split("::")[-1]
        owners = RELEVANT_OWNERS.get(key)
        if "::" in entry and entry != key:
            owners = {entry.split("::")[0]}
        found = [row for row in definitions.get(key, [])
                 if owners is None or row.get("nearby_impl") in owners]
        if not found:
            raise ValueError(f"Missing public source declaration for {entry}")
        resolved[entry] = found
    return resolved


def examples_for_cells(cells):
    examples = {}
    for cell in cells:
        selected = []
        for role in ("native", "controlled"):
            match = next((test for test in cell["tests"] if test["role"] == role), None)
            if match:
                selected.append({key: match[key] for key in ("role", "name", "line", "log")})
        if not selected:
            raise ValueError(f"{cell['id']} has no observed cases on {cell['platform']}")
        examples[cell["platform"]] = {
            "state": cell["state"], "run": cell["run"], "attempt": cell["attempt"],
            "job": cell["job"], "zip": cell["zip"], "case_examples": selected,
        }
    return examples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("source", "candidate", "coverage", "strengthened", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--verify", type=Path, help="check another index against the frozen sources")
    args = parser.parse_args()
    identity = json.loads((args.candidate / "candidate.json").read_bytes())
    actual_sha = subprocess.check_output(["git", "-C", args.source, "rev-parse", "HEAD"],
                                         text=True).strip()
    if identity["source"] != actual_sha:
        raise ValueError("The reader index uses a different source revision.")
    edited = set(subprocess.check_output(["git", "-C", args.source, "diff", "--name-only",
                                          RC20, "HEAD"], text=True).splitlines())
    definitions = source_index(args.source)
    lines = (args.source / INDEX).read_text(encoding="utf-8").splitlines()
    actual = {}
    for number, content in enumerate(lines, 1):
        if match := re.fullmatch(r"\| (\d{2}) \| (.*?) \| (.*?) \|", content):
            actual[match[1]] = {"line": number, "entry": match[2], "reader_result": match[3]}
    with (args.candidate / "coverage-requirements.tsv").open(encoding="utf-8", newline="") as stream:
        plan = list(csv.DictReader(stream, delimiter="\t"))
    coverage = {row["id"]: row for row in json.loads(args.coverage.read_bytes())}
    strengthened = {row["id"]: row for row in json.loads(args.strengthened.read_bytes())}
    if list(actual) != [row["编号"] for row in plan] or coverage.keys() != actual.keys():
        raise ValueError("The reader and runtime indexes do not cover the same 74 IDs.")
    if any(row["source"] != identity["source"] or row["crate_sha256"] != identity["candidate_crate_sha256"]
           for row in coverage.values()):
        raise ValueError("Runtime evidence belongs to a different package.")

    result = []
    for row in plan:
        operation = row["编号"]
        doc = actual[operation]
        guide = row["指南维护源"]
        guide_lines = (args.source / guide).read_text(encoding="utf-8").splitlines()
        original_names = row["已有公开入口"].split(" / ")
        names = [ENTRY_CORRECTIONS.get(name, name) for name in original_names]
        source = reference_sources(names + ADDITIONS.get(operation, []), definitions)
        presented_names = re.findall(r"`([a-zA-Z0-9_:]+)`", doc["entry"])
        reference_sources(presented_names, definitions)
        if any(old in doc["entry"] or replacement not in doc["entry"]
               for old, replacement in zip(original_names, names) if old != replacement):
            raise ValueError(f"Reader-facing declaration was not corrected for {operation}")
        summary = ADDED_SUMMARIES.get(operation)
        summary_declarations = [entry for entry in definitions["operation_summary"]
                                if entry["path"] == summary
                                and (operation not in SUMMARY_OWNERS or
                                     entry.get("nearby_impl") in SUMMARY_OWNERS[operation])]
        if summary and (not summary_declarations or summary not in edited):
            raise ValueError(f"Incorrect summary module for {operation}: {summary}")
        highlighted = [i for i, line in enumerate(guide_lines, 1) if any(
            re.search(r"\b" + re.escape(name.split("::")[-1]) + r"\b", line)
            for name in names + ADDITIONS.get(operation, []))]
        guide_title = next((i for i, line in enumerate(guide_lines, 1)
                            if line.startswith("# ")), 1)
        result.append({
            "id": operation, "depth": row["本轮深度"], "goal": row["用户目标"],
            "index": {"path": INDEX, **doc},
            "guide": {"path": guide, "title_line": guide_title, "entry_mentions": highlighted,
                      "changed_since_rc20": guide in edited},
            "published_declarations": source,
            "corrected_plan_entries": {old: new for old, new in zip(original_names, names)
                                       if old != new},
            "new_named_entries": ADDITIONS.get(operation, []),
            "summary_declarations_in_changed_module": summary_declarations,
            "representative_input_and_distinctions": row["验收输入和应区分的结果"],
            "runtime_examples": examples_for_cells(coverage[operation]["platforms"]),
            "dedicated_local_witnesses": strengthened.get(operation, {}).get("witnesses", []),
            "read_only_or_recovery_boundary": row["续查边界（须执行时证明）"],
        })
    if args.verify is not None:
        reported = json.loads(args.verify.read_bytes())
        if [row["id"] for row in reported] != [row["id"] for row in result]:
            raise ValueError("The supplied index does not cover the expected 74 IDs in order.")
        for expected, found in zip(result, reported):
            if expected != found:
                field = next(key for key in expected if expected[key] != found.get(key))
                raise ValueError(f"Operation {expected['id']} disagrees with the frozen {field}.")
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
