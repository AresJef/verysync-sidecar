"""Verify public error types, redaction and fallible API documentation."""
import argparse
from importlib import import_module
from pathlib import Path
import re

from release_domains import literal, tokens_with_lines

public = import_module("check-public-inputs")
ENUMS = set("""
Error ErrorCategory ErrorStage InputIssue LimitResource SafetyRule Precondition ResponseIssue
ChangeKind ObservationIssue ArtifactKind UnsupportedTransportKind RuntimeUnavailableKind
CallbackKind PayloadState ManagedStateLock CheckpointIssue TransportKind
""".split())
DEDICATED = {"admin::GuiLoginError", "managed::ManagedStartError"}
# These hold causal evidence or diagnostics. They are not operation return errors.
EVIDENCE = {"operation::OpaqueError", "operation::CallbackError", "managed::ManagedLogError", "sync::FolderSyncError"}
RETIRED_VARIANTS = set("""
ArchiveRestorePrecondition CacheCorrupt CacheRejected ConfigurationChanged DownloadHttp
DownloadRejected EventGenerationChanged EventSubscriptionFailure InvalidConfiguration
InvalidCredential InvalidEndpoint InvalidFolderId InvalidIdentity InvalidPath OperationWaitCancelled
PathEncoding ProgramRejected ResourceMutationRejected ResourceTransferRejected ResponseTooLarge
ScanObservationLost StateBackupRejected
""".split())
# BatchUnavailable belongs to EventGapReason, never Error.
VARIANT_NAMES = "|".join(sorted(RETIRED_VARIANTS))
EXPLICIT_NAMES = r"Error::(?:" + VARIANT_NAMES + r"|BatchUnavailable)|" + "|".join(sorted(public.RETIRED))
RETIRED = re.compile(r"\b(?:" + EXPLICIT_NAMES + "|" + VARIANT_NAMES + r")\b")
CORE_VARIANTS = set("""
InvalidInput LimitExceeded SafetyRejected PreconditionFailed MutationOutcomeUnknown
InvalidResponse Transport Http Api LocalIo Cancelled Timeout InternalInvariant
""".split())
HELPERS = set("""
Error::category Error::location Error::stage Error::dispatch Error::reply
Error::is_outcome_unknown Error::operation_cause Error::is_transient_read_error
Error::is_access_refused Error::is_timeout Error::is_cancelled Error::is_callback_panic
Error::http_status Error::response Error::process_diagnostic Error::io_error
Error::secondary_error Error::diagnostic_cause admin::GuiLoginError::cause
admin::GuiLoginError::phase admin::GuiLoginError::rejection_body_error
admin::GuiLoginError::session_may_have_been_issued managed::ManagedStartError::cause
managed::ManagedStartError::dispatch
""".split())
EXTERNAL_TYPES = {
    "serde_core::ser::Serializer", "serde_core::de::Deserializer",
    "serde_core::de::Deserialize", "serde_core::ser::Serialize", "serde_json::value::Value",
    "tokio::sync::mpsc::bounded::Sender", "tokio::sync::watch::Receiver", "url::Url",
}


def has_errors_heading(docs):
    fence = None
    comment = False
    section = False
    content = False
    for line in docs.splitlines():
        if fence:
            if re.fullmatch(r" {0,3}" + fence[0] + "{" + str(len(fence)) + r",}\s*", line):
                fence = None
            continue
        if comment:
            if "-->" not in line:
                continue
            comment = False
            line = line.split("-->", 1)[1]
        line = re.sub(r"<!--.*?-->", "", line)
        if "<!--" in line:
            comment = True
            line = line.split("<!--", 1)[0]
        if opening := re.match(r" {0,3}(`{3,}|~{3,})", line):
            fence = opening[1]
        elif re.fullmatch(r" {0,3}#[ \t]+Errors(?:[ \t]+#+)?[ \t]*", line):
            if section and not content:
                return False
            section, content = True, False
        elif section and re.match(r" {0,3}#{1,6}\s", line):
            if not content:
                return False
            section = False
        elif section and line.strip():
            content = True
    return content


def paths(value):
    if isinstance(value, dict):
        if "path" in value:
            yield value["path"]
        for part in value.values():
            yield from paths(part)
    elif isinstance(value, list):
        for part in value:
            yield from paths(part)


def arguments(resolved):
    angle = (resolved.get("args") or {}).get("angle_bracketed", {})
    return [arg["type"] for arg in angle.get("args", []) if "type" in arg]


def expand(value, aliases, stack=(), bindings=None):
    """Expand local aliases with their use-site arguments, including nested aliases."""
    if isinstance(value, list):
        return [expand(part, aliases, stack, bindings) for part in value]
    if not isinstance(value, dict):
        return value
    if bindings and value.get("generic") in bindings:
        return bindings[value["generic"]]
    resolved = value.get("resolved_path", {})
    path = resolved.get("path")
    if path in aliases:
        if path in stack:
            raise ValueError(f"cyclic type alias {path}")
        alias = aliases[path]
        params = alias.get("generics", {}).get("params", [])
        names = [param["name"] for param in params if "type" in param["kind"]]
        args = expand(arguments(resolved), aliases, stack, bindings)
        return expand(alias["type"], aliases, (*stack, path), dict(zip(names, args)))
    return {key: expand(part, aliases, stack, bindings) for key, part in value.items()}


def results(value):
    if isinstance(value, dict):
        resolved = value.get("resolved_path", {})
        # Rustdoc preserves aliases such as core::io::error::Result and
        # core::fmt::Result, including those without explicit type arguments.
        if resolved.get("path", "").split("::")[-1] == "Result":
            yield resolved
        for part in value.values():
            yield from results(part)
    elif isinstance(value, list):
        for part in value:
            yield from results(part)


def approved_error(value):
    resolved = value.get("resolved_path", {})
    path = resolved.get("path")
    if path in {"verysync_sidecar::" + name for name in DEDICATED | {"Error"}}:
        return True
    if path == "alloc::sync::Arc":
        args = arguments(resolved)
        return len(args) == 1 and args[0].get("resolved_path", {}).get("path") == "verysync_sidecar::Error"
    associated = value.get("qualified_path", {})
    trait = (associated.get("trait") or {}).get("path")
    return associated.get("name") == "Error" and trait in {
        "serde_core::ser::Serializer", "serde_core::de::Deserializer"}


def check(symbols):
    errors = []
    aliases = {"verysync_sidecar::" + path: item["signature"]
               for path, item in symbols.items() if item["kind"] == "type_alias"}
    variants = {path.removeprefix("Error::") for path, item in symbols.items()
                if path.startswith("Error::") and item["kind"] == "variant"}
    for name in sorted(CORE_VARIANTS - variants):
        errors.append(f"missing Error::{name}")
    for path in sorted(HELPERS):
        if symbols.get(path, {}).get("kind") != "function":
            errors.append(f"missing helper {path}")
    enums = {path.split("::")[-1] for path, item in symbols.items() if item["kind"] == "enum"}
    for name in sorted(ENUMS - enums):
        errors.append(f"missing classification enum {name}")
    for path in sorted(DEDICATED - {key for key, item in symbols.items() if item["kind"] == "struct"}):
        errors.append(f"missing dedicated error {path}")
    for path, item in symbols.items():
        name = path.split("::")[-1]
        if item["kind"] == "enum" and name in ENUMS and "non_exhaustive" not in item["attrs"]:
            errors.append(f"{path} must be non_exhaustive")
        if name in public.RETIRED or (item["kind"] in {"enum", "struct", "type_alias"}
                and name.endswith("Error") and path not in DEDICATED | EVIDENCE | {"Error"}):
            errors.append(f"unexpected error export {path}")
        if item["kind"] in {"struct", "enum", "union"} and not any(
                impl["path"] == "core::fmt::Debug" for impl in item.get("impls", [])):
            errors.append(f"{path} missing Debug")
        for impl in item.get("impls", []):
            trait = impl["path"].split("::")[-1]
            if trait == "Error" and path not in DEDICATED | EVIDENCE | {"Error"}:
                errors.append(f"unexpected error implementation {path}")
            if trait in {"TryFrom", "FromStr"}:
                key = "Error" if trait == "TryFrom" else "Err"
                error = impl["associated"].get(key) or {}
                if error.get("resolved_path", {}).get("path") != "verysync_sidecar::Error":
                    errors.append(f"{path} {trait} must return verysync_sidecar::Error")
        for ty in paths([item.get("signature"), item.get("impls")]):
            if not ty.startswith(("verysync_sidecar::", "core::", "std::", "alloc::")) and ty not in EXTERNAL_TYPES:
                errors.append(f"{path} exposes {ty}")
        if path == "Error::" + name and name in RETIRED_VARIANTS:
            errors.append(f"retired variant {path}")
        docs = item.get("docs", "")
        if match := RETIRED.search(docs):
            errors.append(f"{path} references retired {match[0]}")
        for variant in re.findall(r"\bError::([A-Z]\w*)\b", docs):
            if variant not in variants:
                errors.append(f"{path} references unknown Error::{variant}")
        # Generic callback bounds describe caller-provided errors, not SDK results.
        signature = item.get("signature", {})
        try:
            expanded = expand(signature.get("sig", signature), aliases)
            associated = [expand(impl.get("associated", {}), aliases) for impl in item.get("impls", [])]
        except ValueError as error:
            errors.append(f"{path} {error}")
            continue
        for result in results([expanded, associated]):
            args = arguments(result)
            if (result["path"] not in {"core::result::Result", "std::result::Result"}
                    or len(args) != 2 or not approved_error(args[1])):
                errors.append(f"{path} returns an unauthorized error type")
        if item["kind"] == "function" and any(results(expanded.get("output"))) and not has_errors_heading(docs):
            errors.append(f"{path} missing # Errors or empty section")
    return errors


def location_errors(source, symbols):
    entries = set()
    for path, item in symbols.items():
        # Lifetime parameters do not specialize a client. Concrete type
        # arguments must stay attached to their methods in location names.
        name = re.sub(r"<'\w+(?:,\s*'\w+)*>", "", path)
        if item["kind"] in {"function", "struct", "enum"}:
            entries.add(name)
            # Free functions can use their unqualified name. Methods retain the owner.
            owner, _, member = name.rpartition("::")
            if owner.islower():
                entries.add(member)
        for impl in item.get("impls", []):
            trait = impl["path"].split("::")[-1]
            if trait in {"FromStr", "TryFrom"}:
                entries.add(name + ("::from_str" if trait == "FromStr" else "::try_from"))
    entries.update("::".join(name.split("::")[-2:]) for name in entries.copy())
    for path in source.rglob("*.rs"):
        items = list(tokens_with_lines(path.read_text(encoding="utf-8")))
        words = [word for word, _ in items]
        for index, (word, line) in enumerate(items):
            if not word.startswith(('"', 'r"', 'r#')):
                continue
            if (words[index - 3:index] == ["context", "!", "("]
                    or words[index - 5:index] == ["ErrorLocation", ":", ":", "new", "("]):
                entry = literal(word)
                if entry not in entries:
                    yield f"{path}:{line} unknown public entry {entry}"


def redaction_errors(source):
    for path in source.rglob("*.rs"):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "[redacted]" in line:
                yield f"{path}:{number} lowercase redaction marker"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=Path)
    args = parser.parse_args()
    errors = list(redaction_errors(public.ROOT / "src"))
    profiles = public.load_index(args.index)
    entries = {}
    for profile, data in profiles.items():
        entries.update(data["symbols"])
        errors.extend(f"{profile} {message}" for message in check(data["symbols"]))
    errors.extend(location_errors(public.ROOT / "src", entries))
    if errors:
        raise SystemExit("\n".join(errors))
    print("Public error contracts passed for minimal, default and all.")


if __name__ == "__main__":
    main()
