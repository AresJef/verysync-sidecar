"""Index public Rust exports and check the typed input boundary."""
import argparse
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

type_name = import_module("check-migration-reconciliation").type_name
ROOT = Path(__file__).resolve().parents[2]
PROFILES = {"minimal": ["--no-default-features"], "default": [], "all": ["--all-features"]}
TOOLCHAIN = "1.99.1"
SCHEMA = 61
CONVERSION_METHODS = {"TryFrom": "try_from", "FromStr": "from_str"}
PRIVATE = set("""
ResourceTransferOptions StateCopyPolicy LocalApiHistoryFilter PinnedProgramSpec
RestoreFileExpectation EventCursor LocalSyncEventCursor FolderObservationPosition AuditHistoryPolicy
""".split())
IDS = set("""
DeviceId FolderId ResourceVolumeId LocalSyncJobId LocalSyncOperationId LocalSyncPreviewId
LocalSyncRunId DownloadStagingId
""".split())
RECEIPTS = {"DeliveryReceipt", "UpgradeReceipt", "ControlOperationReceipt", "LocalSyncRunReceipt"}
RETIRED = {"SelectiveScope", "VersionedDirectory", "DownloadCheckpointRejection", "FolderIntroductionObservationError"}
PATCHES = set("""
SystemPreferencesPatch TransportPatch GeneralOptionsPatch CrashReportingPatch GuiPreferencesPatch
LdapPatch FolderDefaultsPatch DevicePatch FolderScanPatch DeviceAdvancedPatch NetworkPatch
GuiListenerPatch BandwidthPatch RelayServerPatch LocalSyncJobPatch FolderAdvancedPatch FolderPatch
""".split())


def valid_parameter(name):
    return isinstance(name, str) and name.isidentifier() and name not in {"_", "self"}


def function_signature(signature):
    sig = signature.get("sig") if isinstance(signature, dict) else None
    if not isinstance(sig, dict) or not isinstance(sig.get("inputs"), list):
        return None
    for pair in sig["inputs"]:
        if (not isinstance(pair, list) or len(pair) != 2
                or not isinstance(pair[0], str) or not isinstance(pair[1], dict)):
            return None
    if "output" not in sig or (sig["output"] is not None and not isinstance(sig["output"], dict)):
        return None
    return sig


def extract(document, profile="rustdoc"):
    """Resolve aliases through module exports. Rustdoc IDs only have meaning within this profile."""
    index = document["index"]

    def item(key):
        return index[str(key)]

    def exports(key, prefix, ancestors):
        if key in ancestors:
            return
        for child in item(key)["inner"]["module"]["items"]:
            entry = item(child)
            if entry["visibility"] != "public":
                continue
            name = entry["name"]
            if "use" in entry["inner"]:
                export = entry["inner"]["use"]
                child, name = export["id"], export["name"]
                if export["is_glob"]:
                    yield from exports(child, prefix, ancestors | {key})
                    continue
                entry = item(child)
            path = prefix + name
            yield path, entry
            if "module" in entry["inner"]:
                yield from exports(child, path + "::", ancestors | {key})

    public = list(exports(document["root"], "", set()))
    names = {}
    for path, entry in public:
        full = "verysync_sidecar::" + path
        names[entry["id"]] = min(full, names.get(entry["id"], full))

    def normalize(value):
        if isinstance(value, list):
            return [normalize(part) for part in value]
        if not isinstance(value, dict):
            return value
        result = {key: normalize(part) for key, part in value.items() if key != "id"}
        if "id" in value and "path" in value:
            key = value["id"]
            result["path"] = names.get(key) or "::".join(document["paths"][str(key)]["path"])
        return result

    symbols = {}

    def record(path, entry):
        (kind, data), = entry["inner"].items()
        symbol = dict(kind=kind, visibility=entry["visibility"], docs=entry["docs"] or "",
                      span=entry["span"], attrs=entry["attrs"])
        if kind in {"function", "type_alias", "struct_field", "assoc_type", "assoc_const", "constant"}:
            symbol["signature"] = normalize(data)
        if path in symbols and symbols[path] != symbol:
            raise ValueError(f"ambiguous export {path}")
        symbols[path] = symbol
        return symbol

    def fields(path, shape):
        if isinstance(shape, str):
            return
        keys = shape.get("tuple", shape.get("plain", shape.get("struct", {})).get("fields", []))
        for position, key in enumerate(keys):
            if key is not None:
                field = item(key)
                record(path + "::" + (field["name"] or str(position)), field)

    record("verysync_sidecar", item(document["root"]))
    for path, entry in public:
        symbol = record(path, entry)
        kind = symbol["kind"]
        data = entry["inner"][kind]
        if kind == "struct":
            fields(path, data["kind"])
        if kind == "enum":
            for key in data["variants"]:
                variant = item(key)
                member = path + "::" + variant["name"]
                record(member, variant)
                fields(member, variant["inner"]["variant"]["kind"])
        if kind == "trait":
            for key in data["items"]:
                record(path + "::" + item(key)["name"], item(key))
        if kind not in {"struct", "enum", "union"}:
            continue
        symbol["impls"] = []
        for key in data["impls"]:
            block = item(key)["inner"]["impl"]
            if block["is_negative"] or block["is_synthetic"] or block["blanket_impl"] is not None:
                continue
            trait = block["trait"]
            if trait is None:
                receiver = normalize(block["for"])
                owner = path + type_name(receiver).removeprefix(receiver["resolved_path"]["path"])
                for member in map(item, block["items"]):
                    if member["visibility"] == "public":
                        record(owner + "::" + member["name"], member)
                continue
            # Conversions also appear under the argument type.
            if block["for"].get("resolved_path", {}).get("id") != entry["id"]:
                continue
            implementation = normalize(trait)
            method = CONVERSION_METHODS.get(implementation["path"].split("::")[-1])
            members = block.get("items")
            if method:
                diagnostic = f"{profile} {path}::{method} malformed signature.sig inputs or output"
                if not isinstance(members, list):
                    raise ValueError(diagnostic)
                functions = [index.get(str(key)) for key in members]
                if any(not isinstance(member, dict) or not isinstance(member.get("inner"), dict)
                       for member in functions):
                    raise ValueError(diagnostic)
                matches = [member["inner"].get("function") for member in functions if member.get("name") == method]
                sig = function_signature(matches[0]) if len(matches) == 1 else None
                if sig is None or len(sig["inputs"]) != 1 or not valid_parameter(sig["inputs"][0][0]):
                    raise ValueError(diagnostic)
                implementation["parameter"] = sig["inputs"][0][0]
            implementation["associated"] = {
                member["name"]: normalize(member["inner"]["assoc_type"]["type"])
                for member in map(item, members) if "assoc_type" in member["inner"]
            }
            symbol["impls"].append(implementation)
    return symbols


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def binding():
    commit, tree = subprocess.check_output(
        ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=ROOT, text=True).splitlines()
    version = subprocess.check_output(["rustc", "+" + TOOLCHAIN, "-vV"], text=True)
    target = re.search(r"^host: (\S+)$", version, re.M)[1]
    # The Git tree alone does not distinguish in-progress source edits in local checks.
    inputs = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", *sorted((ROOT / "src").rglob("*.rs"))]
    sources = {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    return dict(commit=commit, tree=tree, toolchain=TOOLCHAIN, target=target, schema_version=SCHEMA,
                source_sha256=digest(sources))


def generate():
    metadata = binding()
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    profiles = {}
    # Schema 61 includes absolute dependency artifact paths in the raw JSON.
    # An exclusive, stable scratch path keeps the raw digest reproducible. Never
    # reuse or remove a pre-existing directory, even after an interrupted run.
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    if target.resolve() != target:
        raise ValueError("expected a worktree-local target directory")
    directory = target / "public-inputs-rustdoc"
    directory.mkdir(mode=0o700)
    try:
        env = dict(os.environ, RUSTC_BOOTSTRAP="1", CARGO_TARGET_DIR=directory)
        env.pop("CARGO_BUILD_BUILD_DIR", None)
        output = directory / "doc/verysync_sidecar.json"
        for profile, flags in PROFILES.items():
            output.unlink(missing_ok=True)
            subprocess.run(["cargo", "+" + TOOLCHAIN, "rustdoc", "--offline", "--locked", "--lib",
                            *flags, "--", "-Z", "unstable-options", "--output-format", "json",
                            "-D", "warnings"], cwd=ROOT, env=env, check=True)
            raw = output.read_bytes()
            document = json.loads(raw)
            if (document["format_version"] != SCHEMA or document["includes_private"] is not False
                    or document["target"]["triple"] != metadata["target"] or document["crate_version"] != version):
                raise ValueError(f"{profile} unexpected rustdoc identity")
            profiles[profile] = dict(metadata, profile=profile, json_sha256=hashlib.sha256(raw).hexdigest(),
                                     symbols=extract(document, profile))
            profiles[profile]["index_sha256"] = digest(profiles[profile])
    finally:
        shutil.rmtree(directory)
    return profiles


def load_index(path):
    profiles = json.loads(path.read_bytes()) if path else generate()
    expected = binding()
    if set(profiles) != set(PROFILES):
        raise ValueError("expected minimal, default and all profiles")
    for profile, data in profiles.items():
        if (any(data.get(key) != value for key, value in dict(expected, profile=profile).items())
                or not re.fullmatch("[0-9a-f]{64}", data.get("json_sha256", ""))
                or not data.get("symbols") or not isinstance(data["symbols"], dict)
                or data.get("index_sha256") != digest({k: v for k, v in data.items() if k != "index_sha256"})):
            raise ValueError(f"{profile} invalid or stale public index")
    return profiles


def raw_types(value):
    if isinstance(value, list):
        for part in value:
            yield from raw_types(part)
    elif isinstance(value, dict):
        if value.get("primitive") in {"u16", "usize", "isize", "u32", "u64", "i32", "i64"}:
            yield value["primitive"]
        if value.get("borrowed_ref", {}).get("type") == {"primitive": "str"}:
            yield "&str"
        borrowed = value.get("borrowed_ref", {}).get("type", {})
        if borrowed.get("resolved_path", {}).get("path") == "std::path::Path":
            yield "&Path"
        name = value.get("path", "").split("::")[-1]
        if name in {"Vec", "Option", "Into"}:
            args = (value.get("args") or {}).get("angle_bracketed", {}).get("args", [])
            if len(args) == 1 and args[0].get("type", {}).get("resolved_path", {}).get("path") == "alloc::string::String":
                yield "impl Into<String>" if name == "Into" else f"{name}<String>"
                return
        if name in {"Duration", "PathBuf", "String"}:
            yield name
        for part in value.values():
            yield from raw_types(part)


def function_signatures(symbols, violations):
    signatures = {}
    for path, symbol in symbols.items():
        if symbol["kind"] != "function":
            continue
        sig = function_signature(symbol.get("signature"))
        if sig is None:
            violations.append(f"{path} malformed signature.sig inputs or output")
            continue
        signatures[path] = sig
    return signatures


def raw_signatures(signatures):
    result = set()
    for path, sig in signatures.items():
        for position, (_, arg) in enumerate(sig["inputs"]):
            result.update(f"{path} {position} {raw}" for raw in raw_types(arg))
        result.update(f"{path} return {raw}" for raw in raw_types(sig["output"]))
    return result


def check(symbols, allowed):
    violations = []
    signatures = function_signatures(symbols, violations)
    types = {path.split("::")[-1] for path, symbol in symbols.items() if symbol["kind"] == "struct"}
    for name in sorted((PRIVATE | IDS | RECEIPTS | PATCHES | {"PinnedVersion"}) - types):
        violations.append(f"missing struct {name}")
    for path, symbol in symbols.items():
        name = path.split("::")[-1]
        owner = path.split("::")[-2] if "::" in path else ""
        if name in RETIRED:
            violations.append(f"retired export {path}")
        if owner in PRIVATE and symbol["kind"] == "struct_field" and symbol["visibility"] == "public":
            violations.append(f"public field {path}")
        traits = {impl["path"].split("::")[-1] for impl in symbol.get("impls", [])}
        if symbol["kind"] == "struct" and name in IDS | {"PinnedVersion"} and "FromStr" not in traits:
            violations.append(f"{path} missing FromStr")
        if name in IDS and "Display" in traits:
            violations.append(f"{path} implements Display")
        if name in RECEIPTS and "Deserialize" in traits:
            violations.append(f"{path} implements Deserialize")
        if name.endswith("Patch") and symbol["kind"] == "struct":
            methods = {key.split("::")[-1]: sig for key, sig in signatures.items()
                       if key.startswith(path + "::")}
            if not {"is_empty", "selected_field_count"} <= methods.keys() or not (
                    {"validate", "validate_for_target"} & methods.keys()):
                violations.append(f"{path} missing patch introspection or validation")
            for method, primitive in (("is_empty", "bool"), ("selected_field_count", "usize")):
                if method in methods and methods[method]["output"] != {"primitive": primitive}:
                    violations.append(f"{path}::{method} must return {primitive}")
            for method, sig in methods.items():
                if method not in {"is_empty", "selected_field_count", "validate", "validate_for_target"}:
                    if sig["output"] != {"generic": "Self"}:
                        violations.append(f"{path}::{method} must return Self")
    actual = raw_signatures(signatures)
    violations.extend("unapproved signature " + key for key in sorted(actual - allowed))
    violations.extend("stale exemption " + key for key in sorted(allowed - actual))
    return violations


# Exact public paths, zero-based argument positions (including self) or return, and raw types.
# These cover parsing boundaries, raw APIs, policy limits and read-only accessors.
ALLOWED = set("""
ApiKey::new 0 &str
DeviceId::as_str return &str
DeviceId::parse 0 &str
Error::http_status return u16
FolderId::as_str return &str
FolderId::parse 0 &str
ListPage::new 1 u16
ListPage::per_page return u16
LocalAbsolutePath::into_path_buf return PathBuf
LocalAbsolutePath::new 0 PathBuf
ManagementEndpoint::http 0 &str
ManagementEndpoint::http_address return &str
ManagementProxy::basic_auth 1 &str
ManagementProxy::basic_auth 2 &str
ManagementProxy::new 0 &str
NonZeroPort::get return u16
NonZeroPort::new 0 u16
NonZeroTimeout::as_duration return Duration
NonZeroTimeout::new 0 Duration
OfficialProgram::archive_filename return &str
OfficialProgram::executable_name return &str
PageSize::get return u16
PageSize::new 0 u16
PinnedVersion::as_str return &str
PinnedVersion::new 0 &str
RelativeSubpath::as_str return &str
RelativeSubpath::parse 0 &str
ResponseLimit::get return usize
ResponseLimit::new 0 usize
TargetPath::to_protocol return &str
admin::AdminClient<'_>::core_log 1 &str
admin::AdminClient<'_>::core_log_text 1 &str
admin::AdminClient<'_>::native_preferred_languages 1 &str
admin::AdminClient<'_>::native_qr_code 1 &str
admin::AdminClient<'_>::native_wallpaper 1 &str
admin::AdminClient<'_>::record_core_error 1 &str
admin::CoreMetricsSnapshot::native_text return &str
admin::CrashReportingPatch::selected_field_count return usize
admin::DiagnosticsOptions::crash_report_url return &str
admin::DiagnosticsOptions::usage_identifier return &str
admin::DiagnosticsOptions::usage_report_url return &str
admin::FolderDefaultsPatch::selected_field_count return usize
admin::GeneralOptionsPatch::selected_field_count return usize
admin::GuiListenAddress::bind 0 &str
admin::GuiListenAddress::tcp 0 &str
admin::GuiListenAddress::tcp_authority return &str
admin::GuiListenAddress::unknown_native return &str
admin::GuiListenerPatch::selected_field_count return usize
admin::GuiPreferences::session_cookie_path return &str
admin::GuiPreferences::theme return &str
admin::GuiPreferencesPatch::selected_field_count return usize
admin::HostPort::as_str return &str
admin::HostPort::parse 0 &str
admin::HttpUrl::as_str return &str
admin::HttpUrl::parse 0 &str
admin::IndexResetAcknowledgement::native_message return &str
admin::LdapPatch::selected_field_count return usize
admin::LicenseRecord::subject return &str
admin::LicenseStatus::parse_status 0 &str
admin::NativeBlockPartition::native_mount_point return &str
admin::NativeHealthStatus::native_value return &str
admin::NativeWallpaperResponse::headers return &str
admin::OfficialAccountStatus::parse_status 0 &str
admin::PendingNativeLink::link return &str
admin::ReplacementApiKey::parse 0 &str
admin::Socks5ProxyAuthority::as_str return &str
admin::Socks5ProxyAuthority::parse 0 &str
admin::SystemPreferences::proxy_address return &str
admin::SystemPreferencesPatch::selected_field_count return usize
devices::DeviceAdvancedPatch::selected_field_count return usize
devices::DevicePatch::selected_field_count return usize
devices::DevicesClient<'_>::normalize_device_id 1 &str
files::ArchiveRemoteUri::as_str return &str
files::ArchiveRemoteUri::parse 0 &str
files::ExternalVersioningCommand::native_command return &str
files::FileVersionRestoreReport::error_count return usize
files::PathSegment::as_str return &str
files::PathSegment::parse 0 &str
files::ResourceDownload::content_range return &str
files::ResourceDownload::media_type return &str
files::ResourcePreview::media_type return &str
files::ResourceVolumeId::as_str return &str
files::StagingQuota::new 1 usize
folders::BandwidthPatch::selected_field_count return usize
folders::CreateFolderOptions::selected_field_count return usize
folders::DeliveryReceipt::witnessed 2 usize
folders::EncryptionPassword::parse 0 &str
folders::ExtendedAttributeRule::pattern return &str
folders::FolderAdvancedPatch::selected_field_count return usize
folders::FolderObservationGroupOptions::max_members 1 usize
folders::FolderObservationGroupOptions::ring_capacity 1 usize
folders::FolderPatch::selected_field_count return usize
folders::FolderScanPatch::selected_field_count return usize
folders::FolderScope::exact return &str
folders::FolderScope::logical return &str
folders::FolderScope::version_directory return &str
folders::FolderState::as_str return &str
folders::JoinFolderOptions::selected_field_count return usize
folders::LegacyDotFolderId::as_str return &str
folders::LegacyDotFolderId::parse 0 &str
folders::ShareKey::expose_secret return &str
local_api::LocalApiHistoryFilter::action return &str
local_api::LocalApiHistoryFilter::end return &str
local_api::LocalApiHistoryFilter::name return &str
local_api::LocalApiHistoryFilter::start return &str
managed::DownloadStagingCleanupOptions::new 1 Duration
managed::DownloadStagingId::as_str return &str
managed::DownloadStagingId::parse 0 &str
managed::InventoryLimit::get return usize
managed::InventoryLimit::new 0 usize
managed::NativeCompletionExit::instruction_text return &str
managed::StateBackup::restore_to return PathBuf
managed::StateBackupOptions::max_entries 1 usize
managed::StateCopyPolicy::max_age 1 Duration
managed::StateCopyPolicy::max_copies 1 usize
managed::reclaim_abandoned_download_staging return usize
network::DeviceTunnelProbe::native_error return &str
network::NetworkPatch::selected_field_count return usize
network::RelayServerPatch::selected_field_count return usize
network::RelayUrl::as_str return &str
network::RelayUrl::parse 0 &str
network::TransportPatch::selected_field_count return usize
operation::ControlOperationReceipt::id return &str
operation::ControlOperationReceipt::response_status return u16
operation::ErrorLocation::entry return &str
operation::ErrorLocation::field return &str
operation::ErrorLocation::index return usize
operation::ErrorLocation::parameter return &str
operation::FolderObservation::buffered_items return usize
operation::FolderObservationGroupOptions::max_members 1 usize
operation::FolderObservationGroupOptions::ring_capacity 1 usize
operation::FolderObservationSnapshot::engine_started_at return &str
operation::FolderObservationSnapshot::task_id return &str
operation::ResponseDiagnostic::status return u16
operation::ResponseReceipt::status return u16
operation::SafeTextPreview::as_str return &str
operation::SafeTextPreview::captured_bytes return usize
operation::VersionDiagnostic::as_str return &str
raw::RawRequest::header 1 &str
raw::RawRequest::header 2 &str
raw::RawResponse::headers return &str
raw::RawResponse::status return u16
releases::DownloadSourceUrl::as_str return &str
releases::DownloadSourceUrl::parse 0 &str
releases::OfficialProgram::archive_filename return &str
releases::OfficialProgram::executable_name return &str
releases::PinnedProgramSpec::archive_sha256 return &str
releases::PinnedProgramSpec::binary_sha256 return &str
releases::PinnedProgramSpec::executable_name return &str
releases::PinnedVersion::as_str return &str
releases::PinnedVersion::new 0 &str
sync::EventByteBudget::bytes_for return usize
sync::EventByteBudget::new 1 usize
sync::EventCursor::engine_started_at return &str
sync::EventFilter::names return &str
sync::EventStreamPolicy::batch_limit 1 usize
sync::EventStreamPolicy::queue_capacity 1 usize
sync::EventStreamPolicy::reconnect_attempts 1 u16
sync::EventSubscription::buffered_bytes return usize
sync::EventSubscription::buffered_items return usize
sync::IndexBrowseOptions::levels 1 u16
sync::ListPage::new 1 u16
sync::ListPage::per_page return u16
sync::LocalSyncEventCursor::engine_started_at return &str
sync::LocalSyncEventOptions::max_events 1 usize
sync::LocalSyncEventSubscription::buffered_bytes return usize
sync::LocalSyncEventSubscription::buffered_items return usize
sync::LocalSyncJobId::as_str return &str
sync::LocalSyncJobId::parse 0 &str
sync::LocalSyncJobPatch::selected_field_count return usize
sync::LocalSyncOperationId::as_str return &str
sync::LocalSyncOperationId::parse 0 &str
sync::LocalSyncPreviewId::as_str return &str
sync::LocalSyncPreviewId::parse 0 &str
sync::LocalSyncRunId::as_str return &str
sync::LocalSyncRunId::parse 0 &str
sync::NativeTimeoutOverride::wire return u16
sync::ScheduleTimezone::as_str return &str
sync::ScheduleTimezone::named 0 &str
sync::StorageEndpoint::filesystem_type return &str
sync::StorageEndpoint::transfers return u16
sync::StorageEndpoint::uri return &str
sync::StorageRemoteUri::as_str return &str
sync::StorageRemoteUri::parse 1 &str
sync::StorageTarget::credentials 1 &str
sync::StorageTarget::credentials 2 &str
sync::StorageTarget::new 1 u16
""".strip().splitlines())

# Read-only projections of native paths, text, wire values and counters.
ALLOWED.update("""
ByteLimit::get return u64
ListPage::number return u32
LocalAbsolutePath::as_path return &Path
LocalProgram::path return &Path
ManagedInstance::process_id return u32
ManagedInstance::state_directory return &Path
ManagedOptions::state_directory return &Path
ManagementEndpoint::socket_path return &Path
OfficialProgram::archive_bytes return u64
ProgramTarget::id return String
RateLimitKibPerSecond::get return u32
RateLimitKibPerSecond::wire return i32
TargetPath::local_path return &Path
admin::AdminClient<'_>::native_preferred_languages return Vec<String>
admin::AdminClient<'_>::native_random_number return u64
admin::ConfigurationSnapshot::version return u64
admin::CoreMetricsSnapshot::into_native_text return String
admin::GuiListenerConfig::extra return String
admin::LicenseRecord::expires_unix_seconds return i64
admin::LicenseRecord::extra return String
admin::LicenseRecord::issued_unix_seconds return i64
admin::LicenseStatus::extra return String
admin::OfficialAccountStatus::extra return String
admin::OfficialAccountStatus::user_id return i64
files::FilesClient<'_>::resource_checksum return String
files::ResourceByteRange::first return u64
files::ResourceByteRange::last return u64
files::VerifiedDownloadReport::retained_staging_path return &Path
folders::DeliveryFile::bytes return u64
folders::DeliveryFile::components return String
folders::ExtendedAttributeFilter::max_single_entry_size return u32
folders::ExtendedAttributeFilter::max_total_size return u32
folders::GeneratedShare::extra return String
folders::IgnorePatterns::patterns return String
folders::ValidatedShare::extra return String
managed::ManagedInstance::process_id return u32
managed::ManagedInstance::state_directory return &Path
managed::ManagedOptions::state_directory return &Path
managed::NativeBrowserExit::helper_state_directory return &Path
managed::ProcessDiagnostic::observed_len return u64
managed::ProcessDiagnostic::original_len return u64
managed::StateBackup::directory return &Path
managed::StateCopyEntry::directory return &Path
managed::StateCopyRecoveryWitness::restored return &Path
managed::StateCopyRecoveryWitness::snapshot return &Path
managed::StateCopyRecoveryWitness::verified_files return u64
managed::UpgradeReceipt::elapsed_millis return u64
managed::UpgradeReceipt::started_at_unix_millis return u64
managed::UpgradeReceipt::timeout_millis return u64
managed::WatchLimitMinimum::get return u32
network::DeviceTunnelProbe::extra return String
network::NetworkClient<'_>::discovery_cache return String
network::NetworkClient<'_>::listener_status return String
network::NetworkClient<'_>::relay_rate_samples return u64
network::RateLimitKibPerSecond::get return u32
network::RateLimitKibPerSecond::wire return i32
operation::OpaqueError::raw_os_error return i32
operation::ResponseDiagnostic::observed_len return u64
operation::ResponseDiagnostic::original_len return u64
operation::SafeTextPreview::original_bytes return u64
releases::OfficialProgram::archive_bytes return u64
releases::PinnedProgramSpec::archive_bytes return u64
releases::ProgramTarget::id return String
sync::EngineEvent::extra return String
sync::EventCursor::last_id return u64
sync::ListPage::number return u32
sync::LocalSyncActionRange::first return u64
sync::LocalSyncActionRange::last return u64
sync::LocalSyncEventCursor::last_sequence return u64
sync::OffsetPage::offset return u64
sync::StorageEndpoint::extra return String
""".strip().splitlines())

# Numeric constructors and wire fields for counts, limits, offsets and intervals.
ALLOWED.update("""
ByteLimit::new 0 u64
ListPage::new 0 u32
NonZeroTimeout::from_secs 0 u64
admin::FolderDefaultsPatch::rescan_interval_seconds 1 u32
admin::GuiPreferencesPatch::session_cookie_duration_seconds 1 u32
devices::DeviceAdvancedPatch::max_request_kib 1 u32
devices::DeviceAdvancedPatch::num_connections 1 u32
files::AuditHistoryPolicy::new 1 u32
files::ResourceByteRange::new 0 u64
files::ResourceByteRange::new 1 u64
files::RestoreFileExpectation::new 1 u64
files::StagingQuota::new 0 u64
folders::DeliveryFile::new 1 u64
folders::ExtendedAttributeFilter::new 1 u32
folders::ExtendedAttributeFilter::new 2 u32
folders::FolderAdvancedPatch::copiers 1 u32
folders::FolderAdvancedPatch::hashers 1 u32
folders::FolderAdvancedPatch::max_concurrent_writes 1 u32
folders::FolderAdvancedPatch::modification_time_window_seconds 1 i32
folders::FolderAdvancedPatch::puller_delay_seconds 1 u32
folders::FolderAdvancedPatch::puller_pause_seconds 1 u32
folders::FolderScanPatch::rescan_interval_seconds 1 u32
folders::FolderScanPatch::watcher_timeout_seconds 1 u32
managed::StateCopyPolicy::max_logical_bytes 1 u64
managed::WatchLimitMinimum::new 0 u32
network::NetworkPatch::connection_limit_enough 1 u32
network::NetworkPatch::connection_limit_max 1 u32
network::NetworkPatch::reconnection_interval_seconds 1 u64
network::RelayServerPatch::global_limit_bytes_per_second 1 u64
network::RelayServerPatch::message_timeout_seconds 1 u64
network::RelayServerPatch::network_timeout_seconds 1 u64
network::RelayServerPatch::ping_interval_seconds 1 u64
network::RelayServerPatch::session_limit_bytes_per_second 1 u64
network::TransportPatch::nat_lease_minutes 1 u32
network::TransportPatch::nat_renewal_minutes 1 u32
network::TransportPatch::nat_timeout_seconds 1 u32
releases::PinnedProgramSpec::new 3 u64
sync::EventCursor::new 3 u64
sync::ListPage::new 0 u32
sync::LocalSyncActionRange::new 0 u64
sync::LocalSyncActionRange::new 1 u64
sync::LocalSyncActionRange::single 0 u64
sync::LocalSyncClient<'_>::events 1 u64
sync::LocalSyncEventCursor::new 2 u64
sync::LocalSyncSchedule::interval 0 u32
sync::LocalSyncWorkflowOptions::new 0 u64
sync::OffsetPage::new 0 u64
""".strip().splitlines())

# Text parsers, credentials, native text fields and free-form payloads.
ALLOWED.update("""
TargetPath::remote 1 impl Into<String>
admin::AdminClient<'_>::set_core_log_levels 1 String
admin::FolderDefaultsPatch::label 1 impl Into<String>
admin::GuiCredentials::new 0 impl Into<String>
admin::GuiCredentials::new 1 impl Into<String>
admin::GuiPreferencesPatch::session_cookie_path 1 impl Into<String>
admin::GuiPreferencesPatch::theme 1 impl Into<String>
admin::LdapPatch::bind_dn 1 impl Into<String>
admin::LdapPatch::search_base_dn 1 impl Into<String>
admin::LdapPatch::search_filter 1 impl Into<String>
admin::OfficialAccountCredentials::new 0 impl Into<String>
admin::OfficialAccountCredentials::new 1 impl Into<String>
admin::TargetPathBrowseOptions::filesystem 1 impl Into<String>
devices::DeviceAdvancedPatch::allowed_networks 1 Vec<String>
devices::DeviceAdvancedPatch::certificate_name 1 impl Into<String>
devices::DevicePatch::addresses 1 Vec<String>
devices::DevicePatch::name 1 impl Into<String>
files::ExternalVersioningCommand::new 0 impl Into<String>
files::FileVersionRestore::new 1 impl Into<String>
files::FilesClient<'_>::write_resource_text 2 impl Into<String>
files::ResourceVolumeId::parse 0 &str
folders::CreateFolderOptions::label 1 impl Into<String>
folders::ExtendedAttributeRule::new 0 impl Into<String>
folders::FolderAdvancedPatch::tags 1 Vec<String>
folders::FolderPatch::label 1 impl Into<String>
folders::IgnorePatterns::new 0 Vec<String>
folders::JoinFolderOptions::label 1 impl Into<String>
folders::SelectiveSearchOptions::after_cursor 1 impl Into<String>
folders::SelectiveSearchOptions::new 0 impl Into<String>
folders::ShareKey::new 0 impl Into<String>
local_api::LocalApiHistoryFilter::new 0 Option<String>
local_api::LocalApiHistoryFilter::new 2 Option<String>
local_api::LocalApiHistoryFilter::new 3 Option<String>
local_api::LocalApiHistoryFilter::new 4 Option<String>
network::NetworkPatch::listen_addresses 1 Vec<String>
network::NetworkPatch::local_discovery_multicast 1 impl Into<String>
network::RelayServerPatch::listen 1 impl Into<String>
network::RelayServerPatch::pool_addresses 1 impl Into<String>
network::RelayServerPatch::provided_by 1 impl Into<String>
network::RelayServerPatch::status_address 1 impl Into<String>
network::RelayServerPatch::token 1 impl Into<String>
network::TransportPatch::stun_servers 1 Vec<String>
raw::RawRequest::query 1 impl Into<String>
raw::RawRequest::query 2 impl Into<String>
releases::PinnedProgramSpec::new 4 String
releases::PinnedProgramSpec::new 6 String
releases::PinnedProgramSpec::with_binary_sha256 1 String
sync::CreateLocalSyncJob::group 1 impl Into<String>
sync::CreateLocalSyncJob::ignore_lines 1 Vec<String>
sync::CreateLocalSyncJob::new 0 impl Into<String>
sync::EventCursor::new 2 Option<String>
sync::LocalSyncCalendarRule::new 1 Vec<String>
sync::LocalSyncEventCursor::new 1 Option<String>
sync::LocalSyncJobPatch::group 1 impl Into<String>
sync::LocalSyncJobPatch::ignore_lines 1 Vec<String>
sync::LocalSyncJobPatch::label 1 impl Into<String>
""".strip().splitlines())

# Signed native configuration fields and caller-supplied Unix times.
ALLOWED.update("""
admin::AdminClient<'_>::login_official_account_and_verify 2 i64
admin::AdminClient<'_>::logout_official_account_and_verify 1 i64
admin::AdminClient<'_>::request_license_and_verify 2 i64
admin::GeneralOptionsPatch::keep_temporaries_hours 1 i64
admin::GeneralOptionsPatch::max_concurrent_incoming_request_kib 1 i64
admin::GeneralOptionsPatch::max_dial_concurrent 1 i64
admin::GeneralOptionsPatch::max_folder_concurrency 1 i64
admin::GeneralOptionsPatch::progress_update_interval_seconds 1 i64
admin::GeneralOptionsPatch::temp_index_min_blocks 1 i64
admin::GeneralOptionsPatch::traffic_class 1 i64
admin::LicenseRecord::expiry_at 1 i64
admin::LicenseStatus::pro_at 1 i64
""".strip().splitlines())

# Download-only cache limits and read-only measurements.
ALL_ONLY = set("""
managed::CacheGeneration::directory return &Path
managed::CachePruneReport::reclaimed_bytes return u64
managed::CachePruneReport::removed return usize
managed::CacheQuota::new 0 u64
managed::CacheQuota::new 1 usize
""".strip().splitlines())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export-index", type=Path)
    args = parser.parse_args()
    try:
        profiles = load_index(None)
    except ValueError as error:
        raise SystemExit(str(error)) from None
    errors = []
    for profile, data in profiles.items():
        allowed = ALLOWED | ALL_ONLY if profile == "all" else ALLOWED
        errors.extend(f"{profile} {error}" for error in check(data["symbols"], allowed))
        print(f"{profile} indexed {len(data['symbols'])} public symbols")
    if errors:
        raise SystemExit("\n".join(errors))
    if args.export_index:
        args.export_index.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=args.export_index.parent, delete=False) as output:
            output.write(json.dumps(profiles, sort_keys=True).encode())
        os.replace(output.name, args.export_index)


if __name__ == "__main__":
    main()
