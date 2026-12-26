# Migrating from 0.1 to 0.2

Use Rust 1.89 or later (previously 1.85). Regenerate the application lockfile
after selecting 0.2.0 and check each feature set you ship. The SDK now uses
standard-library file locks instead of fs2. Most dependency pins became
compatible ranges. The exact `libc = "=0.2.186"` pin protects the Linux MIPS
socket ABI. Building the crate still leaves program installation and startup
under host control. The validated engine remains v2.33.2.

## Optional shared folder observation in 0.2.x

Existing single-folder watches need no changes. To share one Standard stream,
use [`FoldersClient::observe_many`](control-observation.md#watch-several-folders-on-one-connection)
with peer-free positions and keep the group handle alive. A reader that reports
`SubscriberLagged` needs an explicit `resync` before it can continue.

## Optional verified downloads in 0.2.x

Existing single-call downloads and v1 staging continue to work unchanged.
For [cross-process recovery](file-transfers.md#resume-a-verified-download-across-processes),
call `prepare_resumable_download`, save the 49-byte receipt privately before
receiving data and pass it to `download_from_checkpoint`. Start a new v2
checkpoint for this workflow. Existing v1 partial files cannot be imported.

## Identify the starting API

* A covers the published 0.1.0 tag.
* B covers the published 0.1.1 package. This is the release comparison used by CI.
* C covers 0.1.2-dev at public commit 1c1f4956.
* D covers the pre-Stage-3 checkout at 36160dde, including later development
  operations and receipts. C and D were development snapshots, not releases.

An owned restart requires an unforced tree exit and state release. A shutdown
sent by this call must exit with code 0. If the owner already observed a native
restart or upgrade exit (3 or 4), it can relaunch without sending shutdown.
The state lease still protects generation, program digest and device identity
checks. These nonzero exits do not qualify for a clean backup or CLI upgrade.
A refused launch reports `GoalNotMet`. A failed startup after an admitted exit
reports `PartiallyCompleted` and preserves the startup error.

After a GUI preference or credential change, the SDK now allows one extra
read by default during a listener reload. Pass `OperationOptions::without_read_retry`
for a single attempt. The SDK never repeats the write or login. Workflows that
require a generation reject missing or blank engine start times before writing.

## Move imports and borrow a domain

Before (published 0.1.1)

```text,0.1.1
use verysync_sidecar::{Client, FolderConfig, GuiSession};
let folders = client.folders().await?;
```

After (0.2)

```rust,no_run
use verysync_sidecar::{admin::GuiSession, folders::FolderConfig, Client, Result};
async fn inspect(client: &Client) -> Result<()> {
    let folders = client.folders().list().await?;
    let peers = client.devices().list().await?;
    println!("{} folders and {} devices", folders.len(), peers.len());
    Ok(())
}
```

The 32 crate-root exports are `ApiKey`, `BASELINE_ENGINE_VERSION`, `Client`, `ConnectOptions`, `DeviceId`, `DownloadCheckpoint`, `DownloadCheckpointRejection`, `DownloadOptions`, `EndpointKind`, `EngineVersion`, `Error`, `FolderId`, `InstanceInfo`, `LocalProgram`, `ManagedInstance`, `ManagedOptions`, `ManagementEndpoint`, `ManagementProxy`, `ManagementTransport`, `OfficialProgram`, `OperationCompletion`, `OperationOptions`, `OperationSummary`, `PathStyle`, `PinnedVersion`, `ProgramCache`, `ProgramTarget`, `Result`, `TargetPath`, `VersionCompatibility`, `VersionPolicy`, `discard_download_checkpoint`.
DownloadOptions and ProgramCache require the download feature.
Import specialized names from the twelve public modules. The following
crosswalk groups the 287 capability inventory rows by the ten architecture
areas. An inventory row can describe a native limitation or an unmapped
handler. A Rust path alone does not prove a native effect.

| Area | 0.2 modules and operations |
| --- | --- |
| Programs | managed and releases for processes, backups, pinned artifacts and upgrades |
| Folders | folders for registration, sharing, invitations, selection and ignores |
| Connectivity | devices and network for peer policy, discovery, transports and relays |
| Sync | sync and folders for scans, pause, scheduling and transfer policy |
| Observation | sync and operation for streams, cursors, progress and receipts |
| Files | files for target paths, resources, history, restores and transfers |
| Maintenance | admin and managed for diagnostics, resets, storage and native commands |
| Storage | sync for Local Sync jobs, remote storage, previews and recovery |
| Administration | admin for preferences, LDAP, licenses, GUI authentication and accounts |
| Other surfaces | local_api, capabilities and raw for the alternate protocol, discovery and explicit requests |

Client keeps 14 operations on the root, namely `capabilities`, `commit_settings_preview`, `connect`, `endpoint`, `instance`, `observe_control_identity`, `ping`, `preflight`, `preview_settings`, `raw_request`, `subscribe_events`, `system_status`, `version`, `with_transient_read_retries`.
The eight other methods return zero-cost borrowed handles. Use
`folders()`, `devices()`, `files()`, `sync()`, `local_sync()`, `network()`,
`admin()` or `upgrades()` on the same authenticated connection. For example,
the old `devices()` list request becomes `devices().list().await`. A handle
alone sends no request. LocalApiClient retains its own protocol methods.

## Preserve the evidence

Before (0.1.2 development at 36160dde)

```text,0.1.2-dev
let session = GuiSession::login_with_outcome(login).await?;
let owner = ManagedInstance::start_detailed(settings).await?;
```

After (0.2)

```rust,no_run
use verysync_sidecar::{admin::{GuiLoginOptions, GuiSession}, ManagedInstance, ManagedOptions, Result};
async fn open(login: GuiLoginOptions, settings: ManagedOptions) -> Result<(GuiSession, ManagedInstance)> {
    let session = GuiSession::login(login).await.inspect_err(|failure| {
        if failure.session_may_have_been_issued() {
            eprintln!("Check the existing session before attempting another login.");
        }
    })?;
    let owner = ManagedInstance::start(settings).await?;
    Ok((session, owner))
}
```

The single entry points return GuiLoginError and ManagedStartError.
Inspect phase, dispatch and cause before conversion. Both implement conversion
through `From` for Error, so `?` works in SDK Result functions. Reports,
receipts and summaries marked `#[must_use]` carry information even when
the outer Result succeeds. Keep the original reply separate from subsequent
observations. ShutdownRequestEvidence is now operation::ManagementWriteEvidence.

* Pass a scoped admin::PreferenceChange and OperationOptions to
  `client.admin().change_preferences`. A matching pre-read can avoid a PATCH.
  Check original, matching_fields against selected_fields, current and
  observation_error, then inspect application and runtime separately. Decode
  optional advanced settings explicitly. A GUI reload requires reauthentication.
  Adopt the fresh report client or use `ManagedInstance::change_preferences`
  to update the owner. The paired-wire diagnostic in
  `.github/diagnostics/hyperv-wire/paired_wire.rs` also checks the selected fields.
* Choose devices::DeviceRemovalMode::Direct or DisconnectFirst with a timeout.
  For prepared operations, pass None for memory-only execution or Some with
  a durable checkpoint callback. Preserve the returned receipt and result.
* Set the event source on sync::EventOptions before subscribing. Standard is
  the default. Disk and Filtered cursors are specific to their source.
  Explicitly select every preview action with sync::LocalSyncSelection::all().
  Pause and resume use set_paused with true and false respectively.
* For restart recovery, pass `None` to reuse the selection. After failed
  startup inspect shutdown, startup_error and transition. The replacement
  remains selected. Wait for cleanup after cancellation and reconcile its path
  and digest before attempting recovery. There is no automatic rollback.
* `ManagedInstance::upload_kernel_upgrade` binds the archive and
  trusted executable digest to an owned attempt. Keep its receipt. Submission
  alone cannot establish installation or readiness. Never replay an uncertain write.

## Upgrade a running installation

1. Prefer a host-pinned manifest (method 1). Construct OfficialProgram with
   from_pinned_manifest and a PinnedProgramSpec, then prepare a local archive
   or resolve through ProgramCache. Check the executable pin. Call shutdown
   once, require exit code zero, no force, a stopped tree and released state.
   Call backup_state into a fresh private directory before restart with
   Some(next_program). Check the authenticated version, executable SHA-256,
   DeviceId and sentinel. See [self_hosted_upgrade](../../examples/self_hosted_upgrade.rs).
   Its default plan performs no installation. Only --apply starts the isolated
   installation and stops it again after verification. Other versions require
   explicit acceptance of unverified behavior. Keep the backup for recovery.
2. For an owned installation that supports in-place updates (method 2),
   use ManagedInstance::upgrade_kernel_and_wait_ready. Inspect both installation
   and readiness evidence before resuming work.
3. Treat the official provider (method 4) as a diagnostic option only.
   The v2.33.2 feed uses plaintext HTTP and lacks the Windows ARM64 package.
   Supply a trusted archive independently.

## Public path appendix

Each mapping identifies one old path, the new public path, source snapshots and
the migration action. Paths omit the crate prefix. A member follows its
owner's new import. Borrow the corresponding Client handle before calling
a domain method. For consolidated operations use the choices above.
Retained methods are included where a signature or return contract may differ.

In the last column, each code span names a member on both sides. Append
it with `::` to each owner to obtain one exact mapping. For example,
`GuiSession` and `admin::GuiSession` with member `logout` map
`GuiSession::logout` to `admin::GuiSession::logout`. A leading action also maps
the owners themselves. A members-only row maps just those members.

| Previous | Replacement | Snapshots | Action and members |
| --- | --- | --- | --- |
| `ApiKeyRotation` | `admin::ApiKeyRotation` | ABCD | Move `client` `configuration` `previous_key_rejected` `requested_key_matches` `write_acknowledged` |
| `ArchiveFormat` | `releases::ArchiveFormat` | ABCD | Move `TarGz` `Zip` |
| `ArchivedFileVersion` | `files::ArchivedFileVersion` | ABCD | Move `extra` `mod_time` `size` `version_time` |
| `AuditHistoryPage` | `files::AuditHistoryPage` | ABCD | Move `error` `extra` `records` `total` |
| `AuditHistoryResetOutcome` | `files::AuditHistoryResetOutcome` | D | Move `AlreadyEmpty` `CurrentHistoryEmpty` `CurrentHistoryHasRecords` `NotSubmitted` `Rejected` `Unconfirmed` |
| `AuditHistoryResetReport` | `files::AuditHistoryResetReport` | D | Move `before` `completion` `observation_error` `observed` `original` `outcome` `write` |
| `AuditHistoryRetention` | `files::AuditHistoryRetention` | D | Move `Disabled` `Limited` `Unlimited` `Unrecognized` |
| `AuditHistorySettings` | `files::AuditHistorySettings` | ABCD | Move `enabled` `maximum_records` |
| `AuditHistorySettings` | `files::AuditHistorySettings` | D | Members `retention` |
| `AuditHistoryUpdate` | `files::AuditHistoryUpdate` | ABCD | Move `configuration` `requested_fields_match` |
| `BandwidthPatch` | `folders::BandwidthPatch` | ABCD | Move `limit_in_lan` `max_receive_kib_per_second` `max_send_kib_per_second` |
| `BandwidthUpdate` | `admin::PreferenceReport` | ABCD | Consolidate |
| `BandwidthUpdate::configuration` | `admin::PreferenceReport::current` | ABCD | Consolidate |
| `BandwidthUpdate::requested_fields_match` | `admin::PreferenceReport::matching_fields` | ABCD | Consolidate |
| `BlockPullOrder` | `folders::BlockPullOrder` | ABCD | Move `InOrder` `Random` `Standard` `Unknown` |
| `BuildVariant` | `releases::BuildVariant` | ABCD | Move `Legacy` `Standard` |
| `CacheGeneration` | `managed::CacheGeneration` | D | Move `directory` `executable_sha256` `logical_bytes` `observed_running` `role` `rollback_retained` `version` |
| `CacheGenerationRole` | `managed::CacheGenerationRole` | D | Move `Current` `Retained` `Unknown` |
| `CacheInventory` | `managed::CacheInventory` | D | Move `complete` `generations` `known_generation_bytes` |
| `CachePolicy` | `managed::CachePolicy` | ABCD | Move `DownloadMissing` `Offline` |
| `CacheProgramReference` | `managed::CacheProgramReference` | D | Move `rollback` `running` |
| `CacheStatus` | `managed::CacheStatus` | ABCD | Move `Downloaded` `VerifiedHit` |
| `CachedProgram` | `managed::CachedProgram` | ABCD | Move `asset` `program` `status` |
| `Capability` | `capabilities::Capability` | ABCD | Move `AccountLicense` `AdvancedFolderSettings` `AuxiliaryControls` `ConfigurationApplication` `Connection` `CoreMaintenance` `CreationDefaults` `DeviceConfiguration` `DeviceIgnores` `DeviceIntroduction` `DiagnosticPreferences` `EngineDownloadUpgrade` `EnterpriseRemoteManagement` `Events` `FileHistory` `FolderConfiguration` `FolderCreation` `FolderInvitations` `FolderLabelPause` `FolderPeerEncryption` `FolderRecovery` `FolderStatus` `FolderUnregisterKeepFiles` `FullConfiguration` `GuiAuthentication` `GuiListener` `GuiPreferences` `IgnorePatterns` `LdapAuthentication` `LicenseControl` `LicensedSelectiveSelection` `LocalApiConnection` `LocalSync` `ManagedRuntime` `ManagementErrors` `ManagementKeyRotation` `ManagementTransport` `NetworkControl` `ObservableTasks` `OfficialAccount` `OfflineDatabaseMaintenance` `PeerSharing` `PendingDeviceRecords` `RawManagement` `RelayServer` `RemoteManagement` `ResourceBrowse` `ResourceMutation` `ResourceTransfer` `ScanControl` `SelectiveBrowse` `StateBackupRestore` `StorageProtocols` `SyncObservation` `SynchronizationIndexReset` `SystemPreferences` `SystemStatus` `TransferScheduling` `TransportControl` `Version` |
| `CapabilityReport` | `capabilities::CapabilityReport` | ABCD | Move `instance` `library` `library_version` `target` `target_validation` |
| `Client::audit_history` | `files::FilesClient::audit_history` | ABCD | Borrow |
| `Client::audit_history_settings` | `files::FilesClient::audit_history_settings` | ABCD | Borrow |
| `Client::bandwidth_configuration` | `network::NetworkClient::bandwidth_configuration` | ABCD | Borrow |
| `Client::batch_folder_status` | `sync::SyncClient::batch_folder_status` | ABCD | Borrow |
| `Client::browse_index` | `sync::SyncClient::browse_index` | ABCD | Borrow |
| `Client::browse_selective` | `folders::FoldersClient::browse_selective` | ABCD | Borrow |
| `Client::browse_storage_endpoint` | `sync::LocalSyncClient::browse_storage_endpoint` | ABCD | Borrow |
| `Client::browse_target_paths` | `admin::AdminClient::browse_target_paths` | ABCD | Borrow |
| `Client::capabilities` | `Client::capabilities` | ABCD | Keep |
| `Client::change_core_logging_and_verify` | `admin::AdminClient::change_core_logging_and_verify` | D | Borrow |
| `Client::change_folder_peer_and_verify` | `folders::FoldersClient::change_peer_and_verify` | D | Rename |
| `Client::change_ignore_patterns_and_verify` | `folders::FoldersClient::change_ignore_patterns_and_verify` | D | Borrow |
| `Client::change_local_sync_registration_and_verify` | `sync::LocalSyncClient::change_registration_and_verify` | D | Rename |
| `Client::change_preferences_and_verify` | `admin::AdminClient::change_preferences` | D | Consolidate |
| `Client::change_versioning_and_verify` | `files::FilesClient::change_versioning_and_verify` | D | Borrow |
| `Client::check_kernel_upgrade` | `managed::UpgradesClient::query_provider_once` | ABCD | Consolidate |
| `Client::check_kernel_upgrade_with_receipt` | `managed::UpgradesClient::query_provider_once` | D | Consolidate |
| `Client::clear_core_errors` | `admin::AdminClient::clear_core_errors` | ABCD | Borrow |
| `Client::collect_core_profile` | `admin::AdminClient::collect_core_profile` | ABCD | Borrow |
| `Client::collect_core_support_bundle` | `admin::AdminClient::collect_core_support_bundle` | ABCD | Borrow |
| `Client::collect_native_usage_report` | `admin::AdminClient::collect_native_usage_report` | ABCD | Borrow |
| `Client::commit_settings_preview` | `Client::commit_settings_preview` | CD | Keep |
| `Client::configuration` | `admin::AdminClient::configuration` | ABCD | Borrow |
| `Client::configuration_sync_state` | `admin::AdminClient::configuration_sync_state` | ABCD | Borrow |
| `Client::connect` | `Client::connect` | ABCD | Keep |
| `Client::connections` | `network::NetworkClient::connections` | ABCD | Borrow |
| `Client::control_local_sync_operation` | `sync::LocalSyncClient::control_operation` | ABCD | Rename |
| `Client::control_local_sync_run_and_verify` | `sync::LocalSyncClient::control_run` | D | Rename |
| `Client::copy_file_and_verify` | `files::FilesClient::copy_file_and_verify` | D | Borrow |
| `Client::copy_resource` | `files::FilesClient::copy_resource` | ABCD | Borrow |
| `Client::core_diagnostics` | `admin::AdminClient::core_diagnostics` | ABCD | Borrow |
| `Client::core_errors` | `admin::AdminClient::core_errors` | ABCD | Borrow |
| `Client::core_log` | `admin::AdminClient::core_log` | ABCD | Borrow |
| `Client::core_log_levels` | `admin::AdminClient::core_log_levels` | ABCD | Borrow |
| `Client::core_log_text` | `admin::AdminClient::core_log_text` | ABCD | Borrow |
| `Client::core_metrics` | `admin::AdminClient::core_metrics` | ABCD | Borrow |
| `Client::create_device` | `devices::DevicesClient::create` | ABCD | Rename |
| `Client::create_device_and_verify` | `devices::DevicesClient::create_and_verify` | D | Rename |
| `Client::create_directory_and_verify` | `files::FilesClient::create_directory_and_verify` | D | Borrow |
| `Client::create_folder` | `folders::FoldersClient::create` | ABCD | Rename |
| `Client::create_folder_and_verify` | `folders::FoldersClient::create_and_verify` | D | Rename |
| `Client::create_local_sync_job` | `sync::LocalSyncClient::create_job` | ABCD | Rename |
| `Client::create_local_sync_job_and_verify` | `sync::LocalSyncClient::create_job_and_verify` | D | Rename |
| `Client::create_resource_directory` | `files::FilesClient::create_resource_directory` | ABCD | Borrow |
| `Client::create_storage_directory` | `sync::LocalSyncClient::create_storage_directory` | ABCD | Borrow |
| `Client::create_target_directory` | `admin::AdminClient::create_target_directory` | ABCD | Borrow |
| `Client::default_ignore_patterns` | `folders::FoldersClient::default_ignore_patterns` | ABCD | Borrow |
| `Client::delete_local_sync_job` | `sync::LocalSyncClient::delete_job` | ABCD | Rename |
| `Client::delete_resource` | `files::FilesClient::delete_resource` | ABCD | Borrow |
| `Client::delete_resource_and_verify` | `files::FilesClient::delete_resource_and_verify` | D | Borrow |
| `Client::device` | `devices::DevicesClient::get` | ABCD | Rename |
| `Client::device_defaults` | `devices::DevicesClient::defaults` | ABCD | Rename |
| `Client::device_statistics` | `sync::SyncClient::device_statistics` | ABCD | Borrow |
| `Client::devices` | `devices::DevicesClient::list` | ABCD | Rename |
| `Client::diagnostics_options` | `admin::AdminClient::diagnostics_options` | ABCD | Borrow |
| `Client::disconnect_and_remove_device` | `devices::DevicesClient::remove` | ABCD | Consolidate |
| `Client::discovery_cache` | `network::NetworkClient::discovery_cache` | ABCD | Borrow |
| `Client::dismiss_folder_offer` | `folders::FoldersClient::dismiss_offer` | ABCD | Rename |
| `Client::dismiss_pending_device` | `devices::DevicesClient::dismiss_pending` | ABCD | Rename |
| `Client::download_file_and_verify` | `files::FilesClient::download_file_and_verify` | D | Borrow |
| `Client::download_resource` | `files::FilesClient::download_resource` | ABCD | Borrow |
| `Client::download_resource_archive` | `files::FilesClient::download_resource_archive` | ABCD | Borrow |
| `Client::download_selected_resources` | `files::FilesClient::download_selected_resources` | ABCD | Borrow |
| `Client::endpoint` | `Client::endpoint` | ABCD | Keep |
| `Client::execute_device_removal` | `devices::DevicesClient::execute_removal` | CD | Consolidate |
| `Client::execute_device_removal_persisted` | `devices::DevicesClient::execute_removal` | CD | Consolidate |
| `Client::execute_gui_listener_change` | `admin::AdminClient::execute_gui_listener_change` | CD | Borrow |
| `Client::execute_gui_listener_change_persisted` | `admin::AdminClient::execute_gui_listener_change` | CD | Consolidate |
| `Client::execute_local_sync_preview` | `sync::LocalSyncClient::execute_preview` | D | Rename |
| `Client::fetch_licenses` | `admin::AdminClient::fetch_licenses` | ABCD | Borrow |
| `Client::folder` | `folders::FoldersClient::get` | ABCD | Rename |
| `Client::folder_advanced_configuration` | `folders::FoldersClient::advanced_configuration` | ABCD | Rename |
| `Client::folder_completion` | `sync::SyncClient::folder_completion` | ABCD | Borrow |
| `Client::folder_completions` | `sync::SyncClient::folder_completions` | ABCD | Borrow |
| `Client::folder_configurations` | `folders::FoldersClient::configurations` | ABCD | Rename |
| `Client::folder_default_versioning` | `folders::FoldersClient::default_versioning` | ABCD | Rename |
| `Client::folder_defaults` | `admin::AdminClient::folder_defaults` | ABCD | Borrow |
| `Client::folder_download_progress` | `sync::SyncClient::folder_download_progress` | ABCD | Borrow |
| `Client::folder_errors` | `sync::SyncClient::folder_errors` | ABCD | Borrow |
| `Client::folder_need` | `sync::SyncClient::folder_need` | ABCD | Borrow |
| `Client::folder_peer_encryption_password_is_set` | `folders::FoldersClient::peer_encryption_password_is_set` | ABCD | Rename |
| `Client::folder_scan_configuration` | `sync::SyncClient::folder_scan_configuration` | ABCD | Borrow |
| `Client::folder_scheduling_configuration` | `folders::FoldersClient::scheduling_configuration` | ABCD | Rename |
| `Client::folder_selective_configuration` | `folders::FoldersClient::selective_configuration` | ABCD | Rename |
| `Client::folder_statistics` | `sync::SyncClient::folder_statistics` | ABCD | Borrow |
| `Client::folder_status` | `folders::FoldersClient::status` | ABCD | Rename |
| `Client::folder_version_inventory` | `files::FilesClient::folder_version_inventory` | ABCD | Borrow |
| `Client::folder_versioning` | `files::FilesClient::folder_versioning` | ABCD | Borrow |
| `Client::folder_versions` | `files::FilesClient::folder_versions` | ABCD | Borrow |
| `Client::folders` | `folders::FoldersClient::list` | ABCD | Rename |
| `Client::general_options` | `admin::AdminClient::general_options` | ABCD | Borrow |
| `Client::generate_share` | `folders::FoldersClient::generate_share` | ABCD | Borrow |
| `Client::gui_authentication` | `admin::AdminClient::gui_authentication` | ABCD | Borrow |
| `Client::gui_listener` | `admin::AdminClient::gui_listener` | ABCD | Borrow |
| `Client::gui_preferences` | `admin::AdminClient::gui_preferences` | ABCD | Borrow |
| `Client::ignore_device` | `devices::DevicesClient::ignore` | ABCD | Rename |
| `Client::ignore_folder_offer` | `folders::FoldersClient::ignore_offer` | ABCD | Rename |
| `Client::ignore_patterns` | `folders::FoldersClient::ignore_patterns` | ABCD | Borrow |
| `Client::ignored_devices` | `devices::DevicesClient::ignored_devices` | ABCD | Borrow |
| `Client::ignored_folders` | `folders::FoldersClient::ignored_folders` | ABCD | Borrow |
| `Client::index_file_diagnostics` | `sync::SyncClient::index_file_diagnostics` | ABCD | Borrow |
| `Client::index_file_info` | `sync::SyncClient::index_file_info` | ABCD | Borrow |
| `Client::instance` | `Client::instance` | ABCD | Keep |
| `Client::join_folder` | `folders::FoldersClient::join` | ABCD | Rename |
| `Client::join_folder_and_verify` | `folders::FoldersClient::join_and_verify` | D | Rename |
| `Client::ldap_configuration` | `admin::AdminClient::ldap_configuration` | ABCD | Borrow |
| `Client::license_status` | `admin::AdminClient::license_status` | ABCD | Borrow |
| `Client::listener_status` | `network::NetworkClient::listener_status` | ABCD | Borrow |
| `Client::local_changes` | `sync::SyncClient::local_changes` | ABCD | Borrow |
| `Client::local_sync_configuration` | `sync::LocalSyncClient::configuration` | ABCD | Rename |
| `Client::local_sync_events` | `sync::LocalSyncClient::events` | ABCD | Rename |
| `Client::local_sync_health` | `sync::LocalSyncClient::health` | ABCD | Rename |
| `Client::local_sync_history` | `sync::LocalSyncClient::history` | ABCD | Rename |
| `Client::local_sync_job` | `sync::LocalSyncClient::job` | ABCD | Rename |
| `Client::local_sync_jobs` | `sync::LocalSyncClient::jobs` | ABCD | Rename |
| `Client::local_sync_preview` | `sync::LocalSyncClient::preview` | ABCD | Rename |
| `Client::local_sync_preview_actions` | `sync::LocalSyncClient::preview_actions` | ABCD | Rename |
| `Client::local_sync_run` | `sync::LocalSyncClient::run` | ABCD | Rename |
| `Client::local_sync_run_results` | `sync::LocalSyncClient::run_results` | ABCD | Rename |
| `Client::local_sync_selection_summary` | `sync::LocalSyncClient::selection_summary` | ABCD | Rename |
| `Client::local_sync_status` | `sync::LocalSyncClient::status` | ABCD | Rename |
| `Client::local_sync_statuses` | `sync::LocalSyncClient::statuses` | ABCD | Rename |
| `Client::login_official_account` | `admin::AdminClient::login_official_account` | ABCD | Borrow |
| `Client::login_official_account_and_verify` | `admin::AdminClient::login_official_account_and_verify` | D | Borrow |
| `Client::logout_official_account` | `admin::AdminClient::logout_official_account` | ABCD | Borrow |
| `Client::logout_official_account_and_verify` | `admin::AdminClient::logout_official_account_and_verify` | D | Borrow |
| `Client::lookup_target_ip` | `admin::AdminClient::lookup_target_ip` | ABCD | Borrow |
| `Client::move_file_and_verify` | `files::FilesClient::move_file_and_verify` | D | Borrow |
| `Client::move_resource` | `files::FilesClient::move_resource` | ABCD | Borrow |
| `Client::native_block_hardware` | `admin::AdminClient::native_block_hardware` | ABCD | Borrow |
| `Client::native_cpu_hardware` | `admin::AdminClient::native_cpu_hardware` | ABCD | Borrow |
| `Client::native_gui_metadata` | `admin::AdminClient::native_gui_metadata` | ABCD | Borrow |
| `Client::native_health` | `admin::AdminClient::native_health` | ABCD | Borrow |
| `Client::native_memory_hardware` | `admin::AdminClient::native_memory_hardware` | ABCD | Borrow |
| `Client::native_migration_progress` | `admin::AdminClient::native_migration_progress` | ABCD | Borrow |
| `Client::native_network_hardware` | `admin::AdminClient::native_network_hardware` | ABCD | Borrow |
| `Client::native_preferred_languages` | `admin::AdminClient::native_preferred_languages` | ABCD | Borrow |
| `Client::native_qr_code` | `admin::AdminClient::native_qr_code` | ABCD | Borrow |
| `Client::native_random_number` | `admin::AdminClient::native_random_number` | ABCD | Borrow |
| `Client::native_random_string` | `admin::AdminClient::native_random_string` | ABCD | Borrow |
| `Client::native_system_paths` | `admin::AdminClient::native_system_paths` | ABCD | Borrow |
| `Client::native_wallpaper` | `admin::AdminClient::native_wallpaper` | ABCD | Borrow |
| `Client::network_configuration` | `network::NetworkClient::network_configuration` | ABCD | Borrow |
| `Client::normalize_device_id` | `devices::DevicesClient::normalize_device_id` | ABCD | Borrow |
| `Client::observe_control_identity` | `Client::observe_control_identity` | CD | Keep |
| `Client::observe_delivery_batch` | `sync::SyncClient::observe_delivery_batch` | D | Borrow |
| `Client::observe_folder` | `folders::FoldersClient::observe` | CD | Rename |
| `Client::observe_folder_introduction` | `folders::FoldersClient::observe_introduction` | D | Consolidate |
| `Client::observe_folder_introduction_detailed` | `folders::FoldersClient::observe_introduction` | D | Consolidate |
| `Client::observe_local_sync_execution` | `sync::LocalSyncClient::observe_execution` | D | Rename |
| `Client::observe_next_scan` | `sync::SyncClient::observe_next_scan` | ABCD | Borrow |
| `Client::official_account_status` | `admin::AdminClient::official_account_status` | ABCD | Borrow |
| `Client::pause_device` | `devices::DevicesClient::set_paused` | ABCD | Consolidate |
| `Client::pause_folder` | `folders::FoldersClient::set_paused` | ABCD | Consolidate |
| `Client::pending_devices` | `devices::DevicesClient::pending_devices` | ABCD | Borrow |
| `Client::pending_folders` | `folders::FoldersClient::pending_folders` | ABCD | Borrow |
| `Client::pending_native_link` | `admin::AdminClient::pending_native_link` | ABCD | Borrow |
| `Client::ping` | `Client::ping` | ABCD | Keep |
| `Client::preflight_gui_listener` | `admin::AdminClient::preflight_gui_listener` | CD | Borrow |
| `Client::preflight_upgrade` | `managed::UpgradesClient::preflight_upgrade` | CD | Borrow |
| `Client::prepare_device_disconnect_and_remove` | `devices::DevicesClient::prepare_removal` | CD | Consolidate |
| `Client::prepare_device_removal` | `devices::DevicesClient::prepare_removal` | CD | Consolidate |
| `Client::prepare_gui_listener_change` | `admin::AdminClient::prepare_gui_listener_change` | CD | Borrow |
| `Client::preview_local_sync_and_verify` | `sync::LocalSyncClient::preview_and_verify` | D | Rename |
| `Client::preview_settings_changes` | `Client::preview_settings` | CD | Rename |
| `Client::prioritize_file` | `folders::FoldersClient::prioritize_file` | ABCD | Borrow |
| `Client::prioritize_file_and_verify` | `folders::FoldersClient::prioritize_file_and_verify` | D | Borrow |
| `Client::probe_device_tunnel` | `network::NetworkClient::probe_device_tunnel` | ABCD | Borrow |
| `Client::probe_relay` | `network::NetworkClient::probe_relay` | ABCD | Borrow |
| `Client::probe_storage_endpoint` | `sync::LocalSyncClient::probe_storage_endpoint` | ABCD | Borrow |
| `Client::probe_target_path_writeability` | `admin::AdminClient::probe_target_path_writeability` | ABCD | Borrow |
| `Client::query_kernel_upgrade` | `managed::UpgradesClient::query_provider` | D | Rename |
| `Client::raw_request` | `Client::raw_request` | ABCD | Keep |
| `Client::rebuild_local_sync_markers` | `sync::LocalSyncClient::rebuild_markers` | ABCD | Rename |
| `Client::reconnect_with_api_key` | `admin::AdminClient::reconnect_with_api_key` | ABCD | Borrow |
| `Client::record_core_error` | `admin::AdminClient::record_core_error` | ABCD | Borrow |
| `Client::recover_folder_and_verify` | `folders::FoldersClient::recover_and_verify` | D | Rename |
| `Client::recover_local_sync_baseline` | `sync::LocalSyncClient::recover_baseline` | ABCD | Rename |
| `Client::relay_rate_samples` | `network::NetworkClient::relay_rate_samples` | ABCD | Borrow |
| `Client::relay_server_configuration` | `network::NetworkClient::relay_server_configuration` | ABCD | Borrow |
| `Client::relay_server_status` | `network::NetworkClient::relay_server_status` | ABCD | Borrow |
| `Client::remote_need` | `sync::SyncClient::remote_need` | ABCD | Borrow |
| `Client::remove_device` | `devices::DevicesClient::remove` | ABCD | Consolidate |
| `Client::remove_folder_keep_files` | `folders::FoldersClient::remove_keep_files` | ABCD | Rename |
| `Client::repair_folder_marker_and_verify` | `folders::FoldersClient::repair_marker_and_verify` | D | Rename |
| `Client::repair_local_sync_and_verify` | `sync::LocalSyncClient::repair` | D | Rename |
| `Client::replace_configuration` | `admin::AdminClient::replace_configuration` | ABCD | Borrow |
| `Client::replace_gui_configuration` | `admin::AdminClient::replace_gui_configuration` | ABCD | Borrow |
| `Client::replace_options_configuration` | `admin::AdminClient::replace_options_configuration` | ABCD | Borrow |
| `Client::request_all_scans` | `sync::SyncClient::request_all_scans` | ABCD | Borrow |
| `Client::request_folder_temporary_cleanup` | `admin::AdminClient::request_folder_temporary_cleanup` | ABCD | Borrow |
| `Client::request_index_reset` | `admin::AdminClient::request_index_reset` | ABCD | Borrow |
| `Client::request_license_and_verify` | `admin::AdminClient::request_license_and_verify` | D | Borrow |
| `Client::request_marker_repair` | `folders::FoldersClient::request_marker_repair` | ABCD | Borrow |
| `Client::request_native_folder_open` | `admin::AdminClient::request_native_folder_open` | ABCD | Borrow |
| `Client::request_override_remote_changes` | `folders::FoldersClient::request_override_remote_changes` | ABCD | Borrow |
| `Client::request_pro_trial` | `admin::AdminClient::request_pro_trial` | ABCD | Borrow |
| `Client::request_restart` | `admin::AdminClient::request_restart` | ABCD | Borrow |
| `Client::request_revert_local_changes` | `folders::FoldersClient::request_revert_local_changes` | ABCD | Borrow |
| `Client::request_scan` | `folders::FoldersClient::request_scan` | ABCD | Borrow |
| `Client::request_scan_subpaths` | `sync::SyncClient::request_scan_subpaths` | ABCD | Borrow |
| `Client::request_selection` | `folders::FoldersClient::request_selection` | ABCD | Borrow |
| `Client::request_server_selected_upgrade` | `managed::UpgradesClient::request_provider_upgrade` | ABCD | Consolidate |
| `Client::request_server_selected_upgrade_with_receipt` | `managed::UpgradesClient::request_provider_upgrade` | D | Consolidate |
| `Client::request_shutdown` | `admin::AdminClient::request_shutdown` | ABCD | Borrow |
| `Client::reset_audit_history` | `files::FilesClient::reset_audit_history` | ABCD | Borrow |
| `Client::reset_audit_history_and_verify` | `files::FilesClient::reset_audit_history_and_verify` | D | Borrow |
| `Client::reset_ignore_patterns` | `folders::FoldersClient::reset_ignore_patterns` | ABCD | Borrow |
| `Client::resolve_local_sync_conflict` | `sync::LocalSyncClient::resolve_conflict` | ABCD | Rename |
| `Client::resolve_local_sync_conflict_and_verify` | `sync::LocalSyncClient::resolve_conflict_and_verify` | D | Rename |
| `Client::resource_checksum` | `files::FilesClient::resource_checksum` | ABCD | Borrow |
| `Client::resource_file_state` | `files::FilesClient::resource_file_state` | D | Borrow |
| `Client::resource_info` | `files::FilesClient::resource_info` | ABCD | Borrow |
| `Client::resource_thumbnail` | `files::FilesClient::resource_thumbnail` | ABCD | Borrow |
| `Client::resource_volumes` | `files::FilesClient::resource_volumes` | ABCD | Borrow |
| `Client::restore_directory_versions` | `files::FilesClient::restore_directory_versions` | ABCD | Borrow |
| `Client::restore_file_versions` | `files::FilesClient::restore_file_versions` | ABCD | Borrow |
| `Client::restore_versions_and_verify` | `files::FilesClient::restore_versions_and_verify` | D | Borrow |
| `Client::resume_device` | `devices::DevicesClient::set_paused` | ABCD | Consolidate |
| `Client::resume_folder` | `folders::FoldersClient::set_paused` | ABCD | Consolidate |
| `Client::resume_folder_observation` | `folders::FoldersClient::resume_observation` | CD | Rename |
| `Client::rotate_api_key` | `admin::AdminClient::rotate_api_key` | ABCD | Borrow |
| `Client::run_local_sync_preview` | `sync::LocalSyncClient::run_preview` | ABCD | Consolidate |
| `Client::run_local_sync_preview_all` | `sync::LocalSyncClient::run_preview` | ABCD | Consolidate |
| `Client::save_configuration_and_verify` | `admin::AdminClient::save_configuration_and_verify` | D | Borrow |
| `Client::scan_and_observe` | `sync::SyncClient::scan_and_observe` | D | Borrow |
| `Client::scan_delivery_batch_and_verify` | `sync::SyncClient::scan_delivery_batch_and_verify` | D | Borrow |
| `Client::search_selective` | `folders::FoldersClient::search_selective` | ABCD | Borrow |
| `Client::set_audit_history_settings` | `files::FilesClient::set_audit_history_settings` | ABCD | Borrow |
| `Client::set_core_log_levels` | `admin::AdminClient::set_core_log_levels` | ABCD | Borrow |
| `Client::set_default_ignore_patterns` | `folders::FoldersClient::set_default_ignore_patterns` | ABCD | Borrow |
| `Client::set_device_pause_and_verify` | `devices::DevicesClient::set_paused_and_verify` | D | Rename |
| `Client::set_folder_default_archive_location` | `folders::FoldersClient::set_default_archive_location` | ABCD | Rename |
| `Client::set_folder_default_versioning` | `folders::FoldersClient::set_default_versioning` | ABCD | Rename |
| `Client::set_folder_pause_and_verify` | `folders::FoldersClient::set_paused_and_verify` | D | Rename |
| `Client::set_folder_peer_encryption_password` | `folders::FoldersClient::set_peer_encryption_password` | ABCD | Rename |
| `Client::set_folder_pull_order` | `folders::FoldersClient::set_pull_order` | ABCD | Rename |
| `Client::set_folder_selective_enabled` | `folders::FoldersClient::set_selective_enabled` | ABCD | Rename |
| `Client::set_folder_versioning` | `files::FilesClient::set_folder_versioning` | ABCD | Borrow |
| `Client::set_gui_auth_mode` | `admin::AdminClient::set_gui_auth_mode` | ABCD | Borrow |
| `Client::set_ignore_patterns` | `folders::FoldersClient::set_ignore_patterns` | ABCD | Borrow |
| `Client::set_local_gui_credentials` | `admin::AdminClient::set_local_gui_credentials` | ABCD | Borrow |
| `Client::set_local_gui_credentials_and_verify` | `admin::AdminClient::change_gui_credentials` | D | Rename |
| `Client::set_selective_path_and_verify` | `folders::FoldersClient::set_selective_path_and_verify` | D | Borrow |
| `Client::set_version_archive_location` | `files::FilesClient::set_version_archive_location` | ABCD | Borrow |
| `Client::share_folder_with` | `folders::FoldersClient::share_with` | ABCD | Rename |
| `Client::start_local_sync_preview` | `sync::LocalSyncClient::start_preview` | ABCD | Rename |
| `Client::subscribe_disk_events` | `Client::subscribe_events` | ABCD | Consolidate |
| `Client::subscribe_events` | `Client::subscribe_events` | ABCD | Keep |
| `Client::subscribe_filtered_events` | `Client::subscribe_events` | ABCD | Consolidate |
| `Client::subscribe_local_sync_events` | `sync::LocalSyncClient::subscribe_events` | ABCD | Rename |
| `Client::system_preferences` | `admin::AdminClient::system_preferences` | ABCD | Borrow |
| `Client::system_status` | `Client::system_status` | ABCD | Keep |
| `Client::target_directories` | `admin::AdminClient::target_directories` | ABCD | Borrow |
| `Client::target_directory_locations` | `admin::AdminClient::target_directory_locations` | ABCD | Borrow |
| `Client::transport_configuration` | `network::NetworkClient::transport_configuration` | ABCD | Borrow |
| `Client::transport_status` | `network::NetworkClient::transport_status` | ABCD | Borrow |
| `Client::unignore_device` | `devices::DevicesClient::unignore` | ABCD | Rename |
| `Client::unignore_folder` | `folders::FoldersClient::unignore` | ABCD | Rename |
| `Client::unregister_folder_and_verify` | `folders::FoldersClient::unregister_and_verify` | D | Rename |
| `Client::unshare_folder_from` | `folders::FoldersClient::unshare_from` | ABCD | Rename |
| `Client::update_bandwidth_configuration` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_crash_reporting` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_device` | `devices::DevicesClient::update` | ABCD | Rename |
| `Client::update_device_and_verify` | `devices::DevicesClient::update_and_verify` | D | Rename |
| `Client::update_device_defaults` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_folder` | `folders::FoldersClient::update` | ABCD | Rename |
| `Client::update_folder_advanced_configuration` | `folders::FoldersClient::update_advanced_configuration` | ABCD | Rename |
| `Client::update_folder_and_verify` | `folders::FoldersClient::update_and_verify` | D | Rename |
| `Client::update_folder_defaults` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_folder_scan_configuration` | `sync::SyncClient::update_scan_configuration` | ABCD | Rename |
| `Client::update_general_options` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_gui_listener` | `admin::AdminClient::execute_gui_listener_change` | ABCD | Consolidate |
| `Client::update_gui_preferences` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_ldap_configuration` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_local_sync_job` | `sync::LocalSyncClient::update_job` | ABCD | Rename |
| `Client::update_network_configuration` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_relay_server_configuration` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_system_preferences` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::update_transport_configuration` | `admin::AdminClient::change_preferences` | ABCD | Consolidate |
| `Client::upload_file_and_verify` | `files::FilesClient::upload_file_and_verify` | D | Borrow |
| `Client::upload_kernel_upgrade` | `managed::UpgradesClient::upload_archive` | ABCD | Consolidate |
| `Client::upload_kernel_upgrade_with_receipt` | `managed::UpgradesClient::upload_archive` | D | Consolidate |
| `Client::upload_resource` | `files::FilesClient::upload_resource` | ABCD | Borrow |
| `Client::validate_share_key` | `folders::FoldersClient::validate_share_key` | ABCD | Borrow |
| `Client::version` | `Client::version` | ABCD | Keep |
| `Client::with_transient_read_retries` | `Client::with_transient_read_retries` | D | Keep |
| `Client::write_resource_text` | `files::FilesClient::write_resource_text` | ABCD | Borrow |
| `CompletionSnapshot` | `sync::CompletionSnapshot` | ABCD | Move `completion_percent` `extra` `global_bytes` `global_items` `need_bytes` `need_deletes` `need_items` `remote_state` `sequence` |
| `ConfigurationSaveReport` | `admin::ConfigurationSaveReport` | D | Move `application_error` `application_state` `completion` `configuration` `observation_error` `operation_summary` `original` `scope` `scope_matches` `write` |
| `ConfigurationScope` | `admin::ConfigurationScope` | D | Move `Complete` `Gui` `Options` |
| `ConfigurationSectionUpdate` | `admin::ConfigurationSectionUpdate` | ABCD | Move `configuration` `requested_fields_match` |
| `ConfigurationSnapshot` | `admin::ConfigurationSnapshot` | ABCD | Move `default_ignore_patterns` `device_defaults` `devices` `diagnostics_options` `folder_defaults` `folders` `general_options` `native_document` `set_crash_reporting` `set_default_ignore_patterns` `set_device_defaults` `set_folder_default_archive_location` `set_folder_default_versioning` `set_folder_defaults` `set_general_options` `set_gui_api_key` `set_gui_auth_mode` `set_gui_credentials` `set_gui_listener` `set_gui_preferences` `set_network_configuration` `set_system_preferences` `set_transport_configuration` `system_preferences` `version` |
| `ConfigurationSyncState` | `admin::ConfigurationSyncState` | ABCD | Move `config_in_sync` `extra` |
| `ConfigurationUpdate` | `admin::ConfigurationUpdate` | ABCD | Move `application_state` `configuration` `requested_fields_match` |
| `ConnectionSnapshot` | `network::ConnectionSnapshot` | ABCD | Move `connections` `extra` `total` |
| `ConnectionTotals` | `network::ConnectionTotals` | ABCD | Move `extra` `in_bytes_total` `out_bytes_total` |
| `ControlIdentityObservation` | `operation::ControlIdentityObservation` | CD | Move `device_id` `engine_version` `observed_at` `process_generation` |
| `ControlOperationEvent` | `operation::ControlOperationEvent` | CD | Move `device_removal` `elapsed_millis` `kind` `operation_id` `response_status` `started_at_unix_millis` `submission` |
| `ControlOperationKind` | `operation::ControlOperationKind` | CD | Move `DeviceRemoval` `GuiListenerChange` |
| `ControlOperationReceipt` | `operation::ControlOperationReceipt` | CD | Move `decode` `device_removal_progress` `encode` `id` `log_event` `observe_device_removal` `observe_gui_listener` `response_status` `submission` `target_device_id` |
| `ControlOperationReceipt` | `operation::ControlOperationReceipt` | D | Members `kind` |
| `ControlOperationResult` | `operation::ControlOperationResult` | CD | Move `receipt` `result` |
| `ControlOperationResult` | `operation::ControlOperationResult` | D | Members `operation_summary` |
| `ControlSubmission` | `operation::ControlSubmission` | CD | Move `Acknowledged` `Acknowledged::status` `NotSubmitted` `PossiblySubmitted` `Prepared` |
| `CopyRangeMethod` | `folders::CopyRangeMethod` | ABCD | Move `All` `CopyFileRange` `DuplicateExtents` `Ioctl` `Sendfile` `Standard` `Unknown` |
| `CoreDiagnostics` | `admin::CoreDiagnostics` | ABCD | Move `database_size` `extra` `locations` |
| `CoreErrorLog` | `admin::CoreErrorLog` | ABCD | Move `errors` `extra` `is_empty` |
| `CoreLogChange` | `admin::CoreLogChange` | D | Move `ClearErrors` `Levels` `Record` `Record::correlation` `Record::message` |
| `CoreLogChangeReport` | `admin::CoreLogChangeReport` | D | Move `completion` `current` `observation_error` `original` `write` |
| `CoreLogEntry` | `admin::CoreLogEntry` | ABCD | Move `extra` `level` `message` `when` |
| `CoreLogLevel` | `admin::CoreLogLevel` | ABCD | Move `Debug` `Error` `Info` `Other` `Warn` |
| `CoreLogLevelUpdate` | `admin::CoreLogLevelUpdate` | ABCD | Move `configuration` `requested_levels_match` |
| `CoreLogLevels` | `admin::CoreLogLevels` | ABCD | Move `extra` `levels` `packages` |
| `CoreLogObservation` | `admin::CoreLogObservation` | D | Move `Cleared` `Cleared::log` `Cleared::new_entries` `Cleared::previous` `Cleared::remaining` `Levels` `Levels::current` `Levels::matching` `Levels::selected` `Recorded` `Recorded::log` `Recorded::matches` `completion` |
| `CoreLogSnapshot` | `admin::CoreLogSnapshot` | ABCD | Move `extra` `messages` |
| `CoreLogText` | `admin::CoreLogText` | ABCD | Move `text` |
| `CoreMetricsSnapshot` | `admin::CoreMetricsSnapshot` | ABCD | Move `into_native_text` `native_text` |
| `CoreProfile` | `admin::CoreProfile` | ABCD | Move `body_bytes` `into_body_bytes` `request` |
| `CoreProfileRequest` | `admin::CoreProfileRequest` | ABCD | Move `Cpu` `Cpu::duration_seconds` `Heap` |
| `CoreSupportBundle` | `admin::CoreSupportBundle` | ABCD | Move `body_bytes` `into_body_bytes` |
| `CrashReportingPatch` | `admin::CrashReportingPatch` | ABCD | Move `enabled` `url` |
| `CreateDeviceOptions` | `devices::CreateDeviceOptions` | ABCD | Move `device_id` `new` `settings` |
| `CreateFolderOptions` | `folders::CreateFolderOptions` | ABCD | Move `advanced_configuration` `allow_shared_path` `id` `label` `new` `paused` |
| `CreateLocalSyncJob` | `sync::CreateLocalSyncJob` | ABCD | Move `conflict_policy` `delete_extraneous` `enabled` `group` `ignore_lines` `ignore_permissions` `new` `parallel_file_operations` `schedule` `sync_on_startup` `watch_changes` |
| `DatabaseCommand` | `managed::DatabaseCommand` | ABCD | Move `Counts` `File` `File::folder` `File::path` `ResetAll` `Statistics` |
| `DatabaseCommandExit` | `managed::DatabaseCommandExit` | ABCD | Move `code` `command` `counts` `diagnostic` `native_preamble` `outcome` `tree_stopped` |
| `DatabaseCommandOutcome` | `managed::DatabaseCommandOutcome` | ABCD | Move `Failure` `FolderNotIndexed` `Success` `UnrecognizedCounts` |
| `DatabaseCountRow` | `managed::DatabaseCountRow` | ABCD | Move `count` `deleted` `device` `flags` `kind` `size` |
| `DeliveryBatch` | `folders::DeliveryBatch` | D | Move `files` `fingerprint` `new` |
| `DeliveryEvidence` | `folders::DeliveryEvidence` | D | Move `receipt` `source` |
| `DeliveryEvidenceSource` | `folders::DeliveryEvidenceSource` | D | Move `CallerWitness` `RecipientRead` |
| `DeliveryFile` | `folders::DeliveryFile` | D | Move `bytes` `components` `new` `sha256` |
| `DeliveryFileOutcome` | `folders::DeliveryFileOutcome` | D | Move `Conflicting` `Differs` `Matched` `Unobserved` |
| `DeliveryFileReport` | `folders::DeliveryFileReport` | D | Move `evidence` `file_index` `outcome` `read_error` |
| `DeliveryReceipt` | `folders::DeliveryReceipt` | D | Move `decode` `encode` `observation_interval` `received` `witnessed` |
| `DeliveryRecipientReport` | `folders::DeliveryRecipientReport` | D | Move `files` `read_error` `source_progress` |
| `DeliveryReport` | `folders::DeliveryReport` | D | Move `batch_fingerprint` `completion` `observation_error` `operation_summary` `recipients` `source_progress_error` |
| `DeliveryScanReport` | `folders::DeliveryScanReport` | D | Move `before` `completion` `observation_error` `observed` `operation_summary` `original` `verification` `write` |
| `DeliveryVerification` | `folders::DeliveryVerification` | D | Move `BestEffort` `RequireReceiverReads` |
| `DeviceAdvancedConfig` | `devices::DeviceAdvancedConfig` | ABCD | Move `allowed_networks` `auto_accept_folders` `certificate_name` `ignored_folders` `introduced_by` `introducer` `max_request_kib` `num_connections` `overwrite_remote_device_names_on_connect` `self_classification` `skip_introduction_removals` `untrusted` |
| `DeviceAdvancedPatch` | `devices::DeviceAdvancedPatch` | ABCD | Move `allowed_networks` `auto_accept_folders` `certificate_name` `ignored_folders` `introduced_by` `introducer` `max_request_kib` `num_connections` `overwrite_remote_device_names_on_connect` `self_classification` `skip_introduction_removals` `untrusted` |
| `DeviceCompression` | `devices::DeviceCompression` | ABCD | Move `Always` `Metadata` `Never` `Unknown` |
| `DeviceConfig` | `devices::DeviceConfig` | ABCD | Move `addresses` `advanced_configuration` `allow_tunnel` `allowed_transports` `compression` `device_id` `extra` `max_receive_kib_per_second` `max_send_kib_per_second` `name` `paused` `remote_gui_port` |
| `DeviceDefaults` | `devices::DeviceDefaults` | ABCD | Move `addresses` `advanced_configuration` `allow_tunnel` `allowed_transports` `compression` `extra` `max_receive_kib_per_second` `max_send_kib_per_second` `name` `paused` `remote_gui_port` |
| `DeviceIgnoreUpdate` | `folders::DeviceIgnoreUpdate` | ABCD | Move `is_ignored` |
| `DevicePatch` | `devices::DevicePatch` | ABCD | Move `addresses` `advanced_configuration` `allow_tunnel` `allowed_transports` `compression` `max_receive_kib_per_second` `max_send_kib_per_second` `name` `paused` `remote_gui_port` |
| `DeviceRemoval` | `devices::DeviceRemoval` | ABCD | Move `configuration_absent` `previous_configuration` `remaining_folder_associations` |
| `DeviceRemovalEffect` | `devices::DeviceRemovalEffect` | D | Move `disconnection_observed` `registration_present` `remaining_folder_associations` |
| `DeviceRemovalProgress` | `operation::DeviceRemovalProgress` | CD | Move `disconnection_observed` `pause_request` `pause_response_status` |
| `DeviceRemovalRecovery` | `devices::DeviceRemovalRecovery` | CD | Move `configuration_absent` `identity` `remaining_folder_associations` |
| `DeviceStatistics` | `sync::DeviceStatistics` | ABCD | Move `created` `extra` `last_connection_duration_seconds` `last_seen` |
| `DeviceTransport` | `network::DeviceTransport` | ABCD | Move `Relay` `Tcp` `Udp` `Unknown` |
| `DeviceTunnelProbe` | `network::DeviceTunnelProbe` | ABCD | Move `device_id` `extra` `native_error` `tunnel_available` |
| `DeviceUpdate` | `devices::DeviceUpdate` | ABCD | Move `configuration` `requested_fields_match` |
| `DeviceWorkflowOutcome` | `devices::DeviceWorkflowOutcome` | D | Move `AlreadyMatched` `CurrentDiffers` `CurrentMatches` `NotSubmitted` `Rejected` `Unconfirmed` |
| `DeviceWorkflowReport` | `devices::DeviceWorkflowReport` | D | Move `completion` `connection` `expected_connection_observed` `observation_error` `observed` `original` `outcome` `write` |
| `DiagnosticsOptions` | `admin::DiagnosticsOptions` | ABCD | Move `crash_report_url` `crash_reporting_enabled` `extra` `usage_accepted_version` `usage_identifier` `usage_initial_delay_seconds` `usage_post_insecurely` `usage_report_url` `usage_seen_version` |
| `DirectoryCreationReport` | `files::DirectoryCreationReport` | D | Move `completion` `directory_present` `existed_before` `observation_error` `original` `write` |
| `DirectoryTarget` | `files::DirectoryTarget` | D | Move `FileManager` `LocalSync` `LocalSync::endpoint` `LocalSync::name` `LocalSync::parent` `NativePicker` |
| `DirectoryVersionOrder` | `files::DirectoryVersionOrder` | ABCD | Move `Newest` `Oldest` |
| `DiscoveryRecord` | `network::DiscoveryRecord` | ABCD | Move `addresses` `extra` |
| `DiskFreeRequirement` | `admin::DiskFreeRequirement` | ABCD | Move `new` `unit` `value` |
| `DiskSpaceUnit` | `admin::DiskSpaceUnit` | ABCD | Move `Gigabytes` `Kilobytes` `Megabytes` `Percent` `Terabytes` `Unknown` |
| `DownloadStagingEntry` | `managed::DownloadStagingEntry` | D | Move `bytes` `id` `state` |
| `DownloadStagingId` | `managed::DownloadStagingId` | D | Move `as_str` `parse` |
| `DownloadStagingReclaim` | `managed::DownloadStagingReclaim` | D | Move `Missing` `Preserved` `Reclaimed` |
| `DownloadStagingState` | `managed::DownloadStagingState` | D | Move `Abandoned` `Active` `RetainedByCaller` `Unverified` |
| `DownloadStagingToken` | `operation::DownloadStagingToken` | D | Move `as_bytes` |
| `EngineEvent` | `sync::EngineEvent` | ABCD | Move `cursor` `data` `extra` `global_id` `kind` `time` |
| `EngineSource` | `managed::EngineSource` | ABCD | Move `Local` `Official` |
| `EventCursor` | `sync::EventCursor` | ABCD | Move `device_id` `engine_started_at` `last_id` `source` |
| `EventFilter` | `sync::EventFilter` | ABCD | Move `names` `new` |
| `EventGap` | `sync::EventGap` | ABCD | Move `previous` `reason` `resume_from` |
| `EventGapReason` | `sync::EventGapReason` | ABCD | Move `BatchUnavailable` `ConnectionInterrupted` `CursorReset` `EngineStartTimeChanged` `MissingEvents` `ObservationChanged` `ResumedContinuityUnverified` |
| `EventKind` | `sync::EventKind` | ABCD | Move `ConfigurationSaved` `FolderPaused` `FolderResumed` `LocalChangeDetected` `RemoteChangeDetected` `StateChanged` `Unknown` |
| `EventOptions` | `sync::EventOptions` | ABCD | Move `batch_limit` `poll_interval` `queue_capacity` `reconnect_attempts` `reconnect_delay` `resume_from` |
| `EventSource` | `sync::EventSource` | ABCD | Move `Disk` `Filtered` `LocalIndex` `Standard` |
| `EventStreamItem` | `sync::EventStreamItem` | ABCD | Move `Event` `Gap` `Reconnected` `Reconnected::attempts_used` |
| `EventSubscription` | `sync::EventSubscription` | ABCD | Move `buffered_items` `close` `cursor` `next` |
| `ExtendedAttributeFilter` | `folders::ExtendedAttributeFilter` | ABCD | Move `max_single_entry_size` `max_total_size` `new` `rules` |
| `ExtendedAttributeRule` | `folders::ExtendedAttributeRule` | ABCD | Move `new` `pattern` `permits` |
| `ExternalVersioningCommand` | `files::ExternalVersioningCommand` | ABCD | Move `native_command` `new` |
| `FailedUpgradeRead` | `managed::FailedUpgradeRead` | D | Move `receipt` `source` |
| `FileDownloadProgress` | `sync::FileDownloadProgress` | ABCD | Move `bytes_done` `bytes_total` `copied_from_elsewhere_blocks` `copied_from_origin_blocks` `copied_from_origin_shifted_blocks` `extra` `pulled_blocks` `pulling_blocks` `reused_blocks` `total_blocks` |
| `FilePriorityReport` | `folders::FilePriorityReport` | D | Move `before` `completion` `current` `current_need` `observation_error` `original` `original_position` `write` |
| `FilePriorityState` | `folders::FilePriorityState` | D | Move `FirstQueued` `InProgress` `Unobserved` `Waiting` |
| `FileVersionRestore` | `files::FileVersionRestore` | ABCD | Move `new` |
| `FileVersionRestoreReport` | `files::FileVersionRestoreReport` | ABCD | Move `error_count` |
| `FolderAdvancedConfig` | `folders::FolderAdvancedConfig` | ABCD | Move `ants_puller_enabled` `auto_normalize` `auto_repair_marker` `backup_only` `block_indexing` `block_pull_order` `case_sensitive_filesystem` `copiers` `copy_ownership_from_parent` `copy_range_method` `disable_fsync` `disable_sparse_files` `extended_attribute_filter` `folder_type` `hashers` `ignore_delete` `ignore_live_photos` `ignore_permissions` `junctions_as_directories` `max_concurrent_writes` `max_conflicts` `minimum_disk_free` `modification_time_window_seconds` `puller_delay_seconds` `puller_max_pending_kib` `puller_pause_seconds` `puller_session_enabled` `send_extended_attributes` `send_ownership` `sync_extended_attributes` `sync_ownership` `tags` |
| `FolderAdvancedPatch` | `folders::FolderAdvancedPatch` | ABCD | Move `ants_puller_enabled` `auto_normalize` `auto_repair_marker` `backup_only` `block_indexing` `block_pull_order` `case_sensitive_filesystem` `copiers` `copy_ownership_from_parent` `copy_range_method` `disable_fsync` `disable_sparse_files` `extended_attribute_filter` `folder_type` `hashers` `ignore_delete` `ignore_live_photos` `ignore_permissions` `junctions_as_directories` `max_concurrent_writes` `max_conflicts` `minimum_disk_free` `modification_time_window_seconds` `puller_delay_seconds` `puller_pause_seconds` `puller_session_enabled` `send_extended_attributes` `send_ownership` `sync_extended_attributes` `sync_ownership` `tags` |
| `FolderConfig` | `folders::FolderConfig` | ABCD | Move `advanced_configuration` `extra` `id` `label` `path` `paused` |
| `FolderConfigurationOutcome` | `folders::FolderConfigurationOutcome` | D | Move `AlreadyMatched` `CurrentDiffers` `CurrentMatches` `NotSubmitted` `Rejected` `Unconfirmed` |
| `FolderConfigurationReport` | `folders::FolderConfigurationReport` | D | Move `completion` `observation_error` `observed` `operation_summary` `original` `outcome` `runtime` `write` |
| `FolderDefaults` | `admin::FolderDefaults` | ABCD | Move `advanced_configuration` `extra` `label` `paused` `rescan_interval_seconds` `scan_configuration` `scheduling_configuration` `selective_configuration` `versioning_configuration` `watcher_enabled` |
| `FolderDefaultsPatch` | `admin::FolderDefaultsPatch` | ABCD | Move `advanced_configuration` `label` `paused` `pull_order` `rescan_interval_seconds` `scan_configuration` `selective_enabled` `watcher_enabled` |
| `FolderDownloadProgress` | `sync::FolderDownloadProgress` | ABCD | Move `files` |
| `FolderErrorPage` | `sync::FolderErrorPage` | ABCD | Move `errors` `extra` `folder` `page` `per_page` |
| `FolderIntroductionChange` | `folders::FolderIntroductionChange` | D | Move `EngineGeneration` `FolderAssociation` `FolderPath` `IntroducerTrust` `PeerOrigin` `PeerRegistration` `WithdrawalPolicy` |
| `FolderIntroductionObservationError` | `folders::FolderIntroductionObservationError` | D | Move `Changed` `Changed::changes` `Changed::stage` `ReadFailed` `ReadFailed::source` `ReadFailed::stage` |
| `FolderIntroductionReadStage` | `folders::FolderIntroductionReadStage` | D | Move `CheckIdentity` `CompareSnapshots` `Connections` `FinalIdentity` `FirstSnapshot` `SecondSnapshot` |
| `FolderIntroductionReport` | `folders::FolderIntroductionReport` | D | Move `both_absent` `device_origin_matches` `device_registered` `folder_associated` `has_selected_introduction` `introducer_connected` `introducer_trusted` `keep_withdrawn_introductions` `peer_connected` |
| `FolderObservation` | `operation::FolderObservation` | CD | Move `buffered_items` `close` `last_gap` `next` `next_within` `position` `snapshot` |
| `FolderObservationPosition` | `operation::FolderObservationPosition` | CD | Move `cursor` `folder_id` `peer_id` |
| `FolderObservationRefresh` | `operation::FolderObservationRefresh` | CD | Move `Failed` `NotNeeded` `Read` |
| `FolderObservationSnapshot` | `operation::FolderObservationSnapshot` | CD | Move `engine_started_at` `observed_at` `peer_completion` `started_at` `status` `task_id` `trigger_cursor` |
| `FolderObservationUpdate` | `operation::FolderObservationUpdate` | CD | Move `item` `refresh` |
| `FolderPatch` | `folders::FolderPatch` | ABCD | Move `label` `paused` |
| `FolderPeerChange` | `folders::FolderPeerChange` | D | Move `EncryptionPassword` `Share` `Unshare` |
| `FolderPeerEncryptionUpdate` | `folders::FolderPeerEncryptionUpdate` | ABCD | Move `password_is_set` `requested_password_matches` |
| `FolderPeerUpdate` | `folders::FolderPeerUpdate` | ABCD | Move `association_present` `configuration` |
| `FolderPeerWorkflowReport` | `folders::FolderPeerWorkflowReport` | D | Move `association_present` `completion` `observation_error` `original` `other_peers_preserved` `password_is_set` `requested_state_matches` `write` |
| `FolderPullOrder` | `folders::FolderPullOrder` | ABCD | Move `Alphabetic` `LargestFirst` `NewestFirst` `OldestFirst` `Random` `SmallestFirst` `Unknown` |
| `FolderRecovery` | `folders::FolderRecovery` | D | Move `Override` `Override::batch` `Override::receivers` `Override::verification` `Revert` `Revert::files` `Revert::folder` |
| `FolderRecoveryReport` | `folders::FolderRecoveryReport` | D | Move `before` `completion` `current` `observation_error` `original` `write` |
| `FolderRemoval` | `folders::FolderRemoval` | ABCD | Move `configuration_absent` `previous_configuration` |
| `FolderRuntimeObservation` | `folders::FolderRuntimeObservation` | D | Move `expected` `expected_state_observed` `last_snapshot` `source` |
| `FolderScanConfig` | `folders::FolderScanConfig` | ABCD | Move `disable_initial_scan` `extra` `progress_interval_seconds` `rescan_interval_seconds` `watcher_delay_seconds` `watcher_enabled` `watcher_timeout_seconds` |
| `FolderScanPatch` | `folders::FolderScanPatch` | ABCD | Move `disable_initial_scan` `progress_interval_seconds` `rescan_interval_seconds` `watcher` `watcher_delay_seconds` `watcher_timeout_seconds` |
| `FolderScanUpdate` | `folders::FolderScanUpdate` | ABCD | Move `configuration` `requested_fields_match` |
| `FolderSchedulingConfig` | `folders::FolderSchedulingConfig` | ABCD | Move `extra` `pull_order` |
| `FolderSchedulingUpdate` | `folders::FolderSchedulingUpdate` | ABCD | Move `configuration` `requested_order_match` |
| `FolderSelectiveConfig` | `folders::FolderSelectiveConfig` | ABCD | Move `enabled` `extra` |
| `FolderSelectiveUpdate` | `folders::FolderSelectiveUpdate` | ABCD | Move `configuration` `requested_mode_match` |
| `FolderState` | `folders::FolderState` | ABCD | Move `CleanWaiting` `Cleaning` `Error` `Idle` `Paused` `ScanWaiting` `Scanning` `SyncWaiting` `Syncing` `Unknown` `as_str` |
| `FolderStatistics` | `sync::FolderStatistics` | ABCD | Move `extra` `last_file` `last_scan` `sending` `total_incoming` `total_outgoing` |
| `FolderStatus` | `folders::FolderStatus` | ABCD | Move `extra` `global_bytes` `global_deleted` `global_directories` `global_files` `local_bytes` `local_deleted` `local_directories` `local_files` `need_bytes` `need_deletes` `need_directories` `need_files` `pull_errors` `state` `state_changed` |
| `FolderSyncError` | `sync::FolderSyncError` | ABCD | Move `error` `extra` `path` |
| `FolderTemporaryCleanup` | `admin::FolderTemporaryCleanup` | ABCD | Move `extra` `folder` |
| `FolderType` | `folders::FolderType` | ABCD | Move `ReceiveEncrypted` `ReceiveOnly` `SendOnly` `SendReceive` `Unknown` |
| `FolderUnregistrationOutcome` | `folders::FolderUnregistrationOutcome` | D | Move `Absent` `AlreadyAbsent` `NotSubmitted` `RegistrationPresent` `Rejected` `Unconfirmed` |
| `FolderUnregistrationReport` | `folders::FolderUnregistrationReport` | D | Move `completion` `current` `observation_error` `operation_summary` `original` `outcome` `previous` `write` |
| `FolderUpdate` | `folders::FolderUpdate` | ABCD | Move `configuration` `requested_fields_match` |
| `FolderVersionHistory` | `files::FolderVersionHistory` | ABCD | Move |
| `FolderVersioningConfiguration` | `files::FolderVersioningConfiguration` | ABCD | Move `cleanup_interval_seconds` `extra` `filesystem_path` `filesystem_type` `kind` `params` |
| `FolderVersioningPolicy` | `files::FolderVersioningPolicy` | ABCD | Move `Disabled` `External` `External::command` `Simple` `Simple::cleanout_days` `Simple::cleanup_interval_seconds` `Simple::keep` `Staggered` `Staggered::cleanup_interval_seconds` `Staggered::max_age_seconds` `Trashcan` `Trashcan::cleanout_days` `Trashcan::cleanup_interval_seconds` |
| `FolderVersioningUpdate` | `files::FolderVersioningUpdate` | ABCD | Move `configuration` `requested_fields_match` |
| `GeneralOptions` | `admin::GeneralOptions` | ABCD | Move `disable_system_sleep_on_sync` `extra` `keep_temporaries_hours` `max_concurrent_incoming_request_kib` `max_dial_concurrent` `max_folder_concurrency` `min_home_disk_free` `overwrite_remote_device_names_on_connect` `progress_update_interval_seconds` `send_full_index_on_upgrade` `set_low_priority` `temp_index_min_blocks` `traffic_class` |
| `GeneralOptionsPatch` | `admin::GeneralOptionsPatch` | ABCD | Move `disable_system_sleep_on_sync` `keep_temporaries_hours` `max_concurrent_incoming_request_kib` `max_dial_concurrent` `max_folder_concurrency` `min_home_disk_free` `overwrite_remote_device_names_on_connect` `progress_update_interval_seconds` `send_full_index_on_upgrade` `set_low_priority` `temp_index_min_blocks` `traffic_class` |
| `GeneratedShare` | `folders::GeneratedShare` | ABCD | Move `extra` `read_only_key` `read_write_key` `registration_id` |
| `GlobalBandwidthConfig` | `folders::GlobalBandwidthConfig` | ABCD | Move `extra` `limit_in_lan` `max_receive_kib_per_second` `max_send_kib_per_second` |
| `GuiAuthMode` | `admin::GuiAuthMode` | ABCD | Move `Ldap` `Static` `Unknown` |
| `GuiAuthModeUpdate` | `admin::GuiAuthModeUpdate` | ABCD | Move `client` `configuration` `requested_mode_matches` `write_acknowledged` |
| `GuiAuthenticationConfig` | `admin::GuiAuthenticationConfig` | ABCD | Move `api_key` `enabled` `extra` `mode` `password_is_set` `username` |
| `GuiConfigurationReplacement` | `admin::GuiConfigurationReplacement` | ABCD | Move `acknowledgement` `previous_configuration` |
| `GuiCredentialUpdate` | `admin::GuiCredentialUpdate` | ABCD | Move `client` `configuration` `username_matches` `write_acknowledged` |
| `GuiCredentialWorkflowReport` | `admin::GuiCredentialWorkflowReport` | D | Move `completion` `configuration` `configuration_matches` `first_reconnect_error` `login` `login_wait_error` `observation_error` `operation_summary` `original` `reconnect_attempts` `retry_decision` `write` |
| `GuiCredentials` | `admin::GuiCredentials` | ABCD | Move `new` |
| `GuiListenAddress` | `admin::GuiListenAddress` | ABCD | Move `socket_path` `tcp` `tcp_authority` `unix_socket` `unknown_native` |
| `GuiListenerConfig` | `admin::GuiListenerConfig` | ABCD | Move `address` `enabled` `extra` `unix_socket_permissions` `use_tls` |
| `GuiListenerPatch` | `admin::GuiListenerPatch` | ABCD | Move `address` `enabled` `unix_socket_permissions` `use_tls` |
| `GuiListenerRecovery` | `admin::GuiListenerRecovery` | CD | Move `current_configuration` `identity` `requested_fields_match` |
| `GuiListenerUpdate` | `admin::GuiListenerUpdate` | ABCD | Move `acknowledgement` `previous_configuration` `requested_fields_match` |
| `GuiLoginError` | `admin::GuiLoginError` | BCD | Move `cause` `phase` `rejection_body_error` `session_may_have_been_issued` |
| `GuiLoginOptions` | `admin::GuiLoginOptions` | ABCD | Move `expected_device_id` `new` `request_timeout` `response_limit` `stay_logged_in` `transport` `version_policy` |
| `GuiLoginPhase` | `admin::GuiLoginPhase` | BCD | Move `BeforeLoginRequest` `LoginOutcomeUnknown` `LoginRejected` `SessionCookieUnavailable` `VerifyIdentity` `VerifyVersion` |
| `GuiLogoutOutcome` | `admin::GuiLogoutOutcome` | D | Move `AlreadyRejected` `CookieRejected` `CookieStillAccepted` `NotSubmitted` `RequestRejected` `Unconfirmed` |
| `GuiLogoutReceipt` | `admin::GuiLogoutReceipt` | ABCD | Move `session_rejected` `write_acknowledged` |
| `GuiLogoutReport` | `admin::GuiLogoutReport` | D | Move `completion` `observation_error` `operation_summary` `original` `outcome` `write` |
| `GuiPreferences` | `admin::GuiPreferences` | ABCD | Move `debugging` `extra` `insecure_admin_access` `insecure_allow_frame_loading` `insecure_skip_hostcheck` `metrics_without_auth` `send_basic_auth_prompt` `session_cookie_duration_seconds` `session_cookie_path` `theme` |
| `GuiPreferencesPatch` | `admin::GuiPreferencesPatch` | ABCD | Move `allow_frame_loading` `debugging` `insecure_admin_access` `insecure_skip_hostcheck` `metrics_without_auth` `send_basic_auth_prompt` `session_cookie_duration_seconds` `session_cookie_path` `theme` |
| `GuiPreferencesUpdate` | `admin::PreferenceReport` | ABCD | Consolidate |
| `GuiPreferencesUpdate::client` | `admin::PreferenceReport::client` | ABCD | Rename |
| `GuiPreferencesUpdate::configuration` | `admin::PreferenceReport::current` | ABCD | Consolidate |
| `GuiPreferencesUpdate::requested_fields_match` | `admin::PreferenceReport::matching_fields` | ABCD | Consolidate |
| `GuiPreferencesUpdate::write_acknowledged` | `admin::PreferenceReport::original` | ABCD | Consolidate |
| `GuiSession` | `admin::GuiSession` | ABCD | Move `endpoint` `gui_authentication` `instance` `login` `logout` `system_status` `version` |
| `GuiSession` | `admin::GuiSession` | D | Members `logout_and_verify` |
| `GuiSession::login_with_outcome` | `admin::GuiSession::login` | BCD | Consolidate |
| `GuiSocketPermissions` | `admin::GuiSocketPermissions` | ABCD | Move `Mode` `NativeDefault` `Unknown` |
| `IgnoreChange` | `folders::IgnoreChange` | D | Move `DefaultTemplate` `Folder` `Folder::folder` `Folder::patterns` `RestoreFolderDefaults` |
| `IgnoreDefaults` | `folders::IgnoreDefaults` | ABCD | Move `extra` `lines` |
| `IgnorePatterns` | `folders::IgnorePatterns` | ABCD | Move `new` `patterns` |
| `IgnoreReadback` | `folders::IgnoreReadback` | D | Move `DefaultTemplate` `Folder` |
| `IgnoreSnapshot` | `folders::IgnoreSnapshot` | ABCD | Move `expanded_patterns` `extra` `parse_error` `patterns` |
| `IgnoreUpdate` | `folders::IgnoreUpdate` | ABCD | Move `requested_patterns_match` `snapshot` |
| `IgnoreWorkflowReport` | `folders::IgnoreWorkflowReport` | D | Move `completion` `current` `observation_error` `original` `scope_matches` `write` |
| `IgnoredDevice` | `folders::IgnoredDevice` | ABCD | Move `address` `device_id` `extra` `name` `time` |
| `IgnoredFolder` | `folders::IgnoredFolder` | ABCD | Move `extra` `id` `label` `time` |
| `IgnoredFolderUpdate` | `folders::IgnoredFolderUpdate` | ABCD | Move `is_ignored` `pending_offer_absent` |
| `ImplementationStatus` | `capabilities::ImplementationStatus` | ABCD | Move `NotImplemented` `RawTransport` `Typed` |
| `IndexBrowseOptions` | `sync::IndexBrowseOptions` | ABCD | Move `directories_only` `levels` `prefix` |
| `IndexFileAvailability` | `sync::IndexFileAvailability` | ABCD | Move `device_id` `extra` `from_temporary` |
| `IndexFileInfo` | `sync::IndexFileInfo` | ABCD | Move `availability` `extra` `global` `local` |
| `IndexFileMetadata` | `sync::IndexFileMetadata` | ABCD | Move `blocks_hash` `deleted` `extra` `ignored` `invalid` `kind` `local_flags` `modified` `modified_by` `must_rescan` `name` `no_permissions` `num_blocks` `permissions` `platform` `previous_blocks_hash` `sequence` `signature` `size` `version` |
| `IndexFileSignature` | `sync::IndexFileSignature` | ABCD | Move `encoded_signature` `extra` `version` |
| `IndexResetAcknowledgement` | `admin::IndexResetAcknowledgement` | ABCD | Move `extra` `native_message` `restart_expected` `scope` |
| `IndexResetScope` | `admin::IndexResetScope` | ABCD | Move `AllFolders` `Folder` |
| `IndexTree` | `sync::IndexTree` | ABCD | Move `entries` |
| `IndexTreeEntry` | `sync::IndexTreeEntry` | ABCD | Move `children` `extra` `kind` `modified` `name` `size` |
| `InstanceConditions` | `capabilities::InstanceConditions` | ABCD | Move `authentication` `commercial_license` `operation_authorization` |
| `InstanceObservation` | `capabilities::InstanceObservation` | ABCD | Move `KnownUnavailable` `ObservedAtHandshake` `Unknown` |
| `IntroductionSource` | `devices::IntroductionSource` | ABCD | Move `Device` `None` `Unknown` |
| `JoinFolderOptions` | `folders::JoinFolderOptions` | ABCD | Move `allow_shared_path` `folder_id` `label` `new` `paused` |
| `JoinFolderResult` | `folders::JoinFolderResult` | ABCD | Move `configuration` `peer_observation` `permission` `read_only_key_matches` `read_write_key_matches` `submitted_key_matches` |
| `JoinPeerObservation` | `folders::JoinPeerObservation` | ABCD | Move `Unobserved` |
| `KernelInstallationEffect` | `managed::KernelInstallationEffect` | D | Move `original_exit_observed` `program` `readiness` |
| `KernelInstallationOutcome` | `managed::KernelInstallationOutcome` | D | Move `AlreadyInstalled` `Installed` `NotInstalled` `PreviousProgramRemains` `Unconfirmed` |
| `KernelInstallationReport` | `managed::KernelInstallationReport` | D | Move `admission_attempts` `admission_retry` `completion` `disk` `first_admission_failure` `installation` `operation_summary` `original_exit` `outcome` `persistence_error` `verification_error` |
| `KernelReadinessOutcome` | `managed::KernelReadinessOutcome` | D | Move `AlreadyReady` `InstallationUnconfirmed` `InstalledReadinessUnconfirmed` `Ready` |
| `KernelReadinessReport` | `managed::KernelReadinessReport` | D | Move `completion` `installation` `operation_summary` `outcome` `readiness_error` `sdk_start_attempted` `transition` |
| `KernelUpgradeCheck` | `managed::KernelUpgradeCheck` | ABCD | Move `extra` `latest` `major_newer` `newer` `running` |
| `KernelUpgradeCommand` | `managed::KernelUpgradeCommand` | ABCD | Move `Check` `FromUrl` `Provider` |
| `KernelUpgradeExit` | `managed::KernelUpgradeExit` | ABCD | Move `code` `diagnostic` `release_unavailable` `tree_stopped` |
| `LastFileObservation` | `sync::LastFileObservation` | ABCD | Move `at` `deleted` `extra` `filename` |
| `LdapConfiguration` | `admin::LdapConfiguration` | ABCD | Move `address` `bind_dn` `extra` `insecure_skip_verify` `search_base_dn` `search_filter` `transport` |
| `LdapPatch` | `admin::LdapPatch` | ABCD | Move `address` `bind_dn` `insecure_skip_verify` `search_base_dn` `search_filter` `transport` |
| `LdapTransport` | `admin::LdapTransport` | ABCD | Move `Plain` `StartTls` `Tls` `Unknown` |
| `LibraryCapability` | `capabilities::LibraryCapability` | ABCD | Move `capability` `implementation` `verification` |
| `LicenseChange` | `admin::LicenseChange` | ABCD | Move `acknowledgement` `request` `status` |
| `LicenseEntries` | `admin::LicenseEntries` | ABCD | Move `List` `Map` `Null` |
| `LicenseExpiry` | `admin::LicenseExpiry` | ABCD | Move `Expired` `NotExpired` `Perpetual` |
| `LicenseRecord` | `admin::LicenseRecord` | ABCD | Move `expires_unix_seconds` `expiry_at` `extra` `is_pro` `issued_unix_seconds` `subject` `trial` |
| `LicenseRequestKind` | `admin::LicenseRequestKind` | ABCD | Move `ProTrial` `Refresh` |
| `LicenseStatus` | `admin::LicenseStatus` | ABCD | Move `extra` `licenses` |
| `LicenseStatus` | `admin::LicenseStatus` | D | Members `pro_at` |
| `LicenseWorkflowReport` | `admin::LicenseWorkflowReport` | D | Move `before` `completion` `current_pro` `observation_error` `observed` `original` `request` `write` |
| `ListPage` | `sync::ListPage` | ABCD | Move `new` `number` `per_page` |
| `ListenerStatus` | `network::ListenerStatus` | ABCD | Move `error` `extra` `lan_addresses` `wan_addresses` |
| `LocalApiClient` | `local_api::LocalApiClient` | ABCD | Move `browse_folder` `connect` `connections` `create_folder` `devices` `endpoint` `folder` `folder_completions` `folder_configuration` `folder_download_progress` `folder_history` `folder_need` `folder_statistics` `folder_summaries` `folders` `generate_share` `hardware` `instance` `raw` `remove_folder_keep_files` `replace_folder_configuration` `replace_folder_configurations` `request_folder_temporary_cleanup` `request_restart` `request_scan` `request_selection` `request_server_selected_upgrade` `request_shutdown` `subscribe_filtered_index_events` `subscribe_index_events` `system_status` `update_folder` `validate_share_key` `version` |
| `LocalApiClient` | `local_api::LocalApiClient` | CD | Members `preflight_folder_need` |
| `LocalApiConnectOptions` | `local_api::LocalApiConnectOptions` | ABCD | Move `expected_device_id` `new` `request_timeout` `response_limit` `transport` `version_policy` |
| `LocalApiExitAcknowledgement` | `local_api::LocalApiExitAcknowledgement` | ABCD | Move `action` `response` |
| `LocalApiExitAction` | `local_api::LocalApiExitAction` | ABCD | Move `Restart` `Shutdown` |
| `LocalApiFolder` | `local_api::LocalApiFolder` | ABCD | Move `extra` `id` `ignore_permissions` `path` `paused` `peers` `rescan_interval_seconds` `scan_progress_interval_seconds` `selective_enabled` |
| `LocalApiFolderCollectionUpdate` | `local_api::LocalApiFolderCollectionUpdate` | ABCD | Move `configuration_ids_match` `configurations` `requested_fields_match` |
| `LocalApiHardware` | `local_api::LocalApiHardware` | ABCD | Move `cpu` `extra` `memory` `network` |
| `LocalApiHistoryFilter` | `local_api::LocalApiHistoryFilter` | ABCD | Move `action` `end` `folder` `name` `start` |
| `LocalApiHistoryPage` | `local_api::LocalApiHistoryPage` | ABCD | Move `extra` `records` `total` |
| `LocalApiHistoryRecord` | `local_api::LocalApiHistoryRecord` | ABCD | Move `action` `device_id` `device_name` `event_time` `extra` `folder_id` `idx` `kind` `label` `modified` `name` |
| `LocalApiPeer` | `local_api::LocalApiPeer` | ABCD | Move `device_id` `name` |
| `LocalApiScanAcknowledgement` | `local_api::LocalApiScanAcknowledgement` | ABCD | Move `response` |
| `LocalApiUpgradeAcknowledgement` | `local_api::LocalApiUpgradeAcknowledgement` | ABCD | Move `response` `restart_acknowledged` |
| `LocalSyncAction` | `sync::LocalSyncAction` | ABCD | Move `extra` `from` `id` `kind` `path` `to` |
| `LocalSyncActionRange` | `sync::LocalSyncActionRange` | ABCD | Move `first` `last` `new` `single` |
| `LocalSyncActionResult` | `sync::LocalSyncActionResult` | ABCD | Move `action_id` `bytes` `extra` `kind` `path` |
| `LocalSyncCalendarRule` | `sync::LocalSyncCalendarRule` | ABCD | Move `new` |
| `LocalSyncCalendarRuleInfo` | `sync::LocalSyncCalendarRuleInfo` | ABCD | Move `extra` `times` `weekdays` |
| `LocalSyncConfiguration` | `sync::LocalSyncConfiguration` | ABCD | Move `extra` `jobs` `version` |
| `LocalSyncConflictPolicy` | `sync::LocalSyncConflictPolicy` | ABCD | Move `Larger` `Manual` `Newer` |
| `LocalSyncConflictReport` | `sync::LocalSyncConflictReport` | D | Move `all_remaining` `completion` `observation_error` `original` `replacement` `selected_before` `selected_remaining` `write` |
| `LocalSyncConflictResolution` | `sync::LocalSyncConflictResolution` | ABCD | Move `at_path` `subtree` |
| `LocalSyncConflictSide` | `sync::LocalSyncConflictSide` | ABCD | Move `A` `B` |
| `LocalSyncControlReceipt` | `sync::LocalSyncControlReceipt` | ABCD | Move `control` `job_id` `observed` `operation_id` |
| `LocalSyncEvent` | `sync::LocalSyncEvent` | ABCD | Move `action_id` `bytes` `cancelled` `extra` `job_id` `kind` `path` `sequence` `time` |
| `LocalSyncEventBatch` | `sync::LocalSyncEventBatch` | ABCD | Move `cursor` `events` `missed` `reset` |
| `LocalSyncEventCancellation` | `sync::LocalSyncEventCancellation` | ABCD | Move `cancel` |
| `LocalSyncEventCursor` | `sync::LocalSyncEventCursor` | ABCD | Move `device_id` `engine_started_at` `last_sequence` |
| `LocalSyncEventGap` | `sync::LocalSyncEventGap` | ABCD | Move `previous` `reason` `resume_from` |
| `LocalSyncEventOptions` | `sync::LocalSyncEventOptions` | ABCD | Move `max_events` `resume` `wait_seconds` |
| `LocalSyncEventStreamItem` | `sync::LocalSyncEventStreamItem` | ABCD | Move `Event` `Event::cursor` `Event::event` `Gap` |
| `LocalSyncEventSubscription` | `sync::LocalSyncEventSubscription` | ABCD | Move `buffered_items` `cancel` `cancellation_handle` `cursor` `next` |
| `LocalSyncHealth` | `sync::LocalSyncHealth` | ABCD | Move `available` `extra` |
| `LocalSyncHistory` | `sync::LocalSyncHistory` | ABCD | Move `extra` `records` `total` |
| `LocalSyncHistoryRecord` | `sync::LocalSyncHistoryRecord` | ABCD | Move `action` `extra` `job_id` `path` `side` `time` |
| `LocalSyncJob` | `sync::LocalSyncJob` | ABCD | Move `delete_extraneous` `enabled` `extra` `group` `job_id` `label` `mode` `schedule_calendar` `schedule_interval_sec` `schedule_mode` `schedule_timezone` `side_a` `side_b` `sync_on_startup` `watch_changes` `watch_check_interval_min` |
| `LocalSyncJobId` | `sync::LocalSyncJobId` | ABCD | Move `as_str` `parse` |
| `LocalSyncJobPatch` | `sync::LocalSyncJobPatch` | ABCD | Move `conflict_policy` `delete_extraneous` `enabled` `group` `ignore_lines` `ignore_permissions` `label` `mode` `parallel_file_operations` `schedule` `side_a` `side_b` `sync_on_startup` `watch_changes` |
| `LocalSyncJobRemoval` | `sync::LocalSyncJobRemoval` | ABCD | Move `job_id` |
| `LocalSyncJobUpdate` | `sync::LocalSyncJobUpdate` | ABCD | Move `configuration` `requested_fields_match` |
| `LocalSyncMarkerRepair` | `sync::LocalSyncMarkerRepair` | ABCD | Move `job_id` `observed` |
| `LocalSyncMode` | `sync::LocalSyncMode` | ABCD | Move `Bidirectional` `MirrorAToB` `MirrorBToA` |
| `LocalSyncOperation` | `sync::LocalSyncOperation` | ABCD | Move `extra` `id` `job_id` |
| `LocalSyncOperationControl` | `sync::LocalSyncOperationControl` | ABCD | Move `Pause` `Resume` `Stop` |
| `LocalSyncOperationId` | `sync::LocalSyncOperationId` | ABCD | Move `as_str` `parse` |
| `LocalSyncPreview` | `sync::LocalSyncPreview` | ABCD | Move `count` `expires_at` `extra` `id` `job_id` `operation_id` `scan_issue_count` |
| `LocalSyncPreviewId` | `sync::LocalSyncPreviewId` | ABCD | Move `as_str` `parse` |
| `LocalSyncPreviewReport` | `sync::LocalSyncPreviewReport` | D | Move `actions` `completion` `initial` `observation_error` `preview` `write` |
| `LocalSyncProgress` | `sync::LocalSyncProgress` | ABCD | Move `bytes_transferred` `extra` `finished_actions` `finished_files` `planned_actions` `planned_bytes` `started` |
| `LocalSyncRegistrationChange` | `sync::LocalSyncRegistrationChange` | D | Move `Remove` `Update` `Update::expected` `Update::patch` |
| `LocalSyncRegistrationChangeReport` | `sync::LocalSyncRegistrationChangeReport` | D | Move `completion` `current` `observation_error` `operation_summary` `original` `registration_present` `requested_fields_match` `write` |
| `LocalSyncRegistrationOutcome` | `sync::LocalSyncRegistrationOutcome` | D | Move `CurrentDiffers` `CurrentMatches` `MatchingNewRegistrationObserved` `NotSubmitted` `Rejected` `Unconfirmed` |
| `LocalSyncRegistrationReport` | `sync::LocalSyncRegistrationReport` | D | Move `completion` `observation_error` `observed` `operation_summary` `original` `outcome` `write` |
| `LocalSyncRepairAction` | `sync::LocalSyncRepairAction` | D | Move `RebuildMarkers` `RecoverBaseline` |
| `LocalSyncRepairReply` | `sync::LocalSyncRepairReply` | D | Move `BaselinePreview` `MarkersAcknowledged` |
| `LocalSyncRepairReport` | `sync::LocalSyncRepairReport` | D | Move `completion` `observation_error` `original` `preview` `status` `write` |
| `LocalSyncRun` | `sync::LocalSyncRun` | ABCD | Move `cancelled` `count` `error` `extra` `finished` `id` `job_id` `started` `summary` |
| `LocalSyncRunControlOutcome` | `sync::LocalSyncRunControlOutcome` | D | Move `AlreadyMatched` `EndedWithoutGoal` `NotSubmitted` `Observed` `Rejected` `Unconfirmed` |
| `LocalSyncRunControlReport` | `sync::LocalSyncRunControlReport` | D | Move `completion` `control` `job` `observation_error` `observed` `observed_run` `operation` `operation_summary` `original` `outcome` `run` `write` |
| `LocalSyncRunEffect` | `sync::LocalSyncRunEffect` | D | Move `observed_rows` `outcome` `terminal_verified` `verified_completed` |
| `LocalSyncRunId` | `sync::LocalSyncRunId` | ABCD | Move `as_str` `parse` |
| `LocalSyncRunOutcome` | `sync::LocalSyncRunOutcome` | D | Move `Cancelled` `Completed` `Failed` `NotSubmitted` `PartiallyCompleted` `Rejected` `Unconfirmed` |
| `LocalSyncRunReceipt` | `sync::LocalSyncRunReceipt` | D | Move `decode` `encode` `job` `preview` `run` |
| `LocalSyncRunReport` | `sync::LocalSyncRunReport` | D | Move `completion` `initial` `observation_error` `operation_summary` `outcome` `persistence_error` `receipt` `results` `selected_summary` `terminal` `write` |
| `LocalSyncSchedule` | `sync::LocalSyncSchedule` | ABCD | Move `calendar` `interval` `off` |
| `LocalSyncSelection` | `sync::LocalSyncSelection` | ABCD | Move `all` `all_except` `including` |
| `LocalSyncSelectionSummary` | `sync::LocalSyncSelectionSummary` | ABCD | Move `conflicts` `copy_bytes` `copy_files` `create_directories` `delete_directories` `delete_files` `extra` `permission_files` `resolved_conflicts` |
| `LocalSyncStatus` | `sync::LocalSyncStatus` | ABCD | Move `extra` `job_id` `last_error` `last_run_cancelled` `operation_id` `progress` `state` `summary` |
| `LocalSyncSummary` | `sync::LocalSyncSummary` | ABCD | Move `completed` `failed` `skipped` |
| `LocalSyncWorkflowOptions` | `sync::LocalSyncWorkflowOptions` | D | Move `new` `page_size` |
| `ManagedControlGeneration` | `managed::ManagedControlGeneration` | CD | Move |
| `ManagedExit` | `managed::ManagedExit` | ABCD | Move `code` `diagnostic` `forced` `signal` `state_released` `tree_stopped` |
| `ManagedExitObservation` | `managed::ManagedExitObservation` | CD | Move `generation` `observed_at` `outcome` `waited` |
| `ManagedExitObservationOutcome` | `managed::ManagedExitObservationOutcome` | CD | Move `Exited` `TimedOut` |
| `ManagedGenerationStatus` | `managed::ManagedGenerationStatus` | CD | Move `Current` `DifferentDevice` `Exited` `Replaced` `Retired` |
| `ManagedInstance::backup_state` | `ManagedInstance::backup_state` | ABCD | Keep |
| `ManagedInstance::check_control_generation` | `ManagedInstance::check_control_generation` | CD | Keep |
| `ManagedInstance::client` | `ManagedInstance::client` | ABCD | Keep |
| `ManagedInstance::control_generation` | `ManagedInstance::control_generation` | CD | Keep |
| `ManagedInstance::force_stop` | `ManagedInstance::force_stop` | ABCD | Keep |
| `ManagedInstance::inspect_native_storage_paths` | `ManagedInstance::inspect_native_storage_paths` | ABCD | Keep |
| `ManagedInstance::install_kernel_upgrade` | `ManagedInstance::install_kernel_upgrade` | D | Keep |
| `ManagedInstance::log_health` | `ManagedInstance::log_health` | D | Keep |
| `ManagedInstance::native_completion_instructions` | `ManagedInstance::native_completion_instructions` | ABCD | Keep |
| `ManagedInstance::observe_control_exit` | `ManagedInstance::observe_control_exit` | CD | Keep |
| `ManagedInstance::observe_owned_control_identity` | `ManagedInstance::observe_owned_control_identity` | CD | Keep |
| `ManagedInstance::observe_upgrade_program` | `ManagedInstance::observe_upgrade_program` | D | Keep |
| `ManagedInstance::process_id` | `ManagedInstance::process_id` | ABCD | Keep |
| `ManagedInstance::program_info` | `ManagedInstance::program_info` | ABCD | Keep |
| `ManagedInstance::reconnect_management` | `ManagedInstance::reconnect_management` | ABCD | Keep |
| `ManagedInstance::reconnect_with_api_key` | `ManagedInstance::reconnect_with_api_key` | ABCD | Keep |
| `ManagedInstance::request_native_browser` | `ManagedInstance::request_native_browser` | ABCD | Keep |
| `ManagedInstance::request_native_file_watch_limit` | `ManagedInstance::request_native_file_watch_limit` | ABCD | Keep |
| `ManagedInstance::require_control_generation` | `ManagedInstance::require_control_generation` | CD | Keep |
| `ManagedInstance::restart` | `ManagedInstance::restart` | ABCD | Keep — Pass None to reuse the program or Some(LocalProgram) to replace it, then OperationOptions. Check shutdown, startup_error and transition. |
| `ManagedInstance::restart_and_verify` | `ManagedInstance::restart` | D | Consolidate |
| `ManagedInstance::restart_with_program` | `ManagedInstance::restart` | ABCD | Consolidate |
| `ManagedInstance::restart_with_program_and_verify` | `ManagedInstance::restart` | D | Consolidate |
| `ManagedInstance::rotate_api_key` | `ManagedInstance::rotate_api_key` | ABCD | Keep |
| `ManagedInstance::run_cli_upgrade` | `ManagedInstance::run_cli_upgrade` | ABCD | Keep — Pass the command, None or Some(&OfficialProgram) for the target, and a Duration timeout. Preserve receipt before checking result. |
| `ManagedInstance::run_cli_upgrade_with_receipt` | `ManagedInstance::run_cli_upgrade` | D | Consolidate |
| `ManagedInstance::run_cli_upgrade_with_target_receipt` | `ManagedInstance::run_cli_upgrade` | D | Consolidate |
| `ManagedInstance::run_database_command` | `ManagedInstance::run_database_command` | ABCD | Keep |
| `ManagedInstance::selected_program` | `ManagedInstance::selected_program` | ABCD | Keep |
| `ManagedInstance::set_gui_auth_mode` | `ManagedInstance::set_gui_auth_mode` | ABCD | Keep |
| `ManagedInstance::set_local_gui_credentials` | `ManagedInstance::set_local_gui_credentials` | ABCD | Keep |
| `ManagedInstance::shutdown` | `ManagedInstance::shutdown` | ABCD | Keep — Pass OperationOptions with the timeout. Check original and any later observation for tree exit and state release. |
| `ManagedInstance::shutdown_and_verify` | `ManagedInstance::shutdown` | D | Consolidate |
| `ManagedInstance::shutdown_control_generation` | `ManagedInstance::shutdown_control_generation` | CD | Keep |
| `ManagedInstance::start` | `ManagedInstance::start` | ABCD | Keep |
| `ManagedInstance::start_detailed` | `ManagedInstance::start` | D | Consolidate |
| `ManagedInstance::state_directory` | `ManagedInstance::state_directory` | ABCD | Keep |
| `ManagedInstance::update_gui_preferences` | `ManagedInstance::change_preferences` | ABCD | Rename |
| `ManagedInstance::upgrade_kernel_and_wait_ready` | `ManagedInstance::upgrade_kernel_and_wait_ready` | D | Keep |
| `ManagedInstance::upload_kernel_upgrade_with_target_receipt` | `ManagedInstance::upload_kernel_upgrade` | D | Rename |
| `ManagedInstance::wait_for_exit` | `ManagedInstance::wait_for_exit` | ABCD | Keep |
| `ManagedLifecycleEffect` | `managed::ManagedLifecycleEffect` | D | Move `exit` `exit_observation` `startup_attempted` `transition` |
| `ManagedLifetime` | `managed::ManagedLifetime` | ABCD | Move `CallerOwned` `Persistent` |
| `ManagedLogError` | `managed::ManagedLogError` | D | Move `kind` `native_code` |
| `ManagedLogHealth` | `managed::ManagedLogHealth` | D | Move `CHECK_THRESHOLD_BYTES` `failed_truncations` `last_attempt_succeeded` `last_failure` `successful_truncations` |
| `ManagedOptions::connect_existing` | `ManagedOptions::connect_existing` | ABCD | Keep |
| `ManagedOptions::lifetime` | `ManagedOptions::lifetime` | ABCD | Keep |
| `ManagedOptions::lifetime_policy` | `ManagedOptions::lifetime_policy` | ABCD | Keep |
| `ManagedOptions::local_api_enabled` | `ManagedOptions::local_api_enabled` | ABCD | Keep |
| `ManagedOptions::management_endpoint` | `ManagedOptions::management_endpoint` | ABCD | Keep |
| `ManagedOptions::management_request_timeout` | `ManagedOptions::management_request_timeout` | ABCD | Keep |
| `ManagedOptions::management_transport` | `ManagedOptions::management_transport` | ABCD | Keep |
| `ManagedOptions::new` | `ManagedOptions::new` | ABCD | Keep |
| `ManagedOptions::observe_current_upgrade_program` | `managed::observe_current_upgrade_program` | D | Rename |
| `ManagedOptions::program` | `ManagedOptions::program` | ABCD | Keep |
| `ManagedOptions::startup_timeout` | `ManagedOptions::startup_timeout` | ABCD | Keep |
| `ManagedOptions::state_directory` | `ManagedOptions::state_directory` | ABCD | Keep |
| `ManagedOptions::upgrade_checks` | `ManagedOptions::upgrade_checks` | ABCD | Keep |
| `ManagedOptions::version_policy` | `ManagedOptions::version_policy` | ABCD | Keep |
| `ManagedOptions::with_transient_read_retries` | `ManagedOptions::with_transient_read_retries` | D | Keep |
| `ManagedRestartReport` | `managed::ManagedRestartReport` | D | Move `completion` `operation_summary` `shutdown` `startup_attempted` `startup_error` `transition` |
| `ManagedShutdownReport` | `managed::ManagedShutdownReport` | D | Move `confirmed_exit` `generation` `initial_limit` `later` `operation_summary` `original` `request` |
| `ManagedStartError` | `managed::ManagedStartError` | D | Move `cause` `dispatch` |
| `ManagedStateLock` | `managed::ManagedStateLock` | ABCD | Move `EngineLock` `LibraryLease` |
| `ManagedUpgradeChecks` | `managed::ManagedUpgradeChecks` | ABCD | Move `Disabled` `Manual` |
| `ManagementWriteEvidence` | `operation::ManagementWriteEvidence` | D | Move `dispatched` `response_complete` `status` |
| `MarkerRepairReport` | `folders::MarkerRepairReport` | D | Move `completion` `folder_status` `marker_present` `observation_error` `original` `status_error` `write` |
| `MarkerRepairResult` | `folders::MarkerRepairResult` | ABCD | Move `error` `extra` `success` |
| `NativeBlockDisk` | `admin::NativeBlockDisk` | ABCD | Move `bus_path` `drive_type` `extra` `model` `name` `partitions` `physical_block_size_bytes` `removable` `serial_number` `size_bytes` `storage_controller` `vendor` `wwn` `wwn_no_extension` |
| `NativeBlockHardware` | `admin::NativeBlockHardware` | ABCD | Move `disks` `extra` `total_size_bytes` |
| `NativeBlockPartition` | `admin::NativeBlockPartition` | ABCD | Move `extra` `filesystem_label` `label` `mount_point` `name` `native_mount_point` `partition_type` `read_only` `size_bytes` `uuid` |
| `NativeBrowserExit` | `managed::NativeBrowserExit` | ABCD | Move `authenticated_identity_checked` `code` `descendants_released` `helper_state_directory` `helper_state_released` `launcher_pid` `native_verify_requested` `outcome` `program` |
| `NativeBrowserOutcome` | `managed::NativeBrowserOutcome` | ABCD | Move `CommandSucceeded` `NativeFailure` |
| `NativeCompletionAction` | `managed::NativeCompletionAction` | ABCD | Move `Install` `Uninstall` |
| `NativeCompletionExit` | `managed::NativeCompletionExit` | ABCD | Move `action` `code` `diagnostic` `instruction_text` `outcome` `tree_stopped` |
| `NativeCompletionOutcome` | `managed::NativeCompletionOutcome` | ABCD | Move `Failure` `InstructionText` `UnrecognizedOutput` |
| `NativeCpuCore` | `admin::NativeCpuCore` | ABCD | Move `extra` `id` `logical_processors` `total_threads` |
| `NativeCpuHardware` | `admin::NativeCpuHardware` | ABCD | Move `extra` `processors` `total_cores` `total_threads` |
| `NativeCpuPackage` | `admin::NativeCpuPackage` | ABCD | Move `capabilities` `cores` `extra` `id` `model` `total_cores` `total_threads` `vendor` |
| `NativeFolderOpenLocation` | `admin::NativeFolderOpenLocation` | ABCD | Move `Folder` `Trash` |
| `NativeFolderOpenReceipt` | `admin::NativeFolderOpenReceipt` | ABCD | Move `folder` `location` |
| `NativeGuiMetadata` | `admin::NativeGuiMetadata` | ABCD | Move `authenticated` `authentication_enabled` `device_id` `extra` `short_device_id` |
| `NativeHealth` | `admin::NativeHealth` | ABCD | Move `extra` `status` |
| `NativeHealthStatus` | `admin::NativeHealthStatus` | ABCD | Move `Ok` `Other` `native_value` |
| `NativeMemoryHardware` | `admin::NativeMemoryHardware` | ABCD | Move `extra` `modules` `supported_page_sizes` `total_physical_bytes` `total_usable_bytes` |
| `NativeMemoryModule` | `admin::NativeMemoryModule` | ABCD | Move `extra` `label` `location` `serial_number` `size_bytes` `vendor` |
| `NativeMigrationProgress` | `admin::NativeMigrationProgress` | ABCD | Move `completed` `error_message` `extra` `finished` `name` `percent` `total` |
| `NativeNetworkHardware` | `admin::NativeNetworkHardware` | ABCD | Move `extra` `nics` |
| `NativeNetworkInterface` | `admin::NativeNetworkInterface` | ABCD | Move `advertised_fec_modes` `advertised_link_modes` `capabilities` `duplex` `extra` `is_virtual` `mac_address` `name` `pci_address` `speed` `supported_fec_modes` `supported_link_modes` `supported_ports` |
| `NativeNicCapability` | `admin::NativeNicCapability` | ABCD | Move `can_enable` `extra` `is_enabled` `name` |
| `NativePathSelection` | `admin::NativePathSelection` | ABCD | Move `Default` `Path` |
| `NativePathWriteability` | `admin::NativePathWriteability` | ABCD | Move `attempt` `extra` `last_path` `native_error` `path` `writeable` |
| `NativeQrCode` | `admin::NativeQrCode` | ABCD | Move `height` `png_bytes` `width` |
| `NativeRandomString` | `admin::NativeRandomString` | ABCD | Move `extra` `value` |
| `NativeStoragePaths` | `managed::NativeStoragePaths` | ABCD | Move `configuration_file` `database_directory` `default_sync_directory` `device_certificate` `device_private_key` `gui_override_directory` `https_certificate` `https_private_key` `log_file` |
| `NativeStoragePathsExit` | `managed::NativeStoragePathsExit` | ABCD | Move `code` `diagnostic` `native_preamble` `outcome` `paths` `tree_stopped` |
| `NativeStoragePathsOutcome` | `managed::NativeStoragePathsOutcome` | ABCD | Move `Failure` `Success` `UnrecognizedOutput` |
| `NativeSystemPaths` | `admin::NativeSystemPaths` | ABCD | Move `configuration_directory` `configuration_file` `data_directory` `database_directory` `extra` `user_home_directory` |
| `NativeUsageReport` | `admin::NativeUsageReport` | ABCD | Move `device_count` `extra` `platform` `unique_id` `version` |
| `NativeWallpaperResponse` | `admin::NativeWallpaperResponse` | ABCD | Move `body_bytes` `headers` `status` |
| `NativeWallpaperStatus` | `admin::NativeWallpaperStatus` | ABCD | Move `Image` `NotModified` |
| `NativeWatchLimitExit` | `managed::NativeWatchLimitExit` | ABCD | Move `after` `before` `code` `diagnostic` `outcome` `requested_minimum` `tree_stopped` |
| `NativeWatchLimitObservation` | `managed::NativeWatchLimitObservation` | ABCD | Move `DeadlineExceeded` `NotAvailableOnHost` `ReadFailure` `ReadFailure::kind` `ReadFailure::os_code` `Unrecognized` `Value` |
| `NativeWatchLimitOutcome` | `managed::NativeWatchLimitOutcome` | ABCD | Move `MinimumNotObserved` `MinimumObserved` `NativeFailure` `Unobservable` |
| `NeedPage` | `sync::NeedPage` | ABCD | Move `extra` `page` `per_page` `progress` `queued` `rest` |
| `NetworkConfig` | `network::NetworkConfig` | ABCD | Move `connection_limit_enough` `connection_limit_max` `extra` `global_announce_enabled` `global_announce_servers` `listen_addresses` `local_announce_enabled` `local_announce_mc_addr` `local_announce_port` `reconnection_interval_seconds` |
| `NetworkPatch` | `network::NetworkPatch` | ABCD | Move `connection_limit_enough` `connection_limit_max` `global_discovery` `listen_addresses` `local_discovery` `local_discovery_multicast` `local_discovery_port` `reconnection_interval_seconds` |
| `NetworkUpdate` | `admin::PreferenceReport` | ABCD | Consolidate |
| `NetworkUpdate::configuration` | `admin::PreferenceReport::current` | ABCD | Consolidate |
| `NetworkUpdate::requested_fields_match` | `admin::PreferenceReport::matching_fields` | ABCD | Consolidate |
| `OfficialAccountChange` | `admin::OfficialAccountChange` | ABCD | Move `acknowledgement` `expected_state_matches` `status` |
| `OfficialAccountCredentials` | `admin::OfficialAccountCredentials` | ABCD | Move `new` |
| `OfficialAccountState` | `admin::OfficialAccountState` | ABCD | Move `LoggedIn` `LoggedOut` `Unknown` |
| `OfficialAccountStatus` | `admin::OfficialAccountStatus` | ABCD | Move `extra` `state` `user_id` |
| `OfficialAccountWorkflowOutcome` | `admin::OfficialAccountWorkflowOutcome` | D | Move `AlreadyMatches` `CurrentDiffers` `CurrentMatches` `NotSubmitted` `Rejected` `Unconfirmed` |
| `OfficialAccountWorkflowReport` | `admin::OfficialAccountWorkflowReport` | D | Move `before` `completion` `expected_state` `observation_error` `observed` `operation_summary` `original` `outcome` `write` |
| `OperationDiagnosticCause` | `operation::OperationDiagnosticCause` | D | Move `Http` `Http::status` `IdentityMismatch` `License` `License::code` `LocalIo` `Other` `ResponseLimit` `Timeout` `Transport` `WaitCancelled` `from_error` |
| `OperationDiagnosticEvent` | `operation::OperationDiagnosticEvent` | D | Move `elapsed_millis` `kind` `phase` `remaining_millis` `sequence` |
| `OperationDiagnosticEventKind` | `operation::OperationDiagnosticEventKind` | D | Move `DownloadStagingReady` `DownloadStagingReady::attempt` `DownloadStagingReady::staging_id` `DownloadStagingSetupFailed` `DownloadStagingSetupFailed::attempt` `DownloadStagingSetupFailed::cause` `DownloadStagingSetupFailed::raw_os_error` `DownloadStagingSetupFailed::rollback_complete` `DownloadStagingSetupFailed::staging_id` `DownloadStagingSetupFailed::will_retry` `Failure` `Finished` `Phase` `Response` `Response::complete` `Response::status` `VerifiedRead` `Write` |
| `OperationDiagnosticSnapshot` | `operation::OperationDiagnosticSnapshot` | D | Move `completion` `encode` `events` `first_failure` `last_verified_read` `omitted_events` `operation_id` `writes` |
| `OperationDiagnosticWrite` | `operation::OperationDiagnosticWrite` | D | Move `GuiLogin` `Management` `NormalShutdown` `ProgramUpload` |
| `OperationDiagnostics` | `operation::OperationDiagnostics` | D | Move `new` `snapshot` |
| `OperationDispatch` | `operation::OperationDispatch` | D | Move `Dispatched` `NotApplicable` `NotDispatched` `PossiblyDispatched` |
| `OperationNextStep` | `operation::OperationNextStep` | D | Move `CheckLocalDestination` `CheckReadAccess` `CheckWriteAccess` `Done` `ObserveOriginal` `ReadCurrentState` `ReviewBeforeNewOperation` `VerifyTarget` |
| `OperationObservation` | `operation::OperationObservation` | D | Move `CurrentState` `OriginalOperation` `Unverified` |
| `OperationPhase` | `operation::OperationPhase` | D | Move `Checking` `Finished` `Starting` `Submitting` `Verifying` `WaitingToRetry` |
| `OperationPreflightReport` | `capabilities::OperationPreflightReport` | CD | Move `capability` `device_id` `observation` `static_evidence` `upgrade_source` `version` |
| `OperationReply` | `operation::OperationReply` | D | Move `HttpComplete` `HttpComplete::status` `HttpHeaders` `HttpHeaders::status` `NotApplicable` `ProcessExit` `ProcessExit::code` `ProcessExit::tree_stopped` `Unobserved` |
| `PeerConnection` | `network::PeerConnection` | ABCD | Move `address` `connected` `connection_type` `extra` `in_bytes_total` `is_local` `out_bytes_total` `paused` `started_at` |
| `PeerConnectionType` | `network::PeerConnectionType` | ABCD | Move `QuicClient` `QuicServer` `RelayClient` `RelayServer` `TcpClient` `TcpServer` `Unknown` |
| `PendingDeviceInfo` | `folders::PendingDeviceInfo` | ABCD | Move `address` `extra` `name` `time` |
| `PendingDismissal` | `folders::PendingDismissal` | ABCD | Move `record_absent` |
| `PendingFolderOffer` | `folders::PendingFolderOffer` | ABCD | Move `extra` `label` `receive_encrypted` `remote_encrypted` `time` |
| `PendingFolderOffers` | `folders::PendingFolderOffers` | ABCD | Move `extra` `offered_by` |
| `PendingNativeLink` | `admin::PendingNativeLink` | ABCD | Move `extra` `link` |
| `PreferenceChange` | `admin::PreferenceChange` | D | Move `Bandwidth` `CrashReporting` `DeviceDefaults` `FolderDefaults` `General` `Gui` `Ldap` `Network` `RelayServer` `System` `Transport` |
| `PreferenceReadback` | `admin::PreferenceReadback` | D | Move `Bandwidth` `CrashReporting` `DeviceDefaults` `FolderDefaults` `General` `Gui` `Ldap` `Network` `RelayServer` `System` `Transport` |
| `PreferenceReport` | `admin::PreferenceReport` | D | Move `application` `completion` `current` `matching_fields` `observation_error` `original` `runtime` `selected_fields` `write` |
| `PreferenceRuntime` | `admin::PreferenceRuntime` | D | Move `Network` `Network::discovery` `Network::listeners` `RelayServer` `Transport` `Transport::connections` `Transport::status` |
| `PreflightLicense` | `capabilities::PreflightLicense` | CD | Move `ExplicitlyDenied` `ExplicitlyDenied::http_status` `ExplicitlyDenied::native_code` `SelectedReadAccepted` `Unobserved` |
| `PreflightObservation` | `capabilities::PreflightObservation` | CD | Move `identity_verified` `issue` `license` `observed_at` `permission` |
| `PreflightReadAccess` | `capabilities::PreflightReadAccess` | CD | Move `AuthenticationRequired` `AuthenticationRequired::http_status` `Denied` `Denied::http_status` `Inconclusive` `LicenseDenied` `Observed` |
| `PreflightReads` | `capabilities::PreflightReads` | CD | Move `None` `SelectedOperation` |
| `PreparedControlOperation` | `operation::PreparedControlOperation` | CD | Move `receipt` |
| `PreparedProgram` | `managed::PreparedProgram` | ABCD | Move `asset` `executable_sha256` `program` |
| `ProLicenseObservation` | `admin::ProLicenseObservation` | D | Move `ActiveWithoutTrialFlag` `NoActiveRecord` `NonTrial` `Trial` `Unconfirmed` |
| `ProcessDiagnostic` | `managed::ProcessDiagnostic` | ABCD | Move `body_bytes` |
| `ProgramAbi` | `releases::ProgramAbi` | ABCD | Move `controller_target_candidates` `mapping_note` `minimum_os_note` `minimum_os_runtime_verified` `runtime_abi_note` |
| `ProgramArchitecture` | `releases::ProgramArchitecture` | ABCD | Move `Amd64` `Arm` `Arm64` `ArmHf` `ArmV6` `Loong64` `Mips` `Mips64` `Mips64Le` `MipsLe` `Ppc64Le` `RiscV64` `S390x` `X86` |
| `ProgramInfo` | `managed::ProgramInfo` | ABCD | Move `sha256` `version` |
| `ProgramOs` | `releases::ProgramOs` | ABCD | Move `Linux` `MacOs` `Windows` |
| `ProgramTransition` | `managed::ProgramTransition` | ABCD | Move `current_program` `previous_exit` `previous_program` |
| `RawMethod` | `raw::RawMethod` | ABCD | Move `Delete` `Get` `Head` `Options` `Patch` `Post` `Put` |
| `RawRequest` | `raw::RawRequest` | ABCD | Move `body` `header` `json_body` `new` `query` |
| `RawResponse` | `raw::RawResponse` | ABCD | Move `body_bytes` `headers` `status` |
| `ReadRetryDecision` | `operation::ReadRetryDecision` | D | Move `CauseNotEligible` `Disabled` `InsufficientTime` `Permitted` `SharedBudgetExhausted` |
| `RecoveredFile` | `folders::RecoveredFile` | D | Move `error` `file_index` `matches` |
| `RecoveryReadback` | `folders::RecoveryReadback` | D | Move `Local` `Receivers` `completion` |
| `RelayProbe` | `network::RelayProbe` | ABCD | Move `error` `extra` `result` |
| `RelayProbeResult` | `network::RelayProbeResult` | ABCD | Move `Failed` `Success` `Unknown` |
| `RelayRuntimeOptions` | `network::RelayRuntimeOptions` | ABCD | Move `extra` `global_limit_bytes_per_second` `message_timeout_seconds` `network_timeout_seconds` `ping_interval_seconds` `session_limit_bytes_per_second` |
| `RelayServerConfig` | `network::RelayServerConfig` | ABCD | Move `auth_enabled` `enabled` `extra` `global_limit_bps` `listen` `message_timeout_seconds` `nat_enabled` `network_timeout_seconds` `ping_interval_seconds` `pool_addrs` `provided_by` `public` `session_limit_bps` `status_addr` `token` |
| `RelayServerPatch` | `network::RelayServerPatch` | ABCD | Move `authentication` `enabled` `global_limit_bytes_per_second` `listen` `message_timeout_seconds` `nat_mapping` `network_timeout_seconds` `ping_interval_seconds` `pool_addresses` `provided_by` `public` `session_limit_bytes_per_second` `status_address` `token` |
| `RelayServerStatus` | `network::RelayServerStatus` | ABCD | Move `bytes_proxied` `enabled` `extra` `num_active_sessions` `num_connections` `options` `relay_url` `uptime_seconds` |
| `RelayServerUpdate` | `admin::PreferenceReport` | ABCD | Consolidate |
| `RelayServerUpdate::configuration` | `admin::PreferenceReport::current` | ABCD | Consolidate |
| `RelayServerUpdate::requested_fields_match` | `admin::PreferenceReport::matching_fields` | ABCD | Consolidate |
| `RequestEffect` | `raw::RequestEffect` | ABCD | Move `MayModify` `ReadOnly` |
| `ResourceArchiveFormat` | `files::ResourceArchiveFormat` | ABCD | Move `Tar` `TarBzip2` `TarGzip` `TarLz4` `TarSnappy` `TarXz` `Zip` |
| `ResourceByteRange` | `files::ResourceByteRange` | ABCD | Move `first` `last` `new` |
| `ResourceChecksum` | `files::ResourceChecksum` | ABCD | Move `Md5` `Sha1` `Sha256` `Sha512` |
| `ResourceConflictPolicy` | `files::ResourceConflictPolicy` | ABCD | Move `KeepBoth` `OverwriteAndMerge` `RejectExisting` |
| `ResourceDeleteScope` | `files::ResourceDeleteScope` | ABCD | Move `File` `RecursiveDirectory` |
| `ResourceDownload` | `files::ResourceDownload` | ABCD | Move `bytes` `content_range` `media_type` `sha256` |
| `ResourceFileState` | `files::ResourceFileState` | D | Move `Missing` `OtherKind` `Present` `Present::bytes` `Present::sha256` |
| `ResourceInfo` | `files::ResourceInfo` | ABCD | Move `checksums` `content` `extra` `is_dir` `items` `mode` `modified` `name` `path` `size` |
| `ResourceMutation` | `files::ResourceMutation` | ABCD | Move `destination` `generated_name` `metadata` |
| `ResourcePath` | `files::ResourcePath` | ABCD | Move `child` `parent` `relative` `root` `style` `volume` |
| `ResourcePreview` | `files::ResourcePreview` | ABCD | Move `body_bytes` `media_type` |
| `ResourceRelocationOutcome` | `files::ResourceRelocationOutcome` | D | Move `CurrentStateDiffers` `ExpectedStateObserved` `NotSubmitted` `PartiallyObserved` `Rejected` `Unconfirmed` |
| `ResourceRelocationReport` | `files::ResourceRelocationReport` | D | Move `completion` `destination` `destination_after` `kept_target_after` `observation_error` `operation_summary` `original` `outcome` `source_after` `source_before` `write` |
| `ResourceRemoval` | `files::ResourceRemoval` | ABCD | Move `previous` |
| `ResourceRemovalOutcome` | `files::ResourceRemovalOutcome` | D | Move `AlreadyAbsent` `NotSubmitted` `ObservedAbsent` `PartialDirectoryChange` `Rejected` `StillPresent` `Unconfirmed` |
| `ResourceRemovalReport` | `files::ResourceRemovalReport` | D | Move `before` `completion` `direct_children_removed` `observation_error` `operation_summary` `original` `outcome` `remaining` `write` |
| `ResourceTransferOptions` | `files::ResourceTransferOptions` | ABCD | Move `deadline` `max_bytes` |
| `ResourceUpload` | `files::ResourceUpload` | ABCD | Move `bytes` `sha256` |
| `ResourceUploadConflict` | `files::ResourceUploadConflict` | ABCD | Move `RejectExisting` `Replace` |
| `ResourceVolume` | `files::ResourceVolume` | ABCD | Move `extra` `id` `kind` `name` `path` |
| `ResourceVolumeId` | `files::ResourceVolumeId` | ABCD | Move `as_str` `parse` |
| `ResponseDiagnostic` | `operation::ResponseDiagnostic` | ABCD | Move `body_bytes` `status` |
| `RestoreFileExpectation` | `files::RestoreFileExpectation` | D | Move `bytes` `path` `sha256` |
| `RestoreFileObservation` | `files::RestoreFileObservation` | D | Move `already_matched` `current_matches` `observation_error` |
| `ScanCompletion` | `operation::ScanCompletion` | ABCD | Move `ended` `exited_to` `folder_id` `progress` `snapshot` `started` |
| `ScanFolderObservation` | `operation::ScanFolderObservation` | D | Move `CycleObserved` `Paused` `Pending` `Pending::last_phase` `Unavailable` `Unavailable::source` |
| `ScanObservation` | `operation::ScanObservation` | ABCD | Move `close` `folder_id` `next_update` `phase` `progress` `wait` |
| `ScanPhase` | `operation::ScanPhase` | ABCD | Move `AwaitingStart` `Ended` `ObservationLost` `Queued` `Scanning` |
| `ScanProgress` | `operation::ScanProgress` | ABCD | Move `current` `rate` `raw` `total` |
| `ScanScope` | `operation::ScanScope` | D | Move `All` `Folder` `Subpaths` `Subpaths::folder` `Subpaths::paths` |
| `ScanUpdate` | `operation::ScanUpdate` | ABCD | Move `completion` `phase` `progress` |
| `ScanWorkflowReport` | `operation::ScanWorkflowReport` | D | Move `completion` `event_gap` `event_start` `folders` `observation_error` `operation_summary` `original` `scope` `write` |
| `SelectiveAcknowledgement` | `folders::SelectiveAcknowledgement` | ABCD | Move `response` |
| `SelectiveAction` | `folders::SelectiveAction` | ABCD | Move `Deselect` `RemoveFromAll` `Select` |
| `SelectiveBrowseOptions` | `folders::SelectiveBrowseOptions` | ABCD | Move `directories_only` `levels` `new` |
| `SelectiveEntry` | `folders::SelectiveEntry` | ABCD | Move `children` `exists_locally` `extra` `is_directory` `modified` `name` `selected` `size` |
| `SelectiveMatch` | `folders::SelectiveMatch` | ABCD | Move `entry` `path` |
| `SelectivePathOutcome` | `folders::SelectivePathOutcome` | D | Move `AlreadyMatched` `CurrentMatches` `NotSubmitted` `Rejected` `Unconfirmed` |
| `SelectivePathReport` | `folders::SelectivePathReport` | D | Move `completion` `configuration` `expected_index_presence_observed` `observation_error` `observed` `operation_summary` `original` `outcome` `write` |
| `SelectiveScope` | `folders::SelectiveScope` | ABCD | Move `FolderRoot` `Path` |
| `SelectiveSearchOptions` | `folders::SelectiveSearchOptions` | ABCD | Move `after_cursor` `directories_only` `limit` `new` `scope` |
| `SelectiveSearchPage` | `folders::SelectiveSearchPage` | ABCD | Move `extra` `has_more` `items` `next_cursor` `search` |
| `SelectiveTree` | `folders::SelectiveTree` | ABCD | Move `entries` |
| `SettingsChange` | `operation::SettingsChange` | CD | Move `Folder` `Folder::id` `Folder::patch` `GuiListener` `GuiListener::patch` |
| `SettingsCommit` | `operation::SettingsCommit` | CD | Move `steps` |
| `SettingsField` | `operation::SettingsField` | CD | Move `FolderLabel` `FolderPaused` `ListenerAddress` `ListenerEnabled` `ListenerSocketPermissions` `ListenerTls` |
| `SettingsFieldChange` | `operation::SettingsFieldChange` | CD | Move `field` `is_change` `previous` `requested` |
| `SettingsFieldResult` | `operation::SettingsFieldResult` | CD | Move `field` `observed` `state` |
| `SettingsFieldState` | `operation::SettingsFieldState` | CD | Move `Confirmed` `Conflict` `Different` `NotExecuted` `Unknown` |
| `SettingsPreview` | `operation::SettingsPreview` | CD | Move `identity` `steps` |
| `SettingsStep` | `operation::SettingsStep` | CD | Move `fields` `may_interrupt_management` `target` |
| `SettingsStepResult` | `operation::SettingsStepResult` | CD | Move `error` `fields` `listener_receipt` `observation` `observe_listener` `submission` `target` |
| `SettingsTarget` | `operation::SettingsTarget` | CD | Move `Folder` `GuiListener` |
| `SettingsValue` | `operation::SettingsValue` | CD | Move `Address` `Flag` `SocketPermissions` `Text` |
| `ShareKey` | `folders::ShareKey` | ABCD | Move `expose_secret` `new` |
| `SharePermission` | `folders::SharePermission` | ABCD | Move `ReadOnly` `ReadWrite` `Unknown` |
| `ShutdownRequestEvidence` | `operation::ManagementWriteEvidence` | D | Consolidate |
| `StateBackup` | `managed::StateBackup` | ABCD | Move `directory` `info` `open` `restore_to` |
| `StateBackup` | `managed::StateBackup` | D | Members `verify_recovery` |
| `StateBackupInfo` | `managed::StateBackupInfo` | ABCD | Move `device_id` `file_count` `manifest_sha256` `source_program` `total_bytes` |
| `StateBackupOptions` | `managed::StateBackupOptions` | ABCD | Move `max_entries` `max_total_bytes` `new` `timeout` |
| `StateCopyCleanupPlan` | `managed::StateCopyCleanupPlan` | D | Move `estimated_release_bytes` `estimated_retained_bytes` `estimated_retained_copies` `limits_satisfied` `removals` `unmeasured_entries` |
| `StateCopyCleanupResult` | `managed::StateCopyCleanupResult` | D | Move `error` `preserved` `released_logical_bytes` `removed` |
| `StateCopyEntry` | `managed::StateCopyEntry` | D | Move `directory` `kind` `logical_bytes` `manifest_sha256` |
| `StateCopyInventory` | `managed::StateCopyInventory` | D | Move `entries` `fully_listed` |
| `StateCopyKind` | `managed::StateCopyKind` | D | Move `Active` `IncompleteRestore` `IncompleteSnapshot` `RestoredState` `Snapshot` `Unverified` |
| `StateCopyPolicy` | `managed::StateCopyPolicy` | D | Move `include_incomplete` `max_age` `max_copies` `max_logical_bytes` `new` |
| `StateCopyRecoveryWitness` | `managed::StateCopyRecoveryWitness` | D | Move `device_id` `manifest_sha256` `restored` `snapshot` `verified_files` |
| `StorageDirectory` | `sync::StorageDirectory` | ABCD | Move `entries` `extra` `path` |
| `StorageEndpoint` | `sync::StorageEndpoint` | ABCD | Move `connection_timeout_seconds` `credentials` `extra` `filesystem_type` `insecure_tls` `local` `parallel_transfers` `private_key_file` `private_key_pem` `remote` `sftp_channels` `sftp_compression` `smb_domain` `smb_guest` `transfers` `uri` |
| `StorageEntry` | `sync::StorageEntry` | ABCD | Move `directory` `extra` `modified` `path` `size` |
| `StorageProbe` | `sync::StorageProbe` | ABCD | Move `atomic_replace` `extra` `file_permissions` `move` `preserves_mod_time` `time_precision` |
| `StorageProtocol` | `sync::StorageProtocol` | ABCD | Move `Ftp` `Sftp` `Smb` `WebDav` |
| `SyncFile` | `sync::SyncFile` | ABCD | Move `deleted` `extra` `ignored` `invalid` `kind` `modified` `name` `size` |
| `SyncFileKind` | `sync::SyncFileKind` | ABCD | Move `Directory` `File` `Unknown` |
| `SyncFilePage` | `sync::SyncFilePage` | ABCD | Move `extra` `files` `page` `per_page` |
| `SystemPing` | `admin::SystemPing` | ABCD | Move `extra` `is_pong` `reply` |
| `SystemPreferences` | `admin::SystemPreferences` | ABCD | Move `event_audit_enabled` `event_audit_file` `extra` `proxy_address` `proxy_enabled` `thumbnail_cache_directory` `thumbnail_enabled` |
| `SystemPreferencesPatch` | `admin::SystemPreferencesPatch` | ABCD | Move `event_audit_enabled` `event_audit_file` `proxy_address` `proxy_enabled` `thumbnail_cache_directory` `thumbnail_enabled` |
| `SystemStatus` | `admin::SystemStatus` | ABCD | Move `cpu_percent` `device_id` `extra` `go_max_procs` `goroutines` `machine_memory_bytes` `memory_allocated_bytes` `now_time` `path_separator` `processor_count` `runtime_memory_bytes` `start_time` `uptime_seconds` |
| `TargetDirectoryCreation` | `admin::TargetDirectoryCreation` | ABCD | Move `extra` `native_message` `path` |
| `TargetDirectoryEntry` | `admin::TargetDirectoryEntry` | ABCD | Move `extra` `is_directory` `name` |
| `TargetDirectoryLocation` | `admin::TargetDirectoryLocation` | ABCD | Move `extra` `path` `title` |
| `TargetIpLocation` | `admin::TargetIpLocation` | ABCD | Move `city` `description` `extra` `ip` `province` |
| `TargetPathBrowseOptions` | `admin::TargetPathBrowseOptions` | ABCD | Move `current` `filesystem` |
| `TargetPathCompletions` | `admin::TargetPathCompletions` | ABCD | Move `paths` |
| `TargetSnapshot` | `capabilities::TargetSnapshot` | ABCD | Move `controller_arch` `controller_os` `engine_arch` `engine_os` `engine_version` `https` `tls_feature` `transport` |
| `TargetValidation` | `capabilities::TargetValidation` | ABCD | Move `MatchesRecordedCoordinates` `OutsideNativeEvidence` |
| `TrackerStatus` | `network::TrackerStatus` | ABCD | Move `connection_state` `disconnect_reason` `extra` |
| `TransportConfig` | `network::TransportConfig` | ABCD | Move `custom_relay_addresses` `extra` `nat_enabled` `nat_lease_minutes` `nat_renewal_minutes` `nat_timeout_seconds` `relays_enabled` `stun_servers` `tcp_punch_enabled` `tracker_enabled` `udp_enabled` `udp_port` |
| `TransportPatch` | `network::TransportPatch` | ABCD | Move `nat_lease_minutes` `nat_mapping` `nat_renewal_minutes` `nat_timeout_seconds` `relay_addresses` `relay_client` `stun_servers` `tcp_punching` `tracker` `udp` `udp_port` |
| `TransportStatus` | `network::TransportStatus` | ABCD | Move `nat_type` `tracker` |
| `TransportUpdate` | `admin::PreferenceReport` | ABCD | Consolidate |
| `TransportUpdate::configuration` | `admin::PreferenceReport::current` | ABCD | Consolidate |
| `TransportUpdate::requested_fields_match` | `admin::PreferenceReport::matching_fields` | ABCD | Consolidate |
| `UpgradeAction` | `managed::UpgradeAction` | D | Move `CliCheck` `CliFromUrl` `CliProvider` `ManagementArchive` `ManagementCheck` `ManagementProvider` |
| `UpgradeCheckpoint` | `managed::UpgradeCheckpoint` | D | Move `receipt` `stage` |
| `UpgradeCheckpointStage` | `managed::UpgradeCheckpointStage` | D | Move `BeforeUpload` `RequestFinished` |
| `UpgradeDispatch` | `managed::UpgradeDispatch` | D | Move `CliExited` `CliExited::code` `CliExited::tree_stopped` `CliSpawnUnconfirmed` `CliStarted` `Http` `Http::complete` `Http::status` `Preparing` |
| `UpgradeOperationResult` | `managed::UpgradeOperationResult` | D | Move `receipt` `result` |
| `UpgradeOutcome` | `managed::UpgradeOutcome` | D | Move `Acknowledged` `NotSubmitted` `Queried` `QueryFailed` `Rejected` `ReleaseUnavailable` `Unknown` |
| `UpgradePreflightSource` | `capabilities::UpgradePreflightSource` | CD | Move `ExplicitUrl` `FixedArchive` `FixedArchive::target` `FixedArchive::version` `ServerProvider` |
| `UpgradeProgramMatch` | `managed::UpgradeProgramMatch` | D | Move `Other` `Previous` `Target` `Unconfirmed` |
| `UpgradeProgramObservation` | `managed::UpgradeProgramObservation` | D | Move `comparison` `current_sha256` `observed_at` `operation_id` `original_outcome` `source` |
| `UpgradeProgramUncertainty` | `managed::UpgradeProgramUncertainty` | D | Move `FileUnverified` `NoTrustedTarget` `OriginalOutcomeIsKnown` `OwnerChanged` `TimedOut` `WriterNotFinished` |
| `UpgradeQueryReport` | `managed::UpgradeQueryReport` | D | Move `final_attempt` `first_failed_attempt` `retry_decision` |
| `UpgradeReceipt` | `managed::UpgradeReceipt` | D | Move `action` `archive_sha256` `decode` `device_id` `dispatch` `elapsed_millis` `encode` `operation_id` `outcome` `owner_generation` `previous_program_sha256` `request_evidence` `started_at_unix_millis` `target_program_sha256` `timeout_millis` |
| `UpgradeRequestEvidence` | `managed::UpgradeRequestEvidence` | D | Move `dispatch` `final_outcome` `reply` |
| `UpgradeSourceEvidence` | `capabilities::UpgradeSourceEvidence` | CD | Move `ExplicitUrlUninspected` `FixedArchiveListed` `FixedArchiveListed::matches_target_os_arch` `FixedArchiveListed::program` `FixedArchiveUnlisted` `FixedArchiveUnlisted::version_listed` `ServerProvider` `ServerProvider::observed_release` `ServerProvider::recorded_windows_arm64_gap` |
| `ValidatedShare` | `folders::ValidatedShare` | ABCD | Move `device_id` `extra` `permission` `read_only_key` `read_write_key` `registration_id` `submitted_key` |
| `VerificationStatus` | `capabilities::VerificationStatus` | ABCD | Move `NativeEvidence` `NativeEvidence::engine_version` `NativeEvidence::evidence_url` `NativeEvidence::scope` `NotRun` `Pending` |
| `VerifiedDownloadOptions` | `files::VerifiedDownloadOptions` | D | Move `expected_sha256` `new` `resume_once` |
| `VerifiedDownloadReport` | `files::VerifiedDownloadReport` | D | Move `cleanup_error` `completed` `completion` `data_requests` `error` `initial_error` `operation_summary` `resumed_range` `retained_staging_path` `source_sha256` `staged_bytes` |
| `VerifiedRestoreReport` | `files::VerifiedRestoreReport` | D | Move `completion` `files` `observation_error` `operation_summary` `original` `write` |
| `VerifiedRestoreSelection` | `files::VerifiedRestoreSelection` | D | Move `Directory` `Directory::expected` `Directory::order` `Directory::scope` `Files` `Files::expected` `Files::versions` |
| `VerifiedUploadOutcome` | `files::VerifiedUploadOutcome` | D | Move `AlreadyMatches` `CurrentAbsent` `CurrentDiffers` `CurrentMatches` `NotSubmitted` `Rejected` `Unconfirmed` |
| `VerifiedUploadReport` | `files::VerifiedUploadReport` | D | Move `completion` `input` `observation_error` `observed` `operation_summary` `original` `outcome` `write` |
| `VersionArchiveLocation` | `files::VersionArchiveLocation` | ABCD | Move `BasicDirectory` `FolderDefault` `RemoteUri` `remote_uri` |
| `VersionedDirectory` | `files::VersionedDirectory` | ABCD | Move `FolderRoot` `Path` |
| `VersioningChangeReport` | `files::VersioningChangeReport` | D | Move `archive` `completion` `current` `observation_error` `original` `settings_match` `write` |
| `VersioningTarget` | `files::VersioningTarget` | D | Move `Folder` `FutureFolders` |
| `apply_state_copy_cleanup` | `managed::apply_state_copy_cleanup` | D | Move |
| `inspect_download_staging` | `managed::inspect_download_staging` | D | Move |
| `inspect_state_copies` | `managed::inspect_state_copies` | D | Move |
| `library_capabilities` | `capabilities::library_capabilities` | ABCD | Move |
| `official_programs` | `releases::official_programs` | ABCD | Move |
| `preview_state_copy_cleanup` | `managed::preview_state_copy_cleanup` | D | Move |
| `reclaim_download_staging` | `managed::reclaim_download_staging` | D | Move |
