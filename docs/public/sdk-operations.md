# Find an SDK operation by handle

Here `client` is a connected `Client`. Choose the object you already have. Each task links to its inputs and examples.
The last column tells you what to verify before reporting success.
For exact argument and return types, look up the method on the named handle
in the [0.3.0 API reference](https://docs.rs/verysync-sidecar/0.3.0/verysync_sidecar/).

- [Programs and owned processes](#programs-and-owned-processes)
- [Connections and settings](#connections-and-settings)
- [Folder registrations and peers](#folder-registrations-and-peers)
- [Scans and delivery](#scans-and-delivery)
- [Files and history](#files-and-history)
- [Local Sync jobs](#local-sync-jobs)
- [Network and alternate protocols](#network-and-alternate-protocols)
- [Maintenance and native helpers](#maintenance-and-native-helpers)

Set a total deadline with `OperationOptions` where supported. Stopping a wait
can leave native work running. Check the [original reply and effect](operation-results.md)
separately. If the reply is lost, [check the same target](error-handling.md)
before submitting another write.

## Programs and owned processes

Use `ManagedInstance` for lifecycle commands. Supply a selected program, private state and bind target at startup. A borrowed `Client` can request shutdown but cannot confirm process exit on its own.

| ID | Task and inputs | Rust entry | Result to check |
| --- | --- | --- | --- |
| 01 | [Upgrade the owned program](program-upgrades.md#install-and-verify-a-fixed-kernel) | `ManagedInstance::install_kernel_upgrade` or `ManagedInstance::upgrade_kernel_and_wait_ready` | Check the installed artifact and running readiness separately. A lost reply may allow a read-only disk check on the original instance. |
| 02 | [Download a program](program-preparation.md), verify a [local archive](#prepare-a-local-archive) or [use the cache](program-cache.md) | Enable `download`. Use `DownloadOptions::prepare` for a download, `LocalArchiveOptions::prepare` for a pinned local archive or `ProgramCache::resolve` for a cache policy. | Check the program source, target architecture, version, and available integrity evidence. A trusted cache entry can be used offline. |
| 03 | [Start a dedicated instance](managed-instances.md) | `ManagedInstance::start` | Check that the selected program became ready with the expected identity and private state. The detailed result separates creating the process from verifying readiness. |
| 04 | [Connect](getting-started.md#connect-and-inspect), [use saved state](managed-instances.md#explicit-persistence-and-reconnection) or [reconnect](managed-instances.md#explicit-owned-https-and-endpoint-adoption) | `Client::connect`, `ManagedOptions::connect_existing`, `ManagedInstance::reconnect_management` | Verify the endpoint, version and device. Connecting with saved state leaves ownership unchanged. |
| 05 | [Stop an owned instance](managed-instances.md) | `ManagedInstance::shutdown` | Check exit of the original process tree and state release. On a borrowed connection, `client.admin().request_shutdown` reports the request and its available reply. |
| 06 | [Force an owned instance to stop](managed-instances.md#explicit-shutdown-and-termination) | `ManagedInstance::force_stop` | Check the exact owned tree and the resulting exit. Choose force explicitly when appropriate. |
| 07 | [Restart or select another program](managed-instances.md#restart-the-owned-generation) | `ManagedInstance::restart` | Check the old exit, selected program, and new generation's identity and readiness. Reacquire the active management handle. |
| 08 | [Back up stopped instance state](program-upgrades.md#stop-snapshot-and-select-a-program) | `ManagedInstance::backup_state` | Check clean-stop eligibility and the complete snapshot manifest. The snapshot covers private instance state. |
| 09 | [Restore a state snapshot](program-upgrades.md#stop-snapshot-and-select-a-program) | `StateBackup::open` then `StateBackup::restore_to` | Verify the manifest, file lengths and hashes, and new destination. Check startup separately if needed. |

### Prepare a local archive

With `download` enabled, give `LocalArchiveOptions::new` the selected
`OfficialProgram`, the absolute archive path and a new absolute destination.
`LocalArchiveOptions::prepare` verifies and extracts the archive. Keep the
returned program for a separate start. If verification fails, check the
archive against the selected version and target before proceeding.

## Connections and settings

Use `Client` for previews and `client.admin()` for configuration. Supply the expected device ID independently. Keep the new endpoint and its trust settings available before changing a listener.

| ID | Task and inputs | Rust entry | Result to check |
| --- | --- | --- | --- |
| 10 | [Use remote tunnel management](remote-management.md) | `ConnectOptions::remote_tunnel`, `client.network().probe_device_tunnel` | A probe reports the selected path's result. An authorized management connection also needs the expected device and supported entitlement. |
| 11 | [Use a native GUI session](management-authentication.md#native-gui-password-sessions) | `GuiSession::login` then `GuiSession::logout_and_verify` | Check version and device before accepting a session. On logout, read whether the original cookie is rejected. |
| 12 | [Change GUI authentication](management-authentication.md) | `client.admin().change_gui_credentials`, `client.admin().set_gui_auth_mode` | Check the stored mode and username and, when explicitly attempted, the new GUI login. LDAP settings alone establish configuration. |
| 13 | [Rotate an API key](management-authentication.md) | `client.admin().rotate_management_api_key` changes the key. `client.admin().reconnect_with_api_key` checks a connection with a supplied key. | Verify the new credential on the same device and check the outcome for the old credential. |
| 14 | [Change the management listener](gui-listener.md) or [commit a preview](control-preview.md) | Call `client.admin().prepare_gui_listener_change` then `client.admin().execute_gui_listener_change`, or `client.preview_settings` then `client.commit_settings_preview`. Only execution or commit can send the PATCH. | With the submitted step’s receipt, `SettingsStepResult::observe_listener` only reads current fields. It rejects a missing receipt. Check reachability separately after disabling the listener. |
| 15 | [Review and apply settings](control-preview.md) | Review `client.preview_settings` before submitting with `client.commit_settings_preview`. | Inspect each selected field's original change and actual readback. Keep successful fields and review unresolved results. |
| 16 | [Save a configuration snapshot](configuration.md) | `client.admin().save_configuration_and_verify` | Check that the selected complete document matches the original instance. The native application flag and disk persistence are separate facts. |
| 17 | [Change preferences or defaults](configuration.md) | `client.admin().change_preferences` | Check the selected fields and native application flag. A template applies to future registrations. |
| 18 | [Use an official account on the selected engine](official-accounts.md) | `client.admin().login_official_account_and_verify`, `client.admin().logout_official_account_and_verify` | Check observed account state and an expected UID when supplied. Service-wide session revocation needs separate evidence. |
| 19 | [Refresh a license or request a trial](licenses.md) | `client.admin().request_license_and_verify` | Check the actual record, validity and trial status on this instance. Refreshing a license is separate from obtaining one or verifying a specific entitlement. |

## Folder registrations and peers

Start with `client.folders()` and a `FolderId` or `client.devices()` and a `DeviceId`. For a share, confirm both IDs and the permission you intend to grant.

| ID | Task and inputs | Rust entry | Result to check |
| --- | --- | --- | --- |
| 20 | [Register or join a P2P folder](getting-started.md#choose-the-next-check) using a [share key](sharing.md) | `client.folders().create_and_verify`, `client.folders().join_and_verify` | Check the registration ID, path, key permission and selected initial fields. Verify peer delivery separately. |
| 21 | [Update a P2P folder](getting-started.md#choose-the-next-check) | `client.folders().update_and_verify` or [Local-API](local-api.md) collection and item methods | Check the selected identity, fields and, for collection replacement, membership. The independent Local-API can require a separate entitlement. |
| 22 | [Pause or resume a folder](getting-started.md#choose-the-next-check) | `client.folders().set_paused_and_verify` | Inspect the configuration pause bit and the folder's separately observed activity. |
| 23 | [Unregister a folder and keep files](getting-started.md#choose-the-next-check) | `client.folders().unregister_and_verify` | Check that the exact original registration is absent. Confirm file retention using access to the selected files. |
| 24 | [Register or update a peer](devices.md) | `client.devices().create_and_verify`, `client.devices().update_and_verify` | Check the device ID and requested fields. Read actual connections for live reachability. |
| 25 | [Pause or resume a peer](devices.md) | `client.devices().set_paused_and_verify` | Compare the requested configuration value with actual connection state when it can be observed. |
| 26 | [Remove a device](devices.md) or [save removal checkpoints](devices.md#recover-a-device-removal-result-after-an-interruption) | Use `client.devices().remove` directly, or pass the result of `client.devices().prepare_removal` to `client.devices().execute_removal`. | Check the exact registration and, when requested, observed disconnect. Recovery from a saved receipt is read-only. |
| 27 | [Generate or validate a share key](sharing.md) | `client.folders().generate_share`, `client.folders().validate_share_key` | Check the returned key pair or permission for the supplied key. Generating again produces a different pair. |
| 28 | [Share with a peer or edit its encryption password](invitations.md) | `client.folders().change_peer_and_verify` | Check the selected association and preservation of other peers. File delivery and actual encryption need separate native evidence. |
| 29 | [Manage offers and ignore rules](invitations.md) | Read `client.folders().pending_folders`. To change an offer, use `client.folders().dismiss_offer`, `client.folders().ignore_offer` or `client.folders().unignore`. | Check the exact offering device and folder, or persistent ignore state. Positive pending-device creation and dismissal require a real native record. |
| 73 | [Verify an introduced peer](invitations.md) | `client.folders().observe_introduction` | Check the specific device origin and folder membership. Compare observations to establish addition or withdrawal. |

## Scans and delivery

Use `client.sync()` for a scan or batch and `client.folders()` for per-folder policy. Select a scope and identify the receivers whose files you can inspect.

| ID | Task and inputs | Rust entry | Result to check |
| --- | --- | --- | --- |
| 30 | [Scan a folder, subpaths, or all folders](scan-control.md) | `client.sync().scan_and_observe` | Check the selected scope and observed scan phases. An event gap or concurrent scan can leave attribution unconfirmed. |
| 31 | [Verify a file batch at selected receivers](sync-observation.md) | `client.sync().observe_delivery_batch` reads once. `client.sync().scan_delivery_batch_and_verify` also requests a scan. | Check length and SHA-256 at each authorized receiver. Keep the scan reply if access fails later. |
| 32 | [Change selective synchronization](selective-sync.md) | `client.folders().set_selective_path_and_verify` | Check the selected path, snapshot and applicable Pro permission. Verify expected file presence or removal separately. |
| 33 | [Change ignore rules](ignore-patterns.md) | `client.folders().change_ignore_patterns_and_verify` | Check matching rules in the selected folder or future template. Check actual index or delivery effects separately. |
| 34 | [Change scan schedule](scan-control.md) or [file priority](scheduling.md) | `client.sync().update_scan_configuration`, `client.folders().set_pull_order`, `client.folders().prioritize_file_and_verify` | Compare the schedule or queue position. If a file leaves the first page, inspect the file itself. |
| 37 | [Consume management events](events.md) or [Local-API index events](local-api.md) | `client.sync().subscribe_events` for Standard or Disk, `LocalApiClient::subscribe_index_events` for the index | Read events and explicit gaps using the correct source, generation and consumer cursor. |
| 38 | [Revert receiving changes or override remote edits](recovery.md) | `client.folders().recover_and_verify` | The native request affects the entire folder. Check the selected current bytes on the receiving instance or explicitly authorized peers. |
| 39 | [Repair the folder marker](recovery.md) | `client.folders().repair_marker_and_verify` | Check the exact folder path, native mount, and marker directory. Check restored scanning and preserved files separately. |
| 66 | [Verify multi-peer delivery](sync-observation.md) and [watch progress](control-observation.md) | `client.sync().scan_delivery_batch_and_verify` requests a scan. `client.folders().observe` only watches progress. | Check each receiving file. Folder progress alone cannot establish delivery. |

## Files and history

Use `client.files()` with the target volume and path style. For a transfer, choose the range, destination and integrity checks before dispatch. These methods work without the `download` feature.

| ID | Task and inputs | Rust entry | Result to check |
| --- | --- | --- | --- |
| 40 | [Download a file](file-transfers.md) or [resume across processes](file-transfers.md#resume-a-verified-download-across-processes) | Use `client.files().download_file_and_verify` for one call or `client.files().download_resource` for a range. For resume, use `client.files().prepare_resumable_download` then `client.files().download_from_checkpoint`. | Check file type, selected range and length. For managed output, verify full SHA-256 before publication. Opt in to safe resume when the source supplies trusted identity. |
| 41 | [Export a directory or selected items](file-transfers.md) | `client.files().download_resource_archive`, `client.files().download_selected_resources` | Check the archive stream for the selected scope. Inspect members separately if you require a complete manifest. |
| 42 | [Upload a file](file-transfers.md#uploads-and-archives) or [replace text](file-mutations.md) | `client.files().upload_file_and_verify`, `client.files().write_resource_text` | Check the selected target, contents and conflict policy. Recheck the exact resource after an uncertain response. |
| 43 | [Create a directory](target-directories.md) | `client.files().create_directory_and_verify` | Check the exact directory in a file-manager volume, the native picker, or a Local Sync backend. Parent creation can have its own effects. |
| 44 | [Copy files or directories](file-mutations.md) | `client.files().copy_file_and_verify`, `client.files().copy_resource` | Check destination and source separately. For directory merge, inspect expected children and any partial effect. |
| 45 | [Move or rename a resource](file-mutations.md) | `client.files().move_file_and_verify`, `client.files().move_resource` | Check target content and whether the original path is still present. The fixed Windows engine has a directory-merge limitation. |
| 46 | [Delete a file or directory](file-mutations.md) | `client.files().delete_resource_and_verify` | Check whether the exact resource remains. Partial deletion and a failed read stay visible in the report. |
| 47 | [Select version retention or archive storage](file-history.md) | `client.files().change_versioning_and_verify` | Check the versioner configuration and, for a folder, any available archive inventory. Verify actual storage effects separately. |
| 48 | [Restore archive versions](file-history.md) | `client.files().restore_versions_and_verify` | Check the target clock and the exact historical selection before dispatch. Compare each selected file's length and digest after the request. |
| 49 | [Manage audit history](file-history.md) | Read `client.files().audit_history`. Use `client.files().set_audit_history_settings` for policy and `client.files().reset_audit_history_and_verify` to clear records. | Check entitlement and actual recorded or cleared entries. Preserve any new records the engine created around the clear. |

## Local Sync jobs

Use `client.local_sync()`. Select a storage backend and job, then keep the preview and run IDs separate. Only execute the actions you reviewed.

| ID | Task and inputs | Rust entry | Result to check |
| --- | --- | --- | --- |
| 50 | [Register, edit, or remove a Local Sync job](local-sync.md) | `client.local_sync().create_job_and_verify`, `client.local_sync().change_registration_and_verify` | Check the exact job and endpoint settings. Automatic triggers and file effects need direct evidence on the engine holding the applicable entitlement. |
| 51 | [Check or browse a storage endpoint](local-sync.md) | `client.local_sync().probe_storage_endpoint`, `client.local_sync().browse_storage_endpoint` | Check the selected backend's native flags or exact listing. Verify the data operation you need separately. |
| 52 | [Build and read a Local Sync preview](local-sync.md) | `client.local_sync().preview_and_verify` | Check the exact preview, its operation, and selected action pages. A preview does not transfer files. |
| 53 | [Execute reviewed Local Sync actions](local-sync.md) | `client.local_sync().execute_preview` submits reviewed actions. `client.local_sync().observe_execution` only checks an acknowledged run. | Match the exact run and each selected action. [Reopen the run](reopen-receipts.md) after restart and check destination bytes. |
| 54 | [Pause, resume, or stop a Local Sync run](local-sync.md) | `client.local_sync().control_run` | Check the specific job and run state. A stopped run can leave already written files. |
| 55 | [Resolve a Local Sync conflict](local-sync.md) | `client.local_sync().resolve_conflict_and_verify` | Check the replacement preview, selected scope and remaining conflicts. Execute the reviewed replacement separately. |
| 56 | [Rebuild Local Sync markers or baseline](local-sync.md) | `client.local_sync().repair` | Check the reviewed job, original reply and status or replacement preview. Review that preview before deciding whether to run it. |
| 57 | [Read Local Sync events](local-sync.md) | `client.local_sync().subscribe_events`, `client.local_sync().events` | Inspect the actual cursor and reported missed or reset state. Read a run receipt separately for its outcome. |

## Network and alternate protocols

Call status methods directly on `client`. Use `client.network()` for relay probes and `client.admin()` for preferences or [hardware inventory](native-hardware.md). A `LocalApiClient` needs its own connection. For raw requests, declare the effect even for GET.

| ID | Task and inputs | Rust entry | Result to check |
| --- | --- | --- | --- |
| 35 | [Configure network and transport policy](network.md) | `client.admin().change_preferences` | Check stored settings plus applicable live listeners, discovery, tracker, NAT, or connections. To verify transfer, confirm the selected path and file. |
| 36 | [Enable, disable, or check a relay](relay.md) | Pass `PreferenceChange::RelayServer` to `client.admin().change_preferences` to change settings. `client.network().probe_relay` tests a route. | Check stored values, service state, and any explicit probe separately. Check peer connection type and received bytes to verify a relay transfer. |
| 64 | [Ping the handler](configuration.md) or [read version and status](getting-started.md#connect-and-inspect) | `client.ping()`, `client.version()`, `client.system_status()` | A pong alone cannot confirm identity. System status checks the connected device. Reconnect after replacing the engine. |
| 67 | Send a [management](getting-started.md#interpret-observations-and-failures) or [Local-API](local-api.md) raw request, or [read GUI metadata](native-gui-resources.md) | `Client::raw_request`, `LocalApiClient::raw_request` or `client.admin().native_gui_metadata` | Declare the effect for raw calls and inspect status and body. GUI metadata checks identity without running scripts. |
| 70 | [Connect to Local-API](local-api.md) and [check folder access](control-preflight.md) | `LocalApiClient::connect` then `LocalApiClient::preflight_folder_need` | Verify endpoint, version, device, and the selected read. Distinguish a complete access refusal from a native license requirement. |

## Maintenance and native helpers

Use `client.admin()` for management requests. Methods marked `ManagedInstance` require process ownership. Check the required running or stopped state before invoking a helper.

| ID | Task and inputs | Rust entry | Result to check |
| --- | --- | --- | --- |
| 58 | [Request a native index reset](core-maintenance.md) | `client.admin().request_index_reset` | Check the requested scope and acknowledgement. Observe old exit, new readiness, reconstructed index and file retention independently. |
| 59 | [Clean native temporary files](target-directories.md) | `client.admin().request_folder_temporary_cleanup` | This GET can recursively delete matching directories under the selected folder’s `.verysync` marker (`*.tmp` and `*.sess`). Inspect remaining files even after acknowledgement. |
| 60 | [Record or clear errors and change core log levels](core-maintenance.md) | `client.admin().change_core_logging_and_verify` | Check a correlated record, old and new error counts, or the actual package levels separately from the original reply. |
| 61 | [Collect a profile or support bundle](core-maintenance.md) or [usage snapshot](native-helpers.md) | `client.admin().collect_core_profile`, `client.admin().collect_core_support_bundle`, `client.admin().collect_native_usage_report` | Verify the bounded output and its format. Collecting a profile can trigger native work. |
| 62 | [Open a folder](native-helpers.md#explicit-target-side-folder-open-requests) or [request a browser](native-helpers.md#explicit-native-browser-dispatch) | `client.admin().request_native_folder_open`, `ManagedInstance::request_native_browser` | Check the native acknowledgement or helper exit. Confirm an actual user-visible window on its host if needed. |
| 63 | [Request a Linux file-watch limit](native-helpers.md#explicit-native-host-watch-limits) | `ManagedInstance::request_native_file_watch_limit` | Check the selected host's actual persisted or live value separately from helper exit. |
| 65 | [Request native random output](native-helpers.md) | `client.admin().random_string`, `client.admin().native_random_number` | Read the value returned by this request. A lost reply leaves that particular value unknown. |
| 68 | [Read shell-completion instructions](native-helpers.md#native-shell-completion-instructions) | `ManagedInstance::native_completion_instructions` | Check native output and helper exit. Inspect the selected shell separately if enabling completion matters. |
| 69 | [Probe target path writeability](native-helpers.md#native-path-writeability-snapshots) | `client.admin().probe_target_path_writeability` | Choose a target path and whether to check ancestors. This GET can temporarily change permissions. A false result can occur on writable paths. Check permissions before retrying. |
| 71 | [Read a pending native link](native-helpers.md) | `client.admin().pending_native_link` | Read the current link or empty result. Keep the link private and explicitly decide whether to use it. |
| 72 | [Inspect or reset a stopped database](core-maintenance.md) | `ManagedInstance::run_database_command` | Check the exact command and its native result. A stopped-state operation can change clean-backup eligibility. |
| 74 | [Read native paths from stopped state](native-helpers.md#native-cli-storage-locations) | `ManagedInstance::inspect_native_storage_paths` | Check the real CLI exit and effective locations on that engine. Check clean-stop backup eligibility separately. |

## Run from an unpacked package

Use the examples from the [same version](first-success.md#set-up-an-empty-project)
and a dedicated instance with synthetic data. See [CI acceptance](ci-acceptance.md)
for the distinction between a compiled example and a verified engine effect.
