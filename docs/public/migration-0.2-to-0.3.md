# Migrate from 0.2.0 to 0.3.0

Update the dependency to `verysync-sidecar = "0.3.0"` and run
`cargo update -p verysync-sidecar --precise 0.3.0`. Keep the caller's Tokio
runtime and the official VerySync v2.33.2 engine. No build step installs or
starts the engine. For older clients, first apply the
[0.1 to 0.2 migration](migration-0.1-to-0.2.md).

Use the [breaking-change appendix](#breaking-change-appendix) to find an
exact replacement. Start with [input construction](#validate-inputs-in-two-phases)
for compiler errors, [call sites](#update-each-call-site) for changed arguments
and [error variants](#error-variants) for recovery code.

## Bound requests, storage and process lifetime

Review explicit limits before raising any defaults. Byte counts use binary
units. A larger request timeout cannot repair a rejected limit.

| Boundary | 0.3.0 behavior |
| --- | --- |
| Buffered replies | The default is 1 MiB and the maximum is 32 MiB. Response headers have independent ceilings of 128 fields and 64 KiB. A transport may reject a smaller header block first. Disable transparent content decoding in the transport path. Encoded responses cannot bypass the byte limit. |
| Events | Give each EventByteBudget its intended EventBuffer. Management and Local Sync default to 4 MiB and allow 64 KiB through 16 MiB. The shared ring defaults to 8 MiB and allows 64 KiB through 32 MiB. Item counts still apply. |
| Patches | Common limits are 1,024 bytes per text field, 64 array items, 16 allowed transports and 256 KiB total. A settings preview takes at most 64 selections. Replace at most 1,024 folders together. |
| Raw requests | Check each fallible builder step. Allow 64 components within 8 KiB, 128 query pairs within 16 KiB, 64 headers within 16 KiB and a 16 MiB body. |
| Trust and sources | Supply at most 64 certificates within 16 MiB and at most 16 fallback download sources. |
| Receipts | Standard receipts allow 8 KiB. Local Sync v1 allows 32 KiB and v2 allows 448 KiB. Keep the 49-byte download checkpoint separate. |

`FoldersClient::request_scan` and `Client::preview_settings` reject folder IDs
of `.` or `..` and IDs longer than 256 bytes before sending any request.
Listing existing folders still accepts legacy IDs.

`FolderReplacement::from_snapshot` applies the raw JSON patch limits of 64
items per array and 1,024 bytes per text field to caller-editable settings.
For larger filters, use a typed `FolderAdvancedPatch::extended_attribute_filter`
overlay with up to 512 rules and 4,096 bytes per pattern.

Switch network preparation to `DownloadOptions::new` with a validated
destination. For local archives, use
`managed::LocalArchiveOptions::new` under the download feature.
Choose `CacheQuota` for total bytes and generations, and `StagingQuota` for
total bytes and entries. Automatic cleanup is opt-in. `CacheAutoCleanup`
and `StagingAutoCleanup` default to `Disabled`. Review eligible generations,
active references and abandoned staging before choosing `Conservative`.
An inventory defaults to 256 entries. `InventoryLimit::new` accepts 1 through
1,024. Reaching a bound does not prove the remaining directory is empty.

Await `inspect_download_staging(parent, options)`,
`reclaim_download_staging(parent, &id)`, `reclaim_abandoned_download_staging`
and `discard_download_checkpoint`. Pass a `LocalAbsolutePath` and retain
checkpoint and ownership evidence. Use `VerifiedDownloadOptions` for a single
operation and `ResumableDownloadOptions` for cross-process recovery.

In 0.3, a failed or cancelled direct download attempts to remove its new file.
Check the destination and any `secondary_error()` before recovery.
A source mismatch during a single verified download can report
`PreconditionFailed` with `TransferContract`. Checkpoint recovery can report
`DownloadSourceChanged`.
See [file transfers](file-transfers.md) and [program cache](program-cache.md).

Keep `ManagedLifetime::CallerOwned` for an owned process and its piped core
log. Inspect exit diagnostics and any separate collection error. Select
`Persistent` explicitly for a successful start that may detach when its
owner leaves. Unix reserves at most 256 detached reaper slots. Handle
admission failure before starting more processes. External job and service
policies can still end a detached process.

Treat `[REDACTED]` in `Debug` as intentional across credentials, identifiers,
paths, raw bodies, receipts and diagnostics. Do not parse debug output.
Explicit getters and serialization can disclose private data.

## Validate inputs in two phases

Construct independent values first. The eight root types are
`LocalAbsolutePath` for native absolute paths, `RelativeSubpath` for logical
relative paths, `NonZeroTimeout` for positive durations up to a day,
`ByteLimit` for positive quotas, `ResponseLimit` for buffered replies,
`PageSize` for 1 through 1,000 items, `NonZeroPort` for fixed ports and
`ListPage` for a one-based page and size with a bounded offset.

### Before (0.2.0)

```text,0.2.0
use std::time::Duration;
use verysync_sidecar::OperationOptions;

fn main() {
    let _options = OperationOptions::new(Duration::from_secs(30));
}
```

### After (0.3.0)

Validate the timeout before you build the options. Zero and durations
over one day fail at this step, before the operation can start.

```rust
use verysync_sidecar::{NonZeroTimeout, OperationOptions};

fn main() -> verysync_sidecar::Result<()> {
    let timeout = NonZeroTimeout::from_secs(30)?;
    let _options = OperationOptions::new(timeout);
    println!("{} seconds", timeout.as_duration().as_secs());
    Ok(())
}
```

This prints `30 seconds`. The budget includes queueing and verification.

### Select and validate patch fields

Next assemble related fields and validate the combination. The 17 patch
types have infallible setters. Remove `?` after those setters. Check
`is_empty()`, `selected_field_count()` and `validate()`. Use
`validate_for_target(style)` where available. A client still checks the
actual target and merged state. Use the relevant `.clear_*()` method when
requesting a reset. Omitting a field preserves its existing value.

```rust
use verysync_sidecar::{admin::FolderDefaultsPatch, Result};

fn main() -> Result<()> {
    let patch = FolderDefaultsPatch::default().clear_label().paused(true);
    patch.validate()?;
    println!("{} selected fields", patch.selected_field_count());
    Ok(())
}
```

This prints `2 selected fields`. Clearing the label counts as a selection.
The example validates defaults for future folders without sending them.

Apply this pattern to `FolderDefaultsPatch`, `GeneralOptionsPatch`,
`CrashReportingPatch`, `GuiListenerPatch`, `GuiPreferencesPatch`, `LdapPatch`,
`SystemPreferencesPatch`, `DevicePatch`, `DeviceAdvancedPatch`, `FolderPatch`,
`FolderAdvancedPatch`, `FolderScanPatch`, `BandwidthPatch`, `NetworkPatch`,
`RelayServerPatch`, `TransportPatch` and `LocalSyncJobPatch`.

Replace struct literals and direct field mutation with constructors and
documented accessors for nine inputs. These are `ResourceTransferOptions`,
`StateCopyPolicy`, `LocalApiHistoryFilter`, `PinnedProgramSpec`,
`RestoreFileExpectation`, `EventCursor`, `LocalSyncEventCursor`,
`FolderObservationPosition` and `AuditHistoryPolicy`.

### Update each call site

1. **Connection.** `ManagementEndpoint::http` preserves the original spelling
   in `http_address()`, including a bare host with no trailing slash.
   `http_url()` provides the parsed URL. Use a native absolute socket path.
   For a local directory, pass `LocalAbsolutePath::new(directory)?` to `TargetPath::local`.
2. **Raw and Local API.** Both `Client::raw_request` and
   `LocalApiClient::raw_request` consume `RawRequest` by value. Propagate errors from `query` and `body`.
3. **Administration.** Choose `BindPort`, `HttpUrl`, `HostPort` or
   `Socks5ProxyAuthority` for the actual field. Use `ReplacementApiKey` with
   `rotate_management_api_key` and `RandomStringLength` with `random_string`.
4. **Managed processes.** Set `ManagedBindTarget::UnixSocket` or
   `ManagedBindTarget::LoopbackHttp` with its matching Local API policy.
   Validate the executable with `LocalAbsolutePath::new` before calling
   `LocalProgram::new(LocalAbsolutePath)`, which now returns the program directly.
   Use `ManagedInstance::observe_control_exit(&ManagedControlGeneration, NonZeroTimeout)`.
   Pass an `InventoryLimit` as the second argument to `managed::inspect_state_copies`
   and the fourth to `managed::preview_state_copy_cleanup`, before the timeout.
   Replace the separate enable flag. Use `WatchLimitMinimum` for host limits.
5. **Releases.** Parse a `DownloadSourceUrl` and construct a
   `PinnedProgramSpec` with the selected target, archive and digests.
6. **Files.** Combine a volume, explicit style and `RelativeSubpath` for
   `ResourcePath::relative`. Append a `PathSegment`. Use `ArchiveRemoteUri`
   for remote version archives and `ListPage` for audit history.
7. **Folders.** Specify the scope of a selection or versioned directory with
   `FolderScope::Root` or `FolderScope::Subpath`. Project writable data with
   `FolderReplacement::from_snapshot` and group it with `FolderReplacements`.
   `FolderReplacements::new` rejects empty lists. To remove all registrations,
   explicitly pass `FolderReplacements::clear_all()`.
   Use `ConflictCopyLimit` for conflict retention.
8. **Devices and sharing.** Validate peer settings before sending them.
   Use `EncryptionPassword` for a peer password. Preserve device identity
   and inspect the registration separately from its shares.
9. **Events.** Use `ManagementEventSource` and
   `EventStreamPolicy`. Pass them to `client.sync().subscribe_events`.
   Use `EventFilter::from_set`. A shared reader receiving
   `Gap(SubscriberLagged)` must resync. Handle a terminal error separately.
10. **Local Sync.** Write a `StorageTarget` built from a `StorageBackend`.
    Keep `StorageEndpoint` for observed settings and validate reuse with
    `StorageTarget::from_snapshot`. Select `SftpPrivateKey`, a timeout override,
    mode-specific conflict or deletion settings, watch policy and timezone.
    Use `OffsetPage` for action pages and `LocalSyncEventWait` for polls.
    Use `LocalSyncClient::browse_storage_endpoint(&StorageTarget, &FolderScope)`
    and `LocalSyncClient::create_storage_directory(&StorageTarget, &FolderScope, &PathSegment)`.
    Replace empty root strings with `FolderScope::Root`. Resolve conflicts with
    `LocalSyncConflictResolution::at_path(&RelativeSubpath, LocalSyncConflictSide)`
    or `LocalSyncConflictResolution::subtree(&FolderScope, LocalSyncConflictSide)`.
    Set the byte budget through
    `LocalSyncEventOptions::byte_budget` using an `EventByteBudget` for `EventBuffer::LocalSync`.
11. **Network.** Parse `RelayUrl`, supply `NonZeroPort` for fixed listeners
    and choose `RateLimitKibPerSecond` explicitly.
12. **Operations.** Build `OperationOptions::new(NonZeroTimeout)`. Wrap
    asynchronous persistence with `CheckpointSink::new`. Preserve cancellation
    and checkpoint evidence separately from the effect.

`FolderId`, `DownloadStagingId` and `PinnedVersion` now implement `FromStr`.
Borrow existing strings for `DownloadStagingId::parse(value: &str)` and
`ResourceVolumeId::parse(value: &str)`.

Use `.as_str()` explicitly wherever plaintext is necessary for `DeviceId`,
`FolderId`, `ResourceVolumeId`, `DownloadStagingId`, `LocalSyncJobId`,
`LocalSyncOperationId`, `LocalSyncPreviewId` and `LocalSyncRunId`. These eight
IDs do not provide plaintext `Display`. Replace direct public `Deserialize`
use with `ControlOperationReceipt::decode`, `UpgradeReceipt::decode`,
`DeliveryReceipt::decode(&batch, bytes)` or `LocalSyncRunReceipt::decode`.
Verify receipt provenance independently.

## Error variants

Use `verysync_sidecar::Error` for fallible typed conversions, including
`TryFrom` and `FromStr` implementations. For folder introductions, inspect the underlying
`Error` and match `StateChanged` for changed observations. For a rejected
checkpoint, match `Error::DownloadCheckpointRejected` and inspect its `CheckpointIssue`.
Match non-exhaustive variants with `..`. Check context and stage before
selecting a recovery action.

The table covers all 58 current variants. Read the first column as a
migration starting point. Several broad rejections now split by cause.
For an unchanged name check the new payload in the appendix.

| Previous case or condition | Current variants |
| --- | --- |
| Invalid configuration, credentials, endpoint, folder ID, identity, path or path encoding | InvalidInput |
| Oversized response or another exceeded budget | LimitExceeded |
| Unsafe cache, state backup, download or filesystem input | SafetyRejected |
| Unmet archive restore, resource mutation or transfer requirements | PreconditionFailed |
| Corrupt cache, rejected program or failed download verification | InvalidArtifact |
| Unsuccessful HTTP status, including downloads | Http |
| Changed configuration or event generation | StateChanged |
| Failed event subscription or worker join | TaskFailed |
| Lost scan observation | ObservationLost |
| Cancelled operation wait | Cancelled |
| Missing runtime services, encoding or invariant failures | RuntimeUnavailable, EncodingFailed, InternalInvariant |
| Checkpoint rejection or changed download source | DownloadCheckpointRejected, DownloadSourceChanged |
| Persistence error or unwind | CallbackFailed, CallbackPanicked |
| Authentication and permissions | Authentication, AccessDenied, LicenseRequired, ShareKeyRejected, OfficialAccountRejected |
| Connection, response and version checks | Transport, TlsCertificateRejected, UnsupportedTransport, Timeout, Api, InvalidResponse, IncompatibleVersion |
| A write may already have taken effect | MutationOutcomeUnknown |
| Device and folder protections | IdentityMismatch, FolderIdentityMismatch, LocalDeviceProtected, ScanNotIdle, FolderPaused, FolderPeerNotAssociated, FolderNotIgnored, DeviceNotIgnored, ConfiguredDeviceCannotBeIgnored, IgnorePatternsRejected |
| Existing entries | ResourceAlreadyExists, FolderAlreadyExists, FolderPathAlreadyConfigured, DeviceAlreadyExists, ShareAlreadyConfigured |
| Missing entries | ResourceNotFound, FolderNotFound, DeviceNotFound, PendingOfferNotFound, CacheMiss, UpgradeReleaseUnavailable |
| Local process, state and filesystem checks | LocalIo, UnmanagedState, ManagedStateInUse, ManagedProcessExited, ManagedFailure |
| Catalog selection | UnlistedProgramVersion, UnsupportedProgramTarget |

Success evidence uses `ResponseReceipt`. Error evidence uses
`ResponseDiagnostic` with a 4 KiB cap. Prefer `safe_text_preview()` over
logging bytes. Callback failures retain the caller's error through
`source()`. See [error handling](error-handling.md) for retry eligibility,
redaction, callback isolation and the separate login and start errors.

## Breaking-change appendix

The comparison uses the published 0.2.0 archive and each candidate feature
profile independently. A lint row preserves the checker's diagnostic key.
A signature, field, payload or trait row records a public rustdoc difference.
The target points to the corresponding entry or the owner of the replacement
contract. It may require the construction steps above.

| Profiles | Change | Previous key | Replacement |
| --- | --- | --- | --- |
| minimal,default,all | field | `Error::ArchiveRestorePrecondition::reason` | `Error::PreconditionFailed` |
| minimal,default,all | field | `Error::CacheCorrupt::reason` | `Error::InvalidArtifact` |
| minimal,default,all | field | `Error::CacheRejected::reason` | `Error::SafetyRejected` |
| minimal,default,all | field | `Error::DownloadHttp::status` | `Error::Http` |
| minimal,default,all | field | `Error::DownloadRejected::reason` | `Error::InvalidArtifact` |
| minimal,default,all | field | `Error::InvalidConfiguration::reason` | `Error::InvalidInput` |
| minimal,default,all | field | `Error::InvalidCredential::reason` | `Error::InvalidInput` |
| minimal,default,all | field | `Error::InvalidEndpoint::reason` | `Error::InvalidInput` |
| minimal,default,all | field | `Error::InvalidFolderId::reason` | `Error::InvalidInput` |
| minimal,default,all | field | `Error::InvalidIdentity::reason` | `Error::InvalidInput` |
| minimal,default,all | field | `Error::InvalidPath::reason` | `Error::InvalidInput` |
| minimal,default,all | field | `Error::OperationWaitCancelled::operation` | `Error::Cancelled` |
| minimal,default,all | field | `Error::ProgramRejected::reason` | `Error::InvalidArtifact` |
| minimal,default,all | field | `Error::ResourceMutationRejected::reason` | `Error::PreconditionFailed` |
| minimal,default,all | field | `Error::ResourceTransferRejected::reason` | `Error::PreconditionFailed` |
| minimal,default,all | field | `Error::ResponseTooLarge::limit` | `Error::LimitExceeded` |
| minimal,default,all | field | `Error::StateBackupRejected::reason` | `Error::SafetyRejected` |
| minimal,default,all | field | `Error::UnsupportedTransport::transport` | `Error::UnsupportedTransport` |
| minimal,default,all | field | `files::RestoreFileExpectation::bytes` | `files::RestoreFileExpectation::new` |
| minimal,default,all | field | `files::RestoreFileExpectation::path` | `files::RestoreFileExpectation::new` |
| minimal,default,all | field | `files::RestoreFileExpectation::sha256` | `files::RestoreFileExpectation::new` |
| minimal,default,all | field | `folders::FolderIntroductionObservationError::Changed::changes` | `Error::StateChanged` |
| minimal,default,all | field | `folders::FolderIntroductionObservationError::Changed::stage` | `Error::StateChanged` |
| minimal,default,all | field | `folders::FolderIntroductionObservationError::ReadFailed::source` | `Error` |
| minimal,default,all | field | `folders::FolderIntroductionObservationError::ReadFailed::stage` | `Error` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ManagedExit is no longer RefUnwindSafe` | `managed::ManagedExit` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ManagedExit is no longer UnwindSafe` | `managed::ManagedExit` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ManagedExitObservation is no longer RefUnwindSafe` | `managed::ManagedExitObservation` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ManagedExitObservation is no longer UnwindSafe` | `managed::ManagedExitObservation` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ManagedExitObservationOutcome is no longer RefUnwindSafe` | `managed::ManagedExitObservationOutcome` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ManagedExitObservationOutcome is no longer UnwindSafe` | `managed::ManagedExitObservationOutcome` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ManagedLifecycleEffect is no longer RefUnwindSafe` | `managed::ManagedLifecycleEffect` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ManagedLifecycleEffect is no longer UnwindSafe` | `managed::ManagedLifecycleEffect` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ProgramTransition is no longer RefUnwindSafe` | `managed::ProgramTransition` |
| minimal,default,all | lint:auto_trait_impl_removed | `type ProgramTransition is no longer UnwindSafe` | `managed::ProgramTransition` |
| minimal,default,all | lint:constructible_struct_adds_field | `field ManagedExit.diagnostic_error` | `managed::ManagedExit::diagnostic_error` |
| minimal,default,all | lint:enum_discriminants_undefined_non_unit_variant | `enum LocalSyncMode` | `sync::LocalSyncMode` |
| minimal,default,all | lint:enum_marked_non_exhaustive | `enum LocalSyncMode` | `sync::LocalSyncMode` |
| minimal,default,all | lint:enum_marked_non_exhaustive | `enum ManagedStateLock` | `managed::ManagedStateLock` |
| minimal,default,all | lint:enum_missing | `enum verysync_sidecar::files::VersionedDirectory` | `folders::FolderScope` |
| minimal,default,all | lint:enum_missing | `enum verysync_sidecar::folders::FolderIntroductionObservationError` | `Error` |
| minimal,default,all | lint:enum_missing | `enum verysync_sidecar::folders::SelectiveScope` | `folders::FolderScope` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::AccessDenied 31 -> 38` | `Error::AccessDenied` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::Api 36 -> 30` | `Error::Api` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::Authentication 30 -> 37` | `Error::Authentication` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::CacheMiss 0 -> 56` | `Error::CacheMiss` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ConfiguredDeviceCannotBeIgnored 51 -> 12` | `Error::ConfiguredDeviceCannotBeIgnored` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::DeviceAlreadyExists 45 -> 48` | `Error::DeviceAlreadyExists` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::DeviceNotFound 44 -> 54` | `Error::DeviceNotFound` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::DeviceNotIgnored 50 -> 11` | `Error::DeviceNotIgnored` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::FolderAlreadyExists 56 -> 46` | `Error::FolderAlreadyExists` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::FolderIdentityMismatch 55 -> 43` | `Error::FolderIdentityMismatch` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::FolderNotFound 52 -> 53` | `Error::FolderNotFound` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::FolderNotIgnored 49 -> 10` | `Error::FolderNotIgnored` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::FolderPathAlreadyConfigured 57 -> 47` | `Error::FolderPathAlreadyConfigured` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::FolderPaused 53 -> 8` | `Error::FolderPaused` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::FolderPeerNotAssociated 48 -> 9` | `Error::FolderPeerNotAssociated` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::Http 35 -> 29` | `Error::Http` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::IdentityMismatch 27 -> 42` | `Error::IdentityMismatch` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::IgnorePatternsRejected 10 -> 33` | `Error::IgnorePatternsRejected` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::IncompatibleVersion 28 -> 25` | `Error::IncompatibleVersion` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::InvalidResponse 37 -> 31` | `Error::InvalidResponse` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::LicenseRequired 32 -> 40` | `Error::LicenseRequired` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::LocalDeviceProtected 46 -> 5` | `Error::LocalDeviceProtected` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::LocalIo 18 -> 16` | `Error::LocalIo` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ManagedFailure 14 -> 21` | `Error::ManagedFailure` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ManagedProcessExited 13 -> 20` | `Error::ManagedProcessExited` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ManagedStateInUse 16 -> 51` | `Error::ManagedStateInUse` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::MutationOutcomeUnknown 58 -> 41` | `Error::MutationOutcomeUnknown` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::OfficialAccountRejected 8 -> 34` | `Error::OfficialAccountRejected` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::PendingOfferNotFound 47 -> 55` | `Error::PendingOfferNotFound` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ResourceAlreadyExists 43 -> 45` | `Error::ResourceAlreadyExists` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ResourceNotFound 42 -> 52` | `Error::ResourceNotFound` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ScanNotIdle 23 -> 7` | `Error::ScanNotIdle` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ShareAlreadyConfigured 9 -> 49` | `Error::ShareAlreadyConfigured` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::ShareKeyRejected 7 -> 39` | `Error::ShareKeyRejected` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::Timeout 33 -> 35` | `Error::Timeout` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::TlsCertificateRejected 62 -> 3` | `Error::TlsCertificateRejected` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::Transport 38 -> 28` | `Error::Transport` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::UnlistedProgramVersion 5 -> 26` | `Error::UnlistedProgramVersion` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::UnmanagedState 17 -> 4` | `Error::UnmanagedState` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::UnsupportedProgramTarget 6 -> 27` | `Error::UnsupportedProgramTarget` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::UnsupportedTransport 29 -> 24` | `Error::UnsupportedTransport` |
| minimal,default,all | lint:enum_no_repr_variant_discriminant_changed | `variant Error::UpgradeReleaseUnavailable 12 -> 57` | `Error::UpgradeReleaseUnavailable` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::AccessDenied` | `Error::AccessDenied` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::Api` | `Error::Api` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::Authentication` | `Error::Authentication` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::ConfiguredDeviceCannotBeIgnored` | `Error::ConfiguredDeviceCannotBeIgnored` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::DeviceAlreadyExists` | `Error::DeviceAlreadyExists` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::DeviceNotFound` | `Error::DeviceNotFound` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::FolderAlreadyExists` | `Error::FolderAlreadyExists` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::FolderIdentityMismatch` | `Error::FolderIdentityMismatch` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::FolderNotFound` | `Error::FolderNotFound` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::FolderPathAlreadyConfigured` | `Error::FolderPathAlreadyConfigured` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::FolderPaused` | `Error::FolderPaused` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::Http` | `Error::Http` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::IdentityMismatch` | `Error::IdentityMismatch` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::IgnorePatternsRejected` | `Error::IgnorePatternsRejected` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::IncompatibleVersion` | `Error::IncompatibleVersion` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::InvalidResponse` | `Error::InvalidResponse` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::LicenseRequired` | `Error::LicenseRequired` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::LocalIo` | `Error::LocalIo` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::ManagedFailure` | `Error::ManagedFailure` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::ManagedProcessExited` | `Error::ManagedProcessExited` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::ManagedStateInUse` | `Error::ManagedStateInUse` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::MutationOutcomeUnknown` | `Error::MutationOutcomeUnknown` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::OfficialAccountRejected` | `Error::OfficialAccountRejected` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::ShareAlreadyConfigured` | `Error::ShareAlreadyConfigured` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::ShareKeyRejected` | `Error::ShareKeyRejected` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::Timeout` | `Error::Timeout` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::TlsCertificateRejected` | `Error::TlsCertificateRejected` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::Transport` | `Error::Transport` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::UnsupportedProgramTarget` | `Error::UnsupportedProgramTarget` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::UnsupportedTransport` | `Error::UnsupportedTransport` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field context of variant Error::UpgradeReleaseUnavailable` | `Error::UpgradeReleaseUnavailable` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field issue of variant Error::InvalidResponse` | `Error::InvalidResponse` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field kind of variant Error::UnsupportedTransport` | `Error::UnsupportedTransport` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field source of variant Error::InvalidResponse` | `Error::InvalidResponse` |
| minimal,default,all | lint:enum_struct_variant_field_added | `field source of variant Error::Timeout` | `Error::Timeout` |
| minimal,default,all | lint:enum_struct_variant_field_missing | `field transport of variant Error::UnsupportedTransport` | `Error::UnsupportedTransport` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::CacheMiss` | `Error::CacheMiss` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::DeviceNotIgnored` | `Error::DeviceNotIgnored` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::FolderNotIgnored` | `Error::FolderNotIgnored` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::FolderPeerNotAssociated` | `Error::FolderPeerNotAssociated` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::LocalDeviceProtected` | `Error::LocalDeviceProtected` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::PendingOfferNotFound` | `Error::PendingOfferNotFound` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::ResourceAlreadyExists` | `Error::ResourceAlreadyExists` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::ResourceNotFound` | `Error::ResourceNotFound` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::ScanNotIdle` | `Error::ScanNotIdle` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::UnlistedProgramVersion` | `Error::UnlistedProgramVersion` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant Error::UnmanagedState` | `Error::UnmanagedState` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant LocalSyncMode::Bidirectional` | `sync::LocalSyncMode::Bidirectional` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant LocalSyncMode::MirrorAToB` | `sync::LocalSyncMode::MirrorAToB` |
| minimal,default,all | lint:enum_unit_variant_changed_kind | `variant LocalSyncMode::MirrorBToA` | `sync::LocalSyncMode::MirrorBToA` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::ArchiveRestorePrecondition` | `Error::PreconditionFailed` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::CacheCorrupt` | `Error::InvalidArtifact` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::CacheRejected` | `Error::SafetyRejected` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::ConfigurationChanged` | `Error::StateChanged` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::DownloadHttp` | `Error::Http` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::DownloadRejected` | `Error::InvalidArtifact` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::EventGenerationChanged` | `Error::StateChanged` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::EventSubscriptionFailure` | `Error::TaskFailed` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::InvalidConfiguration` | `Error::InvalidInput` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::InvalidCredential` | `Error::InvalidInput` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::InvalidEndpoint` | `Error::InvalidInput` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::InvalidFolderId` | `Error::InvalidInput` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::InvalidIdentity` | `Error::InvalidInput` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::InvalidPath` | `Error::InvalidInput` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::OperationWaitCancelled` | `Error::Cancelled` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::PathEncoding` | `Error::InvalidInput` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::ProgramRejected` | `Error::InvalidArtifact` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::ResourceMutationRejected` | `Error::PreconditionFailed` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::ResourceTransferRejected` | `Error::PreconditionFailed` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::ResponseTooLarge` | `Error::LimitExceeded` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::ScanObservationLost` | `Error::ObservationLost` |
| minimal,default,all | lint:enum_variant_missing | `variant Error::StateBackupRejected` | `Error::SafetyRejected` |
| minimal,default,all | lint:function_parameter_count_changed | `managed::inspect_download_staging now takes 2 parameters instead of 1` | `managed::inspect_download_staging` |
| minimal,default,all | lint:inherent_method_missing | `AdminClient::native_random_string` | `admin::AdminClient<'_>::random_string` |
| minimal,default,all | lint:inherent_method_missing | `AdminClient::rotate_api_key` | `admin::AdminClient<'_>::rotate_management_api_key` |
| minimal,default,all | lint:inherent_method_missing | `Client::subscribe_events` | `sync::SyncClient<'_>::subscribe_events` |
| minimal,default,all | lint:inherent_method_missing | `CreateLocalSyncJob::conflict_policy` | `sync::LocalSyncMode` |
| minimal,default,all | lint:inherent_method_missing | `CreateLocalSyncJob::delete_extraneous` | `sync::LocalSyncMode` |
| minimal,default,all | lint:inherent_method_missing | `CreateLocalSyncJob::watch_changes` | `sync::CreateLocalSyncJob::watch_policy` |
| all | lint:inherent_method_missing | `DownloadOptions::from_local_archive` | `managed::LocalArchiveOptions::new` |
| minimal,default,all | lint:inherent_method_missing | `EventFilter::new` | `sync::EventFilter::from_set` |
| minimal,default,all | lint:inherent_method_missing | `LocalApiClient::raw` | `local_api::LocalApiClient::raw_request` |
| minimal,default,all | lint:inherent_method_missing | `LocalSyncEventOptions::resume` | `sync::LocalSyncEventOptions::resume_from` |
| minimal,default,all | lint:inherent_method_missing | `LocalSyncEventOptions::wait_seconds` | `sync::LocalSyncEventOptions::wait` |
| minimal,default,all | lint:inherent_method_missing | `LocalSyncJobPatch::conflict_policy` | `sync::LocalSyncMode` |
| minimal,default,all | lint:inherent_method_missing | `LocalSyncJobPatch::delete_extraneous` | `sync::LocalSyncMode` |
| minimal,default,all | lint:inherent_method_missing | `LocalSyncJobPatch::side_a` | `sync::LocalSyncJobPatch::target_a` |
| minimal,default,all | lint:inherent_method_missing | `LocalSyncJobPatch::side_b` | `sync::LocalSyncJobPatch::target_b` |
| minimal,default,all | lint:inherent_method_missing | `LocalSyncJobPatch::watch_changes` | `sync::LocalSyncJobPatch::watch_policy` |
| minimal,default,all | lint:inherent_method_missing | `ManagedOptions::local_api_enabled` | `managed::ManagedBindTarget` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::connection_timeout_seconds` | `sync::NativeTimeoutOverride` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::credentials` | `sync::StorageTarget::credentials` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::insecure_tls` | `sync::StorageBackend` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::local` | `sync::StorageBackend::Basic` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::parallel_transfers` | `sync::StorageTarget::new` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::private_key_file` | `sync::SftpPrivateKey::File` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::private_key_pem` | `sync::SftpPrivateKey::InlinePem` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::remote` | `sync::StorageRemoteUri::parse` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::sftp_channels` | `sync::StorageBackend::Sftp` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::sftp_compression` | `sync::StorageBackend::Sftp` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::smb_domain` | `sync::StorageBackend::Smb` |
| minimal,default,all | lint:inherent_method_missing | `StorageEndpoint::smb_guest` | `sync::StorageBackend::Smb` |
| minimal,default,all | lint:method_parameter_count_changed | `files::FilesClient::audit_history takes 2 parameters` | `files::FilesClient<'_>::audit_history` |
| minimal,default,all | lint:method_parameter_count_changed | `files::ResourcePath::relative takes 2 parameters` | `files::ResourcePath::relative` |
| minimal,default,all | lint:method_parameter_count_changed | `local_api::LocalApiClient::subscribe_filtered_index_events takes 2 parameters` | `local_api::LocalApiClient::subscribe_filtered_index_events` |
| minimal,default,all | lint:method_parameter_count_changed | `local_api::LocalApiClient::subscribe_index_events takes 1 parameters` | `local_api::LocalApiClient::subscribe_index_events` |
| minimal,default,all | lint:method_parameter_count_changed | `sync::LocalSyncClient::history takes 3 parameters` | `sync::LocalSyncClient<'_>::history` |
| minimal,default,all | lint:method_parameter_count_changed | `sync::LocalSyncClient::preview_actions takes 4 parameters` | `sync::LocalSyncClient<'_>::preview_actions` |
| minimal,default,all | lint:method_parameter_count_changed | `sync::LocalSyncClient::run_results takes 4 parameters` | `sync::LocalSyncClient<'_>::run_results` |
| minimal,default,all | lint:method_requires_different_generic_type_params | `OperationOptions::save_local_sync_receipt takes 3 generic types instead of 2` | `OperationOptions::save_local_sync_receipt` |
| minimal,default,all | lint:method_requires_different_generic_type_params | `OperationOptions::save_upgrade_checkpoints takes 3 generic types instead of 2` | `OperationOptions::save_upgrade_checkpoints` |
| minimal,default,all | lint:struct_marked_non_exhaustive | `struct EventCursor` | `sync::EventCursor` |
| minimal,default,all | lint:struct_marked_non_exhaustive | `struct LocalApiHistoryFilter` | `local_api::LocalApiHistoryFilter` |
| minimal,default,all | lint:struct_marked_non_exhaustive | `struct LocalSyncEventCursor` | `sync::LocalSyncEventCursor` |
| minimal,default,all | lint:struct_marked_non_exhaustive | `struct PinnedProgramSpec` | `releases::PinnedProgramSpec` |
| minimal,default,all | lint:struct_marked_non_exhaustive | `struct ResourceTransferOptions` | `files::ResourceTransferOptions` |
| minimal,default,all | lint:struct_marked_non_exhaustive | `struct RestoreFileExpectation` | `files::RestoreFileExpectation` |
| minimal,default,all | lint:struct_missing | `struct verysync_sidecar::sync::EventOptions` | `sync::EventStreamPolicy` |
| minimal,default,all | lint:struct_pub_field_missing | `field action of struct LocalApiHistoryFilter` | `local_api::LocalApiHistoryFilter::action` |
| minimal,default,all | lint:struct_pub_field_missing | `field archive_bytes of struct PinnedProgramSpec` | `releases::PinnedProgramSpec::archive_bytes` |
| minimal,default,all | lint:struct_pub_field_missing | `field archive_sha256 of struct PinnedProgramSpec` | `releases::PinnedProgramSpec::archive_sha256` |
| minimal,default,all | lint:struct_pub_field_missing | `field binary_sha256 of struct PinnedProgramSpec` | `releases::PinnedProgramSpec::binary_sha256` |
| minimal,default,all | lint:struct_pub_field_missing | `field bytes of struct RestoreFileExpectation` | `files::RestoreFileExpectation::new` |
| minimal,default,all | lint:struct_pub_field_missing | `field deadline of struct ResourceTransferOptions` | `files::ResourceTransferOptions::deadline` |
| minimal,default,all | lint:struct_pub_field_missing | `field device_id of struct EventCursor` | `sync::EventCursor::device_id` |
| minimal,default,all | lint:struct_pub_field_missing | `field device_id of struct LocalSyncEventCursor` | `sync::LocalSyncEventCursor::device_id` |
| minimal,default,all | lint:struct_pub_field_missing | `field end of struct LocalApiHistoryFilter` | `local_api::LocalApiHistoryFilter::end` |
| minimal,default,all | lint:struct_pub_field_missing | `field engine_started_at of struct EventCursor` | `sync::EventCursor::engine_started_at` |
| minimal,default,all | lint:struct_pub_field_missing | `field engine_started_at of struct LocalSyncEventCursor` | `sync::LocalSyncEventCursor::engine_started_at` |
| minimal,default,all | lint:struct_pub_field_missing | `field executable_name of struct PinnedProgramSpec` | `releases::PinnedProgramSpec::executable_name` |
| minimal,default,all | lint:struct_pub_field_missing | `field folder of struct LocalApiHistoryFilter` | `local_api::LocalApiHistoryFilter::folder` |
| minimal,default,all | lint:struct_pub_field_missing | `field format of struct PinnedProgramSpec` | `releases::PinnedProgramSpec::format` |
| minimal,default,all | lint:struct_pub_field_missing | `field include_incomplete of struct StateCopyPolicy` | `managed::StateCopyPolicy::include_incomplete` |
| minimal,default,all | lint:struct_pub_field_missing | `field last_id of struct EventCursor` | `sync::EventCursor::last_id` |
| minimal,default,all | lint:struct_pub_field_missing | `field last_sequence of struct LocalSyncEventCursor` | `sync::LocalSyncEventCursor::last_sequence` |
| minimal,default,all | lint:struct_pub_field_missing | `field max_age of struct StateCopyPolicy` | `managed::StateCopyPolicy::max_age` |
| minimal,default,all | lint:struct_pub_field_missing | `field max_bytes of struct ResourceTransferOptions` | `files::ResourceTransferOptions::max_bytes` |
| minimal,default,all | lint:struct_pub_field_missing | `field max_copies of struct StateCopyPolicy` | `managed::StateCopyPolicy::max_copies` |
| minimal,default,all | lint:struct_pub_field_missing | `field max_logical_bytes of struct StateCopyPolicy` | `managed::StateCopyPolicy::max_logical_bytes` |
| minimal,default,all | lint:struct_pub_field_missing | `field name of struct LocalApiHistoryFilter` | `local_api::LocalApiHistoryFilter::name` |
| minimal,default,all | lint:struct_pub_field_missing | `field path of struct RestoreFileExpectation` | `files::RestoreFileExpectation::new` |
| minimal,default,all | lint:struct_pub_field_missing | `field sha256 of struct RestoreFileExpectation` | `files::RestoreFileExpectation::new` |
| minimal,default,all | lint:struct_pub_field_missing | `field source of struct EventCursor` | `sync::EventCursor::source` |
| minimal,default,all | lint:struct_pub_field_missing | `field start of struct LocalApiHistoryFilter` | `local_api::LocalApiHistoryFilter::start` |
| minimal,default,all | lint:struct_pub_field_missing | `field target of struct PinnedProgramSpec` | `releases::PinnedProgramSpec::target` |
| minimal,default,all | lint:struct_pub_field_missing | `field url of struct PinnedProgramSpec` | `releases::PinnedProgramSpec::url` |
| minimal,default,all | lint:struct_pub_field_missing | `field version of struct PinnedProgramSpec` | `releases::PinnedProgramSpec::version` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field EventCursor.device_id` | `sync::EventCursor::device_id` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field EventCursor.engine_started_at` | `sync::EventCursor::engine_started_at` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field EventCursor.last_id` | `sync::EventCursor::last_id` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field EventCursor.source` | `sync::EventCursor::source` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field LocalApiHistoryFilter.action` | `local_api::LocalApiHistoryFilter::action` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field LocalApiHistoryFilter.end` | `local_api::LocalApiHistoryFilter::end` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field LocalApiHistoryFilter.folder` | `local_api::LocalApiHistoryFilter::folder` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field LocalApiHistoryFilter.name` | `local_api::LocalApiHistoryFilter::name` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field LocalApiHistoryFilter.start` | `local_api::LocalApiHistoryFilter::start` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field LocalSyncEventCursor.device_id` | `sync::LocalSyncEventCursor::device_id` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field LocalSyncEventCursor.engine_started_at` | `sync::LocalSyncEventCursor::engine_started_at` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field LocalSyncEventCursor.last_sequence` | `sync::LocalSyncEventCursor::last_sequence` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field PinnedProgramSpec.archive_bytes` | `releases::PinnedProgramSpec::archive_bytes` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field PinnedProgramSpec.archive_sha256` | `releases::PinnedProgramSpec::archive_sha256` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field PinnedProgramSpec.binary_sha256` | `releases::PinnedProgramSpec::binary_sha256` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field PinnedProgramSpec.executable_name` | `releases::PinnedProgramSpec::executable_name` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field PinnedProgramSpec.format` | `releases::PinnedProgramSpec::format` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field PinnedProgramSpec.target` | `releases::PinnedProgramSpec::target` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field PinnedProgramSpec.url` | `releases::PinnedProgramSpec::url` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field PinnedProgramSpec.version` | `releases::PinnedProgramSpec::version` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field ResourceTransferOptions.deadline` | `files::ResourceTransferOptions::deadline` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field ResourceTransferOptions.max_bytes` | `files::ResourceTransferOptions::max_bytes` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field RestoreFileExpectation.bytes` | `files::RestoreFileExpectation::new` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field RestoreFileExpectation.path` | `files::RestoreFileExpectation::new` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field RestoreFileExpectation.sha256` | `files::RestoreFileExpectation::new` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field StateCopyPolicy.include_incomplete` | `managed::StateCopyPolicy::include_incomplete` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field StateCopyPolicy.max_age` | `managed::StateCopyPolicy::max_age` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field StateCopyPolicy.max_copies` | `managed::StateCopyPolicy::max_copies` |
| minimal,default,all | lint:struct_pub_field_now_doc_hidden | `field StateCopyPolicy.max_logical_bytes` | `managed::StateCopyPolicy::max_logical_bytes` |
| minimal,default,all | payload | `Error::AccessDenied` | `Error::AccessDenied` |
| minimal,default,all | payload | `Error::Api` | `Error::Api` |
| minimal,default,all | payload | `Error::Authentication` | `Error::Authentication` |
| minimal,default,all | payload | `Error::CacheMiss` | `Error::CacheMiss` |
| minimal,default,all | payload | `Error::ConfiguredDeviceCannotBeIgnored` | `Error::ConfiguredDeviceCannotBeIgnored` |
| minimal,default,all | payload | `Error::DeviceAlreadyExists` | `Error::DeviceAlreadyExists` |
| minimal,default,all | payload | `Error::DeviceNotFound` | `Error::DeviceNotFound` |
| minimal,default,all | payload | `Error::DeviceNotIgnored` | `Error::DeviceNotIgnored` |
| minimal,default,all | payload | `Error::FolderAlreadyExists` | `Error::FolderAlreadyExists` |
| minimal,default,all | payload | `Error::FolderIdentityMismatch` | `Error::FolderIdentityMismatch` |
| minimal,default,all | payload | `Error::FolderNotFound` | `Error::FolderNotFound` |
| minimal,default,all | payload | `Error::FolderNotIgnored` | `Error::FolderNotIgnored` |
| minimal,default,all | payload | `Error::FolderPathAlreadyConfigured` | `Error::FolderPathAlreadyConfigured` |
| minimal,default,all | payload | `Error::FolderPaused` | `Error::FolderPaused` |
| minimal,default,all | payload | `Error::FolderPeerNotAssociated` | `Error::FolderPeerNotAssociated` |
| minimal,default,all | payload | `Error::Http` | `Error::Http` |
| minimal,default,all | payload | `Error::IdentityMismatch` | `Error::IdentityMismatch` |
| minimal,default,all | payload | `Error::IgnorePatternsRejected` | `Error::IgnorePatternsRejected` |
| minimal,default,all | payload | `Error::IncompatibleVersion` | `Error::IncompatibleVersion` |
| minimal,default,all | payload | `Error::InvalidResponse` | `Error::InvalidResponse` |
| minimal,default,all | payload | `Error::LicenseRequired` | `Error::LicenseRequired` |
| minimal,default,all | payload | `Error::LocalDeviceProtected` | `Error::LocalDeviceProtected` |
| minimal,default,all | payload | `Error::LocalIo` | `Error::LocalIo` |
| minimal,default,all | payload | `Error::ManagedFailure` | `Error::ManagedFailure` |
| minimal,default,all | payload | `Error::ManagedProcessExited` | `Error::ManagedProcessExited` |
| minimal,default,all | payload | `Error::ManagedStateInUse` | `Error::ManagedStateInUse` |
| minimal,default,all | payload | `Error::MutationOutcomeUnknown` | `Error::MutationOutcomeUnknown` |
| minimal,default,all | payload | `Error::OfficialAccountRejected` | `Error::OfficialAccountRejected` |
| minimal,default,all | payload | `Error::PendingOfferNotFound` | `Error::PendingOfferNotFound` |
| minimal,default,all | payload | `Error::ResourceAlreadyExists` | `Error::ResourceAlreadyExists` |
| minimal,default,all | payload | `Error::ResourceNotFound` | `Error::ResourceNotFound` |
| minimal,default,all | payload | `Error::ScanNotIdle` | `Error::ScanNotIdle` |
| minimal,default,all | payload | `Error::ShareAlreadyConfigured` | `Error::ShareAlreadyConfigured` |
| minimal,default,all | payload | `Error::ShareKeyRejected` | `Error::ShareKeyRejected` |
| minimal,default,all | payload | `Error::Timeout` | `Error::Timeout` |
| minimal,default,all | payload | `Error::TlsCertificateRejected` | `Error::TlsCertificateRejected` |
| minimal,default,all | payload | `Error::Transport` | `Error::Transport` |
| minimal,default,all | payload | `Error::UnlistedProgramVersion` | `Error::UnlistedProgramVersion` |
| minimal,default,all | payload | `Error::UnmanagedState` | `Error::UnmanagedState` |
| minimal,default,all | payload | `Error::UnsupportedProgramTarget` | `Error::UnsupportedProgramTarget` |
| minimal,default,all | payload | `Error::UnsupportedTransport` | `Error::UnsupportedTransport` |
| minimal,default,all | payload | `Error::UpgradeReleaseUnavailable` | `Error::UpgradeReleaseUnavailable` |
| minimal,default,all | payload | `files::DirectoryTarget::LocalSync` | `files::DirectoryTarget::LocalSync` |
| minimal,default,all | payload | `files::VerifiedRestoreSelection::Directory` | `files::VerifiedRestoreSelection::Directory` |
| minimal,default,all | payload | `files::VersionArchiveLocation::RemoteUri` | `files::VersionArchiveLocation::RemoteUri` |
| minimal,default,all | payload | `folders::FolderPeerChange::EncryptionPassword` | `folders::FolderPeerChange::EncryptionPassword` |
| minimal,default,all | payload | `managed::KernelUpgradeCommand::FromUrl` | `managed::KernelUpgradeCommand::FromUrl` |
| minimal,default,all | payload | `sync::LocalSyncMode::Bidirectional` | `sync::LocalSyncMode::Bidirectional` |
| minimal,default,all | payload | `sync::LocalSyncMode::MirrorAToB` | `sync::LocalSyncMode::MirrorAToB` |
| minimal,default,all | payload | `sync::LocalSyncMode::MirrorBToA` | `sync::LocalSyncMode::MirrorBToA` |
| minimal,default,all | removed | `Client::subscribe_events` | `sync::SyncClient<'_>::subscribe_events` |
| all | removed | `DownloadOptions::from_local_archive` | `managed::LocalArchiveOptions::new` |
| minimal,default,all | removed | `Error::ArchiveRestorePrecondition` | `Error::PreconditionFailed` |
| minimal,default,all | removed | `Error::CacheCorrupt` | `Error::InvalidArtifact` |
| minimal,default,all | removed | `Error::CacheRejected` | `Error::SafetyRejected` |
| minimal,default,all | removed | `Error::ConfigurationChanged` | `Error::StateChanged` |
| minimal,default,all | removed | `Error::DownloadHttp` | `Error::Http` |
| minimal,default,all | removed | `Error::DownloadRejected` | `Error::InvalidArtifact` |
| minimal,default,all | removed | `Error::EventGenerationChanged` | `Error::StateChanged` |
| minimal,default,all | removed | `Error::EventSubscriptionFailure` | `Error::TaskFailed` |
| minimal,default,all | removed | `Error::InvalidConfiguration` | `Error::InvalidInput` |
| minimal,default,all | removed | `Error::InvalidCredential` | `Error::InvalidInput` |
| minimal,default,all | removed | `Error::InvalidEndpoint` | `Error::InvalidInput` |
| minimal,default,all | removed | `Error::InvalidFolderId` | `Error::InvalidInput` |
| minimal,default,all | removed | `Error::InvalidIdentity` | `Error::InvalidInput` |
| minimal,default,all | removed | `Error::InvalidPath` | `Error::InvalidInput` |
| minimal,default,all | removed | `Error::OperationWaitCancelled` | `Error::Cancelled` |
| minimal,default,all | removed | `Error::PathEncoding` | `Error::InvalidInput` |
| minimal,default,all | removed | `Error::ProgramRejected` | `Error::InvalidArtifact` |
| minimal,default,all | removed | `Error::ResourceMutationRejected` | `Error::PreconditionFailed` |
| minimal,default,all | removed | `Error::ResourceTransferRejected` | `Error::PreconditionFailed` |
| minimal,default,all | removed | `Error::ResponseTooLarge` | `Error::LimitExceeded` |
| minimal,default,all | removed | `Error::ScanObservationLost` | `Error::ObservationLost` |
| minimal,default,all | removed | `Error::StateBackupRejected` | `Error::SafetyRejected` |
| minimal,default,all | removed | `ManagedOptions::local_api_enabled` | `managed::ManagedBindTarget` |
| minimal,default,all | removed | `admin::AdminClient<'_>::native_random_string` | `admin::AdminClient<'_>::random_string` |
| minimal,default,all | removed | `admin::AdminClient<'_>::rotate_api_key` | `admin::AdminClient<'_>::rotate_management_api_key` |
| minimal,default,all | removed | `files::VersionedDirectory` | `folders::FolderScope` |
| minimal,default,all | removed | `files::VersionedDirectory::FolderRoot` | `folders::FolderScope` |
| minimal,default,all | removed | `files::VersionedDirectory::Path` | `folders::FolderScope` |
| minimal,default,all | removed | `folders::FolderIntroductionObservationError` | `Error` |
| minimal,default,all | removed | `folders::FolderIntroductionObservationError::Changed` | `Error::StateChanged` |
| minimal,default,all | removed | `folders::FolderIntroductionObservationError::ReadFailed` | `Error` |
| minimal,default,all | removed | `folders::SelectiveScope` | `folders::FolderScope` |
| minimal,default,all | removed | `folders::SelectiveScope::FolderRoot` | `folders::FolderScope` |
| minimal,default,all | removed | `folders::SelectiveScope::Path` | `folders::FolderScope` |
| minimal,default,all | removed | `local_api::LocalApiClient::raw` | `local_api::LocalApiClient::raw_request` |
| minimal,default,all | removed | `sync::CreateLocalSyncJob::conflict_policy` | `sync::LocalSyncMode` |
| minimal,default,all | removed | `sync::CreateLocalSyncJob::delete_extraneous` | `sync::LocalSyncMode` |
| minimal,default,all | removed | `sync::CreateLocalSyncJob::watch_changes` | `sync::CreateLocalSyncJob::watch_policy` |
| minimal,default,all | removed | `sync::EventFilter::new` | `sync::EventFilter::from_set` |
| minimal,default,all | removed | `sync::EventOptions` | `sync::EventStreamPolicy` |
| minimal,default,all | removed | `sync::EventOptions::batch_limit` | `sync::EventStreamPolicy::batch_limit` |
| minimal,default,all | removed | `sync::EventOptions::poll_interval` | `sync::EventStreamPolicy::poll_interval` |
| minimal,default,all | removed | `sync::EventOptions::queue_capacity` | `sync::EventStreamPolicy::queue_capacity` |
| minimal,default,all | removed | `sync::EventOptions::reconnect_attempts` | `sync::EventStreamPolicy::reconnect_attempts` |
| minimal,default,all | removed | `sync::EventOptions::reconnect_delay` | `sync::EventStreamPolicy::reconnect_delay` |
| minimal,default,all | removed | `sync::EventOptions::resume_from` | `sync::ManagementEventSource::new` |
| minimal,default,all | removed | `sync::EventOptions::source` | `sync::ManagementEventSource::new` |
| minimal,default,all | removed | `sync::ListPage::new` | `ListPage::new` |
| minimal,default,all | removed | `sync::ListPage::number` | `ListPage::number` |
| minimal,default,all | removed | `sync::ListPage::per_page` | `ListPage::per_page` |
| minimal,default,all | removed | `sync::LocalSyncEventOptions::resume` | `sync::LocalSyncEventOptions::resume_from` |
| minimal,default,all | removed | `sync::LocalSyncEventOptions::wait_seconds` | `sync::LocalSyncEventOptions::wait` |
| minimal,default,all | removed | `sync::LocalSyncJobPatch::conflict_policy` | `sync::LocalSyncMode` |
| minimal,default,all | removed | `sync::LocalSyncJobPatch::delete_extraneous` | `sync::LocalSyncMode` |
| minimal,default,all | removed | `sync::LocalSyncJobPatch::side_a` | `sync::LocalSyncJobPatch::target_a` |
| minimal,default,all | removed | `sync::LocalSyncJobPatch::side_b` | `sync::LocalSyncJobPatch::target_b` |
| minimal,default,all | removed | `sync::LocalSyncJobPatch::watch_changes` | `sync::LocalSyncJobPatch::watch_policy` |
| minimal,default,all | removed | `sync::StorageEndpoint::connection_timeout_seconds` | `sync::NativeTimeoutOverride` |
| minimal,default,all | removed | `sync::StorageEndpoint::credentials` | `sync::StorageTarget::credentials` |
| minimal,default,all | removed | `sync::StorageEndpoint::insecure_tls` | `sync::StorageBackend` |
| minimal,default,all | removed | `sync::StorageEndpoint::local` | `sync::StorageBackend::Basic` |
| minimal,default,all | removed | `sync::StorageEndpoint::parallel_transfers` | `sync::StorageTarget::new` |
| minimal,default,all | removed | `sync::StorageEndpoint::private_key_file` | `sync::SftpPrivateKey::File` |
| minimal,default,all | removed | `sync::StorageEndpoint::private_key_pem` | `sync::SftpPrivateKey::InlinePem` |
| minimal,default,all | removed | `sync::StorageEndpoint::remote` | `sync::StorageRemoteUri::parse` |
| minimal,default,all | removed | `sync::StorageEndpoint::sftp_channels` | `sync::StorageBackend::Sftp` |
| minimal,default,all | removed | `sync::StorageEndpoint::sftp_compression` | `sync::StorageBackend::Sftp` |
| minimal,default,all | removed | `sync::StorageEndpoint::smb_domain` | `sync::StorageBackend::Smb` |
| minimal,default,all | removed | `sync::StorageEndpoint::smb_guest` | `sync::StorageBackend::Smb` |
| minimal,default,all | signature | `Client::raw_request` | `Client::raw_request` |
| minimal,default,all | signature | `ConnectOptions::request_timeout` | `ConnectOptions::request_timeout` |
| minimal,default,all | signature | `ConnectOptions::response_limit` | `ConnectOptions::response_limit` |
| all | signature | `DownloadOptions::fallback_sources` | `DownloadOptions::fallback_sources` |
| all | signature | `DownloadOptions::new` | `DownloadOptions::new` |
| all | signature | `DownloadOptions::retain_archive_in` | `DownloadOptions::retain_archive_in` |
| all | signature | `DownloadOptions::source_url` | `DownloadOptions::source_url` |
| all | signature | `DownloadOptions::timeout` | `DownloadOptions::timeout` |
| minimal,default,all | signature | `Error::IncompatibleVersion::actual` | `Error::IncompatibleVersion::actual` |
| minimal,default,all | signature | `Error::InvalidResponse::response` | `Error::InvalidResponse::response` |
| minimal,default,all | signature | `Error::Transport::source` | `Error::Transport::source` |
| minimal,default,all | signature | `LocalProgram::new` | `LocalProgram::new` |
| minimal,default,all | signature | `ManagedInstance::force_stop` | `ManagedInstance::force_stop` |
| minimal,default,all | signature | `ManagedInstance::inspect_native_storage_paths` | `ManagedInstance::inspect_native_storage_paths` |
| minimal,default,all | signature | `ManagedInstance::install_kernel_upgrade` | `ManagedInstance::install_kernel_upgrade` |
| minimal,default,all | signature | `ManagedInstance::native_completion_instructions` | `ManagedInstance::native_completion_instructions` |
| minimal,default,all | signature | `ManagedInstance::observe_control_exit` | `ManagedInstance::observe_control_exit` |
| minimal,default,all | signature | `ManagedInstance::observe_upgrade_program` | `ManagedInstance::observe_upgrade_program` |
| minimal,default,all | signature | `ManagedInstance::request_native_browser` | `ManagedInstance::request_native_browser` |
| minimal,default,all | signature | `ManagedInstance::request_native_file_watch_limit` | `ManagedInstance::request_native_file_watch_limit` |
| minimal,default,all | signature | `ManagedInstance::rotate_api_key` | `ManagedInstance::rotate_api_key` |
| minimal,default,all | signature | `ManagedInstance::run_cli_upgrade` | `ManagedInstance::run_cli_upgrade` |
| minimal,default,all | signature | `ManagedInstance::run_database_command` | `ManagedInstance::run_database_command` |
| minimal,default,all | signature | `ManagedInstance::set_gui_auth_mode` | `ManagedInstance::set_gui_auth_mode` |
| minimal,default,all | signature | `ManagedInstance::set_local_gui_credentials` | `ManagedInstance::set_local_gui_credentials` |
| minimal,default,all | signature | `ManagedInstance::shutdown_control_generation` | `ManagedInstance::shutdown_control_generation` |
| minimal,default,all | signature | `ManagedInstance::upgrade_kernel_and_wait_ready` | `ManagedInstance::upgrade_kernel_and_wait_ready` |
| minimal,default,all | signature | `ManagedInstance::upload_kernel_upgrade` | `ManagedInstance::upload_kernel_upgrade` |
| minimal,default,all | signature | `ManagedOptions::management_request_timeout` | `ManagedOptions::management_request_timeout` |
| minimal,default,all | signature | `ManagedOptions::new` | `ManagedOptions::new` |
| minimal,default,all | signature | `ManagedOptions::startup_timeout` | `ManagedOptions::startup_timeout` |
| minimal,default,all | signature | `ManagementEndpoint::unix_socket` | `ManagementEndpoint::unix_socket` |
| minimal,default,all | signature | `OperationOptions::new` | `OperationOptions::new` |
| minimal,default,all | signature | `OperationOptions::save_local_sync_receipt` | `OperationOptions::save_local_sync_receipt` |
| minimal,default,all | signature | `OperationOptions::save_upgrade_checkpoints` | `OperationOptions::save_upgrade_checkpoints` |
| all | signature | `ProgramCache::fallback_sources` | `ProgramCache::fallback_sources` |
| all | signature | `ProgramCache::inventory` | `ProgramCache::inventory` |
| all | signature | `ProgramCache::new` | `ProgramCache::new` |
| all | signature | `ProgramCache::source_url` | `ProgramCache::source_url` |
| all | signature | `ProgramCache::timeout` | `ProgramCache::timeout` |
| minimal,default,all | signature | `TargetPath::local` | `TargetPath::local` |
| minimal,default,all | signature | `admin::AdminClient<'_>::set_gui_auth_mode` | `admin::AdminClient<'_>::set_gui_auth_mode` |
| minimal,default,all | signature | `admin::AdminClient<'_>::set_local_gui_credentials` | `admin::AdminClient<'_>::set_local_gui_credentials` |
| minimal,default,all | signature | `admin::ConfigurationSaveReport::original` | `admin::ConfigurationSaveReport::original` |
| minimal,default,all | signature | `admin::ConfigurationSnapshot::set_gui_api_key` | `admin::ConfigurationSnapshot::set_gui_api_key` |
| minimal,default,all | signature | `admin::CoreLogChangeReport::original` | `admin::CoreLogChangeReport::original` |
| minimal,default,all | signature | `admin::CrashReportingPatch::url` | `admin::CrashReportingPatch::url` |
| minimal,default,all | signature | `admin::FolderDefaultsPatch::advanced_configuration` | `admin::FolderDefaultsPatch::advanced_configuration` |
| minimal,default,all | signature | `admin::FolderDefaultsPatch::pull_order` | `admin::FolderDefaultsPatch::pull_order` |
| minimal,default,all | signature | `admin::FolderDefaultsPatch::scan_configuration` | `admin::FolderDefaultsPatch::scan_configuration` |
| minimal,default,all | signature | `admin::GuiConfigurationReplacement::acknowledgement` | `admin::GuiConfigurationReplacement::acknowledgement` |
| minimal,default,all | signature | `admin::GuiCredentialWorkflowReport::original` | `admin::GuiCredentialWorkflowReport::original` |
| minimal,default,all | signature | `admin::GuiListenerUpdate::acknowledgement` | `admin::GuiListenerUpdate::acknowledgement` |
| minimal,default,all | signature | `admin::GuiLoginOptions::request_timeout` | `admin::GuiLoginOptions::request_timeout` |
| minimal,default,all | signature | `admin::GuiLoginOptions::response_limit` | `admin::GuiLoginOptions::response_limit` |
| minimal,default,all | signature | `admin::LdapPatch::address` | `admin::LdapPatch::address` |
| minimal,default,all | signature | `admin::LicenseChange::acknowledgement` | `admin::LicenseChange::acknowledgement` |
| minimal,default,all | signature | `admin::LicenseWorkflowReport::original` | `admin::LicenseWorkflowReport::original` |
| minimal,default,all | signature | `admin::OfficialAccountChange::acknowledgement` | `admin::OfficialAccountChange::acknowledgement` |
| minimal,default,all | signature | `admin::OfficialAccountWorkflowReport::original` | `admin::OfficialAccountWorkflowReport::original` |
| minimal,default,all | signature | `admin::PreferenceReport::original` | `admin::PreferenceReport::original` |
| minimal,default,all | signature | `admin::SystemPreferencesPatch::proxy_address` | `admin::SystemPreferencesPatch::proxy_address` |
| minimal,default,all | signature | `devices::DevicePatch::advanced_configuration` | `devices::DevicePatch::advanced_configuration` |
| minimal,default,all | signature | `devices::DevicePatch::max_receive_kib_per_second` | `devices::DevicePatch::max_receive_kib_per_second` |
| minimal,default,all | signature | `devices::DevicePatch::max_send_kib_per_second` | `devices::DevicePatch::max_send_kib_per_second` |
| minimal,default,all | signature | `devices::DevicePatch::remote_gui_port` | `devices::DevicePatch::remote_gui_port` |
| minimal,default,all | signature | `files::DirectoryCreationReport::original` | `files::DirectoryCreationReport::original` |
| minimal,default,all | signature | `files::DirectoryTarget::LocalSync::endpoint` | `files::DirectoryTarget::LocalSync::endpoint` |
| minimal,default,all | signature | `files::DirectoryTarget::LocalSync::name` | `files::DirectoryTarget::LocalSync::name` |
| minimal,default,all | signature | `files::DirectoryTarget::LocalSync::parent` | `files::DirectoryTarget::LocalSync::parent` |
| minimal,default,all | signature | `files::FileVersionRestore::new` | `files::FileVersionRestore::new` |
| minimal,default,all | signature | `files::FilesClient<'_>::audit_history` | `files::FilesClient<'_>::audit_history` |
| minimal,default,all | signature | `files::FilesClient<'_>::download_file_and_verify` | `files::FilesClient<'_>::download_file_and_verify` |
| minimal,default,all | signature | `files::FilesClient<'_>::download_resource` | `files::FilesClient<'_>::download_resource` |
| minimal,default,all | signature | `files::FilesClient<'_>::download_resource_archive` | `files::FilesClient<'_>::download_resource_archive` |
| minimal,default,all | signature | `files::FilesClient<'_>::download_selected_resources` | `files::FilesClient<'_>::download_selected_resources` |
| minimal,default,all | signature | `files::FilesClient<'_>::folder_versions` | `files::FilesClient<'_>::folder_versions` |
| minimal,default,all | signature | `files::FilesClient<'_>::restore_directory_versions` | `files::FilesClient<'_>::restore_directory_versions` |
| minimal,default,all | signature | `files::FilesClient<'_>::set_audit_history_settings` | `files::FilesClient<'_>::set_audit_history_settings` |
| minimal,default,all | signature | `files::FilesClient<'_>::upload_file_and_verify` | `files::FilesClient<'_>::upload_file_and_verify` |
| minimal,default,all | signature | `files::FilesClient<'_>::upload_resource` | `files::FilesClient<'_>::upload_resource` |
| minimal,default,all | signature | `files::FilesClient<'_>::write_resource_text` | `files::FilesClient<'_>::write_resource_text` |
| minimal,default,all | signature | `files::ResourcePath::child` | `files::ResourcePath::child` |
| minimal,default,all | signature | `files::ResourcePath::relative` | `files::ResourcePath::relative` |
| minimal,default,all | signature | `files::ResourceTransferOptions::deadline` | `files::ResourceTransferOptions::deadline` |
| minimal,default,all | signature | `files::ResourceTransferOptions::max_bytes` | `files::ResourceTransferOptions::max_bytes` |
| minimal,default,all | signature | `files::ResourceVolumeId::parse` | `files::ResourceVolumeId::parse` |
| minimal,default,all | signature | `files::VerifiedDownloadOptions::new` | `files::VerifiedDownloadOptions::new` |
| minimal,default,all | signature | `files::VerifiedRestoreSelection::Directory::scope` | `files::VerifiedRestoreSelection::Directory::scope` |
| minimal,default,all | signature | `files::VersioningChangeReport::original` | `files::VersioningChangeReport::original` |
| minimal,default,all | signature | `folders::BandwidthPatch::max_receive_kib_per_second` | `folders::BandwidthPatch::max_receive_kib_per_second` |
| minimal,default,all | signature | `folders::BandwidthPatch::max_send_kib_per_second` | `folders::BandwidthPatch::max_send_kib_per_second` |
| minimal,default,all | signature | `folders::DeliveryFile::new` | `folders::DeliveryFile::new` |
| minimal,default,all | signature | `folders::DeliveryScanReport::original` | `folders::DeliveryScanReport::original` |
| minimal,default,all | signature | `folders::FolderAdvancedPatch::max_conflicts` | `folders::FolderAdvancedPatch::max_conflicts` |
| minimal,default,all | signature | `folders::FolderPeerWorkflowReport::original` | `folders::FolderPeerWorkflowReport::original` |
| minimal,default,all | signature | `folders::FolderRecoveryReport::original` | `folders::FolderRecoveryReport::original` |
| minimal,default,all | signature | `folders::FolderScanPatch::progress_interval_seconds` | `folders::FolderScanPatch::progress_interval_seconds` |
| minimal,default,all | signature | `folders::FoldersClient<'_>::observe` | `folders::FoldersClient<'_>::observe` |
| minimal,default,all | signature | `folders::FoldersClient<'_>::observe_introduction` | `folders::FoldersClient<'_>::observe_introduction` |
| minimal,default,all | signature | `folders::FoldersClient<'_>::prioritize_file` | `folders::FoldersClient<'_>::prioritize_file` |
| minimal,default,all | signature | `folders::FoldersClient<'_>::prioritize_file_and_verify` | `folders::FoldersClient<'_>::prioritize_file_and_verify` |
| minimal,default,all | signature | `folders::FoldersClient<'_>::request_selection` | `folders::FoldersClient<'_>::request_selection` |
| minimal,default,all | signature | `folders::FoldersClient<'_>::resume_observation` | `folders::FoldersClient<'_>::resume_observation` |
| minimal,default,all | signature | `folders::FoldersClient<'_>::set_peer_encryption_password` | `folders::FoldersClient<'_>::set_peer_encryption_password` |
| minimal,default,all | signature | `folders::FoldersClient<'_>::set_selective_path_and_verify` | `folders::FoldersClient<'_>::set_selective_path_and_verify` |
| minimal,default,all | signature | `folders::IgnoreWorkflowReport::original` | `folders::IgnoreWorkflowReport::original` |
| minimal,default,all | signature | `folders::SelectiveAcknowledgement::response` | `folders::SelectiveAcknowledgement::response` |
| minimal,default,all | signature | `folders::SelectiveBrowseOptions::new` | `folders::SelectiveBrowseOptions::new` |
| minimal,default,all | signature | `folders::SelectiveSearchOptions::limit` | `folders::SelectiveSearchOptions::limit` |
| minimal,default,all | signature | `folders::SelectiveSearchOptions::scope` | `folders::SelectiveSearchOptions::scope` |
| minimal,default,all | signature | `local_api::LocalApiClient::browse_folder` | `local_api::LocalApiClient::browse_folder` |
| minimal,default,all | signature | `local_api::LocalApiClient::folder_history` | `local_api::LocalApiClient::folder_history` |
| minimal,default,all | signature | `local_api::LocalApiClient::folder_need` | `local_api::LocalApiClient::folder_need` |
| minimal,default,all | signature | `local_api::LocalApiClient::replace_folder_configuration` | `local_api::LocalApiClient::replace_folder_configuration` |
| minimal,default,all | signature | `local_api::LocalApiClient::replace_folder_configurations` | `local_api::LocalApiClient::replace_folder_configurations` |
| minimal,default,all | signature | `local_api::LocalApiClient::request_scan` | `local_api::LocalApiClient::request_scan` |
| minimal,default,all | signature | `local_api::LocalApiClient::request_selection` | `local_api::LocalApiClient::request_selection` |
| minimal,default,all | signature | `local_api::LocalApiClient::subscribe_filtered_index_events` | `local_api::LocalApiClient::subscribe_filtered_index_events` |
| minimal,default,all | signature | `local_api::LocalApiClient::subscribe_index_events` | `local_api::LocalApiClient::subscribe_index_events` |
| minimal,default,all | signature | `local_api::LocalApiConnectOptions::request_timeout` | `local_api::LocalApiConnectOptions::request_timeout` |
| minimal,default,all | signature | `local_api::LocalApiConnectOptions::response_limit` | `local_api::LocalApiConnectOptions::response_limit` |
| minimal,default,all | signature | `local_api::LocalApiExitAcknowledgement::response` | `local_api::LocalApiExitAcknowledgement::response` |
| minimal,default,all | signature | `local_api::LocalApiHistoryFilter::action` | `local_api::LocalApiHistoryFilter::action` |
| minimal,default,all | signature | `local_api::LocalApiHistoryFilter::end` | `local_api::LocalApiHistoryFilter::end` |
| minimal,default,all | signature | `local_api::LocalApiHistoryFilter::folder` | `local_api::LocalApiHistoryFilter::folder` |
| minimal,default,all | signature | `local_api::LocalApiHistoryFilter::name` | `local_api::LocalApiHistoryFilter::name` |
| minimal,default,all | signature | `local_api::LocalApiHistoryFilter::start` | `local_api::LocalApiHistoryFilter::start` |
| minimal,default,all | signature | `local_api::LocalApiScanAcknowledgement::response` | `local_api::LocalApiScanAcknowledgement::response` |
| minimal,default,all | signature | `local_api::LocalApiUpgradeAcknowledgement::response` | `local_api::LocalApiUpgradeAcknowledgement::response` |
| minimal,default,all | signature | `managed::StateBackup::open` | `managed::StateBackup::open` |
| minimal,default,all | signature | `managed::StateBackup::restore_to` | `managed::StateBackup::restore_to` |
| minimal,default,all | signature | `managed::StateBackup::verify_recovery` | `managed::StateBackup::verify_recovery` |
| minimal,default,all | signature | `managed::StateBackupOptions::max_total_bytes` | `managed::StateBackupOptions::max_total_bytes` |
| minimal,default,all | signature | `managed::StateBackupOptions::new` | `managed::StateBackupOptions::new` |
| minimal,default,all | signature | `managed::StateBackupOptions::timeout` | `managed::StateBackupOptions::timeout` |
| minimal,default,all | signature | `managed::StateCopyPolicy::include_incomplete` | `managed::StateCopyPolicy::include_incomplete` |
| minimal,default,all | signature | `managed::StateCopyPolicy::max_age` | `managed::StateCopyPolicy::max_age` |
| minimal,default,all | signature | `managed::StateCopyPolicy::max_copies` | `managed::StateCopyPolicy::max_copies` |
| minimal,default,all | signature | `managed::StateCopyPolicy::max_logical_bytes` | `managed::StateCopyPolicy::max_logical_bytes` |
| minimal,default,all | signature | `managed::UpgradesClient<'_>::query_provider_once` | `managed::UpgradesClient<'_>::query_provider_once` |
| minimal,default,all | signature | `managed::UpgradesClient<'_>::request_provider_upgrade` | `managed::UpgradesClient<'_>::request_provider_upgrade` |
| minimal,default,all | signature | `managed::UpgradesClient<'_>::upload_archive` | `managed::UpgradesClient<'_>::upload_archive` |
| minimal,default,all | signature | `managed::apply_state_copy_cleanup` | `managed::apply_state_copy_cleanup` |
| minimal,default,all | signature | `managed::inspect_download_staging` | `managed::inspect_download_staging` |
| minimal,default,all | signature | `managed::inspect_state_copies` | `managed::inspect_state_copies` |
| minimal,default,all | signature | `managed::observe_current_upgrade_program` | `managed::observe_current_upgrade_program` |
| minimal,default,all | signature | `managed::preview_state_copy_cleanup` | `managed::preview_state_copy_cleanup` |
| minimal,default,all | signature | `managed::reclaim_download_staging` | `managed::reclaim_download_staging` |
| minimal,default,all | signature | `network::NetworkClient<'_>::probe_relay` | `network::NetworkClient<'_>::probe_relay` |
| minimal,default,all | signature | `network::NetworkPatch::local_discovery_port` | `network::NetworkPatch::local_discovery_port` |
| minimal,default,all | signature | `network::TransportPatch::relay_addresses` | `network::TransportPatch::relay_addresses` |
| minimal,default,all | signature | `network::TransportPatch::udp_port` | `network::TransportPatch::udp_port` |
| minimal,default,all | signature | `operation::CheckpointSink` | `operation::CheckpointSink` |
| minimal,default,all | signature | `operation::FolderObservation::next_within` | `operation::FolderObservation::next_within` |
| minimal,default,all | signature | `operation::ScanObservation::wait` | `operation::ScanObservation::wait` |
| minimal,default,all | signature | `raw::RawRequest::body` | `raw::RawRequest::body` |
| minimal,default,all | signature | `raw::RawRequest::query` | `raw::RawRequest::query` |
| minimal,default,all | signature | `releases::PinnedProgramSpec::archive_bytes` | `releases::PinnedProgramSpec::archive_bytes` |
| minimal,default,all | signature | `releases::PinnedProgramSpec::archive_sha256` | `releases::PinnedProgramSpec::archive_sha256` |
| minimal,default,all | signature | `releases::PinnedProgramSpec::binary_sha256` | `releases::PinnedProgramSpec::binary_sha256` |
| minimal,default,all | signature | `releases::PinnedProgramSpec::executable_name` | `releases::PinnedProgramSpec::executable_name` |
| minimal,default,all | signature | `releases::PinnedProgramSpec::format` | `releases::PinnedProgramSpec::format` |
| minimal,default,all | signature | `releases::PinnedProgramSpec::target` | `releases::PinnedProgramSpec::target` |
| minimal,default,all | signature | `releases::PinnedProgramSpec::url` | `releases::PinnedProgramSpec::url` |
| minimal,default,all | signature | `releases::PinnedProgramSpec::version` | `releases::PinnedProgramSpec::version` |
| minimal,default,all | signature | `sync::CreateLocalSyncJob::new` | `sync::CreateLocalSyncJob::new` |
| minimal,default,all | signature | `sync::EventCursor::device_id` | `sync::EventCursor::device_id` |
| minimal,default,all | signature | `sync::EventCursor::engine_started_at` | `sync::EventCursor::engine_started_at` |
| minimal,default,all | signature | `sync::EventCursor::last_id` | `sync::EventCursor::last_id` |
| minimal,default,all | signature | `sync::EventCursor::source` | `sync::EventCursor::source` |
| minimal,default,all | signature | `sync::LocalSyncClient<'_>::browse_storage_endpoint` | `sync::LocalSyncClient<'_>::browse_storage_endpoint` |
| minimal,default,all | signature | `sync::LocalSyncClient<'_>::create_storage_directory` | `sync::LocalSyncClient<'_>::create_storage_directory` |
| minimal,default,all | signature | `sync::LocalSyncClient<'_>::events` | `sync::LocalSyncClient<'_>::events` |
| minimal,default,all | signature | `sync::LocalSyncClient<'_>::history` | `sync::LocalSyncClient<'_>::history` |
| minimal,default,all | signature | `sync::LocalSyncClient<'_>::preview_actions` | `sync::LocalSyncClient<'_>::preview_actions` |
| minimal,default,all | signature | `sync::LocalSyncClient<'_>::probe_storage_endpoint` | `sync::LocalSyncClient<'_>::probe_storage_endpoint` |
| minimal,default,all | signature | `sync::LocalSyncClient<'_>::run_results` | `sync::LocalSyncClient<'_>::run_results` |
| minimal,default,all | signature | `sync::LocalSyncConflictResolution::at_path` | `sync::LocalSyncConflictResolution::at_path` |
| minimal,default,all | signature | `sync::LocalSyncConflictResolution::subtree` | `sync::LocalSyncConflictResolution::subtree` |
| minimal,default,all | signature | `sync::LocalSyncEventCursor::device_id` | `sync::LocalSyncEventCursor::device_id` |
| minimal,default,all | signature | `sync::LocalSyncEventCursor::engine_started_at` | `sync::LocalSyncEventCursor::engine_started_at` |
| minimal,default,all | signature | `sync::LocalSyncEventCursor::last_sequence` | `sync::LocalSyncEventCursor::last_sequence` |
| minimal,default,all | signature | `sync::LocalSyncJobId::parse` | `sync::LocalSyncJobId::parse` |
| minimal,default,all | signature | `sync::LocalSyncJobPatch::group` | `sync::LocalSyncJobPatch::group` |
| minimal,default,all | signature | `sync::LocalSyncJobPatch::ignore_lines` | `sync::LocalSyncJobPatch::ignore_lines` |
| minimal,default,all | signature | `sync::LocalSyncJobPatch::label` | `sync::LocalSyncJobPatch::label` |
| minimal,default,all | signature | `sync::LocalSyncJobPatch::parallel_file_operations` | `sync::LocalSyncJobPatch::parallel_file_operations` |
| minimal,default,all | signature | `sync::LocalSyncOperationId::parse` | `sync::LocalSyncOperationId::parse` |
| minimal,default,all | signature | `sync::LocalSyncPreviewId::parse` | `sync::LocalSyncPreviewId::parse` |
| minimal,default,all | signature | `sync::LocalSyncRegistrationChangeReport::original` | `sync::LocalSyncRegistrationChangeReport::original` |
| minimal,default,all | signature | `sync::LocalSyncRunId::parse` | `sync::LocalSyncRunId::parse` |
| minimal,default,all | signature | `sync::LocalSyncSchedule::calendar` | `sync::LocalSyncSchedule::calendar` |
| minimal,default,all | signature | `sync::LocalSyncWorkflowOptions::page_size` | `sync::LocalSyncWorkflowOptions::page_size` |
| minimal,default,all | signature | `sync::SyncClient<'_>::folder_errors` | `sync::SyncClient<'_>::folder_errors` |
| minimal,default,all | signature | `sync::SyncClient<'_>::folder_need` | `sync::SyncClient<'_>::folder_need` |
| minimal,default,all | signature | `sync::SyncClient<'_>::local_changes` | `sync::SyncClient<'_>::local_changes` |
| minimal,default,all | signature | `sync::SyncClient<'_>::remote_need` | `sync::SyncClient<'_>::remote_need` |
| minimal,default,all | trait | `DeviceId as core::fmt::Display` | `DeviceId::as_str` |
| minimal,default,all | trait | `files::VersionedDirectory as core::clone::Clone` | `folders::FolderScope` |
| minimal,default,all | trait | `files::VersionedDirectory as core::fmt::Debug` | `folders::FolderScope` |
| minimal,default,all | trait | `folders::DeliveryReceipt as serde_core::de::Deserialize<'de>` | `folders::DeliveryReceipt::decode` |
| minimal,default,all | trait | `folders::FolderIntroductionObservationError as core::error::Error` | `Error` |
| minimal,default,all | trait | `folders::FolderIntroductionObservationError as core::fmt::Debug` | `Error` |
| minimal,default,all | trait | `folders::FolderIntroductionObservationError as core::fmt::Display` | `Error` |
| minimal,default,all | trait | `folders::SelectiveScope as core::clone::Clone` | `folders::FolderScope` |
| minimal,default,all | trait | `folders::SelectiveScope as core::fmt::Debug` | `folders::FolderScope` |
| minimal,default,all | trait | `managed::DownloadStagingId as core::fmt::Display` | `managed::DownloadStagingId::as_str` |
| minimal,default,all | trait | `managed::ManagedExit as core::marker::StructuralPartialEq` | `managed::ManagedExit` |
| minimal,default,all | trait | `sync::EventOptions as core::clone::Clone` | `sync::EventStreamPolicy` |
| minimal,default,all | trait | `sync::EventOptions as core::default::Default` | `sync::EventStreamPolicy` |
| minimal,default,all | trait | `sync::EventOptions as core::fmt::Debug` | `sync::EventStreamPolicy` |
| minimal,default,all | trait | `sync::ListPage as core::clone::Clone` | `sync::ListPage` |
| minimal,default,all | trait | `sync::ListPage as core::clone::TrivialClone` | `sync::ListPage` |
| minimal,default,all | trait | `sync::ListPage as core::cmp::Eq` | `sync::ListPage` |
| minimal,default,all | trait | `sync::ListPage as core::cmp::PartialEq` | `sync::ListPage` |
| minimal,default,all | trait | `sync::ListPage as core::fmt::Debug` | `sync::ListPage` |
| minimal,default,all | trait | `sync::ListPage as core::marker::Copy` | `sync::ListPage` |
| minimal,default,all | trait | `sync::ListPage as core::marker::StructuralPartialEq` | `sync::ListPage` |
| minimal,default,all | trait | `sync::LocalSyncMode as serde_core::ser::Serialize` | `sync::LocalSyncMode` |
| minimal,default,all | trait | `sync::LocalSyncRunReceipt as serde_core::de::Deserialize<'de>` | `sync::LocalSyncRunReceipt::decode` |
