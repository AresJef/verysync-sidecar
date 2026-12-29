# VerySync v2.33.2 evidence boundaries

The twelve Tier A, B and C limits and three protocol and timing observations
apply only to the tested official v2.33.2 combinations below.
The six standard profiles are AMD64 and ARM64 on each of macOS, Linux and Windows.
Where a rule describes API semantics, verify actual behavior on each claimed profile.
Keep original failures, binary digests and candidate identity. Require independent
data, identity, normal exit and owned-tree cleanup checks throughout. Never turn a
refusal into success, silently switch versions, retry mutations or install an SDK
workaround. Other combinations retain their original positive requirements.
Apply the [engineering review rubric](engineering-craft.md) to each comparison.

## Tier A: Security and data integrity

### Windows directory mutations
On Windows AMD64/ARM64, directory move with merge and recursive deletion returned
HTTP 500 across cold directories, parent-only reads and pre-read targets.
Keep `MutationOutcomeUnknown`. A move can retain the source root with complete target
and target-only contents. A delete can leave the root after removing children.
Inspect actual data and independent sentinels before deciding what to do. Never report
partial success as completion or automatically retry or remove the root. Accept full
success only with data proof. File operations, directory creation and copy remain
separate. See [file mutations](../public/file-mutations.md).

### SFTP host identity
All six profiles accepted both mismatched and matching synthetic host keys in fresh
cores with private `known_hosts`, explicit `RCLONE_SFTP_KNOWN_HOSTS_FILE` and
`insecureTls=false`. Probe, browse and a 131115-byte copy succeeded under both policies.
These controls establish no reliable host verification or protection from impersonation.
Do not generalize to every trust mechanism, change global SSH settings, tunnel around
the check or downgrade. Test client authentication and file retention independently.
See [SFTP trust observations](../public/local-sync.md).

### Strict LDAP StartTLS
Tier 1 runs offline. Linux supplies a private CA through `SSL_CERT_FILE`
and an empty `SSL_CERT_DIR` to the isolated child. macOS and Windows check
strict untrusted-chain rejection and the native StartTLS refusal. The manual
Tier 2 workflow `upstream-live-probes.yml` selects public-CA loopback LDAP
with `probe_ldap_public_ca`. Both tiers require `system_trust_mutations = 0`.

All six profiles accepted the extended operation at the server but the engine reported
`either ServerName or InsecureSkipVerify must be specified` before completing TLS.
Require no bind request, intact verification settings and preserved data. A saved
mode proves no login. Never fall back to plaintext, disabled verification or another
protocol. Separately test strict LDAPS with the same valid chain and hostname, password
controls, search, wrong hosts and untrusted chains. Explicit insecure success proves
no identity. See [management authentication](../public/management-authentication.md).

### Live GUI shutdown
On isolated macOS ARM64, a single authenticated configuration change can persist
`enabled=false` while the GUI/API listener returns. Check identity, acknowledgement
and storage. Passively observe the exact process for eight seconds. Holding the port
once prevented rebinding and produced a false positive. Never reserve the address,
probe a reused endpoint, repeat PATCH, force exit or restart to hide this behavior.
Even a quiet window cannot establish reliable hot shutdown. Missing observation fails.
Verify liveness, preserved data, explicit stop and cleanup separately on each platform.
See [GUI listeners](../public/gui-listener.md).

## Tier B: Control, recovery and protocol semantics

### Device removal
Across platforms, test `client.devices().remove(&peer, mode, options)` with
`DeviceRemovalMode::DisconnectFirst { timeout }`. Verify actual disconnection
before one deletion, retained folders, files and identity, and normal shutdown.
A paused setting cannot prove disconnection. With `DeviceRemovalMode::Direct`,
require a single DELETE. Inspect configuration and associations at deletion and preserve remote
settings and files. Demonstrate readmission by the existing share key with fresh data.
Never imply guaranteed live disconnect, revocation or a permanent ban. Preserve the
original failed disconnect expectation. Partial macOS and Linux evidence covers only
those runs. See [devices](../public/devices.md).

### Stop after FTP Local Sync failure
On Intel macOS a failed run finished before Stop. A controlled Apple Silicon terminal
case reproduced the refusal through a different setup. Other profiles need independent
tests. Even with the operation ID and registered job present, Stop can return HTTP 404,
`job not found` and an empty result. Preserve `MutationOutcomeUnknown`. Never swallow
a 404 or infer cancellation. Reconcile job, operation, failed finish, nonzero failures
and partial data before the caller chooses another endpoint, preview and new run.
Check all sixteen payloads, source, sentinels, partial files and stale-result 409.
In-flight pause, resume and stop still require positive tests across all four protocols.
See [Local Sync recovery](../public/local-sync.md).

### Inline SFTP key limits
On all six profiles the same valid inline key can authenticate, browse, preview and
transfer while the limits parser returns HTTP 500 and `no key found`. Preserve
`MutationOutcomeUnknown` and the native response. Never invent limits or fall back
to a password. Test wrong-key refusal, explicit empty password, source and sentinel
integrity and retained files after unregistering. See [Local Sync](../public/local-sync.md).

### First FTP archive
With the dedicated pyftpdlib 2.2.0 loopback peer, first overwrite archival failed on
the six standard profiles and fifteen additional hosted profiles (two x86 compatibility,
eleven Linux user-mode QEMU and two Windows legacy ABIs on Server 2022). Require the
measured host, ABI, archive and both executable digests. Check accepted authentication,
USER/PASS command names only, no STOR/APPE during observation, native
`simple versioner: archive: file does not exist`, nonzero error count, new 42-byte source,
old 31-byte receiver, empty archive and both normal exits. Preserve the 30-second data
deadline. Never seed archives, alter missing-file semantics or proxy the failure.
The cause remains open. Other servers and SFTP archive, restore and restart require
independent evidence. See [file history](../public/file-history.md).

### Path writeability
On macOS, Linux AMD64 and Windows AMD64/ARM64, independently writable directories
returned `writeable=false` and `error={}`. Preserve the full native snapshot including
`path`, `lastPath`, `attempt`, errors and unknown fields. Omit a disabled attempt.
Protect private fields. Keep a separate caller-write control. Never infer permission,
substitute an SDK write, retry or change permissions. Other path operations require
their own evidence. See [native helpers](../public/native-helpers.md).

## Tier C: Platform, upgrade feed and system policy

### Windows ARM64 provider
The tested official feed had 22 assets without a matching Windows ARM64 release.
Preserve the exact missing-release outcome for HTTP GET/POST and CLI provider checks.
Verify unchanged binary digest, settings, identity, index and files. Never manufacture
a feed entry or claim provider upgrade. Explicit upload and URL upgrades to the pinned
digest with restart have separate results. Recheck changed feeds and test recovery.
See [program upgrades](../public/program-upgrades.md).

### Windows sleep inhibition
Only the two verified Windows AMD64/ARM64 binaries showed the owned image's SYSTEM
request persisting beyond 150 seconds after sync. Compare real disabled and enabled
transfers. Confirm both ends idle with zero need and complete files. Explicitly save
false and stop both normally, observe release, then restart with the same identities
and credentials for a third disabled 8 MiB transfer. Preserve unrelated configuration,
data and power plan bytes. Never promise automatic release or change host power policy.
Keep other hashes and macOS timing under their original gates.
See [power settings](../public/configuration.md).

### Windows packet markings
For direct TCP, requested values 16 and 32 can produce all-zero received headers on
Windows Server 2022 AMD64 for IPv4 and IPv6, and on Windows ARM64 for IPv6 only.
Require same-link qWAVE controls showing the requested values, matching SDK readback
after restart, independent raw headers tied to each flow, six complete transfers and
digests. Only all-zero headers qualify on a failed nonzero match. Missing or mixed
observations fail. Require strict matching for both zero controls and ARM64 IPv4.
Never infer wire effects from settings or substitute host QoS rules.
See [independent receiver tests](../public/controlled-network-acceptance.md).

## Observed Protocol and Timing Quirks

- **Resuming a paused peer.** In an isolated v2.33.2 run, creating a device with
  `paused(true)` and calling `set_paused(false)` could leave `/rest/system/connections`
  reporting the Go zero time (`startedAt=0001-01-01T00:00:00Z`) while
  `connected=true` and `inBytesTotal` increased. For one-way epoch checks, use the
  [unpaused registration order](testing-and-isolation.md#multi-node-topology).
- **Multiple connections.** Native v2.33.2 tests on macOS ARM64 and AMD64, Linux
  and Windows, together with disassembly of the pinned binary, showed that an
  omitted or zero `DeviceConfiguration.NumConnections` advertised three connections.
  With the `dynamic` listener ready first, the dialer added a second connection
  during a reconnect cycle. `AddConnection` exposed an unstarted `secondary[0]`
  with `startedAt=0001-01-01T00:00:00Z`. Taking the earliest primary or secondary
  timestamp in `ConnectionStats()` drove the aggregate to zero for about one second
  while the primary stayed connected. Require the [single-connection setting and
  readback on both peers](testing-and-isolation.md#multi-node-topology) for epoch checks.
- **Event collection.** In isolated v2.33.2 observations,
  `GET /rest/events?since=0&timeout=0&limit=256` waited for the two-second
  collection timer when fewer than 256 events were available. Allow client
  headroom (for example, `3s`) in diagnostics. Count cluster configuration
  receipts under `ClusterConfigReceived`, never `ClusterConfig`.

## Implemented compatibility and input policy

These SDK rules describe what code accepts and emits. Record build, request
dispatch, API status and body, and independently verified engine effects
separately. Source inspection alone establishes none of those four levels.

- Read and write the native spellings `backuponly` and `autoRepairtMarker`.
  Accept `{"value":0,"unit":""}` for `minDiskFree`.
- Allow missing `cleanoutDays` when validating a native `simple` template on
  read. Leave it absent. An explicit `Simple` write emits the key.
- Preserve historical `FolderId` values `.` and `..` for read-only inspection.
  Reject them before dispatch in scan requests and settings previews.
- For `FolderPeerEncryption` changes, preserve peer order and send the full
  `devices` array, changing only the selected peer's password.
- Reject remote dial port `:0` at write boundaries. Local
  `BindPort::Ephemeral` remains available.

## Archive defaults, peer passwords and remote port zero

**Verified on macOS arm64 only** using isolated native processes on macOS 27.3.1
(26C91), official v2.33.2 `macos-arm64-standard`, executable SHA-256
`f8e9bd67be3fb1b45eafea794008c4dfae24aec4e177617578b268598bf12274`.
**Pending pre-release engine-tests.yml** for macOS AMD64, Linux AMD64 and ARM64,
and Windows AMD64 and ARM64. Keep these observations separate from six-profile findings.

| Case | Target and exact test | Independently checked effect (level 4) |
| --- | --- | --- |
| 0-1 | `file_history_engine` / `ftp_defaults_survive_restart_and_apply_to_new_folders` | The template survived restart and a new folder inherited it. The first overwrite reproduced the full [FTP refusal](#first-ftp-archive). No upload occurred in the observation window. |
| 0-1 | `file_history_engine` / `sftp_defaults_survive_restart_and_apply_to_new_folders` | The template survived restart and a new folder inherited it. The peer stored the original bytes. Listing and restoring the version recovered those bytes. |
| 0-2 | `configuration_engine` / `encrypted_folder_cases::peer_passwords_follow_device_identity_after_patch` | Native `PATCH /rest/config/folders/{id}` removed the missing peer in a sparse array. Reordering with explicit passwords preserved ownership. Omitting them during reordering swapped both passwords by index in `setting.dat`. After baseline restoration the typed SDK wrote the complete ordered array with explicit values and preserved both identities. |
| 0-3 | `peers_engine` / `devices::remote_zero_port_native_reply_and_connection_effect` | A native `MayModify` PATCH returned HTTP 200 with an empty body and persisted the remote `:0` address. Both ends remained disconnected during sampling. The real-port control connected over TCP. |

For 0-3, `input_validation_contract` /
`remote_zero_port_is_rejected_before_device_reads_or_writes` confirms that
`DevicePatch::addresses` with port zero fails validation before any device request.
The native reply (level 3) did not reproduce the reported HTTP 500. No active dial
was observed. Whether the engine attempted one remains `unknown`.

## Measured minimum systems

The first measurements used the released 0.1.0 artifact and matching v2.33.2 engine.
Retest the current release candidate (0.3.0) on each native profile under the same evidence requirements.
Never carry forward a passing verdict. Record the earliest standard hosted system
that actually passes. Require authenticated management, file effects, restart,
expected failure, normal exit and ownership cleanup. The
[platform validation log](../public/platform-validation.md) records these observations.

| Native profile | Observed baseline |
| --- | --- |
| Linux GNU x64 and ARM64 | Ubuntu 22.04.5 LTS, 6.8.0-1070-azure |
| macOS Intel | 15.7.9 (24G830) |
| macOS Apple Silicon | 15.8.2 (24H232) |
| Windows Server x64 | Server 2022 Datacenter 10.0.20348 |
| Windows desktop ARM64 | Windows 11 Enterprise 10.0.26200 |

Use job logs over runner labels or ABI declarations. Keep WOW64 compatibility,
emulation, older Linux guests and compile-only results separate. Do not infer Intel
macOS 15.0, ARM macOS 11, Windows 10, older Windows variants or x64 desktop coverage.

## Locate native evidence

- In `engine-tests.yml`, check `native-macos-amd64` and `native-macos-arm64`
  independently. Each matrix has `max-parallel: 2`.
- For Windows AMD64, check `fixture` and `wire` in `windows-sdk-wire.yml`.
  Keep ARM64 evidence separate in `windows-arm64-sdk-wire.yml`. The combined
  IPv4 and IPv6 `observe` report in `packet-qos-validation.yml` cannot replace
  either Windows check.
- Match each platform's `calibration` and `hosted` evidence in
  `.github/workflows/production-continuity-platform.yml`. Collect the separate
  `resource-collection.yml` measurements within seven days.

## Deferred positive cases

Four positive conditions were outside 0.1.0 acceptance. They remain unverified by
that release. Reassess scope and candidate identity for later versions.

- **Remote management through the official tunnel** requires an authorized Pro session and isolated target. Verify the
  official cross-network tunnel, identity and management effects inside the session.
  Direct HTTP(S) remains separate. See [remote management](../public/remote-management.md).
- **Licensed Local-API access** requires a dedicated licensed fixed instance. Verify protected reads,
  writes, browse or selection, populated history and events. Keep ordinary operations
  and license refusals. See [Local-API](../public/local-api.md).
- **Enterprise control** requires the official caller contract, dedicated enterprise entitlement
  and isolated target. Implement against that contract and verify actual success,
  explicit refusal, file and state protection and cleanup. See [licenses](../public/licenses.md).
- **Pending device dismissal** requires authorized isolated ingress generating a real nonempty
  pending device. Read and dismiss that exact identity and verify data protection.
  The three-node test returned 84 empty reads. Keep empty-list and missing-record
  tests, pending folders and device ignores independent. See [devices](../public/devices.md)
  for the registered-device comparison and [invitations](../public/invitations.md)
  for the `pending_devices` protocol, empty lists and missing-record rejection.

## Engine Upgrade Qualification Checklist (v2.34+)

1. Pin official archives and SHA-256 digests for all six standard profiles. Check
   the provider feed for each target and record missing assets.
2. Repeat all twelve Tier A, B and C cases and all three protocol and timing
   observations with their controls and deadlines.
   Distinguish reproduced defects, verified fixes and inconclusive observations.
3. On every platform verify process exit, private state, permissions, Windows
   DACLs where applicable, TLS verification and cleanup of owned resources only.
4. Remeasure minimum systems and revisit each deferred positive case with its
   required authorization and fixtures. Keep untested outcomes explicit.
5. Preserve the v2.33.2 support boundary and evidence unchanged until all checks
   pass and the version switch receives explicit approval.
