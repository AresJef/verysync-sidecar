# VerySync v2.33.2 evidence boundaries

These twelve limits apply only to the tested official v2.33.2 combinations below.
The six standard profiles are AMD64 and ARM64 on each of macOS, Linux and Windows.
Where a rule describes API semantics, verify actual behavior on each claimed profile.
Keep original failures, binary digests and candidate identity. Require independent
data, identity, normal exit and owned-tree cleanup checks throughout. Never turn a
refusal into success, silently switch versions, retry mutations or install an SDK
workaround. Other combinations retain their original positive requirements.

## 1. Live GUI shutdown (R12)

On isolated macOS ARM64, a single authenticated configuration change can persist
`enabled=false` while the GUI/API listener returns. Check identity, acknowledgement
and storage. Passively observe the exact process for eight seconds. Holding the port
once prevented rebinding and produced a false positive. Never reserve the address,
probe a reused endpoint, repeat PATCH, force exit or restart to hide this behavior.
Even a quiet window cannot establish reliable hot shutdown. Missing observation fails.
Verify liveness, preserved data, explicit stop and cleanup separately on each platform.
See [GUI listeners](../public/gui-listener.md).

## 2. Path writeability (R13, R14)

On macOS, Linux AMD64 and Windows AMD64/ARM64, independently writable directories
returned `writeable=false` and `error={}`. Preserve the full native snapshot including
`path`, `lastPath`, `attempt`, errors and unknown fields. Omit a disabled attempt.
Protect private fields. Keep a separate caller-write control. Never infer permission,
substitute an SDK write, retry or change permissions. Other path operations require
their own evidence. See [native helpers](../public/native-helpers.md).

## 3. Device removal (R15)

Across platforms, test `Client::disconnect_and_remove_device(id, total_timeout)` for
actual disconnection before one deletion, retained folders, files and identity, and
normal shutdown. A paused setting cannot prove disconnection. Keep `remove_device`
as one DELETE. Inspect configuration and associations at deletion and preserve remote
settings and files. Demonstrate readmission by the existing share key with fresh data.
Never imply guaranteed live disconnect, revocation or a permanent ban. Preserve the
original failed disconnect expectation. Partial macOS and Linux evidence covers only
those runs. See [devices](../public/devices.md).

## 4. Inline SFTP key limits (R16, R18-U06)

On all six profiles the same valid inline key can authenticate, browse, preview and
transfer while the limits parser returns HTTP 500 and `no key found`. Preserve
`MutationOutcomeUnknown` and the native response. Never invent limits or fall back
to a password. Test wrong-key refusal, explicit empty password, source and sentinel
integrity and retained files after unregistering. See [Local Sync](../public/local-sync.md).

## 5. SFTP host identity (R17, R18-U07)

All six profiles accepted both mismatched and matching synthetic host keys in fresh
cores with private `known_hosts`, explicit `RCLONE_SFTP_KNOWN_HOSTS_FILE` and
`insecureTls=false`. Probe, browse and a 131115-byte copy succeeded under both policies.
These controls establish no reliable host verification or protection from impersonation.
Do not generalize to every trust mechanism, change global SSH settings, tunnel around
the check or downgrade. Test client authentication and file retention independently.
See [SFTP trust observations](../public/local-sync.md).

## 6. Windows ARM64 provider (R18-U01)

The tested official feed had 22 assets without a matching Windows ARM64 release.
Preserve the exact missing-release outcome for HTTP GET/POST and CLI provider checks.
Verify unchanged binary digest, settings, identity, index and files. Never manufacture
a feed entry or claim provider upgrade. Explicit upload and URL upgrades to the pinned
digest with restart have separate results. Recheck changed feeds and test recovery.
See [program upgrades](../public/program-upgrades.md).

## 7. First FTP archive (R18-U02)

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

## 8. Stop after FTP Local Sync failure (R18-U03)

On Intel macOS a failed run finished before Stop. A controlled Apple Silicon terminal
case reproduced the refusal through a different setup. Other profiles need independent
tests. Even with the operation ID and registered job present, Stop can return HTTP 404,
`job not found` and an empty result. Preserve `MutationOutcomeUnknown`. Never swallow
a 404 or infer cancellation. Reconcile job, operation, failed finish, nonzero failures
and partial data before the caller chooses another endpoint, preview and new run.
Check all sixteen payloads, source, sentinels, partial files and stale-result 409.
In-flight pause, resume and stop still require positive tests across all four protocols.
See [Local Sync recovery](../public/local-sync.md).

## 9. Strict LDAP StartTLS (R18-U04)

All six profiles accepted the extended operation at the server but the engine reported
`either ServerName or InsecureSkipVerify must be specified` before completing TLS.
Require no bind request, intact verification settings and preserved data. A saved
mode proves no login. Never fall back to plaintext, disabled verification or another
protocol. Separately test strict LDAPS with the same valid chain and hostname, password
controls, search, wrong hosts and untrusted chains. Explicit insecure success proves
no identity. See [management authentication](../public/management-authentication.md).

## 10. Windows sleep inhibition (R18-U05)

Only the two verified Windows AMD64/ARM64 binaries showed the owned image's SYSTEM
request persisting beyond 150 seconds after sync. Compare real disabled and enabled
transfers. Confirm both ends idle with zero need and complete files. Explicitly save
false and stop both normally, observe release, then restart with the same identities
and credentials for a third disabled 8 MiB transfer. Preserve unrelated configuration,
data and power plan bytes. Never promise automatic release or change host power policy.
Keep other hashes and macOS timing under their original gates.
See [power settings](../public/configuration.md).

## 11. Windows packet markings (R24, R27)

For direct TCP, requested values 16 and 32 can produce all-zero received headers on
Windows Server 2022 AMD64 for IPv4 and IPv6, and on Windows ARM64 for IPv6 only.
Require same-link qWAVE controls showing the requested values, matching SDK readback
after restart, independent raw headers tied to each flow, six complete transfers and
digests. Only all-zero headers qualify on a failed nonzero match. Missing or mixed
observations fail. Require strict matching for both zero controls and ARM64 IPv4.
Never infer wire effects from settings or substitute host QoS rules.
See [independent receiver tests](../public/controlled-network-acceptance.md).

## 12. Windows directory mutations (R26)

On Windows AMD64/ARM64, directory move with merge and recursive deletion returned
HTTP 500 across cold directories, parent-only reads and pre-read targets.
Keep `MutationOutcomeUnknown`. A move can retain the source root with complete target
and target-only contents. A delete can leave the root after removing children.
Inspect actual data and independent sentinels before deciding what to do. Never report
partial success as completion or automatically retry or remove the root. Accept full
success only with data proof. File operations, directory creation and copy remain
separate. See [file mutations](../public/file-mutations.md).

## Measured minimum systems (R31)

Use the earliest standard hosted system actually passing with the same released
0.1.0 artifact and matching v2.33.2 engine. Require authenticated management, file
effects, restart, expected failure, normal exit and ownership cleanup. The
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

## Deferred positive cases

Four positive conditions were outside 0.1.0 acceptance. They remain unverified by
that release. Reassess scope and candidate identity for later versions.

- **VS-042-R** requires an authorized Pro session and isolated target. Verify the
  official cross-network tunnel, identity and management effects inside the session.
  Direct HTTP(S) remains separate. See [remote management](../public/remote-management.md).
- **VS-042-L** requires a dedicated licensed fixed instance. Verify protected reads,
  writes, browse or selection, populated history and events. Keep ordinary operations
  and license refusals. See [Local-API](../public/local-api.md).
- **VS-042-E** requires the official caller contract, dedicated enterprise entitlement
  and isolated target. Implement against that contract and verify actual success,
  explicit refusal, file and state protection and cleanup. See [licenses](../public/licenses.md).
- **VS-033/F07** requires authorized isolated ingress generating a real nonempty
  pending device. Read and dismiss that exact identity and verify data protection.
  The three-node test returned 84 empty reads. Keep empty-list and missing-record
  tests, pending folders and device ignores independent. See [devices](../public/devices.md).
