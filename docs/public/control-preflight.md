# Check an operation before making changes

Choose `PreflightReads::None` to inspect the existing connection without
sending another request. Choose `PreflightReads::SelectedOperation` to check
the target again and make the reads below. Look at the completion time and
identity match before relying on a read. Neither choice reserves permission
to write.

| Operation | Static evidence | Optional reads |
| --- | --- | --- |
| `client.admin().preflight_gui_listener` | Existing management connection, target and recorded listener-control scope | Version and identity checks around one read of the current listener settings |
| `client.upgrades().preflight_upgrade` | The exact selected source path and reported target | Version and identity checks. The engine-provider path also makes one native release check, which can contact the configured release feed. |
| `LocalApiClient::preflight_folder_need` | Existing Local-API connection and reported target | Version and identity checks around one need request for the selected folder, using page 1 with an item limit of 1 |

`PreflightReads::None` makes zero additional requests. The connection you
already established still has its original handshake. The report leaves current
access, commercial conditions and the right to submit a mutation unknown.
Even a successful preflight is an observation at one moment. Recheck the
device, authorization and operation inputs when you make a change.

For a pinned archive, select `UpgradePreflightSource::FixedArchive` with the
exact version, operating system, architecture and build variant. A listed
artifact gives you its recorded length and checksum. Inspect
`report.upgrade_source` even when the call returns `Ok(report)`.
`FixedArchiveListed` identifies the catalog entry. For `FixedArchiveUnlisted`,
`version_listed: false` means the version is missing and `true` means only
the requested build is missing for that version. Check `report.observation`
for selected read failures. With no reads it remains `None`.

The preflight does not open an archive or URL.
The fixed artifact and explicit URL routes have their
own requirements. The previously observed official v2.33.2 provider feed
omitted Windows ARM64. That historical result applies to the provider path
and the observed feed. A live provider report can supply current metadata or
preserve the kernel's explicit missing-release error.

Local-API preflight uses the exact folder ID and reads no other folder
configurations. With a matching target, HTTP 200 with the native 3001 envelope
is evidence that this need request requires a Local-API entitlement. An ordinary
403 leaves the entitlement unknown. A successful page proves only that the
page was available at that time. The engine may omit pagination metadata.
If it supplies a different page number or item limit, the selected read
remains unconfirmed. A successful GUI or official account login
leaves this specialized entitlement unknown. The preflight returns no folder
entries and makes no request to acquire or change a license.

## Check one device from the SDK source tree

Run these commands at the 0.3.0 source root with its supplied manifest.
The `preflight_control` example reads one JSON object from standard input. The
example connects to the explicit endpoint you provide and reports the selected
prerequisites. Run its `--help` for the fields and access choices.

```text
cargo run --example preflight_control -- gui --read
cargo run --example preflight_control -- provider
cargo run --example preflight_control -- local-need --read
```

The `provider --read` form explicitly asks the selected engine to check its
provider. Use the provider form without `--read` when you only need the recorded
source evidence. For Local-API, choose an existing connection where Local-API
is already enabled. Provide `folder_id` for the single folder you want to check.
