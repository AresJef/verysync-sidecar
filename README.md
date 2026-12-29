# verysync-sidecar

Manage the official VerySync program from Rust. Connect to a running instance
to read status or change settings, or start a dedicated process whose lifetime
you control. Building the crate never downloads or starts VerySync.

- **First connection** — [Try an isolated instance](docs/public/first-success.md) or [add a client to your application](docs/public/getting-started.md).
- **Find a call** — [Choose an operation by handle](docs/public/sdk-operations.md) and [interpret its report](docs/public/operation-results.md).
- **Recover or upgrade** — [Handle an error](docs/public/error-handling.md), [reopen a receipt](docs/public/reopen-receipts.md) or [migrate from 0.2](docs/public/migration-0.2-to-0.3.md).

## Quick start

Use Rust 1.89 or later. Add the dependency to `Cargo.toml`.

```toml
[dependencies]
verysync-sidecar = "0.3.0"
```

Paste the example below into `src/main.rs`. For a compatible 0.3.x release,
run `cargo run` and let Cargo create or update `Cargo.lock`. To reproduce 0.3.0, run
`cargo update -p verysync-sidecar --precise 0.3.0`, then check the
resolved version in your application's `Cargo.lock` before using `cargo run --locked`.

Once dependencies are cached, add `--offline`. This example needs no engine, network or API key.

```rust
use verysync_sidecar::ManagementEndpoint;

fn main() -> verysync_sidecar::Result<()> {
    let endpoint = ManagementEndpoint::http("https://synthetic.invalid/control")?;
    if let Some(address) = endpoint.http_address() {
        println!("{address}");
    }
    Ok(())
}
```

This prints `https://synthetic.invalid/control`. The endpoint preserves the
reverse proxy prefix exactly. It adds no trailing slash to `/control`.

## Production risks in VerySync v2.33.2

- **Upgrades.** The tested official upgrade feed used plaintext HTTP and offered no Windows ARM64 package. Verify the artifact and digest independently.
- **Windows directories.** A move with merge or recursive delete can return HTTP 500 after changing children. Inspect both source and destination before trying again.
- **Local Sync over SFTP.** The engine does not verify host keys. Avoid this backend when you need to authenticate the server.
- **LDAP.** Strict StartTLS fails before login. Keep certificate checks enabled and avoid plaintext fallback.
- **Settings.** HTTP 200 can leave a change unapplied. Read the stored fields and check the running service separately.
- **Outbound traffic.** Background CDN and telemetry connections can leave the host. Enforce network restrictions at the host firewall.

## Development

Use your own Tokio runtime with I/O and timers enabled for asynchronous calls.
Start with [host integration](docs/public/host-integration.md) for a service
or desktop application. For source builds and isolated tests, see
[Contributing](CONTRIBUTING.md).

### Choose a connection

Use `Client::connect` with an explicit endpoint and API key. Supply the expected
device ID from a trusted source. The default policy checks v2.33.2. Dropping
the client leaves the engine running. For a process you start and stop, use
[managed instances](docs/public/managed-instances.md).

The default `tls` feature verifies HTTPS certificates and hostnames. Configure
[trust and proxies](docs/public/management-transport.md) per connection.
Enable `download` to [prepare the official program](docs/public/program-preparation.md)
or use its [cache](docs/public/program-cache.md). Ordinary
[file transfers](docs/public/file-transfers.md) work without that feature.

### Check a path for a Windows target

Run this second offline example on any controller. The target's path style
determines how the SDK interprets the string.

```rust
use verysync_sidecar::{PathStyle, TargetPath};

fn main() -> verysync_sidecar::Result<()> {
    let path = TargetPath::remote(PathStyle::Windows, r"C:\Synthetic Data")?;
    println!("{}", path.to_protocol()?);
    Ok(())
}
```

It prints `C:\Synthetic Data` without opening the directory. For a local path,
build a native `PathBuf` and validate it with `LocalAbsolutePath::new`.

### Check a folder before writing

Add this function to an application that already has a connected `Client`.
Await `read_folder(&client, "demo")` for a configured folder whose ID is `demo`.

```rust
use verysync_sidecar::{folders::FolderStatus, Client, FolderId};

pub async fn read_folder(client: &Client, id: &str) -> verysync_sidecar::Result<FolderStatus> {
    let id = FolderId::parse(id)?;
    client.folders().status(&id).await
}
```

The result describes activity at the time of the read. A missing metric stays
`None`. An idle folder cannot prove that a receiver has the expected bytes.
[Check delivery](docs/public/sync-observation.md) at the selected peers.

Before changing settings, [check prerequisites](docs/public/control-preflight.md)
and [review the proposed fields](docs/public/control-preview.md). If a reply
is lost, read the same device and object before deciding on another write.

### Check support for your deployment

Compare the [capability inventory](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/capabilities.csv)
and [program targets](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/platforms.csv)
with [platform validation](docs/public/platform-validation.md) and
[release checks](docs/public/release-checklist.md). A listed package alone
cannot establish support for your OS, transport or license.

For a specific deployment, compare [program sources](docs/public/program-sources.md)
and [transport settings](docs/public/transports.md). The
[read-only source handoff example](docs/public/three-node-relay.md) shows how
a read-only peer served files after the original source stopped.

## API stability

The [0.3.0 migration guide](docs/public/migration-0.2-to-0.3.md) covers changes
since 0.2.0. The [earlier migration guide](docs/public/migration-0.1-to-0.2.md)
covers 0.1 to 0.2. Updates within 0.3.x maintain SemVer compatibility.
See the [changelog](CHANGELOG.md) and [API compatibility guide](docs/public/api-compatibility.md).

## Licensing

Project-owned code is licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The official VerySync program and third-party dependencies remain subject to their own terms. The controller's license does not grant redistribution rights for the official program. No official executable is included in this repository or crate.
