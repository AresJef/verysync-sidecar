# Complete your first VerySync task in Rust

Choose a task based on who owns the test instance:

- [Read a running instance](#read-a-running-instance) to see its version and device ID. The instance keeps running when your application exits.
- [Start and stop your own instance](#start-and-stop-your-own-instance) when your application should manage the process.
- [Deliver one file](#deliver-one-file) when you want to review a Local Sync preview and check the file at its destination.

Use Rust 1.89 or later, an isolated official VerySync v2.33.2 instance, and synthetic files. Keep the verified official program separate from your Rust project. Cargo builds the code without starting the program.

## Set up an empty project

Use a separate empty project for each task. The commands below use a POSIX shell. In PowerShell, use `Copy-Item` for `cp` and `$env:NAME` for exported variables.

```sh
cargo new --bin --edition 2021 first-verysync-task
cd first-verysync-task
```

Add `rust-version = "1.89"` and `resolver = "3"` under `[package]` in `Cargo.toml`.
Replace the empty dependencies section with the following published dependencies.

```toml
[dependencies]
verysync-sidecar = "0.2.0"
tokio = { version = "1.54", features = ["macros", "rt-multi-thread"] }
```

Cargo may select a compatible 0.2.x release. For exact reproduction,
resolve all dependencies for the chosen task first, including `sha2` for delivery.
Then select the release and verify 0.2.0 in your application's `Cargo.lock`.

```sh
cargo update -p verysync-sidecar --precise 0.2.0
```

Add `--locked` after `cargo run` in the commands below to enforce that lock.

Set `VSS_SOURCE` to the root of the unpacked [0.2.0 archive](https://crates.io/api/v1/crates/verysync-sidecar/0.2.0/download)
for the three examples below. It only selects files to copy. The newer
[host examples](host-integration.md) require the source revision of that guide.

### Local development

To test a local checkout, replace the crate line with
`verysync-sidecar = { path = "/absolute/path/to/verysync-sidecar" }`
and copy examples from the same checkout.

### Read a running instance

Ask the test instance's owner for its local management URL, device ID and API key. Set `VERYSYNC_EXAMPLE_API_KEY` through your shell's hidden input or a secret manager. Keep the key out of command arguments and source. In the command, `TEST_URL` and `TEST_DEVICE` are the URL and device ID you obtained separately.

```sh
cp "$VSS_SOURCE/examples/connect_existing.rs" src/main.rs
cargo run -- --help
cargo run -- http "$TEST_URL" "$TEST_DEVICE"
```

You can read the help without an address or key. The example prints a `Connected:` line with the device ID, version, OS and architecture. If authentication fails, check the key and address for the chosen instance. If the device ID differs, check the address with the owner before connecting again. The example only reads the engine. Its exit leaves the instance available to its owner.

### Start and stop your own instance

Use the verified official program path, a new state directory in a workspace owned by your user, and a free loopback port. Set `TEST_PROGRAM` and `TEST_STATE` to those absolute paths. This example starts the engine only when you run it. The address must be available to that instance.

```sh
cp "$VSS_SOURCE/examples/first_owned.rs" src/main.rs
cargo run -- "$TEST_PROGRAM" "$TEST_STATE" http://127.0.0.1:28384/
```

The ready line includes the process ID. The last line, `Normal exit and state release confirmed. The private state was kept.`, means the original process tree ended normally and the state is available again. If the exit cannot be confirmed, check the original instance before reusing its state. Keep the state directory if you want to retain its device identity. [Lifecycle details](managed-instances.md)

### Deliver one file

Keep a dedicated local instance running. Use `http://127.0.0.1:PORT/` with an explicit nondefault port for `TEST_URL`. Set the device ID and key as in the read example. Choose a new, empty directory owned by your current user and set `DELIVERY_WORKSPACE` to its absolute path. The example creates two small source files and one sentinel at the destination. Both folders must be accessible to the engine on the same machine. Add `sha2 = "0.10"` under `[dependencies]`.

```sh
cp "$VSS_SOURCE/examples/first_delivery.rs" src/main.rs
cargo run -- copy "$TEST_URL" "$TEST_DEVICE" "$DELIVERY_WORKSPACE"
```

Check the preview line for `selected.txt`. After the run, the example independently reads both copies and prints their matching length and SHA-256. It also checks that the other source file stayed at the source and that the existing destination file kept its original bytes. Keep the workspace private because it also holds the receipt for the exact run.

If the call loses a result read after receiving the original run receipt, use the same URL, device and workspace to inspect that run. This command sends neither Run nor Stop.

```sh
cargo run -- observe "$TEST_URL" "$TEST_DEVICE" "$DELIVERY_WORKSPACE"
```

If the engine replaced the run or has no results for it, review the available evidence before deciding on another execution. If there is no saved receipt, inspect the original instance and the destination first. When you are finished, shut down the dedicated instance through its owner. Remove only the synthetic workspace after the instance no longer uses it. [Local Sync details](local-sync.md)
