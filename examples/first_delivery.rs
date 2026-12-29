//! Copy one synthetic file from a reviewed Local Sync preview.
//!
//! Use `copy` with a dedicated loopback engine and a private workspace.
//! Keep the workspace and saved receipt. Use `observe` with the same device
//! to check the recorded run without submitting another copy.

use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    process::ExitCode,
    time::Duration,
};
use verysync_sidecar::{
    sync::CreateLocalSyncJob, sync::LocalSyncActionRange, sync::LocalSyncMode,
    sync::LocalSyncRunReceipt, sync::LocalSyncSelection, sync::LocalSyncWorkflowOptions, ApiKey,
    Client, ConnectOptions, DeviceId, ManagementEndpoint, OperationCompletion, OperationOptions,
    TargetPath,
};

const USAGE: &str = "Usage: first_delivery <copy|observe> LOOPBACK_URL DEVICE_ID PRIVATE_WORKSPACE";
const SELECTED: &str = "selected.txt";
const PAYLOAD: &[u8] = b"one synthetic file for the first delivery\n";
const UNSELECTED: &[u8] = b"an independent file outside the selection\n";
const SENTINEL: &[u8] = b"existing synthetic file at the target\n";
const RECEIPT_LIMIT: u64 = 512 * 1024;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if let Err(error) = run().await {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let action = args.next().ok_or(USAGE)?;
    if action == "--help" && args.next().is_none() {
        println!("{USAGE}");
        return Ok(());
    }
    let url = args.next().ok_or(USAGE)?;
    let device = args.next().ok_or(USAGE)?;
    let workspace = args.next().ok_or(USAGE)?;
    if args.next().is_some() || !matches!(action.to_str(), Some("copy" | "observe")) {
        return Err(USAGE.into());
    }
    let workspace = Path::new(&workspace);
    if !workspace.is_absolute() || !workspace.is_dir() {
        return Err("Select an existing absolute private workspace.".into());
    }
    let endpoint = ManagementEndpoint::http(url.to_str().ok_or("Use a UTF-8 loopback URL.")?)?;
    if !endpoint.http_url().is_some_and(|url| {
        url.host_str() == Some("127.0.0.1") && url.scheme() == "http" && url.port().is_some()
    }) {
        return Err("Use the private local management URL http://127.0.0.1:PORT/.".into());
    }
    let key = std::env::var("VERYSYNC_EXAMPLE_API_KEY")
        .map_err(|_| "Set VERYSYNC_EXAMPLE_API_KEY for the dedicated instance.")?;
    let expected = DeviceId::parse(device.to_str().ok_or("Use the exact device ID.")?)?;
    let client = Client::connect(
        ConnectOptions::new(endpoint, ApiKey::new(&key)?).expected_device_id(expected),
    )
    .await?;
    let receipt_path = workspace.join("local-sync-receipt.json");
    let report = if action == "observe" {
        let mut bytes = Vec::new();
        File::open(&receipt_path)?
            .take(RECEIPT_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > RECEIPT_LIMIT {
            return Err("The private receipt exceeded the example's read limit.".into());
        }
        let receipt = LocalSyncRunReceipt::decode(&bytes)?;
        let report = client
            .local_sync()
            .observe_execution(&receipt, workflow()?)
            .await?;
        println!("Read the original run from its saved receipt.");
        report
    } else {
        if workspace.read_dir()?.next().is_some() {
            return Err("Use a new, empty private workspace for the synthetic files.".into());
        }
        let source = workspace.join("source");
        let received = workspace.join("received");
        fs::create_dir(&source)?;
        fs::create_dir(&received)?;
        fs::write(source.join(SELECTED), PAYLOAD)?;
        fs::write(source.join("leave-at-source.txt"), UNSELECTED)?;
        fs::write(received.join("keep-at-target.txt"), SENTINEL)?;
        let registration = client
            .local_sync()
            .create_job_and_verify(
                &CreateLocalSyncJob::new(
                    "First synthetic delivery",
                    verysync_sidecar::sync::StorageTarget::new(
                        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                            verysync_sidecar::LocalAbsolutePath::parse(source)?,
                        )),
                        1,
                        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                    )?,
                    verysync_sidecar::sync::StorageTarget::new(
                        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                            verysync_sidecar::LocalAbsolutePath::parse(&received)?,
                        )),
                        1,
                        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                    )?,
                    LocalSyncMode::MirrorAToB {
                        delete_extraneous: false,
                    },
                )?
                .ignore_permissions(true),
                OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(
                    20,
                ))?),
            )
            .await?;
        let job = registration
            .observed
            .ok_or("The new Local Sync job could not be read back.")?;
        let preview = client
            .local_sync()
            .preview_and_verify(&job.job_id, workflow()?)
            .await?;
        if preview.completion() != OperationCompletion::Completed
            || received.join(SELECTED).exists()
        {
            return Err("Check the preview before sending any Local Sync action.".into());
        }
        let action = preview
            .actions
            .iter()
            .find(|entry| {
                entry.path == SELECTED
                    && entry.kind == "copy"
                    && entry.from.as_deref().is_none_or(|side| side == "a")
                    && entry.to.as_deref().is_none_or(|side| side == "b")
            })
            .ok_or("The exact file was not in the verified preview.")?;
        let preview_id = &preview
            .preview
            .as_ref()
            .ok_or("The preview was not verified.")?
            .id;
        println!(
            "Reviewed the preview. It contains {} actions. Selected {SELECTED}.",
            preview.actions.len()
        );
        let selection =
            LocalSyncSelection::including(vec![LocalSyncActionRange::single(action.id)])?;
        let report = client
            .local_sync()
            .execute_preview(&job.job_id, preview_id, &selection, workflow()?)
            .await?;
        // Save the run identity even if later checks report incomplete delivery.
        if let Some(receipt) = &report.receipt {
            save_receipt(&receipt_path, receipt)?;
            println!("Saved the original run as local-sync-receipt.json in the private workspace.");
        }
        report
    };
    println!("{report}");
    let summary = report.operation_summary();
    println!("{}", summary.next_step);
    if summary.completion != OperationCompletion::Completed {
        return Err(
            "If a receipt was saved, use observe with the same device and workspace.".into(),
        );
    }
    verify_files(workspace)
}

fn workflow() -> verysync_sidecar::Result<LocalSyncWorkflowOptions> {
    Ok(LocalSyncWorkflowOptions::new(
        10,
        OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(
            30,
        ))?),
    ))
}

fn save_receipt(
    path: &Path,
    receipt: &LocalSyncRunReceipt,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = receipt.encode()?;
    let pending = path.with_extension("pending");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&pending)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(pending, path)?;
    Ok(())
}

fn verify_files(workspace: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let source = workspace.join("source");
    let received = workspace.join("received");
    let sent = fs::read(source.join(SELECTED))?;
    let actual = fs::read(received.join(SELECTED))?;
    if sent != PAYLOAD
        || actual != sent
        || fs::read(source.join("leave-at-source.txt"))? != UNSELECTED
        || received.join("leave-at-source.txt").try_exists()?
        || fs::read(received.join("keep-at-target.txt"))? != SENTINEL
    {
        return Err(
            "The selected file or the two unselected files did not match the expected bytes."
                .into(),
        );
    }
    println!(
        "Verified {SELECTED} at both locations: {} bytes, SHA-256 {:x}. The two unselected files were preserved.",
        actual.len(),
        Sha256::digest(&actual)
    );
    Ok(())
}
