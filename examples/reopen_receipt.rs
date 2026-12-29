//! Check a saved receipt without repeating its write. Supply trust and device
//! identity independently, or select the original installation for a local
//! program comparison. Treat the observation separately from the saved outcome.

use std::{ffi::OsStr, fs::File, io::Read, path::Path, process::ExitCode, time::Duration};
use verysync_sidecar::{
    managed::UpgradeCheckpointStage, managed::UpgradeProgramMatch, managed::UpgradeReceipt,
    operation::ControlOperationKind, operation::ControlOperationReceipt,
    operation::OperationObservation, sync::LocalSyncRunReceipt, sync::LocalSyncWorkflowOptions,
    ApiKey, Client, ConnectOptions, DeviceId, LocalProgram, ManagedOptions, ManagementEndpoint,
    OperationOptions,
};

const USAGE: &str = "Usage: reopen_receipt <listener|device|local-sync> RECEIPT TRUSTED_URL EXPECTED_DEVICE_ID\n       reopen_receipt current-program <before-upload|request-finished> RECEIPT PROGRAM PRIVATE_STATE ORIGINAL_LOOPBACK_URL";
const MAX_RECEIPT: u64 = 512 * 1024;
type ExampleResult<T> = Result<T, Box<dyn std::error::Error>>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if let Err(error) = run().await {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run() -> ExampleResult<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 1 && args[0] == "--help" {
        println!("{USAGE}");
        return Ok(());
    }
    match args.as_slice() {
        [mode, path, url, expected] if mode != "current-program" => {
            observe_management(text(mode)?, &read_receipt(Path::new(path))?, url, expected).await
        }
        [mode, stage, receipt, program, state, url] if mode == "current-program" => {
            let (stage, stage_name) = match text(stage)? {
                "before-upload" => (UpgradeCheckpointStage::BeforeUpload, "before_upload"),
                "request-finished" => (UpgradeCheckpointStage::RequestFinished, "request_finished"),
                _ => return Err("Select the stage of the saved upgrade checkpoint.".into()),
            };
            let settings = ManagedOptions::new(
                LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(program)?),
                verysync_sidecar::LocalAbsolutePath::parse(state)?,
                verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
                    endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(
                        ManagementEndpoint::http(text(url)?)?,
                    )?,
                    local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
                },
            )?;
            let receipt = UpgradeReceipt::decode(&read_receipt(Path::new(receipt))?)?;
            let current = verysync_sidecar::managed::observe_current_upgrade_program(
                &settings,
                &receipt,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10))?,
            )
            .await?;
            let request = receipt.request_evidence(stage);
            if let Some(outcome) = request.final_outcome {
                println!(
                    "Recorded final outcome: {outcome:?}. Original response: {:?}.",
                    request.reply
                );
            } else {
                println!("The before-upload checkpoint leaves the original request and reply unconfirmed.");
            }
            let comparison = match current.comparison {
                UpgradeProgramMatch::Target => {
                    println!("The selected file now matches the recorded target program.");
                    "target"
                }
                UpgradeProgramMatch::Previous => {
                    println!("The selected file still matches the previous program.");
                    "previous"
                }
                UpgradeProgramMatch::Other => {
                    println!("The selected file matches neither recorded program. Review this file before installing again.");
                    "other"
                }
                other =>
                    return Err(format!("The current program could not be verified ({other:?}). Check the selected private state and file.").into()),
            };
            let outcome = serde_json::to_value(request.final_outcome)?;
            let final_outcome = match &outcome {
                serde_json::Value::Null => "none",
                serde_json::Value::String(name) => name,
                _ => return Err("The recorded outcome has an unsupported format.".into()),
            };
            println!("reopen_receipt mode=current-program stage={stage_name} final_outcome={final_outcome} comparison={comparison}");
            println!("This check reports current disk evidence. It did not start a program or check readiness.");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

async fn observe_management(
    mode: &str,
    receipt: &[u8],
    url: &OsStr,
    expected: &OsStr,
) -> ExampleResult<()> {
    let key = std::env::var("VERYSYNC_EXAMPLE_API_KEY")
        .map_err(|_| "Set VERYSYNC_EXAMPLE_API_KEY for the trusted instance.")?;
    let options = ConnectOptions::new(ManagementEndpoint::http(text(url)?)?, ApiKey::new(&key)?)
        .expected_device_id(DeviceId::parse(text(expected)?)?);
    if mode == "local-sync" {
        let receipt = LocalSyncRunReceipt::decode(receipt)?;
        let client = Client::connect(options).await?;
        let report = client
            .local_sync()
            .observe_execution(
                &receipt,
                LocalSyncWorkflowOptions::new(
                    50_000,
                    OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(
                        Duration::from_secs(30),
                    )?),
                ),
            )
            .await?;
        println!("{report}");
        let summary = report.operation_summary();
        let observation = match summary.observation {
            OperationObservation::OriginalOperation => "original_operation",
            OperationObservation::CurrentState => "current_state",
            OperationObservation::Unverified => "unverified",
            _ => return Err("The original run has an unsupported observation.".into()),
        };
        println!(
            "reopen_receipt mode=local-sync observation={observation} verified_completed={}",
            summary.effect.verified_completed
        );
        if summary.observation == OperationObservation::OriginalOperation {
            println!(
                "Verified {} successful selected actions from the original run.",
                summary.effect.verified_completed
            );
        }
        println!("{}", summary.next_step);
        if summary.observation == OperationObservation::Unverified
            || summary.observation_error.is_some()
        {
            return Err("The original run could not be fully checked. Keep the receipt and review the verified results.".into());
        }
        return Ok(());
    }

    let receipt = ControlOperationReceipt::decode(receipt)?;
    match (mode, receipt.kind()) {
        ("listener", ControlOperationKind::GuiListenerChange) => {
            let current = receipt.observe_gui_listener(options).await?;
            println!(
                "reopen_receipt mode=listener requested_fields_match={}",
                current.requested_fields_match
            );
            if current.requested_fields_match {
                println!("The selected listener fields match on the trusted device.");
            } else {
                println!("The current listener fields differ from the saved selection.");
            }
        }
        ("device", ControlOperationKind::DeviceRemoval) => {
            let current = receipt.observe_device_removal(options).await?;
            println!(
                "reopen_receipt mode=device configuration_absent={} remaining_folder_associations={}",
                current.configuration_absent,
                current.remaining_folder_associations.len()
            );
            if current.configuration_absent {
                println!("The selected peer is absent from the current registration.");
            } else {
                println!("The selected peer is registered now. Review the current registration before making another change.");
            }
            println!(
                "Current folder references: {}.",
                current.remaining_folder_associations.len()
            );
        }
        _ => return Err("Choose the recovery command for the recorded receipt kind.".into()),
    }
    println!(
        "Original submission: {:?}. This read reports the current configuration.",
        receipt.submission()
    );
    Ok(())
}

fn text(value: &OsStr) -> ExampleResult<&str> {
    value
        .to_str()
        .ok_or_else(|| "Use UTF-8 for the mode, management URL and device ID.".into())
}

fn read_receipt(path: &Path) -> ExampleResult<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?
        .take(MAX_RECEIPT + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_RECEIPT {
        return Err("The private receipt exceeded the example's read limit.".into());
    }
    Ok(data)
}
