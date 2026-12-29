//! Read a running instance through an explicit management URL or Unix socket.
//! Supply the key privately through VERYSYNC_EXAMPLE_API_KEY. Pass the expected
//! device ID to check identity. Output includes uptime when reported and optional
//! folder activity. The process stays under its existing owner’s control.

use std::path::PathBuf;
use verysync_sidecar::{ApiKey, Client, ConnectOptions, DeviceId, FolderId, ManagementEndpoint};

const USAGE: &str =
    "Usage: connect_existing <http|socket> <address> [expected-device-id] [folder-id]";
const HELP: &str = "Read from a running VerySync test instance you trust.
Use http with its management URL, or socket with its Unix socket path on Unix.
Pass the expected device ID to check the instance identity. Pass a folder ID to read that folder's status.
Set VERYSYNC_EXAMPLE_API_KEY in your local environment to the test instance's API key.
The instance stays under its owner's control after this example exits.
See docs/public/first-success.md in the package for a walkthrough.";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or(USAGE)?;
    if mode == "--help" {
        if args.next().is_some() {
            return Err(USAGE.into());
        }
        println!("{USAGE}\n\n{HELP}");
        return Ok(());
    }
    let address = args
        .next()
        .ok_or("Supply the address of the VerySync test instance you want to read.")?;
    let endpoint = match mode.to_str() {
        Some("http") => {
            ManagementEndpoint::http(address.to_str().ok_or("HTTP URL must be UTF-8")?)?
        }
        Some("socket") => ManagementEndpoint::unix_socket(
            verysync_sidecar::LocalAbsolutePath::parse(PathBuf::from(address))?,
        )?,
        _ => return Err("Choose http for a URL or socket for a Unix socket path.".into()),
    };
    let expected = if let Some(id) = args.next() {
        Some(DeviceId::parse(
            id.to_str().ok_or("Use an ASCII device ID.")?,
        )?)
    } else {
        None
    };
    let folder = if let Some(id) = args.next() {
        Some(FolderId::parse(
            id.to_str().ok_or("folder ID must be UTF-8")?,
        )?)
    } else {
        None
    };
    if args.next().is_some() {
        return Err(
            "Use at most one expected device ID and one folder ID after the address.".into(),
        );
    }
    let key = std::env::var("VERYSYNC_EXAMPLE_API_KEY")
        .map_err(|_| "Set VERYSYNC_EXAMPLE_API_KEY to the dedicated instance's API key.")?;
    let mut options = ConnectOptions::new(endpoint, ApiKey::new(&key)?);
    if let Some(expected) = expected {
        options = options.expected_device_id(expected);
    }
    let client = Client::connect(options).await?;
    let info = client.instance();
    println!(
        "Connected: VerySync {} on {} {}.",
        info.version.version, info.version.os, info.version.arch
    );
    let system = client.system_status().await?;
    match system.uptime_seconds {
        Some(seconds) => println!("VerySync reports it has been running for {seconds} seconds."),
        None => println!("VerySync did not report its running time."),
    }
    if let Some(folder) = folder {
        use verysync_sidecar::folders::FolderState;
        let status = client.folders().status(&folder).await?;
        let activity = match status.state {
            Some(FolderState::Idle) => "VerySync reports the folder is idle.",
            Some(FolderState::Scanning) => "VerySync is scanning the folder.",
            Some(FolderState::ScanWaiting) => "The folder is waiting to be scanned.",
            Some(FolderState::Syncing) => "VerySync is applying changes to the folder.",
            Some(FolderState::SyncWaiting) => "The folder is waiting to synchronize.",
            Some(FolderState::Cleaning) => "VerySync is cleaning up the folder.",
            Some(FolderState::CleanWaiting) => "The folder is waiting for cleanup.",
            Some(FolderState::Paused) => "VerySync reports the folder is paused.",
            Some(FolderState::Error) => {
                "VerySync reports a folder error. Check the folder on the selected instance."
            }
            Some(_) => "VerySync reported a folder state this client does not recognize.",
            None => "VerySync did not report a folder state.",
        };
        println!("{activity}");
        if let Some(files) = status.need_files {
            println!("VerySync reports {files} files still needed.");
        }
    }
    Ok(())
}
