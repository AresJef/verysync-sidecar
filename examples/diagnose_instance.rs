//! Check a borrowed instance and optionally one folder without writing settings.
//! Send the endpoint, key, expected device ID and optional folder ID as one private
//! JSON line, then close stdin. Success prints `Diagnosis complete.` without the payload.
#[path = "common/host_connection.rs"]
pub mod host_connection;

use host_connection::{diagnosis, diagnostic, run, status};
use std::process::ExitCode;
use verysync_sidecar::Client;

#[tokio::main]
async fn main() -> ExitCode {
    let usage = "Usage: diagnose_instance\nSend endpoint, api_key, expected_device_id and optional folder_id as one private JSON line, then close stdin.";
    run(usage, diagnosis, |options, folder| async move {
        let client = Client::connect(options).await.map_err(diagnostic)?;
        client.system_status().await.map_err(diagnostic)?;
        if let Some(id) = folder {
            client.folders().status(&id).await.map_err(diagnostic)?;
        }
        status("Diagnosis complete.")
    })
    .await
}
