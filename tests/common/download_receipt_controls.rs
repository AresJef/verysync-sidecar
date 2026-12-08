use super::{download_failure_diagnostics::DownloadAttempt, Reply, ScriptedServer, TestResult, ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, time::Duration};
use tokio::sync::oneshot;
use verysync_sidecar::{
    Client, Error, OperationDiagnostics, OperationOptions, PathStyle, ResourcePath,
    ResourceVolumeId, VerifiedDownloadOptions,
};

const DATA: &[u8] = b"abc";
const SENTINEL: &[u8] = b"ordinary synthetic file";

fn metadata(data: &[u8]) -> Reply {
    Reply::json(json!({
        "path":"item", "name":"item", "size":data.len(), "mode":420, "modified":"synthetic",
        "isDir":false, "checksums":{"sha256":format!("{:x}", Sha256::digest(data))}
    }))
}

fn replies(data: &[u8], full: bool) -> Vec<Reply> {
    let identity = || Reply::json(json!({"myID":ID,"startTime":"same-instance"}));
    let mut replies = vec![
        Reply::json(json!({"version":"v2.33.2","os":"linux","arch":"amd64"})),
        identity(),
        identity(),
        metadata(data),
    ];
    if full {
        replies.extend([
            identity(),
            Reply {
                status: 200,
                body: data.to_vec(),
                headers: String::new(),
                delay: Duration::ZERO,
            },
            identity(),
            metadata(data),
        ]);
    }
    replies
}

fn remote() -> TestResult<ResourcePath> {
    Ok(
        ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
            .child("item")?,
    )
}

fn limits(budget: Duration, diagnostics: &OperationDiagnostics) -> VerifiedDownloadOptions {
    VerifiedDownloadOptions::new(
        1024,
        OperationOptions::new(budget).with_diagnostics(diagnostics.clone()),
    )
}

fn traffic_observation(requests: &[String], first_body_complete: bool) -> Vec<Value> {
    requests.iter().filter_map(|request| {
        let route = request.lines().next()?;
        if !route.contains("/rest/f/api/raw/") {
            return None;
        }
        let has_range = request.lines().skip(1).any(|line| line.to_ascii_lowercase().starts_with("range:"));
        Some(json!({"status": 200, "response_complete": first_body_complete, "range_requested": has_range}))
    }).collect()
}

#[allow(clippy::too_many_arguments)]
fn save(
    root: &Path,
    output: &Path,
    label: &str,
    elapsed: Duration,
    budget: Duration,
    result: &verysync_sidecar::Result<verysync_sidecar::VerifiedDownloadReport>,
    diagnostics: &OperationDiagnostics,
    requests: &[String],
    body_complete: bool,
) -> TestResult<Value> {
    let receipt_path = root.join("receipt.jsonl");
    let mut receipt = fs::File::create(&receipt_path)?;
    let attempt = DownloadAttempt {
        operation: label,
        phase: "controlled",
        file: "item",
        budget,
    };
    attempt.record_start(&mut receipt)?;
    let sentinel = fs::read(root.join("ordinary.bin"))? == SENTINEL;
    let body_requests = traffic_observation(requests, body_complete);
    let row = attempt.record_end(
        &mut receipt,
        elapsed,
        result,
        diagnostics,
        output,
        Some(&body_requests),
        Some(sentinel),
    )?;
    assert_eq!(row["sentinel_preserved"], true);
    let journal = fs::read_to_string(receipt_path)?;
    assert_eq!(journal.lines().count(), 2);
    assert_eq!(
        serde_json::from_str::<Value>(journal.lines().nth(1).unwrap())?,
        row
    );
    let preparations = requests.len() - body_requests.len();
    println!("SECTION32_RECEIPT {row}");
    println!(
        "SECTION32_WIRE {}",
        json!({"operation":label,"all_gets":requests.len(),
                                         "non_body_gets":preparations,"body_gets":body_requests.len()})
    );
    Ok(row)
}

#[tokio::test]
async fn download_receipt_retains_a_real_error_before_the_body_assertion() -> TestResult {
    let root = tempfile::tempdir()?;
    let output = root.path().join("absent-parent").join("out");
    fs::write(root.path().join("ordinary.bin"), SENTINEL)?;
    let server = ScriptedServer::start(replies(DATA, false)).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(3);
    let clock = tokio::time::Instant::now();
    let result = client
        .download_file_and_verify(&remote()?, &output, limits(budget, &diagnostics))
        .await;
    let elapsed = clock.elapsed();
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 4);
    let row = save(
        root.path(),
        &output,
        "missing-parent",
        elapsed,
        budget,
        &result,
        &diagnostics,
        &requests,
        false,
    )?;
    assert_eq!(row["sdk_body_attempts"], 0);
    assert_eq!(row["service_body_arrivals"], 0);
    assert_eq!(row["error"]["typed_cause"]["cause"], "local_io");
    assert_eq!(row["published"], false);
    assert_eq!(row["staged_bytes"], 0);
    assert_eq!(row["destination"]["exists"], false);
    Ok(())
}

#[tokio::test]
async fn download_receipt_retains_real_timeouts_before_and_during_body() -> TestResult {
    for during in [false, true] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("out");
        fs::write(root.path().join("ordinary.bin"), SENTINEL)?;
        let mut wire = replies(DATA, during);
        let (release, continue_reply) = oneshot::channel();
        let (body_started, got_body) = oneshot::channel();
        let server = if during {
            wire.truncate(6);
            ScriptedServer::with_controls(wire, None, Some((6, body_started, continue_reply)))
                .await?
        } else {
            wire[3].delay = Duration::from_secs(2);
            ScriptedServer::start(wire).await?
        };
        let client = Client::connect(server.options()?).await?;
        let budget = Duration::from_millis(900);
        let diagnostics = OperationDiagnostics::new();
        let clock = tokio::time::Instant::now();
        let path = remote()?;
        let transfer =
            client.download_file_and_verify(&path, &output, limits(budget, &diagnostics));
        tokio::pin!(transfer);
        let result = if during {
            tokio::select! {
                result = &mut transfer => return Err(format!("body gate did not open: {result:?}").into()),
                received = got_body => received?,
            }
            transfer.await
        } else {
            transfer.await
        };
        let elapsed = clock.elapsed();
        let _ = release.send(());
        let requests = server.finish().await?;
        assert_eq!(requests.len(), if during { 6 } else { 4 });
        let row = save(
            root.path(),
            &output,
            if during {
                "deadline-during-body"
            } else {
                "deadline-before-body"
            },
            elapsed,
            budget,
            &result,
            &diagnostics,
            &requests,
            false,
        )?;
        assert!(matches!(result?.error, Some(Error::Timeout { .. })));
        assert_eq!(row["remaining_ms"], 0);
        assert_eq!(row["sdk_body_attempts"], u8::from(during));
        assert_eq!(row["service_body_arrivals"], u8::from(during));
        assert_eq!(row["staged_bytes"], u8::from(during));
        assert_eq!(row["published"], false);
        assert!(!output.exists());
    }
    Ok(())
}

#[tokio::test]
async fn download_receipt_retains_success_and_cleanup_failure_separately() -> TestResult {
    for (label, bytes, obstruction) in [
        ("normal-empty", &b""[..], false),
        ("normal-bytes", DATA, false),
        ("published-cleanup-error", DATA, true),
    ] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("out");
        fs::write(root.path().join("ordinary.bin"), SENTINEL)?;
        let (started, observed) = oneshot::channel();
        let (release, continue_reply) = oneshot::channel();
        let server = if obstruction {
            ScriptedServer::with_deferred_reply(replies(bytes, true), (8, started, continue_reply))
                .await?
        } else {
            ScriptedServer::start(replies(bytes, true)).await?
        };
        let client = Client::connect(server.options()?).await?;
        let diagnostics = OperationDiagnostics::new();
        let budget = Duration::from_secs(4);
        let path = remote()?;
        let clock = tokio::time::Instant::now();
        let download =
            client.download_file_and_verify(&path, &output, limits(budget, &diagnostics));
        tokio::pin!(download);
        let obstacle = if obstruction {
            tokio::select! {
                result = &mut download => return Err(format!("cleanup control did not reach source verification: {result:?}").into()),
                received = observed => received?,
            }
            let stage = fs::read_dir(root.path())?
                .filter_map(Result::ok)
                .find(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".verysync-download-")
                })
                .ok_or("missing task-owned stage")?;
            let file = stage.path().join("fixture-obstruction");
            fs::write(&file, b"only owned fixture writes here")?;
            let _ = release.send(());
            Some(file)
        } else {
            None
        };
        let result = download.await;
        let elapsed = clock.elapsed();
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 8);
        let row = save(
            root.path(),
            &output,
            label,
            elapsed,
            budget,
            &result,
            &diagnostics,
            &requests,
            true,
        )?;
        assert_eq!(row["sdk_body_attempts"], 1);
        assert_eq!(row["service_body_arrivals"], 1);
        assert_eq!(row["published"], true);
        assert_eq!(
            row["destination"]["sha256"],
            format!("{:x}", Sha256::digest(bytes))
        );
        assert_eq!(fs::read(&output)?, bytes);
        let report = result?;
        assert!(report.error.is_none());
        assert_eq!(report.cleanup_error.is_some(), obstruction);
        if let Some(obstacle) = obstacle {
            assert_eq!(row["cleanup_error"]["typed_cause"]["cause"], "local_io");
            fs::remove_file(&obstacle)?;
            fs::remove_dir(obstacle.parent().ok_or("obstruction parent absent")?)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn download_receipt_preserves_an_outer_validation_error_and_unknown_sdk_counts() -> TestResult
{
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("ordinary.bin"), SENTINEL)?;
    let mut replies = replies(DATA, false);
    replies.truncate(2);
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(1);
    let clock = tokio::time::Instant::now();
    let result = client
        .download_file_and_verify(
            &remote()?,
            Path::new("relative-out"),
            limits(budget, &diagnostics),
        )
        .await;
    assert!(matches!(
        result,
        Err(Error::ResourceTransferRejected { .. })
    ));
    let elapsed = clock.elapsed();
    let requests = server.finish().await?;
    let row = save(
        root.path(),
        &root.path().join("relative-out"),
        "outer-validation",
        elapsed,
        budget,
        &result,
        &diagnostics,
        &requests,
        false,
    )?;
    assert!(row["outer_error"].is_object());
    assert!(row["sdk_body_attempts"].is_null());
    assert_eq!(row["service_body_arrivals"], 0);
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn download_receipt_windows_real_handle_refusal_before_body() -> TestResult {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
    };
    let root = tempfile::tempdir()?;
    let output = root.path().join("out");
    let sentinel = root.path().join("ordinary.bin");
    fs::write(&sentinel, SENTINEL)?;
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root.path())?;
    let server = ScriptedServer::start(replies(DATA, false)).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(8);
    let clock = tokio::time::Instant::now();
    let result = client
        .download_file_and_verify(&remote()?, &output, limits(budget, &diagnostics))
        .await;
    let elapsed = clock.elapsed();
    drop(held);
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 4);
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    let row = save(
        root.path(),
        &output,
        "native-windows-os32-before-body",
        elapsed,
        budget,
        &result,
        &diagnostics,
        &requests,
        false,
    )?;
    assert_eq!(row["sdk_body_attempts"], 0);
    assert_eq!(row["service_body_arrivals"], 0);
    assert_eq!(row["staged_bytes"], 0);
    assert!(row["remaining_ms"].as_u64().unwrap_or(0) > 0);
    assert_eq!(row["error"]["chain"][0]["os_code"], 32);
    assert!(!output.exists());
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn download_receipt_windows_releases_real_directory_handle_within_the_original_call(
) -> TestResult {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
    };

    let root = tempfile::tempdir()?;
    let output = root.path().join("out");
    fs::write(root.path().join("ordinary.bin"), SENTINEL)?;
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root.path())?;
    let (metadata_arrived, metadata_request) = oneshot::channel();
    let server =
        ScriptedServer::with_signal(replies(DATA, true), Some((4, metadata_arrived))).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(8);
    let path = remote()?;
    let clock = tokio::time::Instant::now();
    let download = client.download_file_and_verify(&path, &output, limits(budget, &diagnostics));
    tokio::pin!(download);
    tokio::select! {
        result = &mut download => return Err(format!("the metadata request did not arrive: {result:?}").into()),
        result = metadata_request => result?,
    }
    tokio::select! {
        result = &mut download => return Err(format!("download ended while its directory handle was still held: {result:?}").into()),
        _ = tokio::time::sleep(Duration::from_millis(160)) => (),
    }
    let held_until_ms = clock.elapsed().as_millis();
    drop(held);
    let result = download.await;
    let elapsed = clock.elapsed();
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 8);
    let row = save(
        root.path(),
        &output,
        "native-windows-released-within-call",
        elapsed,
        budget,
        &result,
        &diagnostics,
        &requests,
        true,
    )?;
    let report = result?;
    assert!(report.error.is_none() && report.cleanup_error.is_none());
    assert_eq!(row["sdk_body_attempts"], 1);
    assert_eq!(row["service_body_arrivals"], 1);
    assert_eq!(row["published"], true);
    assert_eq!(fs::read(&output)?, DATA);
    assert_eq!(fs::read_dir(root.path())?.count(), 3);
    println!("SECTION32_WINDOWS_HANDLE held_until_ms={held_until_ms}; exact attempt count is the companion lib control");
    Ok(())
}
