use super::{download_failure_diagnostics::DownloadAttempt, Reply, ScriptedServer, TestResult, ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek},
    path::Path,
    time::Duration,
};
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

struct ControlReceipt<'a> {
    attempt: DownloadAttempt<'a>,
    journal: fs::File,
    started: tokio::time::Instant,
}

impl<'a> ControlReceipt<'a> {
    fn begin(label: &'a str, budget: Duration) -> TestResult<Self> {
        let attempt = DownloadAttempt {
            operation: label,
            phase: "controlled",
            file: "item",
            budget,
        };
        let mut journal = match std::env::var_os("SECTION32_DOWNLOAD_RECEIPTS") {
            Some(directory) => fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(Path::new(&directory).join(format!("download-{label}.jsonl")))?,
            None => tempfile::tempfile()?,
        };
        attempt.record_start(&mut journal)?;
        Ok(Self {
            attempt,
            journal,
            started: tokio::time::Instant::now(),
        })
    }

    async fn end(
        mut self,
        server: ScriptedServer,
        root: &Path,
        output: &Path,
        result: &verysync_sidecar::Result<verysync_sidecar::VerifiedDownloadReport>,
        diagnostics: &OperationDiagnostics,
    ) -> TestResult<(Value, usize)> {
        let elapsed = self.started.elapsed();
        let wire = server.wire.clone();
        let server_cleanup = server.finish().await;
        let observed = wire.snapshot();
        let body = observed
            .bodies
            .into_iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()?;
        let sentinel_preserved = fs::read(root.join("ordinary.bin"))
            .ok()
            .map(|bytes| bytes == SENTINEL);
        let row = self.attempt.record_end(
            &mut self.journal,
            elapsed,
            result,
            diagnostics,
            output,
            Some(&body),
            sentinel_preserved,
        )?;
        let service = json!({
            "operation": self.attempt.operation, "all_requests": observed.requests,
            "non_body_requests": observed.requests - body.len(), "body_gets": body.len(),
            "fixture_server_cleanup": if server_cleanup.is_ok() { "joined" } else { "server_error" }
        });
        if let Some(directory) = std::env::var_os("SECTION32_DOWNLOAD_RECEIPTS") {
            let path = Path::new(&directory).join(format!("wire-{}.json", self.attempt.operation));
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)?;
            serde_json::to_writer(&mut file, &service)?;
            file.sync_data()?;
        }
        println!("SECTION32_RECEIPT {row}");
        println!("SECTION32_WIRE {service}");
        let mut journal = String::new();
        self.journal.rewind()?;
        self.journal.read_to_string(&mut journal)?;
        assert_eq!(journal.lines().count(), 2);
        assert_eq!(
            serde_json::from_str::<Value>(journal.lines().nth(1).unwrap())?,
            row
        );
        assert_eq!(row["sentinel_preserved"], true);
        if std::env::var("SECTION32_FAIL_AFTER_RECEIPT").as_deref() == Ok(self.attempt.operation) {
            return Err("section32 intentional post-receipt failure".into());
        }
        server_cleanup?;
        Ok((row, observed.requests))
    }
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
    let receipt = ControlReceipt::begin("missing-parent", budget)?;
    let result = client
        .download_file_and_verify(&remote()?, &output, limits(budget, &diagnostics))
        .await;
    let (row, requests) = receipt
        .end(server, root.path(), &output, &result, &diagnostics)
        .await?;
    assert_eq!(requests, 4);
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
        let receipt = ControlReceipt::begin(
            if during {
                "deadline-during-body"
            } else {
                "deadline-before-body"
            },
            budget,
        )?;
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
        let _ = release.send(());
        let (row, requests) = receipt
            .end(server, root.path(), &output, &result, &diagnostics)
            .await?;
        assert_eq!(requests, if during { 6 } else { 4 });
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
async fn download_receipt_distinguishes_response_length_from_bytes_written_and_staged() -> TestResult
{
    let root = tempfile::tempdir()?;
    let output = root.path().join("out");
    fs::write(root.path().join("ordinary.bin"), SENTINEL)?;
    let mut wire = replies(DATA, true);
    wire.truncate(6);
    wire[5].headers = "Content-Length: 3\r\n".into();
    wire[5].body.truncate(1);
    let server = ScriptedServer::start(wire).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(3);
    let receipt = ControlReceipt::begin("truncated-body", budget)?;
    let result = client
        .download_file_and_verify(&remote()?, &output, limits(budget, &diagnostics))
        .await;
    let (row, requests) = receipt
        .end(server, root.path(), &output, &result, &diagnostics)
        .await?;
    assert_eq!(requests, 6);
    assert_eq!(row["sdk_body_attempts"], 1);
    assert_eq!(row["service_body_arrivals"], 1);
    assert_eq!(row["service_responses"][0]["declared_body_bytes"], 3);
    assert_eq!(row["service_responses"][0]["written_body_bytes"], 1);
    assert_eq!(row["service_responses"][0]["response_complete"], false);
    assert_eq!(row["client_body_observation"]["http_status"], Value::Null);
    assert_eq!(row["client_body_observation"]["staged_bytes"], 1);
    assert!(matches!(result?.error, Some(Error::Transport { .. })));
    assert_eq!(row["destination"]["exists"], false);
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
        let receipt = ControlReceipt::begin(label, budget)?;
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
        let (row, requests) = receipt
            .end(server, root.path(), &output, &result, &diagnostics)
            .await?;
        assert_eq!(requests, 8);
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
    let receipt = ControlReceipt::begin("outer-validation", budget)?;
    let result = client
        .download_file_and_verify(
            &remote()?,
            Path::new("relative-out"),
            limits(budget, &diagnostics),
        )
        .await;
    let (row, _) = receipt
        .end(
            server,
            root.path(),
            &root.path().join("relative-out"),
            &result,
            &diagnostics,
        )
        .await?;
    assert!(matches!(
        result,
        Err(Error::ResourceTransferRejected { .. })
    ));
    assert_eq!(
        row["outer_error"]["sdk_variant"],
        "ResourceTransferRejected"
    );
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
    let receipt = ControlReceipt::begin("native-windows-os32-before-body", budget)?;
    let result = client
        .download_file_and_verify(&remote()?, &output, limits(budget, &diagnostics))
        .await;
    drop(held);
    let (row, requests) = receipt
        .end(server, root.path(), &output, &result, &diagnostics)
        .await?;
    assert_eq!(requests, 4);
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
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
    let receipt = ControlReceipt::begin("native-windows-released-within-call", budget)?;
    let clock = tokio::time::Instant::now();
    let download = client.download_file_and_verify(&path, &output, limits(budget, &diagnostics));
    tokio::pin!(download);
    let before_release = tokio::select! {
        result = &mut download => Some(result),
        result = metadata_request => {
            result?;
            tokio::select! {
                result = &mut download => Some(result),
                _ = tokio::time::sleep(Duration::from_millis(160)) => None,
            }
        }
    };
    let held_until_ms = clock.elapsed().as_millis();
    drop(held);
    let ended_while_held = before_release.is_some();
    let result = match before_release {
        Some(result) => result,
        None => download.await,
    };
    let (row, requests) = receipt
        .end(server, root.path(), &output, &result, &diagnostics)
        .await?;
    assert!(
        !ended_while_held,
        "download ended before the test released its handle"
    );
    assert_eq!(requests, 8);
    let report = result?;
    assert!(report.error.is_none() && report.cleanup_error.is_none());
    assert_eq!(row["sdk_body_attempts"], 1);
    assert_eq!(row["service_body_arrivals"], 1);
    assert_eq!(row["published"], true);
    assert_eq!(fs::read(&output)?, DATA);
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    println!("SECTION32_WINDOWS_HANDLE held_until_ms={held_until_ms}; exact attempt count is the companion lib control");
    Ok(())
}
