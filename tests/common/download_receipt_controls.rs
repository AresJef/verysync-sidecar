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
    Client, DownloadStagingId, Error, OperationDiagnosticEventKind, OperationDiagnostics,
    OperationOptions, PathStyle, ResourcePath, ResourceVolumeId, VerifiedDownloadOptions,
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
    let trace = diagnostics.snapshot();
    assert!(trace.events.iter().any(|event| matches!(
        event.kind,
        OperationDiagnosticEventKind::DownloadStagingSetupFailed {
            attempt: 1,
            staging_id: Some(_),
            raw_os_error: Some(_),
            rollback_complete: false,
            will_retry: false,
            ..
        }
    )));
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
            let token = diagnostics
                .snapshot()
                .events
                .into_iter()
                .find_map(|event| match event.kind {
                    OperationDiagnosticEventKind::DownloadStagingReady {
                        attempt: 1,
                        staging_id,
                    } => Some(staging_id),
                    _ => None,
                })
                .ok_or("missing staging ready event")?;
            assert_eq!(
                stage
                    .file_name()
                    .to_string_lossy()
                    .strip_prefix(".verysync-download-"),
                Some(DownloadStagingId::parse(&token.to_string())?.as_str())
            );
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
#[allow(unsafe_code)]
fn windows_witness_self_birth() -> Option<u64> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentProcess, GetProcessTimes},
    };
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // The pseudo-handle is this test process and the output buffers are valid.
    let observed = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    (observed != 0)
        .then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

#[cfg(windows)]
#[tokio::test]
async fn download_receipt_windows_real_handle_refusal_before_body() -> TestResult {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
    };
    let external = std::env::var_os("SECTION32_WITNESS_LOCK_ROOT").map(std::path::PathBuf::from);
    let owned = external.is_none().then(tempfile::tempdir).transpose()?;
    let root = external
        .as_deref()
        .or_else(|| owned.as_ref().map(tempfile::TempDir::path))
        .ok_or("the held control needs an owned private target")?;
    let output = root.join("out");
    let sentinel = root.join("ordinary.bin");
    let held = if external.is_some() {
        // Only the named debugger route supplies this owned fixture, already held
        // by a sibling process before this public call begins.
        assert!(root.is_absolute() && root.file_name().is_some_and(|leaf| leaf == "owned-target"));
        assert_eq!(fs::read(&sentinel)?, SENTINEL);
        assert!(!output.exists());
        None
    } else {
        fs::write(&sentinel, SENTINEL)?;
        Some(
            fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(root)?,
        )
    };
    let server = ScriptedServer::start(replies(DATA, false)).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(8);
    let receipt = ControlReceipt::begin("native-windows-os32-before-body", budget)?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|error| format!("generate held-test operation id: {error}"))?;
    let operation_nonce = nonce
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let result = client
        .download_file_and_verify(&remote()?, &output, limits(budget, &diagnostics))
        .await;
    // Read the aftermath while still holding the original handle. This does
    // not observe the transient OS error or the rollback completion in flight.
    let files_remain =
        fs::read_dir(root).and_then(|entries| entries.collect::<Result<Vec<_>, _>>());
    let sentinel_intact = fs::read(&sentinel)
        .ok()
        .is_some_and(|bytes| bytes == SENTINEL);
    drop(held);
    let (row, requests) = receipt
        .end(server, root, &output, &result, &diagnostics)
        .await?;
    if let Some(directory) = std::env::var_os("SECTION32_DOWNLOAD_RECEIPTS") {
        let observation = json!({
            "kind": "terminal_observation_while_held",
            "operation_nonce": operation_nonce,
            "receipt_operation": "native-windows-os32-before-body",
            "fixture_pid": std::process::id(),
            "fixture_birth_filetime": windows_witness_self_birth(),
            "external_holder": external.is_some(),
            "holder_handle_label": std::env::var("SECTION32_WITNESS_HANDLE_LABEL").ok(),
            "synthetic_target": "out",
            "reported_source_sha256": result.as_ref().ok().and_then(|report| report.source_sha256),
            "files_remaining": files_remain.as_ref().ok().map(Vec::len),
            "sentinel_preserved": sentinel_intact,
            "initial_registration_observed": false,
            "same_operation_rollback_observed": false,
            "sdk_body_attempts": row["sdk_body_attempts"],
            "service_body_arrivals": row["service_body_arrivals"],
            "published": row["published"],
        });
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(Path::new(&directory).join("windows-held-terminal.json"))?;
        serde_json::to_writer(&mut file, &observation)?;
        file.sync_data()?;
    }
    assert_eq!(requests, 4);
    assert_eq!(files_remain?.len(), 1);
    assert!(sentinel_intact);
    assert_eq!(row["source_digest_ready"], true);
    assert_eq!(row["error"]["sdk_variant"], "LocalIo");
    assert_eq!(
        row["error"]["stage_or_reason"],
        "register the private download before receiving data"
    );
    assert_eq!(row["sdk_body_attempts"], 0);
    assert_eq!(row["service_body_arrivals"], 0);
    assert_eq!(row["staged_bytes"], 0);
    assert!(row["remaining_ms"].as_u64().unwrap_or(0) > 0);
    assert_eq!(row["error"]["chain"][0]["os_code"], 32);
    assert!(!output.exists());
    Ok(())
}

#[tokio::test]
#[ignore = "run the single-call witness baseline explicitly"]
async fn download_receipt_witness_ordinary_baseline() -> TestResult {
    // This loopback baseline checks the public SDK and receipt format on the
    // host platform. It does not induce a Windows sharing violation.
    let root = tempfile::tempdir()?;
    let target = root.path().join("out");
    fs::write(root.path().join("ordinary.bin"), SENTINEL)?;
    let server = ScriptedServer::start(replies(DATA, true)).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(8);
    let receipt = ControlReceipt::begin("windows-witness-ordinary", budget)?;
    let result = client
        .download_file_and_verify(&remote()?, &target, limits(budget, &diagnostics))
        .await;
    let (row, requests) = receipt
        .end(server, root.path(), &target, &result, &diagnostics)
        .await?;
    assert_eq!(requests, 8);
    assert_eq!(row["sdk_body_attempts"], 1);
    assert_eq!(row["service_body_arrivals"], 1);
    assert_eq!(row["published"], true);
    let snapshot = diagnostics.snapshot();
    let operation_id = snapshot
        .operation_id
        .filter(|id| *id > 0)
        .ok_or("missing operation ID")?;
    let mut ready = snapshot.events.iter().filter_map(|event| match event.kind {
        OperationDiagnosticEventKind::DownloadStagingReady {
            attempt: 1,
            staging_id,
        } => Some(staging_id),
        _ => None,
    });
    let staging_id = ready
        .next()
        .ok_or("missing the initial staging-ready event")?;
    assert!(ready.next().is_none());
    let exported = &row["sdk_diagnostics"];
    assert_eq!(exported["operation_id"], operation_id);
    assert_eq!(exported["schema"], 1);
    assert!(exported["events"].as_array().unwrap().iter().any(|event| {
        event["kind"]
            == json!({
                "event": "download_staging_ready",
                "detail": { "attempt": 1, "staging_id": staging_id.to_string() }
            })
    }));
    assert_eq!(
        row["destination"]["sha256"],
        format!("{:x}", Sha256::digest(DATA))
    );
    assert!(result?.cleanup_error.is_none());
    assert_eq!(fs::read(target)?, DATA);
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    root.close()?;
    Ok(())
}

#[tokio::test]
async fn download_receipt_public_download_succeeds_with_diagnostics_disabled() -> TestResult {
    let root = tempfile::tempdir()?;
    let target = root.path().join("out");
    let server = ScriptedServer::start(replies(DATA, true)).await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .download_file_and_verify(
            &remote()?,
            &target,
            VerifiedDownloadOptions::new(1024, OperationOptions::new(Duration::from_secs(8))),
        )
        .await?;
    let wire = server.wire.clone();
    server.finish().await?;
    let observed = wire.snapshot();
    assert_eq!(observed.requests, 8);
    assert_eq!(observed.bodies.len(), 1);
    assert_eq!(report.data_requests, 1);
    assert!(report.error.is_none() && report.cleanup_error.is_none());
    assert!(report.completed.is_some());
    assert_eq!(fs::read(target)?, DATA);
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    root.close()?;
    Ok(())
}

#[cfg(windows)]
#[inline(never)]
fn section32_witness_calibration_values(os_code: i32, rollback_complete: bool, sample_id: u32) {
    // Keep the argument values of this owned calibration point available for a
    // debugger survey. This function is not in the public download path.
    std::hint::black_box((os_code, rollback_complete, sample_id));
}

#[cfg(windows)]
#[test]
#[ignore = "owned Windows debugger calibration only"]
fn download_receipt_witness_win32_calibration() -> TestResult {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let root = tempfile::tempdir()?;
    let dir = root.path().join("held");
    fs::create_dir(&dir)?;
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&dir)?;
    let denied = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&dir)
        .err()
        .ok_or("calibration directory share conflict did not occur")?;
    let empty = root.path().join("empty");
    fs::create_dir(&empty)?;
    let rollback_complete = fs::remove_dir(&empty).is_ok();
    let os_code = denied
        .raw_os_error()
        .ok_or("calibration OS error code is missing")?;
    section32_witness_calibration_values(os_code, rollback_complete, 1);
    assert_eq!((os_code, rollback_complete), (32, true));

    let populated = root.path().join("populated");
    fs::create_dir(&populated)?;
    fs::write(populated.join("sentinel"), SENTINEL)?;
    let missing = fs::File::open(root.path().join("missing"))
        .err()
        .ok_or("calibration open unexpectedly succeeded")?;
    let rollback_complete = fs::remove_dir(&populated).is_ok();
    let os_code = missing
        .raw_os_error()
        .ok_or("calibration negative OS code is missing")?;
    section32_witness_calibration_values(os_code, rollback_complete, 2);
    assert_eq!((os_code, rollback_complete), (2, false));
    assert_eq!(fs::read(populated.join("sentinel"))?, SENTINEL);
    drop(held);
    root.close()?;
    Ok(())
}
