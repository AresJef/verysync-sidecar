use super::{
    download_failure_diagnostics::DownloadAttempt, linux_version, Reply, ScriptedServer,
    TestResult, ID,
};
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
    files::ResourcePath, files::ResourceVolumeId, files::VerifiedDownloadOptions,
    managed::DownloadStagingId, operation::DownloadStagingToken,
    operation::OperationDiagnosticCause, operation::OperationDiagnosticEvent,
    operation::OperationDiagnosticEventKind, operation::OperationDiagnosticSnapshot,
    operation::OperationDiagnostics, Client, Error, OperationOptions, PathStyle,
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
    let mut replies = vec![linux_version(), identity(), identity(), metadata(data)];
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
            .child(&verysync_sidecar::files::PathSegment::parse("item").unwrap())?,
    )
}

fn limits(budget: Duration, diagnostics: &OperationDiagnostics) -> VerifiedDownloadOptions {
    VerifiedDownloadOptions::with_operation(
        verysync_sidecar::ByteLimit::new(1024).unwrap(),
        OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(budget).unwrap())
            .with_diagnostics(diagnostics.clone()),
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
        let mut journal = match std::env::var_os("VERYSYNC_DOWNLOAD_RECEIPTS") {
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
        result: &verysync_sidecar::Result<verysync_sidecar::files::VerifiedDownloadReport>,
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
        if let Some(directory) = std::env::var_os("VERYSYNC_DOWNLOAD_RECEIPTS") {
            let path = Path::new(&directory).join(format!("wire-{}.json", self.attempt.operation));
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)?;
            serde_json::to_writer(&mut file, &service)?;
            file.sync_data()?;
        }
        println!("VERYSYNC_DOWNLOAD_RECEIPT {row}");
        println!("VERYSYNC_DOWNLOAD_WIRE {service}");
        let mut journal = String::new();
        self.journal.rewind()?;
        self.journal.read_to_string(&mut journal)?;
        assert_eq!(journal.lines().count(), 2);
        assert_eq!(
            serde_json::from_str::<Value>(journal.lines().nth(1).unwrap())?,
            row
        );
        assert_eq!(row["sentinel_preserved"], true);
        if std::env::var("VERYSYNC_DOWNLOAD_FAIL_AFTER_RECEIPT").as_deref()
            == Ok(self.attempt.operation)
        {
            return Err("download intentional post-receipt failure".into());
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
        .files()
        .download_file_and_verify(
            &remote()?,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            limits(budget, &diagnostics),
        )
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
        let destination = verysync_sidecar::LocalAbsolutePath::parse(&output)?;
        let transfer = client.files().download_file_and_verify(
            &path,
            &destination,
            limits(budget, &diagnostics),
        );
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
        .files()
        .download_file_and_verify(
            &remote()?,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            limits(budget, &diagnostics),
        )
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
        let destination = verysync_sidecar::LocalAbsolutePath::parse(&output)?;
        let download = client.files().download_file_and_verify(
            &path,
            &destination,
            limits(budget, &diagnostics),
        );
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
        .files()
        .download_file_and_verify(
            &remote()?,
            &verysync_sidecar::LocalAbsolutePath::parse(root.path().join("relative-out/"))?,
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
    assert!(matches!(result, Err(Error::InvalidInput { .. })));
    assert_eq!(row["outer_error"]["sdk_variant"], "InvalidInput");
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
        FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };
    let external =
        std::env::var_os("VERYSYNC_DOWNLOAD_WITNESS_LOCK_ROOT").map(std::path::PathBuf::from);
    let owned = external.is_none().then(tempfile::tempdir).transpose()?;
    let root = external
        .as_deref()
        .or_else(|| owned.as_ref().map(tempfile::TempDir::path))
        .ok_or("the held control needs an owned private target")?;
    let output = root.join("out");
    let sentinel = root.join("ordinary.bin");
    let held = if external.is_some() {
        // The hosted witness holds this fixture in a sibling process.
        assert!(root.is_absolute() && root.file_name().is_some_and(|leaf| leaf == "owned-target"));
        assert_eq!(fs::read(&sentinel)?, SENTINEL);
        assert!(!output.exists());
        None
    } else {
        fs::write(&sentinel, SENTINEL)?;
        Some(
            fs::OpenOptions::new()
                // Inventory shares writes, but registration shares only reads.
                .access_mode(FILE_ADD_FILE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(root)?,
        )
    };
    let server = ScriptedServer::start(replies(DATA, false)).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(8);
    let receipt = ControlReceipt::begin("native-windows-os32-before-body", budget)?;
    let result = client
        .files()
        .download_file_and_verify(
            &remote()?,
            &verysync_sidecar::LocalAbsolutePath::parse(&output)?,
            limits(budget, &diagnostics),
        )
        .await;
    let sentinel_intact = fs::read(&sentinel)
        .ok()
        .is_some_and(|bytes| bytes == SENTINEL);
    drop(held);
    let (row, requests) = receipt
        .end(server, root, &output, &result, &diagnostics)
        .await?;
    let snapshot = diagnostics.snapshot();
    let operation_id = snapshot
        .operation_id
        .filter(|id| *id > 0)
        .ok_or("missing operation ID")?;
    let (first, first_staging_id) =
        first_rolled_back_os32(&snapshot).ok_or("missing initial rollback")?;
    let failures = rolled_back_attempts(&snapshot)?;
    assert!(!failures.last().ok_or("missing terminal failure")?.1);
    assert!(!snapshot.events.iter().any(|event| matches!(
        event.kind,
        OperationDiagnosticEventKind::DownloadStagingReady { .. }
    )));
    assert_eq!(requests, 4);
    let (files_remaining, directory_read_blocked_os_code) = if external.is_some() {
        let error = fs::read_dir(root).expect_err("the sibling holder must block directory reads");
        assert_eq!(error.raw_os_error(), Some(32));
        (None, error.raw_os_error())
    } else {
        let count = fs::read_dir(root)?.collect::<Result<Vec<_>, _>>()?.len();
        assert_eq!(count, 1);
        (Some(count), None)
    };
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
    assert_eq!(row["published"], false);
    assert!(row["remaining_ms"].as_u64().unwrap_or(0) > 0);
    assert_eq!(row["error"]["chain"][0]["os_code"], 32);
    assert!(!output.exists());
    if let Some(directory) = std::env::var_os("VERYSYNC_DOWNLOAD_RECEIPTS") {
        let source_sha256: [u8; 32] = Sha256::digest(DATA).into();
        assert_eq!(result?.source_sha256, Some(source_sha256));
        let holder_handle_label = if external.is_some() {
            let label = std::env::var("VERYSYNC_DOWNLOAD_WITNESS_HANDLE_LABEL")
                .map_err(|_| "missing holder label")?;
            DownloadStagingId::parse(&label)?;
            Some(label)
        } else {
            None
        };
        let observation = json!({
            "kind": "held_terminal_witness",
            "receipt_operation": "native-windows-os32-before-body",
            "fixture_pid": std::process::id(),
            "fixture_birth_filetime": windows_witness_self_birth().filter(|birth| *birth > 0).ok_or("missing consumer birth time")?,
            "external_holder": external.is_some(),
            "holder_handle_label": holder_handle_label,
            "synthetic_target": "out",
            "reported_source_sha256": format!("{:x}", Sha256::digest(DATA)),
            "files_remaining": files_remaining,
            "directory_read_blocked_os_code": directory_read_blocked_os_code,
            "sentinel_preserved": sentinel_intact,
            "sdk_operation_id": operation_id,
            "first_staging_id": first_staging_id,
            "first_failure_sequence": first.sequence,
            "failed_attempts": failures.len(),
            "initial_registration_observed": true,
            "same_operation_rollback_observed": true,
            "first_os_code": 32,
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
        .files()
        .download_file_and_verify(
            &remote()?,
            &verysync_sidecar::LocalAbsolutePath::parse(&target).unwrap(),
            limits(budget, &diagnostics),
        )
        .await;
    let (row, requests) = receipt
        .end(server, root.path(), &target, &result, &diagnostics)
        .await?;
    assert_eq!(requests, 8);
    assert_eq!(row["sdk_body_attempts"], 1);
    assert_eq!(row["service_body_arrivals"], 1);
    assert_eq!(row["published"], true);
    let snapshot = diagnostics.snapshot();
    assert!(!snapshot.events.iter().any(|event| matches!(
        event.kind,
        OperationDiagnosticEventKind::DownloadStagingSetupFailed { .. }
    )));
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
    assert_eq!(fs::read(root.path().join("ordinary.bin"))?, SENTINEL);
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
        .files()
        .download_file_and_verify(
            &remote()?,
            &verysync_sidecar::LocalAbsolutePath::parse(&target).unwrap(),
            VerifiedDownloadOptions::with_operation(
                verysync_sidecar::ByteLimit::new(1024).unwrap(),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(8)).unwrap(),
                ),
            ),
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

fn first_rolled_back_os32(
    snapshot: &OperationDiagnosticSnapshot,
) -> Option<(OperationDiagnosticEvent, DownloadStagingToken)> {
    snapshot.events.iter().find_map(|event| match event.kind {
        OperationDiagnosticEventKind::DownloadStagingSetupFailed {
            attempt: 1,
            staging_id: Some(staging_id),
            cause: OperationDiagnosticCause::LocalIo,
            raw_os_error: Some(32),
            rollback_complete: true,
            ..
        } => Some((*event, staging_id)),
        _ => None,
    })
}

fn rolled_back_attempts(
    snapshot: &OperationDiagnosticSnapshot,
) -> TestResult<Vec<(DownloadStagingToken, bool)>> {
    let mut failures = Vec::new();
    let mut ids = std::collections::HashSet::new();
    assert_eq!(snapshot.omitted_events, 0);
    assert!(snapshot
        .events
        .windows(2)
        .all(|pair| pair[0].sequence < pair[1].sequence));
    for event in &snapshot.events {
        if let OperationDiagnosticEventKind::DownloadStagingSetupFailed {
            attempt,
            staging_id,
            rollback_complete,
            will_retry,
            ..
        } = event.kind
        {
            let id = staging_id.ok_or("missing failed staging ID")?;
            assert!(rollback_complete && ids.insert(id));
            assert_eq!(usize::from(attempt), failures.len() + 1);
            assert!(failures.last().is_none_or(|&(_, retry)| retry));
            failures.push((id, will_retry));
        }
    }
    Ok(failures)
}

fn extract_recovery_prefix(
    snapshot: &OperationDiagnosticSnapshot,
    expected_operation: u64,
    wall_remaining_millis: u64,
) -> Option<(u64, DownloadStagingToken, u64)> {
    if expected_operation == 0
        || snapshot.operation_id != Some(expected_operation)
        || snapshot.completion.is_some()
        || snapshot.events.iter().any(|event| {
            matches!(
                event.kind,
                OperationDiagnosticEventKind::DownloadStagingReady { .. }
            )
        })
    {
        return None;
    }
    let (first, staging_id) = first_rolled_back_os32(snapshot)?;
    let remaining_millis = first.remaining_millis.min(wall_remaining_millis);
    (remaining_millis > 0
        && matches!(
            first.kind,
            OperationDiagnosticEventKind::DownloadStagingSetupFailed {
                will_retry: true,
                ..
            }
        ))
    .then_some((first.sequence, staging_id, remaining_millis))
}

#[tokio::test]
async fn download_receipt_recovery_prefix_reads_the_same_rolled_back_operation() -> TestResult {
    let root = tempfile::tempdir()?;
    let output = root.path().join("out");
    let server = ScriptedServer::start(replies(DATA, true)).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostics = OperationDiagnostics::new();
    let report = client
        .files()
        .download_file_and_verify(
            &remote()?,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            limits(Duration::from_secs(8), &diagnostics),
        )
        .await?;
    server.finish().await?;
    assert!(report.completed.is_some());
    let original = diagnostics.snapshot();
    let operation = original.operation_id.ok_or("missing real operation ID")?;
    let (ready, token) = original
        .events
        .iter()
        .find_map(|event| match event.kind {
            OperationDiagnosticEventKind::DownloadStagingReady { staging_id, .. } => {
                Some((*event, staging_id))
            }
            _ => None,
        })
        .ok_or("missing real staging token")?;

    let failure = |attempt, staging_id, cause, raw_os_error, rollback_complete, will_retry| {
        OperationDiagnosticEventKind::DownloadStagingSetupFailed {
            attempt,
            staging_id,
            cause,
            raw_os_error,
            rollback_complete,
            will_retry,
        }
    };
    let local = OperationDiagnosticCause::LocalIo;
    let mut event = ready;
    event.sequence = 3;
    event.remaining_millis = 200;
    event.kind = failure(1, Some(token), local, Some(32), true, true);
    let mut valid = original.clone();
    valid.completion = None;
    valid.events = vec![event];
    assert_eq!(
        extract_recovery_prefix(&valid, operation, 100),
        Some((3, token, 100))
    );
    assert_eq!(
        extract_recovery_prefix(&valid, operation, 300),
        Some((3, token, 200))
    );
    assert_eq!(rolled_back_attempts(&valid)?, vec![(token, true)]);
    assert!(extract_recovery_prefix(&valid, operation + 1, 100).is_none());
    assert!(extract_recovery_prefix(&valid, 0, 100).is_none());
    assert!(extract_recovery_prefix(&valid, operation, 0).is_none());

    for (name, kind) in [
        (
            "missing staging ID",
            failure(1, None, local, Some(32), true, true),
        ),
        (
            "wrong attempt",
            failure(2, Some(token), local, Some(32), true, true),
        ),
        (
            "wrong cause",
            failure(
                1,
                Some(token),
                OperationDiagnosticCause::Transport,
                Some(32),
                true,
                true,
            ),
        ),
        (
            "missing OS code",
            failure(1, Some(token), local, None, true, true),
        ),
        (
            "wrong OS code",
            failure(1, Some(token), local, Some(5), true, true),
        ),
        (
            "rollback incomplete",
            failure(1, Some(token), local, Some(32), false, true),
        ),
        (
            "no retry",
            failure(1, Some(token), local, Some(32), true, false),
        ),
    ] {
        let mut invalid = valid.clone();
        invalid.events[0].kind = kind;
        assert!(
            extract_recovery_prefix(&invalid, operation, 100).is_none(),
            "{name}"
        );
    }
    let mut invalid = valid.clone();
    invalid.events[0].remaining_millis = 0;
    assert!(extract_recovery_prefix(&invalid, operation, 100).is_none());
    let mut invalid = valid.clone();
    invalid.operation_id = None;
    assert!(extract_recovery_prefix(&invalid, operation, 100).is_none());
    let mut invalid = valid.clone();
    invalid.completion = Some(report.completion());
    assert!(extract_recovery_prefix(&invalid, operation, 100).is_none());
    let mut invalid = valid;
    invalid.events.push(ready);
    assert!(extract_recovery_prefix(&invalid, operation, 100).is_none());
    root.close()?;
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "run the Windows ARM64 same-call recovery witness explicitly"]
async fn download_receipt_windows_same_call_recovery_after_rollback() -> TestResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::time::{sleep, Instant};

    let root = std::path::PathBuf::from(
        std::env::var_os("VERYSYNC_DOWNLOAD_WITNESS_LOCK_ROOT").ok_or("missing owned target")?,
    );
    assert!(root.is_absolute() && root.file_name().is_some_and(|leaf| leaf == "owned-target"));
    let label = std::env::var("VERYSYNC_DOWNLOAD_WITNESS_HANDLE_LABEL")
        .map_err(|_| "missing handle label")?;
    let nonce = std::env::var("VERYSYNC_DOWNLOAD_WITNESS_COORD_NONCE")
        .map_err(|_| "missing coordinator nonce")?;
    let port = std::env::var("VERYSYNC_DOWNLOAD_WITNESS_COORD_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or("missing coordinator port")?;
    assert!(DownloadStagingId::parse(&label).is_ok() && DownloadStagingId::parse(&nonce).is_ok());
    let pid = std::process::id();
    let birth = windows_witness_self_birth()
        .filter(|value| *value > 0)
        .ok_or("missing consumer birth time")?;
    let output = root.join("out");
    let sentinel = root.join("ordinary.bin");
    assert!(!output.exists());
    assert_eq!(fs::read(&sentinel)?, SENTINEL);
    let server = ScriptedServer::start(replies(DATA, true)).await?;
    let client = Client::connect(server.options()?).await?;
    let wire = server.wire.clone();
    let diagnostics = OperationDiagnostics::new();
    let budget = Duration::from_secs(8);
    let remote_path = remote()?;
    let receipt = ControlReceipt::begin("native-windows-same-call-recovery", budget)?;
    let deadline = Instant::now() + budget;
    let local_output = verysync_sidecar::LocalAbsolutePath::parse(&output)?;
    let download = client.files().download_file_and_verify(
        &remote_path,
        &local_output,
        limits(budget, &diagnostics),
    );
    tokio::pin!(download);

    let observe = async {
        // This exact isolated test claims diagnostics once in a fresh consumer.
        const EXPECTED_OPERATION: u64 = 1;
        let mut stream = None;
        loop {
            let snapshot = diagnostics.snapshot();
            if let Some(operation) = snapshot.operation_id {
                assert_eq!(operation, EXPECTED_OPERATION);
            }
            let wall_remaining_millis = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            if let Some((sequence, staging_id, remaining_millis)) =
                extract_recovery_prefix(&snapshot, EXPECTED_OPERATION, wall_remaining_millis)
            {
                if wire.snapshot().bodies.is_empty()
                    && !output.exists()
                    && fs::read(&sentinel).is_ok_and(|bytes| bytes == SENTINEL)
                {
                    // Connecting can yield. Recheck the complete prefix before sending.
                    if stream.is_none() {
                        stream = Some(
                            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                                .await
                                .map_err(|_| "coordinator connection failed")?,
                        );
                        continue;
                    }
                    let mut connection = stream.take().ok_or("missing coordinator connection")?;
                    let mut request = serde_json::to_vec(&json!({
                        "nonce": nonce, "pid": pid, "birth_filetime": birth,
                        "operation_id": EXPECTED_OPERATION, "handle_label": label,
                        "attempt": 1, "staging_id": staging_id, "cause": "local_io", "os_code": 32,
                        "rollback_complete": true, "will_retry": true, "sequence": sequence,
                        "remaining_millis": remaining_millis, "sdk_body_attempts": 0,
                        "service_body_arrivals": 0,
                    }))?;
                    request.push(b'\n');
                    connection
                        .write_all(&request)
                        .await
                        .map_err(|_| "coordinator send failed")?;
                    let mut response = Vec::new();
                    let mut reader =
                        BufReader::new(tokio::io::AsyncReadExt::take(connection, 1024));
                    reader
                        .read_until(b'\n', &mut response)
                        .await
                        .map_err(|_| "coordinator reply failed")?;
                    let reply: Value = serde_json::from_slice(&response)
                        .map_err(|_| "invalid coordinator reply")?;
                    let before_deadline = reply["closed_ns"]
                        .as_u64()
                        .zip(reply["deadline_ns"].as_u64())
                        .is_some_and(|(closed, deadline)| closed > 0 && closed < deadline);
                    if !response.ends_with(b"\n")
                        || reply["recovery_released"] != true
                        || !before_deadline
                    {
                        return Err("coordinator did not confirm timely release".into());
                    }
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>((
                        EXPECTED_OPERATION,
                        sequence,
                        staging_id,
                    ));
                }
            }
            sleep(Duration::from_millis(2)).await;
        }
    };
    let (operation_id, first_sequence, first_id) = tokio::select! {
        biased;
        _ = &mut download => return Err("download ended before release was confirmed".into()),
        prefix = tokio::time::timeout_at(deadline, observe) => prefix??,
    };
    let result = download.await;
    let (row, requests) = receipt
        .end(server, &root, &output, &result, &diagnostics)
        .await?;
    let report = result?;
    assert!(report.error.is_none() && report.cleanup_error.is_none());
    let completed = report.completed.ok_or("download did not publish")?;
    let expected_digest: [u8; 32] = Sha256::digest(DATA).into();
    assert_eq!(completed.bytes, 3);
    assert_eq!(completed.sha256, expected_digest);
    assert_eq!(requests, 8);
    assert_eq!(report.data_requests, 1);
    assert_eq!(row["sdk_body_attempts"], 1);
    assert_eq!(row["service_body_arrivals"], 1);
    assert_eq!(row["published"], true);
    assert_eq!(fs::read(&output)?, DATA);
    assert_eq!(fs::read(&sentinel)?, SENTINEL);
    assert_eq!(fs::read_dir(&root)?.count(), 2);

    let snapshot = diagnostics.snapshot();
    assert_eq!(snapshot.operation_id, Some(operation_id));
    let (first, first_staging_id) =
        first_rolled_back_os32(&snapshot).ok_or("missing initial rollback")?;
    assert_eq!(first.sequence, first_sequence);
    assert_eq!(first_staging_id, first_id);
    let failures = rolled_back_attempts(&snapshot)?;
    assert!(failures.iter().all(|(_, retry)| *retry));
    let mut ready = snapshot.events.iter().filter_map(|event| match event.kind {
        OperationDiagnosticEventKind::DownloadStagingReady {
            attempt,
            staging_id,
        } => Some((event.sequence, attempt, staging_id)),
        _ => None,
    });
    let (ready_sequence, ready_attempt, final_staging_id) =
        ready.next().ok_or("missing recovered staging")?;
    assert!(ready.next().is_none());
    assert!(ready_sequence > first_sequence && ready_attempt >= 2);
    assert_eq!(usize::from(ready_attempt), failures.len() + 1);
    assert!(failures.iter().all(|(id, _)| *id != final_staging_id));
    if let Some(directory) = std::env::var_os("VERYSYNC_DOWNLOAD_RECEIPTS") {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(Path::new(&directory).join("windows-recovery-witness.json"))?;
        serde_json::to_writer(
            &mut file,
            &json!({
                "kind": "same_call_recovery_witness",
                "fixture_pid": pid, "fixture_birth_filetime": birth, "holder_handle_label": label,
                "sdk_operation_id": operation_id, "first_staging_id": first_staging_id,
                "final_staging_id": final_staging_id, "first_failure_sequence": first_sequence,
                "ready_sequence": ready_sequence, "ready_attempt": ready_attempt,
                "failed_attempts": failures.len(), "all_failed_rolled_back": true,
                "recovery_signal_sent": true, "recovery_released": true,
                "sdk_body_attempts": 1, "service_body_arrivals": 1, "published": true,
                "output_bytes": completed.bytes, "output_sha256": format!("{:x}", Sha256::digest(DATA)),
                "sentinel_preserved": true, "files_remaining": 2,
            }),
        )?;
        file.sync_data()?;
    }
    Ok(())
}
