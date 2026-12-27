//! Two independent consumers of private control receipts around caller exit.

use super::*;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};
use verysync_sidecar::{
    admin::GuiListenAddress, admin::GuiListenerPatch, operation::ControlOperationKind,
    operation::ControlOperationReceipt, operation::ControlSubmission, operation::OperationDispatch,
    operation::OperationObservation, sync::LocalSyncActionRange, sync::LocalSyncJobId,
    sync::LocalSyncPreviewId, sync::LocalSyncRunReceipt, sync::LocalSyncSelection,
    sync::LocalSyncWorkflowOptions, DeviceId, OperationCompletion, OperationOptions,
};

#[path = "../common/process_window.rs"]
mod process_window;

const PEER: &str = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
const CHILD: &str = "control_process_contracts::control_receipt_child";
const SELECTED_ADDRESS: &str = "127.0.0.1:41234";
const ORIGINAL_ADDRESS: &str = "127.0.0.1:41233";

fn core_version() -> Reply {
    linux_version()
}

fn listener(address: &str) -> Reply {
    Reply::json(serde_json::json!({
        "enabled":true,"authMode":"static","user":"fixture","apiKey":KEY,"password":"fixture",
        "address":address,"useTLS":false,"unixSocketPermissions":""
    }))
}

fn registration(absent: bool) -> Reply {
    if absent {
        Reply::json(serde_json::json!({"devices":[],"folders":[]}))
    } else {
        Reply::json(serde_json::json!({
            "devices":[{
                "deviceID":PEER,"name":"fixture","addresses":[],"paused":false,"compression":"metadata"
            }],
            "folders":[]
        }))
    }
}

fn publish(root: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let final_path = root.join(name);
    let pending = final_path.with_extension("pending");
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&pending)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(pending, final_path)
}

struct Actor(Child, PathBuf);

impl Drop for Actor {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

impl Actor {
    fn start(
        root: &Path,
        role: &str,
        family: &str,
        boundary: &str,
        endpoint: &str,
    ) -> TestResult<Self> {
        let log = root.join(format!("{role}.log"));
        let stdout = fs::File::create(&log)?;
        let stderr = stdout.try_clone()?;
        Ok(Self(
            Command::new(std::env::current_exe()?)
                .args(["--ignored", "--exact", CHILD, "--nocapture"])
                .env("VSS31_CONTROL_ROOT", root)
                .env("VSS31_CONTROL_ROLE", role)
                .env("VSS31_CONTROL_FAMILY", family)
                .env("VSS31_CONTROL_BOUNDARY", boundary)
                .env("VSS31_CONTROL_URL", endpoint)
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()?,
            log,
        ))
    }

    async fn wait_for_file(&mut self, path: &Path) -> TestResult {
        tokio::time::timeout(Duration::from_secs(6), async {
            while !path.is_file() {
                if let Some(status) = self.0.try_wait()? {
                    let log = fs::read_to_string(&self.1)?.replace(KEY, "[test key]");
                    return Err(format!(
                        "initiating process exited before its boundary: {status}\n{log}"
                    )
                    .into());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok(())
        })
        .await?
    }

    async fn wait_successfully(&mut self) -> TestResult {
        let status = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(status) = self.0.try_wait()? {
                    return Ok::<_, io::Error>(status);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;
        if !status.success() {
            return Err(format!("reopening process exited {status}").into());
        }
        Ok(())
    }
}

async fn run_packaged_example(
    executable: &Path,
    root: &Path,
    mode: &str,
    receipt: &str,
    replies: Vec<Reply>,
    expected_fields: &str,
) -> TestResult {
    let before = fs::read(root.join(receipt))?;
    let count = if mode == "local-sync" { 10 } else { 6 };
    let (exited, still_watching) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(replies, still_watching).await?;
    let log = root.join("packaged-example.log");
    let output = fs::File::create(&log)?;
    let child = Command::new(executable)
        .arg(mode)
        .arg(root.join(receipt))
        .arg(&server.base)
        .arg(ID)
        .env("VERYSYNC_EXAMPLE_API_KEY", KEY)
        .stdin(Stdio::null())
        .stderr(output.try_clone()?)
        .stdout(output)
        .spawn()?;
    let mut actor = Actor(child, log);
    actor.wait_successfully().await?;
    exited
        .send(())
        .map_err(|_| "the packaged example sent extra requests")?;
    let seen = server.finish().await?;
    assert_eq!(seen.len(), count);
    assert!(seen.iter().all(|request| request.starts_with("GET ")));
    let output = fs::read_to_string(&actor.1)?;
    assert!(!output.contains(KEY), "{mode} disclosed the API key");
    assert!(
        !output.contains(ID) && !output.contains(PEER),
        "{mode} disclosed a device ID"
    );
    let expected = format!("reopen_receipt mode={mode} {expected_fields}");
    let summaries = output
        .lines()
        .filter(|line| line.starts_with("reopen_receipt "));
    assert!(
        summaries.eq([expected.as_str()]),
        "{mode} returned an unexpected observation, expected {expected_fields}"
    );
    assert!(
        fs::read(root.join(receipt))? == before,
        "{mode} modified its receipt"
    );
    println!("Packaged observation mode={mode} GET={count} writes=0 redacted=true");
    Ok(())
}

async fn save_control_receipt(
    root: &Path,
    family: &str,
    boundary: &str,
) -> TestResult<(u32, Vec<String>, usize)> {
    let mut replies = vec![core_version(), identity()];
    if boundary != "before" {
        if family == "device" {
            replies.extend([core_version(), identity(), registration(false)]);
        } else {
            replies.extend([identity(), listener(ORIGINAL_ADDRESS)]);
        }
        replies.extend([core_version(), identity()]);
    }
    let mut wire = None;
    let server = if boundary == "partial-reply" {
        let (sent, delivered) = tokio::sync::oneshot::channel();
        wire = Some(delivered);
        replies.push(Reply {
            // Keep the body unavailable at the exact process boundary.
            delay: Duration::from_millis(500),
            status: 0,
            ..Reply::json(serde_json::json!({}))
        });
        let request = replies.len();
        ScriptedServer::with_signal(replies, Some((request, sent))).await?
    } else {
        if boundary == "after-reply" {
            replies.push(Reply::json(serde_json::json!({})));
            if family == "device" {
                replies.extend([identity(), registration(true), core_version(), identity()]);
            }
        }
        ScriptedServer::start(replies).await?
    };
    let mut initiating = Actor::start(root, "A", family, boundary, &server.base)?;
    let initiating_pid = initiating.0.id();
    if let Some(witness) = wire {
        tokio::time::timeout(Duration::from_secs(6), witness).await??;
    } else {
        let name = if boundary == "before" {
            "prepared.json"
        } else {
            "reply.txt"
        };
        initiating.wait_for_file(&root.join(name)).await?;
    }
    initiating.0.kill()?;
    assert!(!initiating.0.wait()?.success());
    assert!(!root.join("finished.json").exists());
    let sent = server.finish().await?;
    let writes = sent
        .iter()
        .filter(|request| !request.starts_with("GET "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), usize::from(boundary != "before"));
    if let Some(request) = writes.first() {
        let method = if family == "device" {
            "DELETE"
        } else {
            "PATCH"
        };
        assert!(
            request.starts_with(&format!("{method} /prefix/rest/config/")),
            "{family}"
        );
    }
    if boundary == "after-reply" {
        assert_eq!(fs::read(root.join("reply.txt"))?, b"200");
    }
    let count = writes.len();
    Ok((initiating_pid, sent, count))
}

#[tokio::test]
async fn receipt_trace_listener_and_device_receipts_survive_three_real_caller_exits() -> TestResult
{
    for family in ["listener", "device"] {
        for boundary in ["before", "partial-reply", "after-reply"] {
            let root = tempfile::Builder::new().prefix("v31-control-").tempdir()?;
            let (initiating_pid, sent, writes) =
                save_control_receipt(root.path(), family, boundary).await?;
            let state = if family == "device" {
                registration(boundary != "before")
            } else {
                listener(if boundary == "before" {
                    ORIGINAL_ADDRESS
                } else {
                    SELECTED_ADDRESS
                })
            };
            let (exited, still_watching) = tokio::sync::oneshot::channel();
            let observer = ScriptedServer::watch_for_extra_requests(
                vec![
                    core_version(),
                    identity(),
                    identity(),
                    state,
                    core_version(),
                    identity(),
                ],
                still_watching,
            )
            .await?;
            let mut reopening = Actor::start(root.path(), "B", family, boundary, &observer.base)?;
            let reopening_pid = reopening.0.id();
            assert_ne!(initiating_pid, reopening_pid);
            reopening.wait_successfully().await?;
            exited
                .send(())
                .map_err(|_| "observer sent an extra request")?;
            let reads = observer.finish().await?;
            assert_eq!(reads.len(), 6);
            assert!(reads.iter().all(|request| request.starts_with("GET ")));
            println!("{}", fs::read_to_string(&reopening.1)?);
            println!(
                "section31 control processes: family={family} boundary={boundary} A={initiating_pid} B={reopening_pid} A_writes={} B_reads={} B_writes=0 original_ack_saved=false scope=current_state",
                writes, reads.len()
            );
            for (role, requests) in [("A", &sent), ("B", &reads)] {
                for (index, request) in requests.iter().enumerate() {
                    println!(
                        "{family} {boundary} {role} request {} {}",
                        index + 1,
                        request
                            .lines()
                            .next()
                            .ok_or("missing captured request line")?
                    );
                }
            }
            root.close()?;
        }
    }
    Ok(())
}

fn sync_generation() -> Reply {
    Reply::json(serde_json::json!({"myID":ID,"startTime":"the-local-sync-generation"}))
}

fn sync_run(terminal: bool) -> Reply {
    Reply::json(serde_json::json!({
        "id":"run-a","jobId":"job-a","started":"2026-01-02T03:04:05Z",
        "finished":if terminal {"2026-01-02T03:05:00Z"} else {"0001-01-01T00:00:00Z"},
        "count":u64::from(terminal),
        "summary":{"completed":u64::from(terminal),"failed":0,"skipped":u64::from(terminal)},
        "cancelled":false
    }))
}

fn sync_recovery_replies() -> Vec<Reply> {
    vec![
        core_version(),
        sync_generation(),
        core_version(),
        sync_generation(),
        sync_generation(),
        sync_run(true),
        sync_generation(),
        Reply::json(serde_json::json!([
            {"actionId":1,"path":"synthetic","kind":"copy","bytes":7,"error":null}
        ])),
        sync_generation(),
        sync_run(true),
    ]
}

async fn save_sync_receipt(root: &Path, boundary: &str) -> TestResult<(u32, Vec<String>, usize)> {
    let mut replies = vec![
        core_version(),
        sync_generation(),
        sync_generation(),
        Reply::json(serde_json::json!({
            "id":"preview-a","jobId":"job-a","operationId":"analysis-a","count":2,
            "expiresAt":"2090-01-01T00:00:00Z","scanIssueCount":0
        })),
    ];
    if boundary != "before" {
        replies.push(sync_generation());
    }
    if boundary == "after-reply" {
        replies.push(sync_run(false));
    }
    replies.push(Reply {
        delay: Duration::from_millis(500),
        status: 0,
        ..Reply::json(serde_json::json!({}))
    });
    let (reached, barrier) = tokio::sync::oneshot::channel();
    let limit = replies.len();
    let first = ScriptedServer::with_signal(replies, Some((limit, reached))).await?;
    let mut initiating = Actor::start(root, "A", "local-sync", boundary, &first.base)?;
    let initial_pid = initiating.0.id();
    tokio::time::timeout(Duration::from_secs(6), barrier).await??;
    if boundary == "after-reply" {
        initiating.wait_for_file(&root.join("run.json")).await?;
    }
    initiating.0.kill()?;
    assert!(!initiating.0.wait()?.success());

    let first = first.finish().await?;
    let writes = first
        .iter()
        .filter(|request| !request.starts_with("GET "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), usize::from(boundary != "before"));
    assert!(writes
        .iter()
        .all(|request| request.starts_with("POST /prefix/rest/localsync/jobs/job-a/run ")));
    assert_eq!(root.join("run.json").is_file(), boundary == "after-reply");
    assert!(!root.join("finished.json").exists());

    let count = writes.len();
    Ok((initial_pid, first, count))
}

#[tokio::test]
async fn receipt_trace_local_sync_reopens_only_the_run_received_before_caller_exit() -> TestResult {
    for boundary in ["before", "partial-reply", "after-reply"] {
        let root = tempfile::Builder::new().prefix("v31-run-").tempdir()?;
        let (initial_pid, first, writes) = save_sync_receipt(root.path(), boundary).await?;
        let replies = if boundary == "after-reply" {
            sync_recovery_replies()
        } else {
            Vec::new()
        };
        let read_count = replies.len();
        let (exited, still_watching) = tokio::sync::oneshot::channel();
        let observer = ScriptedServer::watch_for_extra_requests(replies, still_watching).await?;
        let mut reopening = Actor::start(root.path(), "B", "local-sync", boundary, &observer.base)?;
        let reopening_pid = reopening.0.id();
        assert_ne!(initial_pid, reopening_pid);
        reopening.wait_successfully().await?;
        exited
            .send(())
            .map_err(|_| "observer sent an extra request")?;
        let reads = observer.finish().await?;
        assert_eq!(reads.len(), read_count);
        assert!(reads.iter().all(|request| request.starts_with("GET ")));
        let scope = if read_count == 0 {
            "unverified"
        } else {
            "original_operation"
        };
        println!("{}", fs::read_to_string(&reopening.1)?);
        println!(
            "section31 control processes: family=local-sync boundary={boundary} A={initial_pid} B={reopening_pid} A_writes={} B_reads={} B_writes=0 scope={scope}",
            writes, reads.len(),
        );
        for (role, requests) in [("A", &first), ("B", &reads)] {
            for (index, request) in requests.iter().enumerate() {
                println!(
                    "local-sync {boundary} {role} request {} {}",
                    index + 1,
                    request
                        .lines()
                        .next()
                        .ok_or("missing captured request line")?
                );
            }
        }
        root.close()?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires reopen_receipt built from the frozen package"]
async fn package_consumer_reopens_saved_receipts_read_only() -> TestResult {
    let executable = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE")
            .ok_or("missing VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE")?,
    );
    assert!(executable.is_absolute() && executable.is_file());
    let registered = Reply::json(serde_json::json!({
        "devices":[{"deviceID":PEER,"name":"fixture","addresses":[],"paused":false,"compression":"metadata"}],
        "folders":[{"id":"shared","devices":[{"deviceID":PEER}]}]
    }));
    for (family, cases) in [
        (
            "listener",
            [
                (listener(SELECTED_ADDRESS), "requested_fields_match=true"),
                (listener(ORIGINAL_ADDRESS), "requested_fields_match=false"),
            ],
        ),
        (
            "device",
            [
                (
                    registration(true),
                    "configuration_absent=true remaining_folder_associations=0",
                ),
                (
                    registered,
                    "configuration_absent=false remaining_folder_associations=1",
                ),
            ],
        ),
    ] {
        let root = tempfile::tempdir()?;
        save_control_receipt(root.path(), family, "after-reply").await?;
        for (state, expected) in cases {
            run_packaged_example(
                &executable,
                root.path(),
                family,
                "possible.json",
                vec![
                    core_version(),
                    identity(),
                    identity(),
                    state,
                    core_version(),
                    identity(),
                ],
                expected,
            )
            .await?;
        }
    }
    let root = tempfile::tempdir()?;
    save_sync_receipt(root.path(), "after-reply").await?;
    run_packaged_example(
        &executable,
        root.path(),
        "local-sync",
        "run.json",
        sync_recovery_replies(),
        "observation=original_operation verified_completed=1",
    )
    .await
}

async fn local_sync_actor(
    root: PathBuf,
    role: &str,
    boundary: &str,
    options: ConnectOptions,
) -> TestResult {
    let path = root.join("run.json");
    let limits = || {
        OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(8)).unwrap(),
        )
    };
    if role == "B" {
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound && boundary != "after-reply" => {
                println!(
                    "The application has no original run receipt. The outcome remains unverified."
                );
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        assert_eq!(boundary, "after-reply");
        let receipt = LocalSyncRunReceipt::decode(&bytes)?;
        let client = Client::connect(options).await?;
        let report = client
            .local_sync()
            .observe_execution(&receipt, LocalSyncWorkflowOptions::new(2, limits()))
            .await?;
        let summary = report.operation_summary();
        assert_eq!(summary.dispatch, OperationDispatch::NotApplicable);
        assert_eq!(summary.observation, OperationObservation::OriginalOperation);
        assert_eq!(summary.completion, OperationCompletion::Completed);
        assert_eq!(summary.effect.verified_completed, 1);
        assert_eq!(report.results[0].action_id, 1);
        assert_eq!(receipt.encode()?, bytes);
        return Ok(());
    }
    assert_eq!(role, "A");
    let observer = root.clone();
    let operation = limits().save_local_sync_receipt(move |receipt| {
        let observer = observer.clone();
        async move {
            publish(
                &observer,
                "run.json",
                &receipt.encode().map_err(io::Error::other)?,
            )?;
            std::future::pending::<io::Result<()>>().await
        }
    });
    let client = Client::connect(options).await?;
    let report = client
        .local_sync()
        .execute_preview(
            &LocalSyncJobId::parse("job-a")?,
            &LocalSyncPreviewId::parse("preview-a")?,
            &LocalSyncSelection::including(vec![LocalSyncActionRange::single(1)])?,
            LocalSyncWorkflowOptions::new(2, operation),
        )
        .await?;
    publish(
        &root,
        "finished.json",
        &report.receipt.ok_or("no exact run returned")?.encode()?,
    )?;
    Err("the initiating operation should have been stopped at a fixture boundary".into())
}

#[tokio::test]
#[ignore = "explicitly launched by the two-process upgrade receipt test"]
async fn control_receipt_child() -> TestResult {
    let root = PathBuf::from(std::env::var_os("VSS31_CONTROL_ROOT").ok_or("missing fixture root")?);
    let role = std::env::var("VSS31_CONTROL_ROLE")?;
    let family = std::env::var("VSS31_CONTROL_FAMILY")?;
    let boundary = std::env::var("VSS31_CONTROL_BOUNDARY")?;
    let endpoint = ManagementEndpoint::http(&std::env::var("VSS31_CONTROL_URL")?)?;
    assert_eq!(endpoint.kind(), verysync_sidecar::EndpointKind::LoopbackTcp);
    let options = ConnectOptions::new(endpoint, ApiKey::new(KEY)?);
    let case = format!("s31-{family}-{boundary}");
    if role == "B" {
        process_window::begin(&case).await?;
    }
    if family == "local-sync" {
        local_sync_actor(root, &role, &boundary, options).await?;
        return process_window::end(
            &case,
            serde_json::json!({"scope": if boundary == "after-reply" {"original_operation"} else {"unverified"}}),
        ).await;
    }
    let before = boundary == "before";
    if role == "B" {
        let slot = if before {
            "prepared.json"
        } else {
            "possible.json"
        };
        let bytes = fs::read(root.join(slot))?;
        let receipt = ControlOperationReceipt::decode(&bytes)?;
        let original = receipt.submission();
        assert_eq!(
            original,
            if before {
                ControlSubmission::Prepared
            } else {
                ControlSubmission::PossiblySubmitted
            }
        );
        match receipt.kind() {
            ControlOperationKind::GuiListenerChange => {
                assert_eq!(family, "listener");
                let current = receipt.observe_gui_listener(options).await?;
                assert_eq!(current.requested_fields_match, !before);
                assert!(current.identity.process_generation().is_none());
                println!(
                    "workflow 14: {}",
                    if current.requested_fields_match {
                        "The selected endpoint now reports the requested listener settings."
                    } else {
                        "The selected endpoint reports different listener settings."
                    }
                );
            }
            ControlOperationKind::DeviceRemoval => {
                assert_eq!(family, "device");
                let current = receipt.observe_device_removal(options).await?;
                assert_eq!(current.configuration_absent, !before);
                assert!(current.identity.process_generation().is_none());
            }
            _ => return Err("unexpected reopened control receipt".into()),
        }
        assert_eq!(receipt.submission(), original);
        assert_eq!(receipt.encode()?, bytes);
        return process_window::end(
            &case,
            serde_json::json!({"scope":"current_state", "expected_fields":!before}),
        )
        .await;
    }

    assert_eq!(role, "A");
    let client = Client::connect(options).await?;
    let save = |receipt: ControlOperationReceipt| -> std::pin::Pin<
        Box<dyn std::future::Future<Output = io::Result<()>> + Send>,
    > {
        let root = root.clone();
        Box::pin(async move {
            let slot = match receipt.submission() {
                ControlSubmission::Prepared => "prepared.json",
                ControlSubmission::PossiblySubmitted => "possible.json",
                _ => {
                    return Err(io::Error::other(
                        "unexpected intermediate control checkpoint",
                    ))
                }
            };
            publish(&root, slot, &receipt.encode().map_err(io::Error::other)?)?;
            if before && slot == "prepared.json" {
                std::future::pending::<()>().await;
            }
            Ok(())
        })
    };
    let acknowledged = if family == "listener" {
        let patch = GuiListenerPatch::default().address(GuiListenAddress::tcp(SELECTED_ADDRESS)?);
        let operation = client.admin().prepare_gui_listener_change(&patch)?;
        let report = client
            .admin()
            .execute_gui_listener_change(
                operation,
                Some(verysync_sidecar::operation::CheckpointSink::new(save)),
            )
            .await;
        report.result?;
        report.receipt
    } else {
        assert_eq!(family, "device");
        let operation = client.devices().prepare_removal(
            &DeviceId::parse(PEER)?,
            verysync_sidecar::devices::DeviceRemovalMode::Direct,
        )?;
        let report = client
            .devices()
            .execute_removal(
                operation,
                Some(verysync_sidecar::operation::CheckpointSink::new(save)),
            )
            .await;
        assert!(report.result?.configuration_absent);
        report.receipt
    };
    assert_eq!(
        acknowledged.submission(),
        ControlSubmission::Acknowledged { status: 200 }
    );
    publish(&root, "reply.txt", b"200")?;
    // The parent ends this process before the application can save its returned receipt.
    std::future::pending::<()>().await;
    publish(&root, "finished.json", &acknowledged.encode()?)?;
    Ok(())
}
