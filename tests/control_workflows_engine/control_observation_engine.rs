//! Read-only continued observation of an isolated, fixed native program.

use crate::managed_fixture;
#[path = "control_observation_engine/normal_shutdown_workflow.rs"]
mod normal_shutdown_workflow;

use managed_fixture::TestResult;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;
use verysync_sidecar::{
    folders::CreateFolderOptions, managed::ManagedExitObservationOutcome,
    operation::FolderObservationPosition, operation::FolderObservationRefresh,
    sync::EventGapReason, sync::EventStreamItem, sync::EventStreamPolicy, Client, DeviceId,
    FolderId, ManagedInstance, TargetPath,
};

const SHORT: Duration = Duration::from_millis(80);
const WAIT: Duration = Duration::from_secs(20);
const SAMPLE: &[u8] = b"observation retained this synthetic data\n";

fn private_root() -> TestResult<tempfile::TempDir> {
    let mut root = tempfile::Builder::new();
    root.prefix("vss-obsv-");
    #[cfg(unix)]
    return Ok(root.tempdir_in("/tmp")?);
    #[cfg(windows)]
    Ok(root.tempdir()?)
}

async fn open(folder_root: &Path) -> TestResult<ManagedInstance> {
    Ok(ManagedInstance::start(managed_fixture::options(&folder_root.join("state"))?).await?)
}

fn events() -> verysync_sidecar::Result<EventStreamPolicy> {
    EventStreamPolicy::default()
        .poll_interval(verysync_sidecar::NonZeroTimeout::new(SHORT).unwrap())?
        .queue_capacity(2)
}

async fn collected_files(client: &Client, folder: &FolderId) -> TestResult {
    tokio::time::timeout(WAIT, async {
        loop {
            if client.folders().status(folder).await?.local_files == Some(1) {
                return Ok::<_, verysync_sidecar::Error>(());
            }
            tokio::time::sleep(SHORT).await;
        }
    })
    .await??;
    Ok(())
}

async fn same_identity(client: &Client, device: &DeviceId) -> TestResult {
    let identity = client.observe_control_identity().await?;
    assert_eq!(identity.device_id(), device);
    assert!(identity.process_generation().is_none());
    Ok(())
}

#[tokio::test]
async fn native_observation_resumes_a_folder_and_confirms_the_exact_later_exit() -> TestResult {
    let root = private_root()?;
    let instance = open(root.path()).await?;
    let client = instance.client().clone();
    let generation = instance.control_generation();
    let pid = instance.process_id();
    let identity = client.instance().device_id.clone();
    let watched = FolderId::parse("native-control-observation")?;
    let folder = root.path().join("fixture-files");
    std::fs::create_dir(&folder)?;
    let sample = folder.join("preserve.bin");
    std::fs::write(&sample, SAMPLE)?;
    let digest = Sha256::digest(SAMPLE);

    client
        .folders()
        .create(&CreateFolderOptions::new(
            watched.clone(),
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(folder.clone()).unwrap()),
        ))
        .await?;
    collected_files(&client, &watched).await?;
    let observer = client.folders().observe(&watched, None, events()?).await?;
    assert_eq!(observer.snapshot().status.local_files, Some(1));
    assert_eq!(observer.snapshot().task_id(), None);
    let saved = serde_json::to_vec(observer.position())?;
    observer.close().await?;
    same_identity(&client, &identity).await?;
    assert_eq!(instance.process_id(), pid);

    let restore: FolderObservationPosition = serde_json::from_slice(&saved)?;
    assert_eq!(restore.folder_id(), &watched);
    let mut continued = client
        .folders()
        .resume_observation(restore, events()?)
        .await?;
    let resumed = continued
        .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
        .await?
        .ok_or("resume ended early")?;
    assert!(matches!(
        resumed.item,
        EventStreamItem::Gap(gap) if gap.reason == EventGapReason::ResumedContinuityUnverified
    ));
    assert!(matches!(resumed.refresh, FolderObservationRefresh::Read));

    // The test explicitly changes a synthetic file and requests this scan.
    // The independent observer receives the resulting native state.
    std::fs::write(folder.join("counted.bin"), b"new synthetic native input\n")?;
    client.folders().request_scan(&watched).await?;
    tokio::time::timeout(WAIT, async {
        loop {
            let Some(update) = continued.next().await else {
                return Err("native observation ended before indexed data was read".into());
            };
            let update = update?;
            if matches!(update.refresh, FolderObservationRefresh::Read)
                && continued.snapshot().status.local_files == Some(2)
            {
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(());
            }
        }
    })
    .await??;
    assert_eq!(
        continued.last_gap(),
        Some(EventGapReason::ResumedContinuityUnverified)
    );
    continued.close().await?;
    assert_eq!(Sha256::digest(std::fs::read(&sample)?), digest);

    let early = instance
        .observe_control_exit(&generation, verysync_sidecar::NonZeroTimeout::new(SHORT)?)
        .await?;
    assert_eq!(early.generation, generation);
    assert!(early.waited >= SHORT);
    assert!(matches!(
        early.outcome,
        ManagedExitObservationOutcome::TimedOut
    ));
    same_identity(&client, &identity).await?;
    assert_eq!(instance.process_id(), pid);
    assert_eq!(instance.control_generation(), generation);

    // An explicit separate command is the only shutdown request in this case.
    client.admin().request_shutdown().await?;
    let later = instance
        .observe_control_exit(&generation, verysync_sidecar::NonZeroTimeout::new(WAIT)?)
        .await?;
    assert_eq!(later.generation, early.generation);
    let ManagedExitObservationOutcome::Exited(exit) = later.outcome else {
        return Err("waiting for the same generation did not confirm exit".into());
    };
    assert_eq!(exit.code, Some(0));
    assert!(exit.tree_stopped && exit.state_released && !exit.forced);
    assert_eq!(Sha256::digest(std::fs::read(&sample)?), digest);
    drop(instance);
    root.close()?;
    println!(
        "control observation native evidence {}",
        json!({
            "folder_status_observed_from_real_index": true,
            "updates_from_native_scan_after_resume": true,
            "borrowed_generation_unknown": true,
            "task_id_unknown": true,
            "timeout_ms": early.waited.as_millis(),
            "same_generation_reachable_after_timeout": true,
            "shutdown_requested_by_fixture_only": true,
            "same_generation_normal_exit_and_state_release": true,
            "synthetic_file_digest_preserved": true,
            "temporary_root_removed": true,
        })
    );
    Ok(())
}

async fn run_packed_observer(
    executable: &Path,
    arguments: &[&std::ffi::OsStr],
    input: &serde_json::Value,
) -> TestResult<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut app = Command::new(executable)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result: TestResult = async {
        let mut input_pipe = app.stdin.take().ok_or("observer input pipe is absent")?;
        serde_json::to_writer(&mut input_pipe, input)?;
        input_pipe.flush()?;
        drop(input_pipe);
        let now = Instant::now();
        while app.try_wait()?.is_none() {
            if now.elapsed() >= WAIT {
                return Err("packaged observer exceeded its deadline".into());
            }
            tokio::time::sleep(SHORT).await;
        }
        Ok(())
    }
    .await;
    if let Err(error) = result {
        let _ = app.kill();
        let _ = app.wait();
        return Err(error);
    }
    let output = app.wait_with_output()?;
    assert!(output.stdout.len() <= 8192 && output.stderr.len() <= 8192);
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    for field in ["endpoint", "api_key", "expected_device_id", "folder_id"] {
        if let Some(value) = input[field].as_str() {
            assert!(
                !stdout.contains(value) && !stderr.contains(value),
                "observer leaked a private input"
            );
        }
    }
    if !output.status.success() {
        return Err("Packaged observer returned a non-zero status.".into());
    }
    assert!(stderr.is_empty());
    Ok(stdout)
}

#[tokio::test]
async fn packed_observer_stops_and_resumes_in_an_independent_process() -> TestResult {
    use std::{ffi::OsStr, path::PathBuf};
    use verysync_sidecar::{ManagedOptions, ManagementEndpoint};

    let executable = PathBuf::from(std::env::var_os("VERYSYNC_TEST_OBSERVATION_EXAMPLE").ok_or(
        "select the separately built package consumer through VERYSYNC_TEST_OBSERVATION_EXAMPLE",
    )?);
    assert!(executable.is_absolute() && executable.is_file());
    let root = private_root()?;
    let fixture = managed_fixture::options(&root.path().join("state"))?;
    let reserved = crate::test_net::bind_loopback_excluding_default()?;
    let address = format!("http://{}/", reserved.local_addr()?);
    let options = ManagedOptions::new(
        fixture.program().clone(),
        verysync_sidecar::LocalAbsolutePath::parse(fixture.state_directory()).unwrap(),
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(ManagementEndpoint::http(
                &address,
            )?)
            .unwrap(),
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )?
    .startup_timeout(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap());
    drop(reserved);
    let mut instance = ManagedInstance::start(options).await?;
    let client = instance.client();
    let identity = client.instance().device_id.clone();
    let generation = instance.control_generation();
    let configuration = client.admin().configuration().await?;
    let key = configuration.native_document()["gui"]["apiKey"]
        .as_str()
        .ok_or("isolated native credential was absent")?;
    let folder = root.path().join("sample-dir");
    std::fs::create_dir(&folder)?;
    let sample = folder.join("untouched.bin");
    std::fs::write(&sample, SAMPLE)?;
    let watched = FolderId::parse("packed-observer-test-folder")?;
    client
        .folders()
        .create(&CreateFolderOptions::new(
            watched.clone(),
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(folder).unwrap()),
        ))
        .await?;
    collected_files(client, &watched).await?;

    let first_position = root.path().join("first.json");
    let second_position = root.path().join("second.json");
    let first_input = json!({
        "endpoint": address,
        "api_key": key,
        "expected_device_id": identity,
        "folder_id": watched,
        "wait_ms": 25,
    });
    let started = run_packed_observer(
        &executable,
        &[OsStr::new("start"), first_position.as_os_str()],
        &first_input,
    )
    .await?;
    assert!(started.contains("VerySync supplied no task ID"));
    assert!(started.contains("Stopped watching."));
    same_identity(client, &identity).await?;
    assert_eq!(instance.control_generation(), generation);
    let first: FolderObservationPosition =
        serde_json::from_slice(&std::fs::read(&first_position)?)?;
    assert_eq!(first.folder_id(), &watched);

    let second_input = json!({
        "endpoint": address,
        "api_key": key,
        "expected_device_id": identity,
        "wait_ms": 1000,
    });
    let resumed = run_packed_observer(
        &executable,
        &[
            OsStr::new("resume"),
            first_position.as_os_str(),
            second_position.as_os_str(),
        ],
        &second_input,
    )
    .await?;
    assert!(resumed
        .contains("Some updates may be missing between the saved position and this subscription."));
    assert!(resumed.contains("Stopped watching."));
    let second: FolderObservationPosition =
        serde_json::from_slice(&std::fs::read(second_position)?)?;
    assert_eq!(first, second);
    same_identity(client, &identity).await?;
    assert_eq!(instance.control_generation(), generation);
    assert_eq!(std::fs::read(sample)?, SAMPLE);
    let exit = instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.code == Some(0) && exit.tree_stopped && exit.state_released && !exit.forced);
    drop(instance);
    root.close()?;
    println!(
        "control observation independently launched example evidence {}",
        json!({
            "executable_supplied_by_caller": true,
            "first_process_stopped_its_read_wait": true,
            "second_process_resumed_same_consumer_position": true,
            "resume_reports_gap": true,
            "output_private_inputs_excluded": true,
            "native_generation_kept_running_after_each_example": true,
            "sample_bytes_preserved": true,
            "owned_exit_and_state_release": true,
            "temporary_root_removed": true,
        })
    );
    Ok(())
}

#[tokio::test]
async fn native_folder_observation_reopens_saved_cursor_after_owned_generation_changed(
) -> TestResult {
    let root = private_root()?;
    let mut instance = open(root.path()).await?;
    let generation = instance.control_generation();
    let identity = instance.client().instance().device_id.clone();
    let watched = FolderId::parse("native-control-observation-restart")?;
    let folder = root.path().join("fixture-files");
    std::fs::create_dir(&folder)?;
    let sample = folder.join("retained.bin");
    std::fs::write(&sample, SAMPLE)?;
    instance
        .client()
        .folders()
        .create(&CreateFolderOptions::new(
            watched.clone(),
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(folder).unwrap()),
        ))
        .await?;
    collected_files(instance.client(), &watched).await?;

    let old = instance
        .client()
        .folders()
        .observe(&watched, None, events()?)
        .await?;
    let old_started_at = old
        .snapshot()
        .engine_started_at()
        .ok_or("native start time unavailable before restart")?
        .to_owned();
    let saved = serde_json::to_vec(old.position())?;
    old.close().await?;
    // Separate native wall-clock seconds even on a fast fixture.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    instance
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("authenticated restart");
    assert_ne!(instance.control_generation(), generation);
    assert_eq!(instance.client().instance().device_id, identity);
    let new_started_at = instance
        .client()
        .system_status()
        .await?
        .start_time
        .ok_or("native start time unavailable after restart")?;
    assert_ne!(old_started_at, new_started_at);

    let position: FolderObservationPosition = serde_json::from_slice(&saved)?;
    let mut reopened = instance
        .client()
        .folders()
        .resume_observation(position, events()?)
        .await?;
    assert_eq!(
        reopened.position().cursor().engine_started_at(),
        Some(old_started_at.as_str())
    );
    assert_eq!(
        reopened.snapshot().trigger_cursor.engine_started_at(),
        Some(new_started_at.as_str())
    );
    assert_eq!(
        reopened.snapshot().engine_started_at(),
        Some(new_started_at.as_str())
    );
    assert_eq!(reopened.snapshot().status.local_files, Some(1));
    let resume_gap = reopened
        .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
        .await?
        .ok_or("resumed observation ended before continuity gap")?;
    assert!(matches!(resume_gap.item, EventStreamItem::Gap(gap)
        if gap.reason == EventGapReason::ResumedContinuityUnverified));
    assert!(matches!(
        resume_gap.refresh,
        FolderObservationRefresh::Failed(verysync_sidecar::Error::StateChanged {
            kind: verysync_sidecar::operation::ChangeKind::Generation,
            ..
        })
    ));
    let generation_gap = reopened
        .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
        .await?
        .ok_or("resumed observation ended before native generation gap")?;
    assert!(matches!(generation_gap.item, EventStreamItem::Gap(gap)
        if gap.reason == EventGapReason::EngineStartTimeChanged));
    assert!(matches!(
        generation_gap.refresh,
        FolderObservationRefresh::Read
    ));
    assert_eq!(
        reopened.position().cursor().engine_started_at(),
        Some(new_started_at.as_str())
    );
    assert_eq!(reopened.snapshot().status.local_files, Some(1));
    reopened.close().await?;

    let exit = instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.code == Some(0) && exit.tree_stopped && exit.state_released && !exit.forced);
    assert_eq!(std::fs::read(sample)?, SAMPLE);
    drop(instance);
    root.close()?;
    println!(
        "folder native restart evidence {}",
        json!({
            "owned_new_generation": true,
            "same_logical_device": true,
            "fresh_snapshot_bound_to_real_new_start": true,
            "saved_position_not_advanced_before_gap_delivery": true,
            "ordered_resume_then_restart_gaps": true,
            "synthetic_file_bytes_preserved": true,
            "owned_exit_and_state_release": true,
            "temporary_root_removed": true,
        })
    );
    Ok(())
}

#[tokio::test]
async fn native_shared_snapshots_match_individual_observations_after_a_scan() -> TestResult {
    use verysync_sidecar::folders::{
        FolderObservationGroupOptions, FolderObservationStart, SharedFolderRefresh,
    };
    let root = private_root()?;
    let mut instance = open(root.path()).await?;
    let client = instance.client().clone();
    let ids = [
        FolderId::parse("observed-first")?,
        FolderId::parse("observed-second")?,
    ];
    for id in &ids {
        let path = root.path().join(id.as_str());
        std::fs::create_dir(&path)?;
        std::fs::write(path.join("original.bin"), SAMPLE)?;
        client
            .folders()
            .create(&CreateFolderOptions::new(
                id.clone(),
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(path).unwrap()),
            ))
            .await?;
        collected_files(&client, id).await?;
    }
    let (group, readers) = client
        .folders()
        .observe_many(
            ids.iter().cloned().map(FolderObservationStart::Current),
            FolderObservationGroupOptions::from_events(events()?),
        )
        .await?;
    assert_eq!(readers.len(), ids.len());
    for (reader, id) in readers.iter().zip(&ids) {
        let individual = client.folders().observe(id, None, events()?).await?;
        assert_eq!(reader.position().folder_id(), id);
        assert_eq!(individual.snapshot().status.local_files, Some(1));
        assert_eq!(
            reader.snapshot().snapshot.unwrap().status.local_files,
            individual.snapshot().status.local_files
        );
        individual.close().await?;
    }
    let added = root.path().join(ids[0].as_str()).join("second.bin");
    std::fs::write(&added, SAMPLE)?;
    client.folders().request_scan(&ids[0]).await?;
    tokio::time::timeout(WAIT, async {
        let mut poll = tokio::time::interval(SHORT);
        loop {
            poll.tick().await;
            let state = readers[0].snapshot();
            if matches!(state.refresh, SharedFolderRefresh::Read)
                && state
                    .snapshot
                    .is_some_and(|s| s.status.local_files == Some(2))
            {
                break;
            }
        }
    })
    .await?;
    for (reader, expected) in readers.iter().zip([2, 1]) {
        assert_eq!(
            client
                .folders()
                .status(reader.position().folder_id())
                .await?
                .local_files,
            Some(expected)
        );
        assert_eq!(
            reader.snapshot().snapshot.unwrap().status.local_files,
            Some(expected)
        );
    }
    assert!(group.terminal_error().is_none());
    group.close().await?;
    let exit = instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.code == Some(0) && exit.tree_stopped && exit.state_released && !exit.forced);
    assert_eq!(std::fs::read(added)?, SAMPLE);
    drop(instance);
    root.close()?;
    Ok(())
}
