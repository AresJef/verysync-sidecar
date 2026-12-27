//! Fixed-workload driver used by the external production resource observer.

use super::{
    download_failure_diagnostics::DownloadAttempt, managed_fixture::options, resource_faults,
    resource_fixture, verified_file_download,
};
#[allow(dead_code)]
#[path = "../common/private_fixture_directory.rs"]
mod private_fixture_directory;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::Instant;
use verysync_sidecar::{
    files::ResourcePath, files::VerifiedDownloadOptions, managed::apply_state_copy_cleanup,
    managed::preview_state_copy_cleanup, managed::StateBackup, managed::StateBackupOptions,
    managed::StateCopyPolicy, operation::OperationDiagnostics, raw::RawMethod, raw::RawRequest,
    raw::RequestEffect, sync::EventStreamPolicy, ApiKey, DeviceId, ManagedInstance,
    OperationOptions,
};

type TestResult<T = ()> = super::TestResult<T>;
const NAMES: [&str; 4] = ["empty", "small", "medium", "large"];
const SIZES: [u64; 4] = [0, 8 * 1024, 1024 * 1024, 16 * 1024 * 1024];

#[derive(Clone, Copy)]
struct RunMode {
    rounds: u8,
    warmup: Duration,
    active: Duration,
    faults: Duration,
    idle: Duration,
    backup_every: u8,
    cooldown: Duration,
}

impl RunMode {
    fn parse(scope: &str) -> TestResult<Self> {
        let value = match scope {
            "smoke" => (1, 2, 20, 25, 35, 1, 2),
            "calibration" => (3, 1200, 600, 600, 600, 3, 300),
            "diagnostic" => (3, 960, 30, 35, 120, 3, 120),
            "hosted" => (8, 1200, 600, 600, 600, 4, 300),
            "local" => (48, 1200, 600, 600, 600, 4, 300),
            _ => return Err("unknown continuous-run scope".into()),
        };
        Ok(Self {
            rounds: value.0,
            warmup: Duration::from_secs(value.1),
            active: Duration::from_secs(value.2),
            faults: Duration::from_secs(value.3),
            idle: Duration::from_secs(value.4),
            backup_every: value.5,
            cooldown: Duration::from_secs(value.6),
        })
    }
}

struct Journal(File);

impl Journal {
    fn log(&mut self, event: impl FnOnce() -> Value) -> TestResult {
        // Measure the workload before allocating the event-specific JSON.
        let (bytes, allocations) = crate::heap_observation::snapshot();
        let mut record = event();
        let unix_time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        record["unix_ns"] = json!(unix_time.as_nanos() as u64);
        record["live_rust_requested_bytes"] = json!(bytes);
        record["live_rust_allocations"] = json!(allocations);
        if let Some(ns) = crate::heap_observation::monotonic_ns() {
            record["monotonic_ns"] = json!(ns);
        }
        serde_json::to_writer(&mut self.0, &record)?;
        self.0.write_all(b"\n")?;
        self.0.sync_all()?;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "runs only through the explicitly selected and independently monitored continuous scope"]
async fn production_reliability_continuous() -> TestResult {
    let root = PathBuf::from(
        std::env::var_os("VERYSYNC_CONTINUOUS_ROOT")
            .ok_or("explicit private continuous-run root required")?,
    );
    let scope = std::env::var("VERYSYNC_CONTINUOUS_SCOPE")?;
    let mode = RunMode::parse(&scope)?;
    assert!(root.is_absolute() && fs::symlink_metadata(&root)?.is_dir());
    for directory in [
        "staging",
        "coredata",
        "backups",
        "witnesses",
        "receipts",
        "cache",
        "instruments",
    ] {
        fs::create_dir(root.join(directory))?;
    }
    private_fixture_directory::protect_directory(&root.join("backups"))?;
    let evidence = root.join("instruments");
    let mut journal = Journal(
        File::options()
            .create_new(true)
            .write(true)
            .open(evidence.join("events.jsonl"))?,
    );
    let mut core = ManagedInstance::start(options(&root.join("coredata").join("c"))?).await?;
    let checkout = core.client().instance().device_id.clone();
    let pid = core.process_id();
    let result = exercise(&core, &root, &scope, mode, &mut journal).await;
    if let Err(error) = &result {
        journal.log(|| json!({"event":"first_failure", "description":error.to_string()}))?;
    }
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert_eq!(core.process_id(), pid);
    assert_eq!(core.client().instance().device_id, checkout);
    journal.log(|| {
        json!({
            "event": "exit", "complete":result.as_ref().ok().copied(),
            "same_main_pid":core.process_id() == pid,
            "clean":exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0)
        })
    })?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    result.map(|_| ())
}

async fn exercise(
    core: &ManagedInstance,
    root: &Path,
    scope: &str,
    mode: RunMode,
    journal: &mut Journal,
) -> TestResult<bool> {
    let volumes = core.client().files().resource_volumes().await?;
    let (profile, remote, _) = resource_fixture::owned_base(core, &volumes)?;
    let core_state = root.join("coredata").join("c");
    let history_wal = core_state.join("history").join("recent.db-wal");
    let index_wal = core_state.join("index-v2").join("main.db-wal");
    let mut fixtures = Vec::new();
    for (&name, bytes) in NAMES.iter().zip(SIZES) {
        let file = profile.join(format!("stability-{name}.bin"));
        let (pattern, sha256) = resource_faults::write_pattern(&file, bytes)?;
        fixtures.push((pattern, sha256));
    }
    let secret = owned_key(core).await?;
    let engine_sha256 = std::env::var("VERYSYNC_TEST_BINARY_SHA256")?;
    let sdk_image = std::env::current_exe()?;
    let sdk_sha256 = hash_file(&sdk_image)?;
    let hashes = fixtures.iter().map(|(_, hash)| hash).collect::<Vec<_>>();
    journal.log(|| json!({"event": "ready", "scope":scope,
        "sdk_pid":std::process::id(), "engine_pid":core.process_id(),
        "sdk_image_sha256":sdk_sha256, "engine_sha256":engine_sha256,
        "files":NAMES, "sizes":SIZES, "sha256":hashes, "rounds":mode.rounds,
        "warmup_s":mode.warmup.as_secs(), "active_s":mode.active.as_secs(),
        "faults_s":mode.faults.as_secs(), "idle_s":mode.idle.as_secs(), "cooldown_s":mode.cooldown.as_secs(),
    }))?;
    let start_wait = Instant::now() + Duration::from_secs(30);
    while !root.join("go").is_file() {
        if root.join("stop").is_file() {
            return Ok(false);
        }
        if Instant::now() >= start_wait {
            return Err("external sampler did not authorize the test start".into());
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let clock = Instant::now();
    journal.log(|| json!({"event":"warmup", "elapsed_ms":0}))?;
    if scope == "diagnostic" {
        let touched = crate::heap_observation::control();
        journal.log(
            || json!({"event":"independent_heap_control","before_touch_and_after_release":touched}),
        )?;
    }
    let mut standby = None;
    if scope != "smoke" {
        // Retire the initial snapshot so the two measured copies both contain
        // state from reopen, as they will after the periodic backup rotates.
        for seed in [0, 49, 50] {
            let result = tokio::time::timeout_at(
                clock + mode.warmup,
                backup_round(root, seed, &mut standby),
            )
            .await??;
            journal.log(|| {
                json!({"event":"warmup_backup","round":seed,
                "elapsed_ms":elapsed(clock),"result":result})
            })?;
        }
        // Give both processes the same real operation mix before measuring
        // residency. These effects are separate from the scored round count.
        for (number, offset) in [60, 200, 340, 480, 620, 760].into_iter().enumerate() {
            if !hold_until(root, clock + Duration::from_secs(offset), clock, journal).await? {
                return Ok(false);
            }
            let normal = tokio::time::timeout_at(
                clock + Duration::from_secs(offset + 35),
                active_work(
                    core,
                    &remote,
                    root,
                    &secret,
                    &core.client().instance().device_id,
                    &fixtures,
                    ("warmup", number as u8 + 1),
                ),
            )
            .await??;
            if !hold_until(
                root,
                clock + Duration::from_secs(offset + 35),
                clock,
                journal,
            )
            .await?
            {
                return Ok(false);
            }
            let faults = tokio::time::timeout_at(
                clock + Duration::from_secs(offset + 80),
                fault_work(core, &profile, &remote, &root.join("staging")),
            )
            .await??;
            assert_eq!(fs::read_dir(root.join("staging"))?.count(), 0);
            journal.log(|| {
                json!({"event":"warmup_effects","round":number + 1,
                "elapsed_ms":elapsed(clock),"normal":normal,"faults":faults})
            })?;
        }
    }
    if !hold_until(root, clock + mode.warmup, clock, journal).await? {
        return Ok(false);
    }
    for round in 1..=mode.rounds {
        let phase =
            clock + mode.warmup + (mode.active + mode.faults + mode.idle) * u32::from(round - 1);
        let stop = phase + mode.active;
        journal.log(|| json!({"event":"active","round":round,"elapsed_ms":elapsed(clock)}))?;
        let sentinel = core.client().instance().device_id.clone();
        let normal = tokio::time::timeout_at(
            stop,
            active_work(
                core,
                &remote,
                root,
                &secret,
                &sentinel,
                &fixtures,
                ("active", round),
            ),
        )
        .await??;
        journal.log(|| json!({"event":"active_effects","round":round,"result":normal,"elapsed_ms":elapsed(clock)}))?;
        drop(normal);
        if !hold_until(root, stop, clock, journal).await? {
            return Ok(false);
        }
        journal.log(|| json!({"event":"faults","round":round,"elapsed_ms":elapsed(clock)}))?;
        let faults_stop = stop + mode.faults;
        let faults = tokio::time::timeout_at(
            faults_stop,
            fault_work(core, &profile, &remote, &root.join("staging")),
        )
        .await??;
        journal.log(|| json!({"event":"fault_effects","round":round,"result":faults,"elapsed_ms":elapsed(clock)}))?;
        drop(faults);
        if !hold_until(root, faults_stop, clock, journal).await? {
            return Ok(false);
        }
        journal.log(|| json!({"event":"idle","round":round,"elapsed_ms":elapsed(clock)}))?;
        if round % mode.backup_every == 0 {
            let backup = tokio::time::timeout_at(
                faults_stop + mode.idle,
                backup_round(root, round, &mut standby),
            )
            .await??;
            journal.log(||
                json!({"event":"backup","round":round,"result":backup,"elapsed_ms":elapsed(clock)}),
            )?;
        }
        if !hold_until(root, faults_stop + mode.idle, clock, journal).await? {
            return Ok(false);
        }
        assert_eq!(fs::read_dir(root.join("staging"))?.count(), 0);
        assert_eq!(core.client().instance().device_id, sentinel);
        drop(sentinel);
        let history_frame = wal_frame_bytes(&history_wal)?;
        let index_frame = wal_frame_bytes(&index_wal)?;
        journal.log(|| json!({"event":"round_complete","round":round,"elapsed_ms":elapsed(clock),
            "staging_empty":true, "primary_identity_unchanged":true,
            "history_wal_frame_bytes":history_frame,
            "index_wal_frame_bytes":index_frame,
            "log_health":core.log_health().map(|state| json!({"failed":state.failed_truncations,
                "successful":state.successful_truncations,"last_attempt_succeeded":state.last_attempt_succeeded})),
        }))?;
    }
    let formal_end =
        clock + mode.warmup + (mode.active + mode.faults + mode.idle) * u32::from(mode.rounds);
    journal.log(|| json!({"event":"cooldown","elapsed_ms":elapsed(clock)}))?;
    if !hold_until(root, formal_end + mode.cooldown, clock, journal).await? {
        return Ok(false);
    }
    journal.log(|| json!({"event":"cooldown_complete","elapsed_ms":elapsed(clock)}))?;
    Ok(true)
}

async fn fault_work(
    core: &ManagedInstance,
    profile: &Path,
    remote: &ResourcePath,
    staging: &Path,
) -> TestResult<Value> {
    let mut outcomes =
        verified_file_download::continuous_download_faults(core, profile, remote, staging).await?;
    let mutation = super::production_upload_fault::run(core, profile, remote, staging).await?;
    outcomes
        .as_array_mut()
        .ok_or("expected download fault evidence")?
        .push(mutation);
    Ok(outcomes)
}

fn wal_frame_bytes(path: &Path) -> TestResult<Option<u32>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if file.metadata()?.len() == 0 {
        return Ok(None);
    }
    let mut header = [0; 12];
    file.read_exact(&mut header)?;
    let magic = u32::from_be_bytes(header[0..4].try_into()?);
    let version = u32::from_be_bytes(header[4..8].try_into()?);
    let page_size = u32::from_be_bytes(header[8..12].try_into()?);
    assert!(matches!(magic, 0x377f0682 | 0x377f0683) && version == 3007000);
    assert!((512..=65536).contains(&page_size) && page_size.is_power_of_two());
    Ok(Some(page_size + 24))
}

async fn active_work(
    core: &ManagedInstance,
    remote: &ResourcePath,
    root: &Path,
    secret: &ApiKey,
    identity: &DeviceId,
    fixtures: &[(Vec<u8>, [u8; 32])],
    (phase, round): (&'static str, u8),
) -> TestResult<Value> {
    for _ in 0..80 {
        assert_eq!(&core.client().system_status().await?.device_id, identity);
    }
    for _ in 0..4 {
        let borrowed = core
            .client()
            .admin()
            .reconnect_with_api_key(secret.clone())
            .await?;
        assert_eq!(&borrowed.instance().device_id, identity);
    }
    for _ in 0..2 {
        let (first, second) = tokio::try_join!(
            core.client().sync().subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::default(),
                EventStreamPolicy::default()
            ),
            core.client().sync().subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::default(),
                EventStreamPolicy::default()
            ),
        )?;
        first.close().await?;
        second.close().await?;
    }
    let mut downloads = tokio::task::JoinSet::new();
    for ((&name, size), (pattern, hash)) in NAMES.iter().zip(SIZES).zip(fixtures) {
        let client = core.client().clone();
        let remote = remote
            .clone()
            .child(&verysync_sidecar::files::PathSegment::parse(&format!(
                "stability-{name}.bin"
            ))?)?;
        let output = root.join("staging").join(name);
        let pattern = pattern.clone();
        let expected = *hash;
        let operation = format!("{phase}-{round:02}-{name}");
        let receipt_path = root
            .join("instruments")
            .join(format!("download-{operation}.jsonl"));
        downloads.spawn(async move {
            let budget = Duration::from_secs(25);
            let attempt = DownloadAttempt { operation: &operation, phase, file: name, budget };
            let mut receipt = File::options().create_new(true).write(true).open(&receipt_path)?;
            attempt.record_start(&mut receipt)?;
            let clock = Instant::now();
            let diagnostics = OperationDiagnostics::new();
            let result = client
                .files().download_file_and_verify(
                    &remote,
                    &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                    VerifiedDownloadOptions::with_operation(
                        verysync_sidecar::ByteLimit::new(size.max(1)).unwrap(),
                        OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(budget).unwrap()).with_diagnostics(diagnostics.clone()),
                    )
                    .expected_sha256(expected),
                )
                .await;
            attempt.record_end(&mut receipt, clock.elapsed(), &result, &diagnostics, &output, None, None)?;
            drop(receipt);
            let report = result?;
            assert!(report.cleanup_error.is_none());
            assert_eq!(report.data_requests, 1);
            if report.completed.as_ref().map(|file| (file.bytes, file.sha256))
                != Some((size, expected))
            {
                let error = report.error.as_ref().map(|error| {
                    if let verysync_sidecar::Error::LocalIo { operation, source, .. } = error {
                        format!("{operation} ({:?}, code {:?})", source.kind(), source.raw_os_error())
                    } else {
                        error.to_string()
                    }
                });
                return Err(format!(
                    "{name}: verified download outcome {:?}; {} staged bytes; {} data requests; error {error:?}",
                    report.completion(), report.staged_bytes, report.data_requests
                ).into());
            }
            assert_eq!(
                resource_faults::verify_pattern(&output, &pattern, size)?,
                (size, expected)
            );
            fs::remove_file(output)?;
            fs::remove_file(&receipt_path)?;
            TestResult::Ok(json!({"file":name, "bytes":size, "sha256":expected, "data_requests":1}))
        });
    }
    let mut files = Vec::new();
    let mut first_failure = None;
    while let Some(result) = downloads.join_next().await {
        match result.map_err(Into::into).and_then(|result| result) {
            Ok(file) => files.push(file),
            Err(error) => {
                first_failure.get_or_insert(error);
            }
        }
    }
    if let Some(error) = first_failure {
        return Err(error);
    }
    files.sort_by(|lhs, rhs| lhs["file"].as_str().cmp(&rhs["file"].as_str()));
    Ok(json!({"status_reads":80,"borrowed_reconnects":4,"subscription_closes":4,"files":files}))
}

async fn owned_key(core: &ManagedInstance) -> TestResult<ApiKey> {
    let response = core
        .client()
        .raw_request(RawRequest::new(
            RawMethod::Get,
            ["rest", "config", "gui"],
            RequestEffect::ReadOnly,
        )?)
        .await?;
    assert_eq!(response.status(), 200);
    let config: Value = serde_json::from_slice(response.body_bytes())?;
    Ok(ApiKey::new(
        config["apiKey"]
            .as_str()
            .ok_or("private fixture key missing")?,
    )?)
}

async fn backup_round(
    root: &Path,
    round: u8,
    previous: &mut Option<DeviceId>,
) -> TestResult<Value> {
    let timeout = Duration::from_secs(20);
    let state = root.join("coredata").join("secondary");
    let mut second = ManagedInstance::start(options(&state)?).await?;
    let id = second.client().instance().device_id.clone();
    let pid = second.process_id();
    if let Some(previous) = previous {
        assert_eq!(&id, previous);
    }
    *previous = Some(id.clone());
    let sentinel = state.join("isolated-backup-sentinel");
    fs::write(&sentinel, b"fixed production resource fixture")?;
    let exit = second
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    let backups = root.join("backups");
    let newest = backups.join(format!("round-{round:02}"));
    let saved = second
        .backup_state(StateBackupOptions::new(
            verysync_sidecar::LocalAbsolutePath::parse(&newest).unwrap(),
        )?)
        .await?;
    let pin = saved.info().manifest_sha256;
    let reopened = StateBackup::open(
        verysync_sidecar::LocalAbsolutePath::parse(&newest).unwrap(),
        pin,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    let restore_path = root.join("witnesses").join(format!("round-{round:02}"));
    let verified = reopened
        .verify_recovery(
            verysync_sidecar::LocalAbsolutePath::parse(&restore_path).unwrap(),
            verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
        )
        .await?;
    assert_eq!(verified.device_id(), &id);
    assert_eq!(
        fs::read(verified.restored().join("isolated-backup-sentinel"))?,
        fs::read(sentinel)?
    );
    let mut policy = StateCopyPolicy::new();
    policy = policy.max_copies(2);
    let preview = preview_state_copy_cleanup(
        verysync_sidecar::LocalAbsolutePath::parse(&backups).unwrap(),
        policy,
        Some(&verified),
        verysync_sidecar::managed::InventoryLimit::new(32)?,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    let cleaned = apply_state_copy_cleanup(
        preview,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    assert!(cleaned.error.is_none() && cleaned.preserved == 0);
    let mut retained = Vec::new();
    for entry in fs::read_dir(&backups)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            retained.push(
                entry
                    .file_name()
                    .into_string()
                    .map_err(|_| "unexpected snapshot name")?,
            );
        }
    }
    retained.sort_unstable();
    let readback = verified.verified_files();
    fs::remove_dir_all(restore_path)?;
    Ok(
        json!({"normal_secondary_exit":true,"secondary_pid":pid,"pin":pin,"verified_files":readback.0,
        "verified_bytes":readback.1,"backup_removals":cleaned.removed,"sentinel_equal":true,
        "retained_snapshots":retained,
        "manifest_bytes":fs::metadata(newest.join("manifest.json"))?.len(),
        "copy_owner_bytes":fs::metadata(newest.join(".verysync-sidecar-copy-owner"))?.len()}),
    )
}

fn hash_file(path: &Path) -> TestResult<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hasher.finalize().into())
}

fn elapsed(clock: Instant) -> u64 {
    clock.elapsed().as_millis() as u64
}

async fn hold_until(
    root: &Path,
    end: Instant,
    clock: Instant,
    journal: &mut Journal,
) -> TestResult<bool> {
    loop {
        if root.join("stop").is_file() {
            journal.log(|| json!({"event":"stop_requested", "elapsed_ms":elapsed(clock)}))?;
            return Ok(false);
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(true);
        }
        journal.log(|| json!({"event":"heartbeat", "elapsed_ms":elapsed(clock)}))?;
        tokio::time::sleep(left.min(Duration::from_secs(10))).await;
    }
}
