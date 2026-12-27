//! Actual public event subscriptions against private fixed-baseline engines.

use crate::managed_fixture;
use managed_fixture::{options, TestResult};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;
use verysync_sidecar::{
    folders::CreateFolderOptions, folders::FolderPatch, sync::EventCursor, sync::EventGapReason,
    sync::EventKind, sync::EventSource, sync::EventStreamItem, sync::EventStreamPolicy,
    sync::EventSubscription, Client, FolderId, ManagedInstance, TargetPath,
};

fn fast() -> TestResult<EventStreamPolicy> {
    Ok(EventStreamPolicy::default()
        .poll_interval(verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(20)).unwrap())?)
}
async fn next(stream: &mut EventSubscription) -> TestResult<EventStreamItem> {
    Ok(tokio::time::timeout(Duration::from_secs(15), stream.next())
        .await?
        .ok_or("event stream ended")??)
}
fn credential(state: &Path) -> TestResult<String> {
    let config = crate::setting_dat::read(state)?;
    Ok(crate::setting_dat::credential(&config)?.to_owned())
}
fn identity_hashes(state: &Path) -> TestResult<Vec<Vec<u8>>> {
    ["key.pem", "cert.pem", ".verysync-sidecar-identity"]
        .iter()
        .map(|name| Ok(Sha256::digest(std::fs::read(state.join(name))?).to_vec()))
        .collect()
}
async fn await_kind(stream: &mut EventSubscription, wanted: EventKind) -> TestResult {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let EventStreamItem::Event(event) = next(stream).await? {
                if event.kind == wanted {
                    return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
                }
            }
        }
    })
    .await??;
    Ok(())
}
async fn authenticated(client: &Client, expected: &verysync_sidecar::DeviceId) -> TestResult {
    assert_eq!(&client.system_status().await?.device_id, expected);
    Ok(())
}

#[tokio::test]
async fn actual_changes_unknown_events_and_backpressure_preserve_the_engine_and_data() -> TestResult
{
    let root = tempfile::Builder::new().prefix("vse-").tempdir()?.keep();
    let state = root.join("state");
    let mut owner = ManagedInstance::start(options(&state)?).await?;
    let client = owner.client().clone();
    let identity = client.instance().device_id.clone();
    let current = client.system_status().await?;
    let resume = EventCursor::new(
        EventSource::Standard,
        identity.clone(),
        current.start_time,
        0,
    )
    .unwrap();
    let key = credential(&state)?;
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Standard,
                Some(resume),
            )?,
            fast()?,
        )
        .await?;
    assert!(
        matches!(next(&mut stream).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ResumedContinuityUnverified)
    );
    let mut unknown = false;
    while !unknown {
        if let EventStreamItem::Event(event) = next(&mut stream).await? {
            unknown |= matches!(event.kind, EventKind::Unknown(_));
            assert!(!format!("{event:?}").contains(&key));
        }
    }
    assert!(unknown);
    let path = state.join("synthetic events");
    std::fs::create_dir(&path)?;
    std::fs::write(path.join("sample.bin"), b"synthetic event sample retained")?;
    let sample = Sha256::digest(std::fs::read(path.join("sample.bin"))?);
    let id = FolderId::parse("sidecar-event-sample")?;
    client
        .folders()
        .create(
            &CreateFolderOptions::new(
                id.clone(),
                TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(path.clone()).unwrap(),
                ),
            )
            .paused(true),
        )
        .await?;
    client.folders().set_paused(&id, false).await?;
    client.folders().set_paused(&id, true).await?;
    let mut names = [false; 4];
    let mut secret_payload = false;
    tokio::time::timeout(Duration::from_secs(15), async {
        while !names.iter().all(|v| *v) {
            if let EventStreamItem::Event(event) = next(&mut stream).await? {
                assert!(!format!("{event:?}").contains(&key));
                match event.kind {
                    EventKind::ConfigurationSaved => {
                        names[0] = true;
                        secret_payload |= event.data().to_string().contains(&key);
                    }
                    EventKind::FolderResumed => {
                        names[1] = true;
                        assert_eq!(event.data()["id"], id.as_str());
                    }
                    EventKind::FolderPaused => {
                        names[2] = true;
                        assert_eq!(event.data()["id"], id.as_str());
                    }
                    EventKind::StateChanged => {
                        names[3] = true;
                        assert_eq!(event.data()["folder"], id.as_str());
                    }
                    _ => (),
                }
            }
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    assert!(secret_payload);
    stream.close().await?;
    authenticated(&client, &identity).await?;
    let mut slow = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?.queue_capacity(2)?,
        )
        .await?;
    let unconsumed = slow.cursor().clone();
    client.folders().set_paused(&id, false).await?;
    client.folders().set_paused(&id, true).await?;
    // Observe asynchronous delivery within a deadline, without assuming that
    // configuration readback also means events have already reached subscribers.
    tokio::time::timeout(Duration::from_secs(8), async {
        while slow.buffered_items() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    assert_eq!(slow.buffered_items(), 2);
    assert_eq!(slow.cursor(), &unconsumed);
    let EventStreamItem::Event(first) = next(&mut slow).await? else {
        return Err("queued real event missing".into());
    };
    let EventStreamItem::Event(second) = next(&mut slow).await? else {
        return Err("second queued real event missing".into());
    };
    assert!(
        first.cursor.last_id() > unconsumed.last_id()
            && second.cursor.last_id() > first.cursor.last_id()
    );
    slow.close().await?;
    authenticated(&client, &identity).await?;
    let dropped = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?,
        )
        .await?;
    drop(dropped);
    authenticated(&client, &identity).await?;
    assert_eq!(
        Sha256::digest(std::fs::read(path.join("sample.bin"))?),
        sample
    );
    let exit = crate::lifecycle::shutdown(&mut owner).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(&root)?;
    println!(
        "public event stream evidence: {}",
        json!({"actual_configuration_saved":true,"actual_folder_pause_resume":true,
        "actual_state_changed":true,"actual_unknown_names_retained":true,"actual_secret_payload_hidden_in_debug":true,
        "bounded_queue_observed":true,"unconsumed_cursor_not_advanced":true,"close_and_drop_leave_engine_authenticated":true,
        "sample_sha_retained":true,"actual_normal_tree_exit":true})
    );
    Ok(())
}

#[tokio::test]
async fn real_tail_loss_future_cursor_and_restart_report_gaps_and_resume_explicitly() -> TestResult
{
    let root = tempfile::Builder::new().prefix("vsg-").tempdir()?.keep();
    let state = root.join("state");
    let mut owner = ManagedInstance::start(options(&state)?).await?;
    let client = owner.client().clone();
    let identity = client.instance().device_id.clone();
    let hashes = identity_hashes(&state)?;
    let id = FolderId::parse("sidecar-event-gap")?;
    client
        .folders()
        .create(
            &CreateFolderOptions::new(
                id.clone(),
                TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(state.join("gap sample")).unwrap(),
                ),
            )
            .paused(true),
        )
        .await?;
    let baseline = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?,
        )
        .await?;
    let cursor = baseline.cursor().clone();
    baseline.close().await?;
    for number in 0..4 {
        client
            .folders()
            .update(&id, &FolderPatch::default().label(format!("tail {number}")))
            .await?;
    }
    let mut tail = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Standard,
                Some(cursor),
            )?,
            fast()?.batch_limit(1)?,
        )
        .await?;
    // A small requested tail deliberately discards available intermediate IDs.
    let gap = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let EventStreamItem::Gap(gap) = next(&mut tail).await? {
                if gap.reason == EventGapReason::MissingEvents {
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(gap);
                }
            }
        }
    })
    .await??;
    assert!(gap.resume_from.last_id() > gap.previous.last_id());
    tail.close().await?;
    let future = EventCursor::new(
        EventSource::Standard,
        identity.clone(),
        client.system_status().await?.start_time,
        1_000_000,
    )
    .unwrap();
    let mut ahead = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Standard,
                Some(future),
            )?,
            fast()?,
        )
        .await?;
    assert!(
        matches!(next(&mut ahead).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ResumedContinuityUnverified)
    );
    assert!(
        matches!(next(&mut ahead).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::CursorReset)
    );
    ahead.close().await?;
    authenticated(&client, &identity).await?;
    let policy = fast()?.reconnect_attempts(64)?.reconnect_delay(
        verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(500)).unwrap(),
    )?;
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            policy,
        )
        .await?;
    let first_start = stream.cursor().engine_started_at().map(str::to_owned);
    let exit = crate::lifecycle::shutdown(&mut owner).await?;
    assert!(exit.tree_stopped);
    assert!(
        matches!(next(&mut stream).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ConnectionInterrupted)
    );
    owner
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("restart must reach authenticated readiness");
    let new_start = owner.client().system_status().await?.start_time;
    assert_ne!(new_start, first_start);
    let mut recovered = false;
    let mut generation_gap = false;
    tokio::time::timeout(Duration::from_secs(20), async {
        while !recovered || !generation_gap {
            match next(&mut stream).await? {
                EventStreamItem::Reconnected { .. } => recovered = true,
                EventStreamItem::Gap(g) if g.reason == EventGapReason::EngineStartTimeChanged => {
                    generation_gap = true
                }
                _ => (),
            }
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    assert!(
        owner
            .client()
            .folders()
            .update(&id, &FolderPatch::default().label("after restart"))
            .await?
            .requested_fields_match
    );
    await_kind(&mut stream, EventKind::ConfigurationSaved).await?;
    assert_eq!(stream.cursor().engine_started_at(), new_start.as_deref());
    stream.close().await?;
    authenticated(owner.client(), &identity).await?;
    assert_eq!(identity_hashes(&state)?, hashes);
    let exit = crate::lifecycle::shutdown(&mut owner).await?;
    assert!(exit.tree_stopped && !exit.forced);
    std::fs::remove_dir_all(&root)?;
    println!(
        "public event recovery evidence: {}",
        json!({"actual_tail_gap_observed":true,"future_cursor_reconciled_before_event_request":true,
        "actual_engine_shutdown_observed":true,"actual_transport_interruption_reported":true,"actual_reconnect_observed":true,
        "actual_restart_generation_gap":true,"new_generation_config_event_observed":true,"identity_files_retained":true,
        "subscription_close_leaves_engine_running":true,"actual_final_tree_exit":true})
    );
    Ok(())
}

#[tokio::test]
async fn actual_disk_changes_keep_source_cursors_private_bounded_and_owned() -> TestResult {
    use verysync_sidecar::{folders::FolderScanPatch, folders::FolderState, Error};
    let root = tempfile::Builder::new().prefix("vsd-").tempdir()?.keep();
    let state = root.join("state");
    let mut owner = ManagedInstance::start(options(&state)?).await?;
    let client = owner.client().clone();
    let identity = client.instance().device_id.clone();
    let identity_before = identity_hashes(&state)?;
    let first_interrupted = match client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Disk,
                None,
            )?,
            fast()?.reconnect_attempts(0)?,
        )
        .await
    {
        Ok(empty) => {
            assert_eq!(empty.cursor().source(), &EventSource::Disk);
            assert_eq!(empty.cursor().last_id(), 0);
            empty.close().await?;
            false
        }
        Err(Error::Transport { .. }) => true,
        Err(error) => return Err(error.into()),
    };
    authenticated(&client, &identity).await?;
    let path = root.join("synthetic disk changes");
    std::fs::create_dir(&path)?;
    let id = FolderId::parse("typed-native-disk-changes")?;
    client
        .folders()
        .create(
            &CreateFolderOptions::new(
                id.clone(),
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&path).unwrap()),
            )
            .paused(true),
        )
        .await?;
    client
        .sync()
        .update_scan_configuration(
            &id,
            &FolderScanPatch::default()
                .watcher(false)
                .rescan_interval_seconds(0),
        )
        .await?;
    client.folders().set_paused(&id, false).await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if client.folders().status(&id).await?.state == Some(FolderState::Idle) {
                break Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    let config = std::fs::read(state.join("setting.dat"))?;
    let relative = "synthetic disk event % +.txt";
    std::fs::write(path.join(relative), b"first actual disk event bytes")?;
    client.folders().request_scan(&id).await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let status = client.folders().status(&id).await?;
            if status.state == Some(FolderState::Idle) && status.local_files == Some(1) {
                break Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    let cursor = EventCursor::new(
        EventSource::Disk,
        identity.clone(),
        client.system_status().await?.start_time,
        0,
    )
    .unwrap();
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Disk,
                Some(cursor),
            )?,
            fast()?,
        )
        .await?;
    assert!(
        matches!(next(&mut stream).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ResumedContinuityUnverified&&g.resume_from.source()==&EventSource::Disk)
    );
    let EventStreamItem::Event(event) = next(&mut stream).await? else {
        return Err("actual disk event missing".into());
    };
    assert_eq!(event.kind, EventKind::LocalChangeDetected);
    assert_eq!(event.cursor.source(), &EventSource::Disk);
    assert_eq!(event.data()["folderID"], id.as_str());
    assert_eq!(event.data()["folder"], id.as_str());
    assert_eq!(event.data()["path"], relative);
    assert_eq!(event.data()["action"], "modified");
    assert_eq!(event.data()["type"], "file");
    assert!(event.data()["modifiedBy"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(event.data()["modifiedTime"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(!format!("{event:?} {stream:?}").contains(relative));
    stream.close().await?;
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Disk,
                None,
            )?,
            fast()?.queue_capacity(2)?,
        )
        .await?;
    let before = stream.cursor().clone();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), stream.next())
            .await
            .is_err()
    );
    assert_eq!(stream.cursor(), &before);
    for name in ["second.txt", "third.txt"] {
        std::fs::write(path.join(name), name.as_bytes())?;
    }
    client.folders().request_scan(&id).await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        while stream.buffered_items() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    assert_eq!(stream.buffered_items(), 2);
    assert_eq!(stream.cursor(), &before);
    let mut observed = std::collections::BTreeSet::new();
    let mut last = before.last_id();
    for _ in 0..2 {
        let EventStreamItem::Event(e) = next(&mut stream).await? else {
            return Err("actual queued disk change missing".into());
        };
        assert_eq!(e.kind, EventKind::LocalChangeDetected);
        assert_eq!(e.cursor.source(), &EventSource::Disk);
        assert!(e.cursor.last_id() > last);
        last = e.cursor.last_id();
        observed.insert(
            e.data()["path"]
                .as_str()
                .ok_or("disk path missing")?
                .to_owned(),
        );
    }
    assert_eq!(
        observed,
        std::collections::BTreeSet::from(["second.txt".to_owned(), "third.txt".to_owned()])
    );
    stream.close().await?;
    authenticated(&client, &identity).await?;
    assert!(
        std::fs::read(state.join("setting.dat"))? == config,
        "private settings mismatch"
    );
    assert_eq!(identity_hashes(&state)?, identity_before);
    assert_eq!(
        std::fs::read(path.join(relative))?,
        b"first actual disk event bytes"
    );
    for name in ["second.txt", "third.txt"] {
        assert_eq!(std::fs::read(path.join(name))?, name.as_bytes());
    }
    let exit = crate::lifecycle::shutdown(&mut owner).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!("actual_disk_events=3 initial_empty_native_response_interrupted={first_interrupted} distinct_disk_cursor=true actual_local_change_payload=true source_bound_resume=true initial_error_not_retried=true bounded_queue_observed=true unconsumed_cursor_not_advanced=true cancelled_next_preserves_stream=true close_leaves_core_authenticated=true identity_configuration_and_three_files_preserved=true normal_owned_exit=true");
    Ok(())
}

#[tokio::test]
async fn actual_event_name_filters_select_native_types_and_independent_buffers() -> TestResult {
    use verysync_sidecar::{sync::EventFilter, Error};
    async fn prime(client: &Client, filter: EventFilter) -> TestResult<bool> {
        match client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::new(
                    verysync_sidecar::sync::EventSource::Filtered(filter),
                    None,
                )?,
                fast()?,
            )
            .await
        {
            Ok(stream) => {
                assert_eq!(stream.cursor().last_id(), 0);
                stream.close().await?;
                Ok(false)
            }
            Err(Error::Transport { .. }) => Ok(true),
            Err(error) => Err(error.into()),
        }
    }
    async fn from_start(client: &Client, filter: EventFilter) -> TestResult<EventSubscription> {
        let cursor = EventCursor::new(
            EventSource::Filtered(filter.clone()),
            client.instance().device_id.clone(),
            client.system_status().await?.start_time,
            0,
        )
        .unwrap();
        Ok(client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::new(
                    verysync_sidecar::sync::EventSource::Filtered(filter),
                    Some(cursor),
                )?,
                fast()?,
            )
            .await?)
    }
    let root = tempfile::Builder::new().prefix("vsf-").tempdir()?.keep();
    let state = root.join("core");
    let mut owner = ManagedInstance::start(options(&state)?).await?;
    let client = owner.client().clone();
    let identity = client.instance().device_id.clone();
    let hashes = identity_hashes(&state)?;
    let key = credential(&state)?;
    let saved = EventFilter::from_set([EventKind::ConfigurationSaved])?;
    let paused = EventFilter::from_set([EventKind::FolderPaused])?;
    let union = EventFilter::from_set([EventKind::StateChanged, EventKind::ConfigurationSaved])?;
    let mut interrupted = 0;
    for filter in [&saved, &paused, &union] {
        interrupted += usize::from(prime(&client, filter.clone()).await?);
    }
    let path = root.join("synthetic filtered events");
    std::fs::create_dir(&path)?;
    std::fs::write(path.join("sentinel.txt"), b"retained filtered event bytes")?;
    let id = FolderId::parse("typed-native-event-name-filter")?;
    client
        .folders()
        .create(
            &CreateFolderOptions::new(
                id.clone(),
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&path).unwrap()),
            )
            .paused(true),
        )
        .await?;
    client.folders().set_paused(&id, false).await?;
    client.folders().set_paused(&id, true).await?;
    let mut saved_stream = from_start(&client, saved.clone()).await?;
    let mut paused_stream = from_start(&client, paused.clone()).await?;
    let mut union_stream = from_start(&client, union.clone()).await?;
    for stream in [&mut saved_stream, &mut paused_stream, &mut union_stream] {
        assert!(
            matches!(next(stream).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ResumedContinuityUnverified)
        );
    }
    let mut selected = 0;
    tokio::time::timeout(Duration::from_secs(15), async {
        while selected < 3 {
            match next(&mut saved_stream).await? {
                EventStreamItem::Event(e) => {
                    assert_eq!(e.kind, EventKind::ConfigurationSaved);
                    assert_eq!(e.cursor.source(), &EventSource::Filtered(saved.clone()));
                    assert!(!format!("{e:?}").contains(&key));
                    selected += 1;
                }
                other => return Err(format!("unexpected native filtered item: {other:?}").into()),
            }
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    let mut paused_seen = false;
    tokio::time::timeout(Duration::from_secs(15), async {
        while !paused_seen {
            if let EventStreamItem::Event(e) = next(&mut paused_stream).await? {
                assert_eq!(e.kind, EventKind::FolderPaused);
                assert_eq!(e.data()["id"], id.as_str());
                assert_eq!(e.cursor.source(), &EventSource::Filtered(paused.clone()));
                paused_seen = true;
            }
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    let mut union_seen = [false; 2];
    tokio::time::timeout(Duration::from_secs(15), async {
        while !union_seen.iter().all(|v| *v) {
            if let EventStreamItem::Event(e) = next(&mut union_stream).await? {
                assert_eq!(e.cursor.source(), &EventSource::Filtered(union.clone()));
                match e.kind {
                    EventKind::ConfigurationSaved => union_seen[0] = true,
                    EventKind::StateChanged => union_seen[1] = true,
                    _ => return Err("native union filter admitted an unselected type".into()),
                }
            }
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    let saved_cursor = saved_stream.cursor().clone();
    let paused_cursor = paused_stream.cursor().clone();
    let union_cursor = union_stream.cursor().clone();
    assert_ne!(saved_cursor.source(), paused_cursor.source());
    assert_ne!(saved_cursor.source(), union_cursor.source());
    saved_stream.close().await?;
    paused_stream.close().await?;
    union_stream.close().await?;
    let equivalent = EventFilter::from_set([
        EventKind::ConfigurationSaved,
        EventKind::StateChanged,
        EventKind::ConfigurationSaved,
    ])?;
    assert_eq!(equivalent, union);
    let mut resumed = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Filtered(equivalent),
                Some(union_cursor),
            )?,
            fast()?,
        )
        .await?;
    assert!(
        matches!(next(&mut resumed).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ResumedContinuityUnverified)
    );
    resumed.close().await?;
    assert!(matches!(
        client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::new(
                    verysync_sidecar::sync::EventSource::Filtered(paused),
                    Some(saved_cursor)
                )?,
                fast()?
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    authenticated(&client, &identity).await?;
    assert!(client.folders().get(&id).await?.paused);
    assert_eq!(
        std::fs::read(path.join("sentinel.txt"))?,
        b"retained filtered event bytes"
    );
    assert_eq!(identity_hashes(&state)?, hashes);
    let configuration = std::fs::read(state.join("setting.dat"))?;
    let closed = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Filtered(saved),
                None,
            )?,
            fast()?,
        )
        .await?;
    closed.close().await?;
    assert!(
        std::fs::read(state.join("setting.dat"))? == configuration,
        "private settings mismatch"
    );
    let exit = crate::lifecycle::shutdown(&mut owner).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!("actual_native_event_filters=3 actual_config_saved_only_events={selected} actual_folder_paused_only=true actual_union_saved_and_state=true independent_source_bound_cursors=true canonical_reordered_duplicate_resume=true cross_filter_resume_rejected=true initial_empty_response_interruptions={interrupted} explicit_initial_errors_no_retry=true secret_payload_debug_hidden=true identity_configuration_and_sentinel_preserved=true normal_owned_exit=true");
    Ok(())
}
