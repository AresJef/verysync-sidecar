//! HTTP contracts for independent readers of a shared folder observation.
use super::*;
use std::collections::BTreeSet;
use verysync_sidecar::folders::{
    FolderObservationGroup, FolderObservationGroupOptions,
    FolderObservationStart::{self, Current, Resume},
    SharedFolderObservation, SharedFolderRefresh, SharedFolderResyncOutcome,
};
use EventGapReason::*;

fn policy(capacity: usize) -> TestResult<FolderObservationGroupOptions> {
    Ok(FolderObservationGroupOptions::from_events(options()?)
        .ring_capacity(capacity)?
        .refresh_coalesce_window(verysync_sidecar::NonZeroTimeout::new(INTERVAL).unwrap())?)
}

fn batch_reads(script: &Script) -> usize {
    script
        .state
        .lock()
        .unwrap()
        .reads
        .iter()
        .filter(|path| *path == "/rest/batch/db/status")
        .count()
}

async fn item(reader: &mut SharedFolderObservation) -> TestResult<Arc<EventStreamItem>> {
    Ok(reader
        .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
        .await?
        .ok_or("reader ended")??)
}

async fn event(reader: &mut SharedFolderObservation, id: u64) -> TestResult {
    let next = item(reader).await?;
    assert!(
        matches!(&*next, EventStreamItem::Event(e) if e.cursor.last_id() == id),
        "{next:?}"
    );
    assert_eq!(reader.position().cursor().last_id(), id);
    Ok(())
}

async fn gap(reader: &mut SharedFolderObservation, reason: EventGapReason, id: u64) -> TestResult {
    let before = reader.position().cursor().clone();
    let next = item(reader).await?;
    let EventStreamItem::Gap(gap) = &*next else {
        return Err("expected gap".into());
    };
    assert_eq!(gap.reason, reason);
    assert_eq!(gap.previous, before);
    assert_eq!(gap.resume_from.last_id(), id);
    assert_eq!(&gap.resume_from, reader.position().cursor());
    Ok(())
}

fn resume(id: u64, generation: &str) -> TestResult<FolderObservationStart> {
    Ok(Resume(serde_json::from_value(json!({
        "folder":SELECTED, "peer":null,
        "cursor":{"source":"Standard","device_id":ID,"engine_started_at":generation,"last_id":id}
    }))?))
}

#[tokio::test]
async fn mixed_positions_replay_each_hole_then_join_the_same_live_stream() -> TestResult {
    let origin = Origin::start().await?;
    origin.script.record(5, OTHER, 1);
    // Head 5, then a retained tail extending to 8 with holes at 3 and 6.
    let tail = [2, 4, 5, 7, 8].map(|id| {
        json!({"id":id,"type":"StateChanged",
        "time":"2026-11-27T00:00:00Z","data":{"folder":OTHER}})
    });
    origin.script.state.lock().unwrap().startup_tail = Some(tail.into());
    let same = |id| resume(id, "unchanged-start");
    let starts = [
        Current(FolderId::parse(OTHER)?),
        resume(2, "previous")?,
        same(1)?,
        same(5)?,
        same(7)?,
        same(9)?,
    ];
    let (group, mut readers) = origin
        .client
        .folders()
        .observe_many(starts, policy(16)?)
        .await?;
    assert_eq!(readers.len(), 6);
    assert_eq!(readers[0].position().folder_id().as_str(), OTHER);
    assert_eq!(readers[0].position().cursor().last_id(), 8);
    for (reader, id) in readers[1..].iter_mut().zip([2, 1, 5, 7, 9]) {
        assert_eq!(reader.position().folder_id().as_str(), SELECTED);
        assert_eq!(
            reader.snapshot().snapshot.unwrap().trigger_cursor.last_id(),
            8
        );
        gap(reader, ResumedContinuityUnverified, id).await?;
    }
    gap(&mut readers[1], EngineStartTimeChanged, 8).await?;
    event(&mut readers[2], 2).await?;
    gap(&mut readers[2], MissingEvents, 3).await?;
    event(&mut readers[2], 4).await?;
    event(&mut readers[2], 5).await?;
    gap(&mut readers[4], CursorReset, 5).await?;
    for reader in &mut readers[2..5] {
        gap(reader, MissingEvents, 6).await?;
        event(reader, 7).await?;
        event(reader, 8).await?;
    }
    gap(&mut readers[5], CursorReset, 8).await?;
    let handoff = readers[0].position().cursor().clone();
    origin.script.record(9, OTHER, 2);
    for reader in &mut readers {
        assert_eq!(reader.position().cursor(), &handoff);
        event(reader, 9).await?;
    }
    group.close().await?;
    origin.finish_for(true).await?;
    Ok(())
}

#[tokio::test]
async fn startup_rejects_a_nonempty_tail_ending_before_the_head() -> TestResult {
    let origin = Origin::start().await?;
    origin.script.record(5, OTHER, 1);
    let tail = [2, 4].map(|id| {
        json!({
            "id":id, "type":"StateChanged", "time":"2026-11-27T00:00:00Z",
            "data":{"folder":OTHER}
        })
    });
    origin.script.state.lock().unwrap().startup_tail = Some(tail.into());
    let starts = [
        Current(FolderId::parse(OTHER)?),
        resume(1, "unchanged-start")?,
        resume(5, "unchanged-start")?,
    ];
    let result = origin
        .client
        .folders()
        .observe_many(starts, policy(4)?)
        .await;
    assert!(matches!(result, Err(Error::InvalidResponse { .. })));
    origin.quiet_window().await?;
    let reads = origin.script.reads();
    let polls: Vec<_> = reads
        .iter()
        .filter(|path| path.starts_with("/rest/events?"))
        .collect();
    assert_eq!(polls.len(), 2);
    for (path, since) in polls.iter().zip(["0", "1"]) {
        let url = url::Url::parse(&format!("http://localhost{path}"))?;
        assert!(url
            .query_pairs()
            .any(|(key, value)| key == "since" && value == since));
    }
    assert!(!reads.iter().any(|path| path == "/rest/batch/db/status"));
    origin.finish_for(true).await?;
    Ok(())
}

#[tokio::test]
async fn unavailable_tail_reports_only_the_uncovered_interval() -> TestResult {
    let origin = Origin::start().await?;
    origin.script.record(5, OTHER, 1);
    origin.script.state.lock().unwrap().startup_tail = Some(vec![]);
    let starts = [resume(1, "unchanged-start")?, resume(5, "unchanged-start")?];
    let (group, mut readers) = origin
        .client
        .folders()
        .observe_many(starts, policy(4)?)
        .await?;
    gap(&mut readers[0], ResumedContinuityUnverified, 1).await?;
    gap(&mut readers[0], BatchUnavailable, 5).await?;
    gap(&mut readers[1], ResumedContinuityUnverified, 5).await?;
    origin.script.record(6, OTHER, 2);
    for reader in &mut readers {
        event(reader, 6).await?;
    }
    group.close().await?;
    origin.finish_for(true).await?;
    Ok(())
}

async fn overflow(
    origin: &Origin,
) -> TestResult<(
    FolderObservationGroup,
    SharedFolderObservation,
    SharedFolderObservation,
)> {
    let start = Current(FolderId::parse(SELECTED)?);
    let (group, readers) = origin
        .client
        .folders()
        .observe_many([start.clone(), start], policy(1)?)
        .await?;
    let [slow, mut fast] = readers.try_into().unwrap();
    for id in 2..=3 {
        origin.script.record(id, OTHER, id);
        event(&mut fast, id).await?;
    }
    Ok((group, slow, fast))
}

async fn lagged(
    origin: &Origin,
) -> TestResult<(
    FolderObservationGroup,
    SharedFolderObservation,
    SharedFolderObservation,
)> {
    let (group, mut slow, fast) = overflow(origin).await?;
    gap(&mut slow, SubscriberLagged, 1).await?;
    assert!(slow.needs_resync());
    assert!(slow.next().await.is_none());
    assert!(slow
        .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
        .await?
        .is_none());
    assert!(!fast.needs_resync());
    Ok((group, slow, fast))
}

#[tokio::test]
async fn lag_precedes_terminal_error_unless_pause_already_returned_none() -> TestResult {
    for already_paused in [false, true] {
        let origin = Origin::start().await?;
        let (group, mut slow, mut fast) = if already_paused {
            lagged(&origin).await?
        } else {
            overflow(&origin).await?
        };
        let previous = slow.position().clone();
        origin.script.state.lock().unwrap().unauthorized = true;
        let cause = fast
            .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
            .await?
            .unwrap()
            .unwrap_err();
        assert!(matches!(*cause, Error::Authentication { status: 401, .. }));
        assert!(Arc::ptr_eq(&cause, &group.terminal_error().unwrap()));
        if !already_paused {
            gap(&mut slow, SubscriberLagged, 1).await?;
            let error = slow
                .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
                .await?
                .unwrap()
                .unwrap_err();
            assert!(Arc::ptr_eq(&error, &cause));
        }
        assert!(slow
            .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
            .await?
            .is_none());
        assert!(slow
            .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
            .await?
            .is_none());
        assert_eq!(slow.position(), &previous);
        group.close().await?;
        origin.finish_for(true).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_batch_failure_is_visible_when_resync_wakes() -> TestResult {
    for refusal in [Some(401), Some(403), None] {
        let listener = http_wire::bind().await?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
        let script = Arc::new(Script {
            state: Mutex::new(ScriptState::default()),
            request_seen: Notify::new(),
            snapshot_started: Notify::new(),
            release_snapshot: Notify::new(),
        });
        script.record(1, SELECTED, 1);
        let server = script.clone();
        let task = ConcurrentHttpServer::start(listener, move |mut socket, bytes| {
            let script = server.clone();
            async move {
                let batches = batch_reads(&script);
                let (status, body) = match refusal {
                    Some(status)
                        if batches == 1 && bytes.starts_with(b"GET /rest/batch/db/status ") =>
                    {
                        (status, json!({}))
                    }
                    // The post-batch identity check observes a different device.
                    None if batches == 2 && bytes.starts_with(b"GET /rest/system/status ") => {
                        (200, json!({"myID":PEER,"startTime":"unchanged-start"}))
                    }
                    _ => return serve(socket, bytes, script).await,
                };
                let response = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.to_string().len()
                );
                socket.write_all(response.as_bytes()).await?;
                Ok(())
            }
        });
        let client = Client::connect(
            ConnectOptions::new(endpoint, ApiKey::new(KEY)?)
                .expected_device_id(DeviceId::parse(ID)?)
                .request_timeout(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap()),
        )
        .await?;
        let origin = Origin {
            script,
            client,
            task,
        };
        let (group, mut slow, mut fast) = lagged(&origin).await?;
        // Keep event polling out of the batch identity checks.
        let (tx, mut gate) = tokio::sync::mpsc::unbounded_channel();
        origin.script.state.lock().unwrap().poll_gate = Some(tx);
        let blocked = blocked_polls(&mut gate, 1).await?;
        let result = tokio::time::timeout(WAIT, slow.resync()).await?;
        let cause = group
            .terminal_error()
            .expect("terminal cause at resync wake");
        assert!(matches!(result, Err(Error::TaskFailed { .. })));
        assert!(matches!(
            (refusal, &*cause),
            (Some(401), Error::Authentication { .. })
                | (Some(403), Error::AccessDenied { .. })
                | (None, Error::IdentityMismatch { .. })
        ));
        let error = fast
            .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
            .await?
            .unwrap()
            .unwrap_err();
        assert!(Arc::ptr_eq(&cause, &error));
        assert_eq!(slow.position().cursor().last_id(), 1);
        release_polls(blocked)?;
        group.close().await?;
        origin.finish_for(true).await?;
    }
    Ok(())
}

#[tokio::test]
async fn only_folders_with_live_readers_trigger_refresh() -> TestResult {
    let origin = Origin::start().await?;
    origin
        .script
        .state
        .lock()
        .unwrap()
        .folders
        .push(OTHER.into());
    let a = Current(FolderId::parse(SELECTED)?);
    let b = Current(FolderId::parse(OTHER)?);
    let (group, readers) = origin
        .client
        .folders()
        .observe_many([a.clone(), a, b], policy(4)?)
        .await?;
    let [first, last, mut remaining] = readers.try_into().unwrap();
    drop(first);
    origin.script.record(2, SELECTED, 2);
    event(&mut remaining, 2).await?;
    until(|| {
        remaining
            .snapshot()
            .snapshot
            .unwrap()
            .trigger_cursor
            .last_id()
            == 2
    })
    .await?;
    assert_eq!(batch_reads(&origin.script), 2);
    drop(last);
    origin.script.record(3, SELECTED, 3);
    event(&mut remaining, 3).await?;
    // Observe successive live poll cycles beyond the coalescing window.
    let (tx, mut gate) = tokio::sync::mpsc::unbounded_channel();
    origin.script.state.lock().unwrap().poll_gate = Some(tx);
    for _ in 0..3 {
        release_polls(blocked_polls(&mut gate, 1).await?)?;
    }
    origin.script.state.lock().unwrap().poll_gate = None;
    assert_eq!(batch_reads(&origin.script), 2);
    origin.script.record(4, OTHER, 4);
    event(&mut remaining, 4).await?;
    until(|| {
        remaining
            .snapshot()
            .snapshot
            .unwrap()
            .trigger_cursor
            .last_id()
            == 4
    })
    .await?;
    assert_eq!(batch_reads(&origin.script), 3);
    group.close().await?;
    origin.finish_for(true).await?;
    Ok(())
}

async fn until(mut condition: impl FnMut() -> bool) -> TestResult {
    tokio::time::timeout(WAIT, async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn ring_overflow_during_batch_updates_watch_without_advancing_slow_reader() -> TestResult {
    let origin = Origin::start().await?;
    let (group, mut slow, mut fast) = lagged(&origin).await?;
    let previous = slow.position().clone();
    origin.script.state.lock().unwrap().hold_folder = true;
    let drive = async {
        origin.script.snapshot_started.notified().await;
        for id in 4..=5 {
            origin.script.record(id, OTHER, id);
            event(&mut fast, id).await?;
        }
        origin.script.release_snapshot.notify_one();
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (result, driven) =
        tokio::time::timeout(WAIT, async { tokio::join!(slow.resync(), drive) }).await?;
    driven?;
    assert!(matches!(
        result?,
        SharedFolderResyncOutcome::LaggedDuringResync
    ));
    assert_eq!(slow.position(), &previous);
    assert!(slow.needs_resync());
    assert_eq!(
        slow.snapshot().snapshot.unwrap().status.local_files,
        Some(3)
    );
    origin.script.state.lock().unwrap().omit_batch_row = true;
    assert!(matches!(
        slow.resync().await?,
        SharedFolderResyncOutcome::NotReported
    ));
    assert!(matches!(
        slow.snapshot().refresh,
        SharedFolderRefresh::NotReported
    ));
    assert!(slow.snapshot().snapshot.is_none());
    assert_eq!(slow.position(), &previous);
    assert!(slow.needs_resync());
    origin.script.state.lock().unwrap().omit_batch_row = false;
    let outcome = slow.resync().await?;
    let SharedFolderResyncOutcome::Resumed {
        previous: old,
        current,
        snapshot,
    } = outcome
    else {
        return Err("resync did not resume".into());
    };
    assert_eq!(*old, previous);
    assert_eq!(&*current, slow.position());
    assert_eq!(current.cursor().last_id(), 5);
    assert_eq!(snapshot.status.local_files, Some(5));
    origin.script.record(6, OTHER, 6);
    event(&mut slow, 6).await?;
    event(&mut fast, 6).await?;
    group.close().await?;
    origin.finish_for(true).await?;
    Ok(())
}

#[tokio::test]
async fn discontinuity_cancels_inflight_resync_before_http_release() -> TestResult {
    for reason in [EngineStartTimeChanged, CursorReset, ConnectionInterrupted] {
        let origin = Origin::start().await?;
        let (group, mut slow, mut fast) = lagged(&origin).await?;
        let previous = slow.position().clone();
        origin.script.state.lock().unwrap().hold_folder = true;
        let interrupt = async {
            origin.script.snapshot_started.notified().await;
            {
                let mut state = origin.script.state.lock().unwrap();
                match reason {
                    EngineStartTimeChanged => state.restart_after_poll = true,
                    CursorReset => state.events.truncate(1),
                    ConnectionInterrupted => state.fail_event_reads = 1,
                    _ => unreachable!(),
                }
                state.indexed_files = 40;
            }
            gap(&mut fast, reason, if reason == CursorReset { 1 } else { 3 }).await
        };
        let (result, received) =
            tokio::time::timeout(WAIT, async { tokio::join!(slow.resync(), interrupt) }).await?;
        received?;
        match reason {
            ConnectionInterrupted => {
                assert!(matches!(result, Err(Error::TaskFailed { .. })))
            }
            _ => assert!(matches!(
                result,
                Err(Error::StateChanged {
                    kind: verysync_sidecar::operation::ChangeKind::Generation,
                    ..
                })
            )),
        }
        assert_eq!(slow.position(), &previous);
        assert!(slow.needs_resync());
        // The replacement read must complete while the obsolete reply is still held.
        until(|| slow.snapshot().snapshot.unwrap().status.local_files == Some(40)).await?;
        origin.script.release_snapshot.notify_one();
        origin.task.drain().await?;
        let snapshot = slow.snapshot().snapshot.unwrap();
        assert_eq!(snapshot.status.local_files, Some(40));
        if reason == EngineStartTimeChanged {
            assert_eq!(snapshot.engine_started_at(), Some("replacement"));
        }
        group.close().await?;
        origin.finish_for(true).await?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Boundary {
    Close,
    Drop,
    Unauthorized,
    BufferedClose,
    Open,
    Reset,
}

#[tokio::test]
async fn delayed_resync_adoption_checks_group_lifetime_even_with_buffered_events() -> TestResult {
    use Boundary::*;
    for boundary in [Close, Drop, Unauthorized, BufferedClose, Open, Reset] {
        let origin = Origin::start().await?;
        let (group, mut slow, mut fast) = lagged(&origin).await?;
        let previous = slow.position().clone();
        let mut reply = Box::pin(slow.resync());
        // Submit once. The duplicate reader witnesses publication without polling the reply.
        tokio::select! {
            biased;
            result = &mut reply => panic!("unexpected immediate reply {result:?}"),
            _ = std::future::ready(()) => {}
        }
        until(|| fast.snapshot().snapshot.unwrap().status.local_files == Some(3)).await?;
        if matches!(boundary, BufferedClose | Open) {
            origin.script.record(4, OTHER, 4);
            event(&mut fast, 4).await?;
        }
        if matches!(boundary, Reset) {
            origin.script.state.lock().unwrap().events.truncate(1);
            gap(&mut fast, CursorReset, 1).await?;
        }
        let terminal_group = match boundary {
            Close | BufferedClose => {
                group.close().await?;
                None
            }
            Drop => {
                drop(group);
                None
            }
            Unauthorized => {
                origin.script.state.lock().unwrap().unauthorized = true;
                let cause = fast
                    .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
                    .await?
                    .unwrap()
                    .unwrap_err();
                assert!(matches!(&*cause, Error::Authentication { .. }));
                assert!(Arc::ptr_eq(&cause, &group.terminal_error().unwrap()));
                Some(group)
            }
            Open | Reset => {
                let outcome = tokio::time::timeout(WAIT, reply).await??;
                assert!(matches!(outcome, SharedFolderResyncOutcome::Resumed { .. }));
                assert_eq!(slow.position().cursor().last_id(), 3);
                if matches!(boundary, Reset) {
                    gap(&mut slow, CursorReset, 1).await?;
                } else {
                    event(&mut slow, 4).await?;
                }
                group.close().await?;
                origin.finish_for(true).await?;
                continue;
            }
        };
        assert!(matches!(
            tokio::time::timeout(WAIT, reply).await?,
            Err(Error::TaskFailed { .. })
        ));
        assert_eq!(slow.position(), &previous);
        assert!(slow.needs_resync());
        assert!(slow.next().await.is_none());
        assert!(matches!(slow.snapshot().refresh, SharedFolderRefresh::Read));
        assert_eq!(
            slow.snapshot().snapshot.unwrap().status.local_files,
            Some(3)
        );
        assert!(fast
            .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
            .await?
            .is_none());
        if let Some(group) = terminal_group {
            group.close().await?;
        }
        origin.finish_for(true).await?;
    }
    Ok(())
}

#[tokio::test]
async fn caller_deadline_and_terminal_http_timeout_are_distinct() -> TestResult {
    let origin = Origin::with_limits(Duration::from_secs(1), 32).await?;
    let start = Current(FolderId::parse(SELECTED)?);
    let options = FolderObservationGroupOptions::from_events(options()?.reconnect_attempts(0)?);
    let (group, mut readers) = origin
        .client
        .folders()
        .observe_many([start], options)
        .await?;
    origin.script.state.lock().unwrap().hold_events = true;
    tokio::time::timeout(WAIT, origin.script.snapshot_started.notified()).await?;
    let reader = &mut readers[0];
    assert!(matches!(
        reader
            .next_within(verysync_sidecar::NonZeroTimeout::new(Duration::from_nanos(1)).unwrap())
            .await,
        Err(Error::Timeout { .. })
    ));
    assert!(group.terminal_error().is_none());
    gap(reader, ConnectionInterrupted, 1).await?;
    let cause = reader
        .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
        .await?
        .unwrap()
        .unwrap_err();
    assert!(matches!(&*cause, Error::Timeout { .. }));
    assert!(Arc::ptr_eq(&cause, &group.terminal_error().unwrap()));
    assert!(reader.next().await.is_none());
    origin.script.release_snapshot.notify_one();
    group.close().await?;
    origin.finish_for(true).await?;
    Ok(())
}

#[tokio::test]
async fn duplicate_readers_share_failed_refresh_and_redact_private_data() -> TestResult {
    let origin = Origin::start().await?;
    let start = Current(FolderId::parse(SELECTED)?);
    let options = policy(4)?;
    let (group, mut readers) = origin
        .client
        .folders()
        .observe_many([start.clone(), start.clone()], options.clone())
        .await?;
    let initial = readers[0].snapshot().snapshot.unwrap();
    origin.script.state.lock().unwrap().batch_failure = true;
    origin.script.record(2, SELECTED, 2);
    event(&mut readers[0], 2).await?;
    until(|| {
        matches!(
            readers[0].snapshot().refresh,
            SharedFolderRefresh::Failed(_)
        )
    })
    .await?;
    let [first, second] = [readers[0].snapshot(), readers[1].snapshot()];
    let (SharedFolderRefresh::Failed(a), SharedFolderRefresh::Failed(b)) =
        (&first.refresh, &second.refresh)
    else {
        return Err("failure not shared".into());
    };
    assert!(Arc::ptr_eq(a, b));
    assert!(Arc::ptr_eq(&initial, first.snapshot.as_ref().unwrap()));
    assert_eq!(batch_reads(&origin.script), 2);
    let debug = format!("{start:?} {options:?} {group:?} {readers:?} {first:?} {a:?} {initial:?}");
    for private in [
        KEY,
        SELECTED,
        ID,
        "private-response-body",
        "/private/synthetic-path",
    ] {
        assert!(
            !debug.contains(private),
            "private observation data escaped Debug"
        );
    }
    group.close().await?;
    origin.finish_for(true).await?;
    Ok(())
}

#[tokio::test]
async fn one_slow_reader_leaves_ninety_nine_live_and_last_drop_stops_polling() -> TestResult {
    let origin = Origin::start().await?;
    let starts = vec![Current(FolderId::parse(SELECTED)?); 100];
    let (group, mut readers) = origin
        .client
        .folders()
        .observe_many(starts, policy(1)?)
        .await?;
    assert_eq!(readers.len(), 100);
    let mut slow = readers.pop().unwrap();
    for id in 2..=4 {
        origin.script.record(id, OTHER, id);
        for reader in &mut readers {
            event(reader, id).await?;
        }
    }
    gap(&mut slow, SubscriberLagged, 1).await?;
    drop(slow);
    let mut last = readers.pop().unwrap();
    drop(readers);
    origin.script.record(5, OTHER, 5);
    event(&mut last, 5).await?;

    // Account for the outstanding GET before dropping the final reader.
    let (tx, mut gate) = tokio::sync::mpsc::unbounded_channel();
    origin.script.state.lock().unwrap().poll_gate = Some(tx);
    let blocked = blocked_polls(&mut gate, 1).await?;
    let before = origin.script.reads().len();
    drop(last);
    origin.script.state.lock().unwrap().poll_gate = None;
    release_polls(blocked)?;
    assert_eq!(origin.quiet_window().await?, before);
    assert!(group.terminal_error().is_none());
    group.close().await?;
    origin.finish_for(true).await?;
    Ok(())
}

type Release = tokio::sync::oneshot::Sender<()>;

async fn blocked_polls(
    gate: &mut tokio::sync::mpsc::UnboundedReceiver<Release>,
    count: usize,
) -> TestResult<Vec<Release>> {
    let mut blocked = Vec::new();
    while blocked.len() < count {
        blocked.push(
            tokio::time::timeout(WAIT, gate.recv())
                .await?
                .ok_or("poll gate closed")?,
        );
    }
    Ok(blocked)
}

fn release_polls(blocked: Vec<Release>) -> TestResult {
    for release in blocked {
        release.send(()).map_err(|_| "poll handler exited")?;
    }
    Ok(())
}

async fn idle_gets(shared: bool) -> TestResult<usize> {
    const MEMBERS: usize = 100;
    const OPENING: usize = 8;
    let origin = Origin::with_limits(WAIT, MEMBERS + OPENING).await?;
    let ids = (0..MEMBERS)
        .map(|i| FolderId::parse(&format!("idle-{i}")))
        .collect::<Result<Vec<_>, _>>()?;
    let expected: BTreeSet<_> = ids.iter().cloned().collect();
    assert_eq!(expected.len(), MEMBERS);
    origin.script.state.lock().unwrap().folders =
        ids.iter().map(|id| id.as_str().to_owned()).collect();
    let mut singles = Vec::new();
    let mut group = None;
    let producers = if shared {
        let (owner, readers) = origin
            .client
            .folders()
            .observe_many(ids.into_iter().map(Current), policy(4)?)
            .await?;
        assert_eq!(readers.len(), MEMBERS);
        assert_eq!(
            readers
                .iter()
                .map(|r| r.position().folder_id().clone())
                .collect::<BTreeSet<_>>(),
            expected
        );
        assert!(readers
            .iter()
            .all(|r| matches!(r.snapshot().refresh, SharedFolderRefresh::Read)));
        group = Some((owner, readers));
        1
    } else {
        // A subscription may already poll while its initial snapshot loads.
        // Bound overlapping snapshots without dropping any active subscriptions.
        for batch in ids.chunks(OPENING) {
            let mut opening = tokio::task::JoinSet::new();
            for id in batch {
                let id = id.clone();
                let client = origin.client.clone();
                let events = options()?;
                opening.spawn(async move { client.folders().observe(&id, None, events).await });
            }
            while let Some(result) = opening.join_next().await {
                singles.push(result??);
            }
        }
        assert_eq!(singles.len(), MEMBERS);
        assert_eq!(
            singles
                .iter()
                .map(|r| r.position().folder_id().clone())
                .collect::<BTreeSet<_>>(),
            expected
        );
        singles.len()
    };

    // Park every producer at its event GET. No producer can enter the next
    // round until the entire preceding wave has arrived.
    let (tx, mut gate) = tokio::sync::mpsc::unbounded_channel();
    origin.script.state.lock().unwrap().poll_gate = Some(tx);
    let mut blocked = blocked_polls(&mut gate, producers).await?;
    let start = origin.script.reads().len();
    for _ in 0..3 {
        release_polls(blocked)?;
        blocked = blocked_polls(&mut gate, producers).await?;
    }
    let reads = origin.script.reads();
    let window = &reads[start..];
    assert!(window
        .iter()
        .all(|r| r.starts_with("/rest/events?") || r == "/rest/system/status"));
    assert_eq!(
        window
            .iter()
            .filter(|r| r.starts_with("/rest/events?"))
            .count(),
        3 * producers
    );
    origin.script.state.lock().unwrap().poll_gate = None;
    if let Some((owner, _readers)) = group {
        owner.close().await?;
    }
    for observer in singles {
        observer.close().await?;
    }
    release_polls(blocked)?;
    origin.finish_for(shared).await?;
    Ok(window.len())
}

#[tokio::test]
async fn hundred_folders_share_at_least_tenfold_fewer_idle_gets() -> TestResult {
    const CHILD: &str = "VERYSYNC_IDLE_POLL_COMPARISON_CHILD";
    const RECEIPT: &str = "idle-poll-counts=";
    // The barrier holds both ends of 100 TCP connections. Keep these descriptors
    // out of the process running the other contracts in parallel.
    let [single, shared]: [usize; 2] = if std::env::var_os(CHILD).is_some() {
        let counts = tokio::time::timeout(Duration::from_secs(30), async {
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>([
                idle_gets(false).await?,
                idle_gets(true).await?,
            ])
        })
        .await??;
        println!("{RECEIPT}{}", json!(counts));
        counts
    } else {
        let test = "control_observation_contract::shared_observation::hundred_folders_share_at_least_tenfold_fewer_idle_gets";
        let output = std::process::Command::new(std::env::current_exe()?)
            .env(CHILD, "1")
            .args(["--exact", test, "--nocapture"])
            .output()?;
        assert!(
            output.status.success(),
            "poll comparison failed: {output:?}"
        );
        let stdout = String::from_utf8(output.stdout)?;
        let mut receipts = stdout.lines().filter_map(|line| line.split_once(RECEIPT));
        let (_, counts) = receipts.next().ok_or("missing idle poll comparison")?;
        assert!(receipts.next().is_none());
        serde_json::from_str(counts)?
    };
    assert!(shared > 0 && single >= 10 * shared);
    println!(
        "100 folders, 3 idle rounds: single={single} GET, shared={shared} GET, reduction={}x",
        single as f64 / shared as f64
    );
    Ok(())
}
