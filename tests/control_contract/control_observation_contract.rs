//! Request witnesses for continuation and folder-scoped snapshot reconciliation.

#[path = "shared_observation.rs"]
mod shared_observation;

use crate::concurrent_http;
use concurrent_http::ConcurrentHttpServer;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use verysync_sidecar::{
    folders::FolderState, operation::FolderObservation, operation::FolderObservationPosition,
    operation::FolderObservationRefresh, sync::EventGapReason, sync::EventStreamItem,
    sync::EventStreamPolicy, ApiKey, Client, ConnectOptions, DeviceId, Error, FolderId,
    ManagementEndpoint,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const WAIT: Duration = Duration::from_secs(3);
const INTERVAL: Duration = Duration::from_millis(10);
const ID: &str = "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA";
const PEER: &str = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
const KEY: &str = "private-synthetic-folder-observation-key";
const SELECTED: &str = "watched + scope";
const OTHER: &str = "unrelated";

#[derive(Default)]
struct ScriptState {
    events: Vec<Value>,
    reads: Vec<String>,
    fail_event_reads: usize,
    fail_folder_reads: usize,
    hold_folder: bool,
    omit_batch_row: bool,
    batch_failure: bool,
    unauthorized: bool,
    hold_events: bool,
    restart_after_poll: bool,
    startup_tail: Option<Vec<Value>>,
    poll_gate: Option<tokio::sync::mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>>,
    folders: Vec<String>,
    indexed_files: u64,
    replacement_started_at: Option<&'static str>,
}

struct Script {
    state: Mutex<ScriptState>,
    request_seen: Notify,
    snapshot_started: Notify,
    release_snapshot: Notify,
}

impl Script {
    fn record(&self, event: u64, folder: &str, files: u64) {
        let mut state = self.state.lock().unwrap();
        state.events.push(json!({
            "id":event, "type":"StateChanged", "time":"2026-11-27T00:00:00Z",
            "data":{"folder":folder,"private":KEY}
        }));
        state.indexed_files = files;
    }

    fn reads(&self) -> Vec<String> {
        self.state.lock().unwrap().reads.clone()
    }
}

struct Origin {
    script: Arc<Script>,
    client: Client,
    task: ConcurrentHttpServer,
}

impl Origin {
    async fn start() -> TestResult<Self> {
        Self::with_limits(WAIT, 32).await
    }

    async fn with_limits(timeout: Duration, connections: usize) -> TestResult<Self> {
        let listener = http_wire::bind().await?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
        let script = Arc::new(Script {
            state: Mutex::new(ScriptState::default()),
            request_seen: Notify::new(),
            snapshot_started: Notify::new(),
            release_snapshot: Notify::new(),
        });
        script.record(1, SELECTED, 1);
        let server_state = Arc::clone(&script);
        let task = ConcurrentHttpServer::with_limits(
            listener,
            Duration::from_secs(10),
            connections,
            move |socket, bytes| serve(socket, bytes, server_state.clone()),
        );
        let options = ConnectOptions::new(endpoint, ApiKey::new(KEY)?)
            .expected_device_id(DeviceId::parse(ID)?)
            .request_timeout(verysync_sidecar::NonZeroTimeout::new(timeout).unwrap());
        let client = Client::connect(options).await?;
        Ok(Self {
            script,
            client,
            task,
        })
    }

    async fn quiet_window(&self) -> TestResult<usize> {
        self.task.drain().await?;
        let count = self.script.reads().len();
        let notified =
            tokio::time::timeout(INTERVAL * 5, self.script.request_seen.notified()).await;
        self.task.drain().await?;
        if notified.is_ok() || self.script.reads().len() != count {
            return Err("unexpected request during quiet polling window".into());
        }
        Ok(count)
    }
    async fn finish(self) -> TestResult<usize> {
        self.finish_for(false).await
    }

    async fn finish_for(self, shared: bool) -> TestResult<usize> {
        self.task.finish().await?;
        let requests = self.script.reads();
        assert!(requests.iter().all(|request| {
            let path = request.split('?').next().unwrap();
            match path {
                "/rest/system/version" | "/rest/system/status" | "/rest/events" => true,
                "/rest/batch/db/status" => shared,
                "/rest/db/status" | "/rest/db/completion" => !shared,
                _ => false,
            }
        }));
        let folders = &self.script.state.lock().unwrap().folders;
        assert!(requests
            .iter()
            .filter(|r| r.starts_with("/rest/db/"))
            .all(|r| {
                let parsed = url::Url::parse(&format!("http://localhost{r}")).unwrap();
                let folder = parsed
                    .query_pairs()
                    .find(|(name, _)| name == "folder")
                    .unwrap()
                    .1;
                if folders.is_empty() {
                    folder == SELECTED
                } else {
                    folders.iter().any(|id| id == &folder)
                }
            }));
        Ok(requests.len())
    }

    fn folder_reads(&self) -> usize {
        self.script
            .reads()
            .iter()
            .filter(|r| r.starts_with("/rest/db/status?"))
            .count()
    }
}

async fn serve(mut socket: TcpStream, bytes: Vec<u8>, script: Arc<Script>) -> TestResult {
    let headers = std::str::from_utf8(&bytes)?;
    let request = headers.lines().next().ok_or("request is empty")?;
    let mut fields = request.split_ascii_whitespace();
    let method = fields.next().ok_or("request lacks method")?;
    let target = fields.next().ok_or("request lacks target")?;
    assert!(headers
        .lines()
        .any(|line| line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("x-api-key") && value.trim() == KEY
        })));
    let url = url::Url::parse(&format!("http://localhost{target}"))?;
    let number = |key| -> TestResult<u64> {
        Ok(url
            .query_pairs()
            .find(|(name, _)| name == key)
            .ok_or("query value missing")?
            .1
            .parse()?)
    };
    let mut poll_release = None;
    let (status, body, held) = {
        let mut state = script.state.lock().unwrap();
        script.request_seen.notify_waiters();
        state.reads.push(if method == "GET" {
            target.to_owned()
        } else {
            format!("{method} {target}")
        });
        match (method, url.path()) {
            ("GET", "/rest/system/version") => (
                200,
                json!({"version":"v2.33.2","os":"linux","arch":"amd64"}),
                false,
            ),
            ("GET", "/rest/system/status") => {
                let start = state.replacement_started_at.unwrap_or("unchanged-start");
                // With the batch held, only the event poll reads status. Switch
                // after its closing status so both generation checks agree.
                if state.restart_after_poll
                    && state
                        .reads
                        .iter()
                        .rev()
                        .nth(1)
                        .is_some_and(|r| r.starts_with("/rest/events?"))
                {
                    state.replacement_started_at = Some("replacement");
                    state.restart_after_poll = false;
                }
                (200, json!({"myID":ID,"startTime":start}), false)
            }
            ("GET", "/rest/batch/db/status") => {
                let held = std::mem::take(&mut state.hold_folder);
                if state.batch_failure {
                    (
                        503,
                        json!({"error":"private-response-body","path":"/private/synthetic-path"}),
                        held,
                    )
                } else {
                    let mut rows = json!({});
                    if !state.omit_batch_row {
                        for folder in state.folders.iter().map(String::as_str).chain([SELECTED]) {
                            rows[folder] = json!({"state":"idle","localFiles":state.indexed_files});
                        }
                    }
                    (200, rows, held)
                }
            }
            ("GET", "/rest/db/status") if state.fail_folder_reads != 0 => {
                state.fail_folder_reads -= 1;
                (503, json!({}), false)
            }
            ("GET", "/rest/db/status") => {
                let held = std::mem::take(&mut state.hold_folder);
                (
                    200,
                    json!({"state":"idle","localFiles":state.indexed_files}),
                    held,
                )
            }
            ("GET", "/rest/db/completion") => {
                assert!(url
                    .query_pairs()
                    .any(|(name, value)| name == "device" && value == PEER));
                (
                    200,
                    json!({"completion":0.0,"needItems":state.indexed_files}),
                    false,
                )
            }
            ("GET", "/rest/events") if state.unauthorized => {
                (401, json!({"error":"private-response-body"}), false)
            }
            ("GET", "/rest/events") if state.fail_event_reads != 0 => {
                state.fail_event_reads -= 1;
                return Ok(());
            }
            ("GET", "/rest/events") => {
                let since = number("since")?;
                let limit = number("limit")? as usize;
                if let Some(gate) = &state.poll_gate {
                    let (release, wait) = tokio::sync::oneshot::channel();
                    gate.send(release).map_err(|_| "poll barrier closed")?;
                    poll_release = Some(wait);
                }
                let mut empty = false;
                if since > 0 {
                    if let Some(tail) = state.startup_tail.take() {
                        empty = tail.is_empty();
                        if !empty {
                            state.events = tail;
                        }
                    }
                }
                let matching: Vec<_> = state
                    .events
                    .iter()
                    .filter(|row| !empty && row["id"].as_u64().unwrap() > since)
                    .collect();
                (
                    200,
                    json!(&matching[matching.len().saturating_sub(limit)..]),
                    state.hold_events,
                )
            }
            _ => return Err("unexpected observation request".into()),
        }
    };
    if let Some(wait) = poll_release {
        wait.await?;
    }
    if held {
        script.snapshot_started.notify_one();
        script.release_snapshot.notified().await;
    }
    let body = serde_json::to_vec(&body)?;
    let response = format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let sent = async {
        socket.write_all(response.as_bytes()).await?;
        socket.write_all(&body).await
    }
    .await;
    if held
        || matches!(
            url.path(),
            "/rest/events" | "/rest/system/status" | "/rest/batch/db/status"
        )
    {
        concurrent_http::cancellable(sent)?;
    } else {
        sent?;
    }
    Ok(())
}

fn options() -> TestResult<EventStreamPolicy> {
    Ok(EventStreamPolicy::default()
        .queue_capacity(1)?
        .poll_interval(verysync_sidecar::NonZeroTimeout::new(INTERVAL).unwrap())?
        .reconnect_attempts(1)?
        .reconnect_delay(verysync_sidecar::NonZeroTimeout::new(INTERVAL).unwrap())?)
}

async fn next(
    observer: &mut FolderObservation,
) -> TestResult<verysync_sidecar::operation::FolderObservationUpdate> {
    Ok(observer
        .next_within(verysync_sidecar::NonZeroTimeout::new(WAIT).unwrap())
        .await?
        .ok_or("observation unexpectedly ended")?)
}

async fn wait_for_queue(observer: &FolderObservation) -> TestResult {
    tokio::time::timeout(WAIT, async {
        while observer.buffered_items() == 0 {
            tokio::time::sleep(INTERVAL).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn updates_during_snapshot_and_a_real_gap_preserve_the_consumed_positions() -> TestResult {
    let origin = Origin::start().await?;
    origin.script.state.lock().unwrap().hold_folder = true;
    let selected = FolderId::parse(SELECTED)?;
    let peer = DeviceId::parse(PEER)?;
    let client = origin.client.clone();
    let initial = tokio::spawn(async move {
        client
            .folders()
            .observe(&selected, Some(&peer), options().unwrap())
            .await
    });
    tokio::time::timeout(WAIT, origin.script.snapshot_started.notified()).await?;
    origin.script.record(2, SELECTED, 2);
    origin.script.record(4, SELECTED, 4);
    origin.script.record(5, OTHER, 5);
    origin.script.release_snapshot.notify_one();
    let mut observer = initial.await??;
    assert_eq!(observer.position().cursor().last_id(), 1);
    assert_eq!(observer.snapshot().status.state, Some(FolderState::Idle));
    assert_eq!(observer.snapshot().status.local_files, Some(1));
    assert_eq!(
        observer
            .snapshot()
            .peer_completion
            .as_ref()
            .unwrap()
            .need_items,
        Some(5)
    );
    assert_eq!(observer.snapshot().task_id(), None);
    wait_for_queue(&observer).await?;
    origin.quiet_window().await?;
    assert_eq!(observer.buffered_items(), 1);
    assert_eq!(observer.position().cursor().last_id(), 1);

    let update = next(&mut observer).await?;
    assert!(
        matches!(update.item, EventStreamItem::Event(ref event) if event.cursor.last_id() == 2)
    );
    assert!(matches!(update.refresh, FolderObservationRefresh::Read));
    assert_eq!(observer.position().cursor().last_id(), 2);

    // A failed reconciliation must still expose the gap and the old snapshot.
    origin.script.state.lock().unwrap().fail_folder_reads = 1;
    let update = next(&mut observer).await?;
    assert!(
        matches!(update.item, EventStreamItem::Gap(ref gap) if gap.reason == EventGapReason::MissingEvents)
    );
    assert!(matches!(
        update.refresh,
        FolderObservationRefresh::Failed(_)
    ));
    assert_eq!(observer.last_gap(), Some(EventGapReason::MissingEvents));
    assert_eq!(observer.position().cursor().last_id(), 3);
    assert_eq!(observer.snapshot().trigger_cursor.last_id(), 2);
    let saved = serde_json::to_vec(observer.position())?;

    let update = next(&mut observer).await?;
    assert!(
        matches!(update.item, EventStreamItem::Event(ref event) if event.cursor.last_id() == 4)
    );
    assert_eq!(observer.position().cursor().last_id(), 4);
    assert_eq!(observer.last_gap(), Some(EventGapReason::MissingEvents));
    let count = origin.folder_reads();
    let update = next(&mut observer).await?;
    assert!(
        matches!(update.item, EventStreamItem::Event(ref event) if event.cursor.last_id() == 5)
    );
    assert!(matches!(
        update.refresh,
        FolderObservationRefresh::NotNeeded
    ));
    assert_eq!(origin.folder_reads(), count);
    assert!(!format!("{update:?}").contains(KEY));
    observer.close().await?;

    let persisted: FolderObservationPosition = serde_json::from_slice(&saved)?;
    let mut resumed = origin
        .client
        .folders()
        .resume_observation(persisted, options()?)
        .await?;
    assert!(matches!(next(&mut resumed).await?.item,
        EventStreamItem::Gap(gap) if gap.reason == EventGapReason::ResumedContinuityUnverified));
    assert_eq!(resumed.position().cursor().last_id(), 3);
    assert!(matches!(next(&mut resumed).await?.item,
        EventStreamItem::Event(event) if event.cursor.last_id() == 4));
    resumed.close().await?;
    origin.finish().await?;
    println!(
        "folder controlled overlap evidence {}",
        json!({
            "initial_consumer_anchor": 1,
            "initial_status_before_update": true,
            "status_and_completion_are_separate_reads": true,
            "delivered_consumer_positions": [2, 3, 4, 5],
            "gap_retained_after_refresh_failure": true,
            "explicit_resume_from": 3,
            "queue_bound": 1,
            "unrelated_folder_reads": 0,
            "mutation_requests": 0,
        })
    );
    Ok(())
}

#[tokio::test]
async fn cancellation_and_disconnect_do_not_discard_events_or_schedule_writes() -> TestResult {
    let origin = Origin::start().await?;
    let mut observer = origin
        .client
        .folders()
        .observe(&FolderId::parse(SELECTED)?, None, options()?)
        .await?;
    origin.script.state.lock().unwrap().hold_folder = true;
    origin.script.record(2, SELECTED, 2);
    let timed = {
        let next = observer
            .next_within(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap());
        tokio::pin!(next);
        tokio::select! {
            _ = origin.script.snapshot_started.notified() => next.await,
            _ = &mut next => return Err("next ended before the held snapshot was reached".into()),
        }
    };
    assert!(matches!(timed, Err(Error::Timeout { .. })));
    assert_eq!(observer.position().cursor().last_id(), 1);
    origin.script.release_snapshot.notify_one();
    assert!(matches!(next(&mut observer).await?.item,
        EventStreamItem::Event(event) if event.cursor.last_id() == 2));

    origin.script.state.lock().unwrap().fail_event_reads = 1;
    assert!(matches!(next(&mut observer).await?.item,
        EventStreamItem::Gap(gap) if gap.reason == EventGapReason::ConnectionInterrupted));
    assert_eq!(observer.position().cursor().last_id(), 2);
    assert!(matches!(
        next(&mut observer).await?.item,
        EventStreamItem::Reconnected { attempts_used: 1 }
    ));
    assert_eq!(
        observer.last_gap(),
        Some(EventGapReason::ConnectionInterrupted)
    );
    origin.script.record(3, SELECTED, 3);
    assert!(matches!(next(&mut observer).await?.item,
        EventStreamItem::Event(event) if event.cursor.last_id() == 3));
    observer.close().await?;

    let count = origin.quiet_window().await?;
    assert_eq!(origin.finish().await?, count);
    println!(
        "folder controlled cancellation evidence {}",
        json!({
            "pending_event_preserved_after_timeout": true,
            "transport_gap_reported": true,
            "read_retry_reconnected": true,
            "subsequent_reads_after_close": 0,
            "mutation_requests": 0,
        })
    );
    Ok(())
}

#[tokio::test]
async fn resume_rejects_a_different_device_or_unscoped_cursor_before_reads() -> TestResult {
    let origin = Origin::start().await?;
    let id = FolderId::parse(SELECTED)?;
    let observer = origin
        .client
        .folders()
        .observe(&id, None, options()?)
        .await?;
    let mut saved = serde_json::to_value(observer.position())?;
    let ordinary = observer.position().cursor().clone();
    observer.close().await?;
    origin.task.drain().await?;
    let count = origin.script.reads().len();

    saved["cursor"]["device_id"] = json!(PEER);
    let wrong: FolderObservationPosition = serde_json::from_value(saved)?;
    assert!(matches!(
        origin
            .client
            .folders()
            .resume_observation(wrong, options()?)
            .await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert!(matches!(
        FolderObservationPosition::new(
            id.clone(),
            None,
            verysync_sidecar::sync::EventCursor::new(
                verysync_sidecar::sync::EventSource::Disk,
                ordinary.device_id().clone(),
                ordinary.engine_started_at().map(str::to_owned),
                ordinary.last_id()
            )?
        ),
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(origin.finish().await?, count);
    println!(
        "folder controlled resume boundary evidence {}",
        json!({
            "conflicting_device_reads": 0,
            "unscoped_cursor_reads": 0,
        })
    );
    Ok(())
}

#[tokio::test]
async fn a_queued_event_cannot_replace_the_snapshot_with_another_engine_generation() -> TestResult {
    let origin = Origin::start().await?;
    let mut observer = origin
        .client
        .folders()
        .observe(&FolderId::parse(SELECTED)?, None, options()?)
        .await?;
    assert_eq!(observer.snapshot().status.local_files, Some(1));
    assert_eq!(
        observer.snapshot().engine_started_at(),
        Some("unchanged-start")
    );
    origin.script.record(2, SELECTED, 2);
    wait_for_queue(&observer).await?;
    {
        let mut state = origin.script.state.lock().unwrap();
        state.replacement_started_at = Some("replacement-start");
        state.events.clear();
        state.indexed_files = 99;
    }
    let folder_reads = origin.folder_reads();
    let update = next(&mut observer).await?;
    assert!(matches!(update.item, EventStreamItem::Event(ref event)
        if event.cursor.last_id() == 2 && event.cursor.engine_started_at() == Some("unchanged-start")));
    assert!(matches!(
        update.refresh,
        FolderObservationRefresh::Failed(Error::StateChanged {
            kind: verysync_sidecar::operation::ChangeKind::Generation,
            ..
        })
    ));
    assert_eq!(origin.folder_reads(), folder_reads);
    assert_eq!(observer.snapshot().status.local_files, Some(1));
    assert_eq!(
        observer.snapshot().engine_started_at(),
        Some("unchanged-start")
    );
    assert_eq!(observer.position().cursor().last_id(), 2);
    assert_eq!(observer.last_gap(), None);
    let saved = observer.position().clone();

    let gap = next(&mut observer).await?;
    assert!(matches!(gap.item, EventStreamItem::Gap(ref gap)
        if gap.reason == EventGapReason::EngineStartTimeChanged && gap.resume_from.last_id() == 0));
    assert!(matches!(gap.refresh, FolderObservationRefresh::Read));
    assert_eq!(observer.snapshot().trigger_cursor.last_id(), 0);
    assert_eq!(observer.snapshot().status.local_files, Some(99));
    assert_eq!(
        observer.snapshot().engine_started_at(),
        Some("replacement-start")
    );

    origin.script.record(1, SELECTED, 100);
    let update = next(&mut observer).await?;
    assert!(matches!(update.item, EventStreamItem::Event(ref event)
        if event.cursor.last_id() == 1 && event.cursor.engine_started_at() == Some("replacement-start")));
    assert!(matches!(update.refresh, FolderObservationRefresh::Read));
    assert_eq!(
        observer.last_gap(),
        Some(EventGapReason::EngineStartTimeChanged)
    );
    assert_eq!(observer.snapshot().status.local_files, Some(100));
    observer.close().await?;

    let mut reopened = origin
        .client
        .folders()
        .resume_observation(saved, options()?)
        .await?;
    assert_eq!(reopened.position().cursor().last_id(), 2);
    assert_eq!(
        reopened.position().cursor().engine_started_at(),
        Some("unchanged-start")
    );
    assert_eq!(reopened.snapshot().trigger_cursor.last_id(), 1);
    assert_eq!(
        reopened.snapshot().engine_started_at(),
        Some("replacement-start")
    );
    assert_eq!(reopened.snapshot().status.local_files, Some(100));
    let resume_gap = next(&mut reopened).await?;
    assert!(matches!(resume_gap.item, EventStreamItem::Gap(ref gap)
        if gap.reason == EventGapReason::ResumedContinuityUnverified));
    assert!(matches!(
        resume_gap.refresh,
        FolderObservationRefresh::Failed(Error::StateChanged {
            kind: verysync_sidecar::operation::ChangeKind::Generation,
            ..
        })
    ));
    assert_eq!(reopened.snapshot().status.local_files, Some(100));
    let generation_gap = next(&mut reopened).await?;
    assert!(matches!(generation_gap.item, EventStreamItem::Gap(ref gap)
        if gap.reason == EventGapReason::EngineStartTimeChanged));
    assert!(matches!(
        generation_gap.refresh,
        FolderObservationRefresh::Read
    ));
    assert_eq!(reopened.position().cursor().last_id(), 1);
    assert_eq!(reopened.snapshot().status.local_files, Some(100));
    reopened.close().await?;
    origin.finish().await?;
    println!(
        "folder controlled engine generation evidence {}",
        json!({
            "old_event_kept_and_consumed": 2,
            "wrong_generation_did_not_replace_snapshot": true,
            "new_snapshot_read_on_ordered_generation_gap": true,
            "new_generation_event_observed": 1,
            "saved_old_cursor_reopened_with_fresh_native_anchor": true,
            "resumed_continuity_gap_and_actual_generation_gap_both_retained": true,
            "mutation_requests": 0,
        })
    );
    Ok(())
}

use crate::http_wire;

#[tokio::test]
async fn quiet_window_detects_active_observer_and_delayed_full_queue_read() -> TestResult {
    let origin = Origin::start().await?;
    let observer = origin
        .client
        .folders()
        .observe(&FolderId::parse(SELECTED)?, None, options()?)
        .await?;
    assert_eq!(
        origin.quiet_window().await.unwrap_err().to_string(),
        "unexpected request during quiet polling window"
    );
    origin.script.record(2, SELECTED, 2);
    wait_for_queue(&observer).await?;
    let (quiet, read) = tokio::join!(origin.quiet_window(), async {
        tokio::time::sleep(INTERVAL).await;
        origin.client.system_status().await
    });
    read?;
    assert_eq!(
        quiet.unwrap_err().to_string(),
        "unexpected request during quiet polling window"
    );
    assert_eq!(observer.buffered_items(), 1);
    observer.close().await?;
    let count = origin.quiet_window().await?;
    assert_eq!(origin.finish().await?, count);
    Ok(())
}
