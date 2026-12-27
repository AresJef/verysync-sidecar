//! Synthetic event transport/failure evidence; not engine-effect acceptance.
#[path = "events_contract/event_gap_continuity.rs"]
mod event_gap_continuity;
use crate::concurrent_http;
use concurrent_http::ConcurrentHttpServer;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use verysync_sidecar::{
    sync::EventCursor, sync::EventFilter, sync::EventGapReason, sync::EventKind, sync::EventSource,
    sync::EventStreamItem, sync::EventStreamPolicy, sync::EventSubscription, ApiKey, Client,
    ConnectOptions, DeviceId, Error, ManagementEndpoint,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const ID: &str = "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA";
const OTHER: &str = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
const KEY: &str = "synthetic-event-contract-secret";

fn event(id: u64, name: &str) -> Value {
    json!({"id":id,"globalID":id+100,"time":"2026-11-13T01:00:00Z","type":name,"data":{"private":KEY},"future_field":KEY})
}
struct State {
    events: Mutex<Vec<Value>>,
    disk_events: Mutex<Vec<Value>>,
    filtered_events: Mutex<std::collections::BTreeMap<String, Vec<Value>>>,
    filter_queries: Mutex<Vec<String>>,
    disk_reads: AtomicUsize,
    generation: Mutex<String>,
    failures_left: AtomicUsize,
    failures_observed: AtomicUsize,
    event_reads: AtomicUsize,
    hold: AtomicBool,
    held: AtomicUsize,
    cancelled: AtomicUsize,
    denied: AtomicBool,
    rotate_generation: AtomicUsize,
    folder_state: Mutex<String>,
    folder_paused: AtomicBool,
    scan_requests: AtomicUsize,
    scan_mode: AtomicUsize,
    hold_snapshot: AtomicBool,
    snapshots_held: AtomicUsize,
    released: Notify,
}
struct Server {
    state: Arc<State>,
    endpoint: ManagementEndpoint,
    task: ConcurrentHttpServer,
}
fn consume_failure(counter: &AtomicUsize) -> bool {
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        if current == 0 {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current - 1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}
impl Server {
    async fn start() -> TestResult<Self> {
        let listener = http_wire::bind().await?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
        let state = Arc::new(State {
            events: Mutex::new(vec![event(1, "StartupCompleted")]),
            disk_events: Mutex::new(vec![]),
            filtered_events: Mutex::new(std::collections::BTreeMap::new()),
            filter_queries: Mutex::new(Vec::new()),
            disk_reads: AtomicUsize::new(0),
            generation: Mutex::new("generation-one".to_owned()),
            failures_left: AtomicUsize::new(0),
            failures_observed: AtomicUsize::new(0),
            event_reads: AtomicUsize::new(0),
            hold: AtomicBool::new(false),
            held: AtomicUsize::new(0),
            cancelled: AtomicUsize::new(0),
            denied: AtomicBool::new(false),
            rotate_generation: AtomicUsize::new(0),
            folder_state: Mutex::new("idle".to_owned()),
            folder_paused: AtomicBool::new(false),
            scan_requests: AtomicUsize::new(0),
            scan_mode: AtomicUsize::new(0),
            hold_snapshot: AtomicBool::new(false),
            snapshots_held: AtomicUsize::new(0),
            released: Notify::new(),
        });
        let worker = state.clone();
        let task = ConcurrentHttpServer::start(listener, move |socket, bytes| {
            serve(socket, bytes, worker.clone())
        });
        Ok(Self {
            state,
            endpoint,
            task,
        })
    }
    async fn client(&self) -> TestResult<Client> {
        Ok(Client::connect(
            ConnectOptions::new(self.endpoint.clone(), ApiKey::new(KEY)?)
                .expected_device_id(DeviceId::parse(ID)?)
                .request_timeout(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
                ),
        )
        .await?)
    }
    fn replace(&self, events: Vec<Value>) {
        *self.state.events.lock().unwrap() = events;
    }
    async fn finish(self) -> TestResult {
        self.finish_with_scans(0).await
    }
    async fn finish_with_scans(self, expected: usize) -> TestResult {
        self.task.finish().await?;
        assert_eq!(self.state.scan_requests.load(Ordering::SeqCst), expected);
        Ok(())
    }
}
async fn cancelled(socket: &mut TcpStream, release: &Notify) -> TestResult<bool> {
    tokio::select! {
        _ = release.notified() => Ok(false),
        ended = socket.read_u8() => match ended {
            Err(error) if http_wire::net::is_client_disconnect(&error) => Ok(true),
            Err(error) => Err(error.into()),
            Ok(_) => Err("unexpected request body".into()),
        }
    }
}

async fn serve(mut socket: TcpStream, bytes: Vec<u8>, state: Arc<State>) -> TestResult {
    let header = std::str::from_utf8(&bytes)?;
    if !header
        .lines()
        .filter_map(|v| v.split_once(':'))
        .any(|(n, v)| n.eq_ignore_ascii_case("x-api-key") && v.trim() == KEY)
    {
        return Err("event fixture request authentication mismatch".into());
    }
    let route = header
        .lines()
        .next()
        .and_then(|v| v.split_whitespace().nth(1))
        .ok_or("missing route")?;
    let url = url::Url::parse(&format!("http://127.0.0.1{route}"))?;
    if url.path() != "/rest/db/scan" && !header.starts_with("GET ") {
        return Err("unexpected event method".into());
    }
    let value = match url.path() {
        "/rest/system/version" => {
            json!({"version":"v2.33.2","longVersion":"synthetic","os":"linux","arch":"amd64"})
        }
        "/rest/system/status" => {
            json!({"myID":ID,"startTime":state.generation.lock().unwrap().clone()})
        }
        "/rest/events" | "/rest/events/disk" => {
            let disk = url.path() == "/rest/events/disk";
            if disk {
                state.disk_reads.fetch_add(1, Ordering::SeqCst);
            }
            state.event_reads.fetch_add(1, Ordering::SeqCst);
            let rotation = state.rotate_generation.load(Ordering::SeqCst);
            if rotation == 1
                || (rotation == 2
                    && url
                        .query_pairs()
                        .any(|(key, value)| key == "limit" && value != "1"))
            {
                *state.generation.lock().unwrap() =
                    format!("rotated-{}", state.event_reads.load(Ordering::SeqCst));
            }
            if consume_failure(&state.failures_left) {
                state.failures_observed.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
            if state.hold.load(Ordering::SeqCst) {
                state.held.fetch_add(1, Ordering::SeqCst);
                if cancelled(&mut socket, &state.released).await? {
                    state.cancelled.fetch_add(1, Ordering::SeqCst);
                    return Ok(());
                }
            }
            let query: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
            let since: u64 = query.get("since").ok_or("since missing")?.parse()?;
            let limit: usize = query.get("limit").ok_or("limit missing")?.parse()?;
            let events = if let Some(filter) = query.get("events") {
                assert!(!disk, "disk route must not receive a name filter");
                state.filter_queries.lock().unwrap().push(filter.clone());
                state
                    .filtered_events
                    .lock()
                    .unwrap()
                    .get(filter)
                    .cloned()
                    .unwrap_or_default()
            } else {
                let selected = if disk {
                    &state.disk_events
                } else {
                    &state.events
                };
                selected.lock().unwrap().clone()
            };
            let events: Vec<_> = events
                .into_iter()
                .filter(|e| e["id"].as_u64().unwrap_or(u64::MAX) > since)
                .collect();
            json!(&events[events.len().saturating_sub(limit)..])
        }
        "/rest/db/status" => {
            if state.hold_snapshot.load(Ordering::SeqCst) {
                state.snapshots_held.fetch_add(1, Ordering::SeqCst);
                if cancelled(&mut socket, &state.released).await? {
                    return Ok(());
                }
            }
            json!({"state":state.folder_state.lock().unwrap().clone(),"localFiles":17})
        }
        "/rest/db/scan" => {
            if !header.starts_with("POST ") {
                return Err("scan command must use POST".into());
            }
            state.scan_requests.fetch_add(1, Ordering::SeqCst);
            let mode = state.scan_mode.load(Ordering::SeqCst);
            if mode != 0 {
                let mut events = state.events.lock().unwrap();
                events.push(scan_event(2, "idle", "scanning"));
                events.push(scan_event(
                    if mode == 2 { 4 } else { 3 },
                    "scanning",
                    "idle",
                ));
                if mode == 3 {
                    return Ok(());
                }
                if mode == 4 {
                    let mut entry = scan_event(4, "idle", "scanning");
                    let mut exit = scan_event(5, "scanning", "idle");
                    entry["data"]["folder"] = json!("second");
                    exit["data"]["folder"] = json!("second");
                    events.extend([entry, exit]);
                }
            }
            json!({})
        }
        "/rest/config" => {
            let mut folders = vec![
                json!({"id":"scan-contract","path":"/synthetic-only","label":"Scan contract","paused":state.folder_paused.load(Ordering::SeqCst)}),
            ];
            if state.scan_mode.load(Ordering::SeqCst) == 4 {
                folders.push(json!({"id":"second","path":"/separate-synthetic","label":"Separate folder","paused":false}));
                folders.push(json!({"id":"paused","path":"/paused-synthetic","label":"Paused folder","paused":true}));
            }
            json!({"folders":folders})
        }
        _ => return Err("unapproved event fixture route".into()),
    };
    let status = if state.denied.load(Ordering::SeqCst) {
        403
    } else {
        200
    };
    let body = serde_json::to_vec(&value)?;
    let head = format!(
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let response = async {
        socket.write_all(head.as_bytes()).await?;
        socket.write_all(&body).await
    }
    .await;
    if matches!(
        url.path(),
        "/rest/events" | "/rest/events/disk" | "/rest/db/status" | "/rest/system/status"
    ) {
        concurrent_http::cancellable(response)?;
    } else {
        response?;
    }
    Ok(())
}
fn fast() -> TestResult<EventStreamPolicy> {
    Ok(EventStreamPolicy::default()
        .poll_interval(verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(10)).unwrap())?
        .reconnect_delay(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(10)).unwrap(),
        )?)
}
async fn next(stream: &mut EventSubscription) -> TestResult<EventStreamItem> {
    Ok(tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await?
        .ok_or("stream ended")??)
}
async fn observed(counter: &AtomicUsize, at_least: usize) -> TestResult {
    tokio::time::timeout(Duration::from_secs(2), async {
        while counter.load(Ordering::SeqCst) < at_least {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(())
}

#[test]
fn options_validate_bounds_and_cursor_without_a_runtime() -> TestResult {
    assert!(EventStreamPolicy::default().queue_capacity(0).is_err());
    assert!(EventStreamPolicy::default().queue_capacity(1025).is_err());
    assert!(EventStreamPolicy::default().batch_limit(0).is_err());
    assert!(EventStreamPolicy::default().batch_limit(257).is_err());
    assert!(EventStreamPolicy::default()
        .poll_interval(verysync_sidecar::NonZeroTimeout::new(
            Duration::from_millis(1)
        )?)
        .is_err());
    assert!(EventStreamPolicy::default().reconnect_attempts(65).is_err());
    assert!(EventStreamPolicy::default()
        .reconnect_delay(verysync_sidecar::NonZeroTimeout::new(
            Duration::from_millis(1)
        )?)
        .is_err());
    assert!(EventCursor::new(EventSource::Standard, DeviceId::parse(ID)?, None, u64::MAX).is_err());
    Ok(())
}

#[tokio::test]
async fn unknown_payloads_are_retained_but_all_debug_views_hide_them() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    *server.state.generation.lock().unwrap() = KEY.to_owned();
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?,
        )
        .await?;
    server.replace(vec![event(1, "StartupCompleted"), event(2, KEY)]);
    let item = next(&mut stream).await?;
    assert!(!format!("{item:?} {stream:?}").contains(KEY));
    let EventStreamItem::Event(actual) = item else {
        return Err("event missing".into());
    };
    assert_eq!(actual.kind, EventKind::Unknown(KEY.to_owned()));
    assert_eq!(actual.data()["private"], KEY);
    assert_eq!(actual.extra()["future_field"], KEY);
    assert_eq!(stream.cursor().last_id(), 2);
    stream.close().await?;
    server.finish().await
}

#[tokio::test]
async fn slow_consumers_have_a_bound_and_cursors_never_acknowledge_unconsumed_items() -> TestResult
{
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?.queue_capacity(2)?,
        )
        .await?;
    server.replace((1..=80).map(|id| event(id, "FutureType")).collect());
    tokio::time::timeout(Duration::from_secs(3), async {
        while stream.buffered_items() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(stream.buffered_items(), 2);
    assert_eq!(stream.cursor().last_id(), 1);
    let EventStreamItem::Event(first) = next(&mut stream).await? else {
        return Err("first event missing".into());
    };
    assert_eq!(first.cursor.last_id(), 2);
    assert_eq!(stream.cursor().last_id(), 2);
    stream.close().await?;
    server.finish().await
}

#[tokio::test]
async fn cancelling_next_preserves_the_subscription_and_pending_event() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?,
        )
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(30), stream.next())
            .await
            .is_err()
    );
    assert_eq!(stream.cursor().last_id(), 1);
    server.replace(vec![event(1, "StartupCompleted"), event(2, "ConfigSaved")]);
    assert!(
        matches!(next(&mut stream).await?,EventStreamItem::Event(e) if e.kind==EventKind::ConfigurationSaved)
    );
    stream.close().await?;
    server.finish().await
}

#[tokio::test]
async fn a_newest_tail_gap_and_reported_restart_require_reconciliation() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?.batch_limit(1)?,
        )
        .await?;
    server.replace((1..=5).map(|id| event(id, "FutureType")).collect());
    let EventStreamItem::Gap(gap) = next(&mut stream).await? else {
        return Err("gap missing".into());
    };
    assert_eq!(gap.reason, EventGapReason::MissingEvents);
    assert_eq!(gap.resume_from.last_id(), 4);
    println!("workflow missing: {}", gap.reason);
    assert!(matches!(next(&mut stream).await?,EventStreamItem::Event(e) if e.cursor.last_id()==5));
    *server.state.generation.lock().unwrap() = "generation-two".to_owned();
    let EventStreamItem::Gap(gap) = next(&mut stream).await? else {
        return Err("restart gap missing".into());
    };
    assert_eq!(gap.reason, EventGapReason::EngineStartTimeChanged);
    println!("workflow generation: {}", gap.reason);
    stream.close().await?;
    server.finish().await
}

#[tokio::test]
async fn resume_checks_identity_before_io_and_reports_uncertain_continuity() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    let bad = EventCursor::new(EventSource::Standard, DeviceId::parse(OTHER)?, None, 1).unwrap();
    assert!(matches!(
        client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::new(
                    verysync_sidecar::sync::EventSource::Standard,
                    Some(bad)
                )?,
                fast()?
            )
            .await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert_eq!(server.state.event_reads.load(Ordering::SeqCst), 0);
    let cursor = EventCursor::new(
        EventSource::Standard,
        DeviceId::parse(ID)?,
        Some("generation-one".to_owned()),
        1,
    )
    .unwrap();
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Standard,
                Some(cursor),
            )?,
            fast()?,
        )
        .await?;
    let EventStreamItem::Gap(gap) = next(&mut stream).await? else {
        return Err("an independent subscription adopted continuity without proof".into());
    };
    assert_eq!(gap.reason, EventGapReason::ResumedContinuityUnverified);
    println!("workflow resumed: {}", gap.reason);
    stream.close().await?;
    server.finish().await
}

#[tokio::test]
async fn reconnect_budget_is_finite_and_success_does_not_reset_it() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?.reconnect_attempts(1)?,
        )
        .await?;
    server.state.failures_left.store(1, Ordering::SeqCst);
    assert!(
        matches!(next(&mut stream).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ConnectionInterrupted)
    );
    assert!(matches!(
        next(&mut stream).await?,
        EventStreamItem::Reconnected { attempts_used: 1 }
    ));
    server.state.failures_left.store(10, Ordering::SeqCst);
    assert!(
        matches!(next(&mut stream).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ConnectionInterrupted)
    );
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), stream.next()).await?,
        Some(Err(Error::Transport { .. }))
    ));
    assert!(stream.next().await.is_none());
    stream.close().await?;
    let state = server.state.clone();
    server.finish().await?;
    assert_eq!(state.failures_observed.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn disabled_reconnect_and_forbidden_reads_never_retry() -> TestResult {
    for forbidden in [false, true] {
        let server = Server::start().await?;
        let client = server.client().await?;
        let mut stream = client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::default(),
                fast()?.reconnect_attempts(0)?,
            )
            .await?;
        if forbidden {
            server.state.denied.store(true, Ordering::SeqCst);
        } else {
            server.state.failures_left.store(10, Ordering::SeqCst);
        }
        if !forbidden {
            assert!(matches!(next(&mut stream).await?, EventStreamItem::Gap(_)));
        }
        let terminal = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await?
            .ok_or("terminal missing")?;
        assert!(matches!(
            (forbidden, terminal),
            (true, Err(Error::AccessDenied { .. })) | (false, Err(Error::Transport { .. }))
        ));
        assert!(stream.next().await.is_none());
        stream.close().await?;
        let state = server.state.clone();
        server.finish().await?;
        assert_eq!(
            state.failures_observed.load(Ordering::SeqCst),
            usize::from(!forbidden)
        );
    }
    Ok(())
}

#[tokio::test]
async fn close_and_drop_cancel_actual_pending_http_reads_without_touching_the_client() -> TestResult
{
    let server = Server::start().await?;
    let client = server.client().await?;
    for explicit in [true, false] {
        server.state.hold.store(false, Ordering::SeqCst);
        let stream = client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::default(),
                fast()?,
            )
            .await?;
        server.state.hold.store(true, Ordering::SeqCst);
        let expected = server.state.held.load(Ordering::SeqCst) + 1;
        observed(&server.state.held, expected).await?;
        if explicit {
            stream.close().await?;
        } else {
            drop(stream);
        }
        observed(&server.state.cancelled, expected).await?;
        assert_eq!(client.system_status().await?.device_id.as_str(), ID);
    }
    server.finish().await
}

#[tokio::test]
async fn malformed_or_disordered_events_end_without_retry_and_hide_diagnostics() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?,
        )
        .await?;
    server.replace(vec![
        event(1, "StartupCompleted"),
        event(3, "FutureType"),
        event(2, "FutureType"),
    ]);
    let error = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await?
        .ok_or("schema error missing")?
        .expect_err("unordered events accepted");
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert!(
        matches!(error,Error::InvalidResponse { response:Some(response),.. } if String::from_utf8_lossy(response.body_bytes()).contains(KEY))
    );
    assert!(stream.next().await.is_none());
    assert_eq!(server.state.failures_observed.load(Ordering::SeqCst), 0);
    stream.close().await?;
    server.replace(vec![
        json!({"id":2,"time":"","type":"Bad","data":{"private":KEY}}),
    ]);
    assert!(matches!(
        client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::default(),
                fast()?
            )
            .await,
        Err(Error::InvalidResponse { .. })
    ));
    server.finish().await
}

#[tokio::test]
async fn a_generation_change_during_a_snapshot_is_never_assigned_to_the_old_cursor() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    server.state.rotate_generation.store(1, Ordering::SeqCst);
    assert!(matches!(
        client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::default(),
                fast()?
            )
            .await,
        Err(Error::StateChanged {
            kind: verysync_sidecar::operation::ChangeKind::Generation,
            ..
        })
    ));
    server.state.rotate_generation.store(0, Ordering::SeqCst);
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?.reconnect_attempts(0)?,
        )
        .await?;
    let cursor = stream.cursor().clone();
    server.replace(vec![event(1, "StartupCompleted"), event(2, "ConfigSaved")]);
    server.state.rotate_generation.store(2, Ordering::SeqCst);
    assert!(
        matches!(next(&mut stream).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ObservationChanged)
    );
    assert_eq!(stream.cursor(), &cursor);
    assert!(matches!(
        stream.next().await,
        Some(Err(Error::StateChanged {
            kind: verysync_sidecar::operation::ChangeKind::Generation,
            ..
        }))
    ));
    assert!(stream.next().await.is_none());
    stream.close().await?;
    server.finish().await
}

fn scan_event(id: u64, from: &str, to: &str) -> Value {
    let mut value = event(id, "StateChanged");
    value["data"] = json!({"folder":"scan-contract","from":from,"to":to});
    value
}

#[tokio::test]
async fn scan_workflow_keeps_scope_original_reply_and_event_gap_separate() -> TestResult {
    use verysync_sidecar::{
        operation::OperationObservation, operation::OperationReply,
        operation::ScanFolderObservation, operation::ScanScope, FolderId, OperationOptions,
    };
    for mode in [1, 2, 3, 4] {
        let server = Server::start().await?;
        let client = server.client().await?;
        server.state.scan_mode.store(mode, Ordering::SeqCst);
        let folder = FolderId::parse("scan-contract")?;
        let scope = if mode == 4 {
            ScanScope::All
        } else {
            ScanScope::Folder(folder.clone())
        };
        let report = client
            .sync()
            .scan_and_observe(
                scope,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(6)).unwrap(),
                ),
            )
            .await?;
        assert!(report.write.dispatched);
        assert_eq!(report.write.response_complete, mode != 3);
        assert_eq!(report.original.is_ok(), mode != 3);
        assert_eq!(server.state.scan_requests.load(Ordering::SeqCst), 1);
        let summary = report.operation_summary();
        assert_eq!(
            summary.observation,
            if mode == 2 {
                OperationObservation::Unverified
            } else {
                OperationObservation::CurrentState
            }
        );
        if mode == 3 {
            assert_eq!(summary.reply, OperationReply::Unobserved);
        }
        println!("workflow mode={mode}: {}", summary.next_step);
        if mode == 2 {
            let gap = report.event_gap.ok_or("stream gap was not reported")?;
            assert_eq!(gap.reason, EventGapReason::MissingEvents);
            assert!(matches!(
                &report.folders[&folder],
                ScanFolderObservation::Pending { .. }
            ));
        } else {
            let ScanFolderObservation::CycleObserved(cycle) = &report.folders[&folder] else {
                return Err("full scan transition was not observed".into());
            };
            assert_eq!(cycle.started.last_id(), 2);
            assert_eq!(cycle.ended.last_id(), 3);
            assert_eq!(cycle.snapshot.local_files, Some(17));
            assert!(report.event_gap.is_none());
        }
        if mode == 4 {
            assert_eq!(report.folders.len(), 3);
            assert!(
                matches!(&report.folders[&FolderId::parse("second")?], ScanFolderObservation::CycleObserved(cycle) if cycle.started.last_id() == 4 && cycle.ended.last_id() == 5)
            );
            assert!(matches!(
                &report.folders[&FolderId::parse("paused")?],
                ScanFolderObservation::Paused
            ));
        }
        server.finish_with_scans(1).await?;
    }
    let server = Server::start().await?;
    let client = server.client().await?;
    server.state.folder_paused.store(true, Ordering::SeqCst);
    let id = FolderId::parse("scan-contract")?;
    let report = client
        .sync()
        .scan_and_observe(
            ScanScope::Folder(id),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(6)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(report.original, Err(Error::ScanNotIdle { .. })));
    assert!(!report.write.dispatched);
    server.finish().await
}

#[tokio::test]
async fn scan_observation_uses_real_transitions_and_preserves_unknown_progress_values() -> TestResult
{
    use verysync_sidecar::{folders::FolderState, operation::ScanPhase, FolderId};
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut scan = client
        .sync()
        .observe_next_scan(&FolderId::parse("scan-contract")?)
        .await?;
    let mut progress = event(3, "FolderScanProgress");
    progress["data"] =
        json!({"folder":"scan-contract","current":4,"total":10,"rate":2.5,"future":KEY});
    server.replace(vec![
        event(1, "StartupCompleted"),
        scan_event(2, "idle", "scanning"),
        progress,
        scan_event(4, "scanning", "idle"),
    ]);
    let result = scan
        .wait(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
        .await?;
    assert_eq!(result.started.last_id(), 2);
    assert_eq!(result.ended.last_id(), 4);
    assert_eq!(result.exited_to, FolderState::Idle);
    assert_eq!(result.snapshot.local_files, Some(17));
    let progress = result
        .progress
        .as_ref()
        .ok_or("actual progress not retained")?;
    assert_eq!(progress.current, Some(4));
    assert_eq!(progress.total, Some(10));
    assert_eq!(progress.rate, Some(2.5));
    assert_eq!(progress.raw()["future"], KEY);
    assert!(!format!("{result:?} {scan:?}").contains(KEY));
    assert_eq!(scan.phase(), ScanPhase::Ended);
    scan.close().await?;
    server.finish().await
}

#[tokio::test]
async fn missing_scan_entry_and_event_gaps_never_become_completion() -> TestResult {
    use verysync_sidecar::{operation::ScanPhase, FolderId};
    for gap in [false, true] {
        let server = Server::start().await?;
        let client = server.client().await?;
        let mut scan = client
            .sync()
            .observe_next_scan(&FolderId::parse("scan-contract")?)
            .await?;
        server.replace(vec![
            event(1, "StartupCompleted"),
            if gap {
                scan_event(4, "idle", "scanning")
            } else {
                scan_event(2, "scanning", "idle")
            },
        ]);
        assert!(matches!(
            scan.wait(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
                .await,
            Err(Error::ObservationLost { .. })
        ));
        assert_eq!(scan.phase(), ScanPhase::ObservationLost);
        assert!(matches!(
            scan.next_update().await,
            Err(Error::ObservationLost { .. })
        ));
        scan.close().await?;
        server.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn scan_wait_timeout_and_close_never_send_a_mutation() -> TestResult {
    use verysync_sidecar::{operation::ScanPhase, FolderId};
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut scan = client
        .sync()
        .observe_next_scan(&FolderId::parse("scan-contract")?)
        .await?;
    assert!(verysync_sidecar::NonZeroTimeout::new(Duration::ZERO).is_err());
    assert!(verysync_sidecar::NonZeroTimeout::new(Duration::MAX).is_err());
    assert!(matches!(
        scan.wait(verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(10)).unwrap())
            .await,
        Err(Error::Timeout { .. })
    ));
    assert_eq!(scan.phase(), ScanPhase::AwaitingStart);
    scan.close().await?;
    client.system_status().await?;
    server.finish().await
}

#[tokio::test]
async fn cancelling_terminal_snapshot_wait_does_not_lose_scan_completion() -> TestResult {
    use verysync_sidecar::FolderId;
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut scan = client
        .sync()
        .observe_next_scan(&FolderId::parse("scan-contract")?)
        .await?;
    server.state.hold_snapshot.store(true, Ordering::SeqCst);
    server.replace(vec![
        event(1, "StartupCompleted"),
        scan_event(2, "idle", "scanning"),
        scan_event(3, "scanning", "idle"),
    ]);
    let waiting = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while server.state.snapshots_held.load(Ordering::SeqCst) == 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    // Cancel only after observing the actual pending terminal-snapshot request.
    tokio::select! {
        result = scan.wait(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap()) => panic!("snapshot should remain pending: {result:?}"),
        () = waiting => (),
    }
    assert!(server.state.snapshots_held.load(Ordering::SeqCst) > 0);
    server.state.hold_snapshot.store(false, Ordering::SeqCst);
    server.state.released.notify_waiters();
    assert_eq!(
        scan.wait(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
            .await?
            .ended
            .last_id(),
        3
    );
    scan.close().await?;
    server.finish().await
}

#[tokio::test]
async fn scan_requests_are_explicit_and_paused_targets_reject_before_post() -> TestResult {
    use verysync_sidecar::{FolderId, PathStyle, TargetPath};
    let server = Server::start().await?;
    let client = server.client().await?;
    let id = FolderId::parse("scan-contract")?;
    client.folders().request_scan(&id).await?;
    assert_eq!(server.state.scan_requests.load(Ordering::SeqCst), 1);
    server.state.folder_paused.store(true, Ordering::SeqCst);
    *server.state.folder_state.lock().unwrap() = "paused".to_owned();
    assert!(matches!(
        client.folders().request_scan(&id).await,
        Err(Error::ScanNotIdle { .. })
    ));
    assert!(matches!(
        client.sync().observe_next_scan(&id).await,
        Err(Error::ScanNotIdle { .. })
    ));
    // The fixture advertises Linux, even when the test is running on Windows.
    let subpath = TargetPath::remote(PathStyle::Unix, "sample.bin")?;
    assert!(matches!(
        client.sync().request_scan_subpaths(&id, &[subpath]).await,
        Err(Error::ScanNotIdle { .. })
    ));
    server.state.folder_paused.store(false, Ordering::SeqCst);
    *server.state.folder_state.lock().unwrap() = "scanning".to_owned();
    assert_eq!(
        client.folders().status(&id).await?.state,
        Some(verysync_sidecar::folders::FolderState::Scanning)
    );
    let error = client.sync().observe_next_scan(&id).await.unwrap_err();
    assert!(matches!(error, Error::ScanNotIdle { .. }));
    server.finish_with_scans(1).await?;
    let display = error.to_string();
    let debug = format!("{error:?}");
    assert!(std::error::Error::source(&error).is_none());
    assert!(!format!("{display} {debug}").contains(KEY));
    println!(
        "candidate feedback: {}",
        json!({
            "case":"busy-observe-next-scan", "type":"ScanNotIdle", "display":display,
            "debug":debug, "cause":null, "additional_scan_posts":0, "normal_scan_posts":1
        })
    );
    assert!(!display.trim().is_empty() && !debug.trim().is_empty());
    Ok(())
}

#[tokio::test]
async fn scan_phase_exit_does_not_claim_peer_sync_or_mask_error_states() -> TestResult {
    use verysync_sidecar::{folders::FolderState, FolderId};
    for next in ["syncing", "paused", "error"] {
        let server = Server::start().await?;
        let client = server.client().await?;
        let mut scan = client
            .sync()
            .observe_next_scan(&FolderId::parse("scan-contract")?)
            .await?;
        *server.state.folder_state.lock().unwrap() = next.to_owned();
        server.replace(vec![
            event(1, "StartupCompleted"),
            scan_event(2, "idle", "scanning"),
            scan_event(3, "scanning", next),
        ]);
        let result = scan
            .wait(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
            .await?;
        assert_ne!(result.exited_to, FolderState::Idle);
        assert_eq!(serde_json::to_value(&result.exited_to)?, next);
        assert_eq!(result.snapshot.state, Some(result.exited_to.clone()));
        scan.close().await?;
        server.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn disk_event_sources_are_distinct_and_resume_mismatch_is_rejected_before_io() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    let mut disk = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Disk,
                None,
            )?,
            fast()?,
        )
        .await?;
    assert_eq!(disk.cursor().source(), &EventSource::Disk);
    assert_eq!(disk.cursor().last_id(), 0);
    assert!(tokio::time::timeout(Duration::from_millis(25), disk.next())
        .await
        .is_err());
    let standard = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            fast()?,
        )
        .await?;
    assert_eq!(standard.cursor().source(), &EventSource::Standard);
    assert_eq!(standard.cursor().last_id(), 1);
    let wrong_for_disk = standard.cursor().clone();
    let wrong_for_standard = disk.cursor().clone();
    standard.close().await?;
    disk.close().await?;
    let reads = server.state.event_reads.load(Ordering::SeqCst);
    assert!(matches!(
        verysync_sidecar::sync::ManagementEventSource::new(
            verysync_sidecar::sync::EventSource::Disk,
            Some(wrong_for_disk)
        ),
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        verysync_sidecar::sync::ManagementEventSource::new(
            verysync_sidecar::sync::EventSource::Standard,
            Some(wrong_for_standard)
        ),
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(server.state.event_reads.load(Ordering::SeqCst), reads);
    let mut disk = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Disk,
                None,
            )?,
            fast()?.queue_capacity(2)?,
        )
        .await?;
    *server.state.disk_events.lock().unwrap() = vec![
        event(1, "LocalChangeDetected"),
        event(2, "RemoteChangeDetected"),
        event(3, KEY),
    ];
    tokio::time::timeout(Duration::from_secs(2), async {
        while disk.buffered_items() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    assert_eq!(disk.buffered_items(), 2);
    assert_eq!(disk.cursor().last_id(), 0);
    for (id, kind) in [
        (1, EventKind::LocalChangeDetected),
        (2, EventKind::RemoteChangeDetected),
        (3, EventKind::Unknown(KEY.to_owned())),
    ] {
        let item = next(&mut disk).await?;
        assert!(!format!("{item:?}").contains(KEY));
        let EventStreamItem::Event(e) = item else {
            return Err("expected disk event".into());
        };
        assert_eq!(e.cursor.source(), &EventSource::Disk);
        assert_eq!(e.cursor.last_id(), id);
        assert_eq!(e.kind, kind);
        assert_eq!(e.data()["private"], KEY);
        assert_eq!(e.extra()["future_field"], KEY);
        let stored = serde_json::to_vec(&e.cursor)?;
        assert_eq!(serde_json::from_slice::<EventCursor>(&stored)?, e.cursor);
    }
    let cursor = disk.cursor().clone();
    disk.close().await?;
    let mut resumed = client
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
        matches!(next(&mut resumed).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ResumedContinuityUnverified && g.resume_from.source()==&EventSource::Disk)
    );
    resumed.close().await?;
    let state = server.state.clone();
    server.finish().await?;
    assert!(state.disk_reads.load(Ordering::SeqCst) > 0);
    Ok(())
}

#[tokio::test]
async fn disk_event_tail_loss_and_malformed_batches_use_existing_strict_bounds() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    *server.state.disk_events.lock().unwrap() = vec![event(1, "LocalChangeDetected")];
    let mut disk = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Disk,
                None,
            )?,
            fast()?.batch_limit(1)?,
        )
        .await?;
    *server.state.disk_events.lock().unwrap() =
        (1..=4).map(|id| event(id, "LocalChangeDetected")).collect();
    assert!(
        matches!(next(&mut disk).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::MissingEvents && g.previous.source()==&EventSource::Disk)
    );
    assert!(matches!(next(&mut disk).await?,EventStreamItem::Event(e) if e.cursor.last_id()==4));
    disk.close().await?;
    *server.state.disk_events.lock().unwrap() =
        vec![json!({"id":1,"type":"LocalChangeDetected","time":""})];
    assert!(matches!(
        client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::new(
                    verysync_sidecar::sync::EventSource::Disk,
                    None
                )?,
                fast()?
            )
            .await,
        Err(Error::InvalidResponse { .. })
    ));
    server.finish().await
}

#[tokio::test]
async fn disk_event_initial_transport_failure_returns_without_retry_or_task() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    server.state.failures_left.store(1, Ordering::SeqCst);
    assert!(matches!(
        client
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::new(
                    verysync_sidecar::sync::EventSource::Disk,
                    None
                )?,
                fast()?.reconnect_attempts(64)?
            )
            .await,
        Err(Error::Transport { .. })
    ));
    assert_eq!(server.state.disk_reads.load(Ordering::SeqCst), 1);
    let state = server.state.clone();
    server.finish().await?;
    assert_eq!(state.disk_reads.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn event_name_filters_are_canonical_private_bounded_and_validate_deserialized_input() -> TestResult
{
    let f = EventFilter::from_set([
        EventKind::StateChanged,
        EventKind::ConfigurationSaved,
        EventKind::StateChanged,
    ])?;
    let same = EventFilter::from_set([EventKind::ConfigurationSaved, EventKind::StateChanged])?;
    assert_eq!(f, same);
    assert_eq!(
        f.names().collect::<Vec<_>>(),
        vec!["ConfigSaved", "StateChanged"]
    );
    let serialized = serde_json::to_string(&f)?;
    assert_eq!(serialized, "\"ConfigSaved,StateChanged\"");
    assert_eq!(serde_json::from_str::<EventFilter>(&serialized)?, f);
    for name in [
        "",
        "a,b",
        "ConfigSaved StateChanged",
        " leading",
        "line\nfeed",
    ] {
        assert!(EventFilter::from_set([EventKind::Unknown(name.to_owned())]).is_err());
    }
    assert!(EventFilter::from_set([]).is_err());
    assert!(EventFilter::from_set([EventKind::Unknown("x".repeat(129))]).is_err());
    assert!(EventFilter::from_set((0..65).map(|_| EventKind::StateChanged)).is_err());
    for serialized in ["\"\"", "\"x,,y\"", "\"x y\"", "{}", "null"] {
        assert!(serde_json::from_str::<EventFilter>(serialized).is_err());
    }
    let private = EventFilter::from_set([EventKind::Unknown(KEY.to_owned())])?;
    assert!(!format!("{private:?} {:?}", EventSource::Filtered(private.clone())).contains(KEY));
    Ok(())
}

#[tokio::test]
async fn filtered_event_sources_keep_independent_ids_and_canonical_query_masks() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    let filter = EventFilter::from_set([
        EventKind::StateChanged,
        EventKind::ConfigurationSaved,
        EventKind::ConfigurationSaved,
    ])?;
    let different = EventFilter::from_set([EventKind::FolderPaused])?;
    server.state.filtered_events.lock().unwrap().insert(
        "ConfigSaved,StateChanged".to_owned(),
        vec![event(1, "ConfigSaved")],
    );
    let mut stream = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Filtered(filter.clone()),
                None,
            )?,
            fast()?,
        )
        .await?;
    assert_eq!(
        stream.cursor().source(),
        &EventSource::Filtered(filter.clone())
    );
    assert_eq!(stream.cursor().last_id(), 1);
    server
        .state
        .filtered_events
        .lock()
        .unwrap()
        .get_mut("ConfigSaved,StateChanged")
        .unwrap()
        .push(event(2, "StateChanged"));
    let EventStreamItem::Event(e) = next(&mut stream).await? else {
        return Err("filtered record missing".into());
    };
    assert_eq!(e.kind, EventKind::StateChanged);
    assert_eq!(e.cursor.source(), &EventSource::Filtered(filter.clone()));
    assert_eq!(e.cursor.last_id(), 2);
    let cursor = stream.cursor().clone();
    stream.close().await?;
    let before = server.state.event_reads.load(Ordering::SeqCst);
    assert!(matches!(
        verysync_sidecar::sync::ManagementEventSource::new(
            verysync_sidecar::sync::EventSource::Filtered(different),
            Some(cursor.clone())
        ),
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        verysync_sidecar::sync::ManagementEventSource::new(
            verysync_sidecar::sync::EventSource::Standard,
            Some(cursor.clone())
        ),
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        verysync_sidecar::sync::ManagementEventSource::new(
            verysync_sidecar::sync::EventSource::Disk,
            Some(cursor.clone())
        ),
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(server.state.event_reads.load(Ordering::SeqCst), before);
    let equivalent =
        EventFilter::from_set([EventKind::ConfigurationSaved, EventKind::StateChanged])?;
    let mut resumed = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Filtered(equivalent),
                Some(cursor),
            )?,
            fast()?,
        )
        .await?;
    assert!(
        matches!(next(&mut resumed).await?,EventStreamItem::Gap(g) if g.reason==EventGapReason::ResumedContinuityUnverified&&g.resume_from.source()==&EventSource::Filtered(filter.clone()))
    );
    resumed.close().await?;
    let state = server.state.clone();
    server.finish().await?;
    assert!(state
        .filter_queries
        .lock()
        .unwrap()
        .iter()
        .all(|s| s == "ConfigSaved,StateChanged"));
    Ok(())
}

use crate::http_wire;

#[tokio::test]
async fn blank_generations_cannot_be_minted_or_resumed() -> TestResult {
    let server = Server::start().await?;
    let client = server.client().await?;
    for blank in ["", " \t "] {
        *server.state.generation.lock().unwrap() = blank.into();
        assert!(matches!(
            client
                .sync()
                .subscribe_events(
                    verysync_sidecar::sync::ManagementEventSource::default(),
                    fast()?
                )
                .await,
            Err(Error::StateChanged {
                kind: verysync_sidecar::operation::ChangeKind::Generation,
                ..
            })
        ));
        assert!(EventCursor::new(
            EventSource::Standard,
            DeviceId::parse(ID)?,
            Some(blank.into()),
            1
        )
        .is_err());
    }
    server.finish().await
}

#[tokio::test]
async fn queued_duplicate_scans_reach_the_final_counter() -> TestResult {
    let server = Server::start().await?;
    let port = server.endpoint.http_url().unwrap().port().unwrap();
    let request = format!("POST /rest/db/scan?folder=scan-contract HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {KEY}\r\nContent-Length: 0\r\n\r\n");
    let _peers = server
        .task
        .queue_duplicate_requests(port, request.as_bytes())
        .await?;
    assert_eq!(server.state.scan_requests.load(Ordering::SeqCst), 0);
    server.finish_with_scans(2).await
}

#[tokio::test]
async fn malformed_partial_content_keeps_the_scanner_status_and_wire_body() -> TestResult {
    use crate::mock_server::{identity, linux_version, Reply, ScriptedServer};
    let mut partial = Reply::json(json!([event(1, "First"), event(2, "Second")]));
    partial.status = 206;
    let body = partial.body.clone();
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        partial,
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let error = client
        .sync()
        .subscribe_events(Default::default(), fast()?)
        .await
        .err()
        .ok_or("accepted two frames for a one-frame head")?;
    assert!(matches!(error, Error::InvalidResponse { .. }));
    assert_eq!(error.http_status(), Some(206));
    assert_eq!(error.response().unwrap().body_bytes(), body);
    assert!(!format!("{error:?}").contains(KEY));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 5);
    assert!(requests[4].starts_with("GET /prefix/rest/events?"));
    Ok(())
}
