//! Public upgrade receipt contracts over a caller-owned synthetic HTTP peer.
#[path = "common/concurrent_http.rs"]
pub mod concurrent_http;
use concurrent_http::ConcurrentHttpServer;
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, watch},
};
use verysync_sidecar::{
    managed::UpgradeDispatch, managed::UpgradeOutcome, operation::OperationPhase, ApiKey, Client,
    ConnectOptions, Error, ManagementEndpoint, OperationOptions,
};

const DEVICE: &str = "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA";
const OTHER_DEVICE: &str = "BAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA";
const DEADLINE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct WireCounts {
    closed: AtomicUsize,
    arrived: tokio::sync::Notify,
    release: tokio::sync::Notify,
    version: AtomicUsize,
    status: AtomicUsize,
    query: AtomicUsize,
}

impl WireCounts {
    fn after_handshake(&self) -> [usize; 3] {
        [
            self.version.load(Ordering::SeqCst) - 1,
            self.status.load(Ordering::SeqCst) - 1,
            self.query.load(Ordering::SeqCst),
        ]
    }
}

struct Witness {
    server: ConcurrentHttpServer,
    records: mpsc::UnboundedReceiver<String>,
}
impl Witness {
    async fn finish(mut self) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        self.server.finish().await?;
        let mut methods = vec![];
        while let Some(method) = self.records.recv().await {
            methods.push(method);
        }
        Ok(methods)
    }
}
async fn peer(
    reply: Option<&'static str>,
) -> Result<(Client, Witness), Box<dyn std::error::Error + Send + Sync>> {
    peer_with_replies(move |_| reply).await
}

async fn peer_with_replies(
    reply: impl Fn(usize) -> Option<&'static str> + Send + Sync + 'static,
) -> Result<(Client, Witness), Box<dyn std::error::Error + Send + Sync>> {
    peer_with_behavior(reply, |_read| DEVICE, Some(Duration::ZERO)).await
}

async fn peer_with_behavior(
    reply: impl Fn(usize) -> Option<&'static str> + Send + Sync + 'static,
    identity: impl Fn(usize) -> &'static str + Send + Sync + 'static,
    delay_response: Option<Duration>,
) -> Result<(Client, Witness), Box<dyn std::error::Error + Send + Sync>> {
    let (client, observed, _) = measured_peer(reply, identity, delay_response).await?;
    Ok((client, observed))
}

async fn measured_peer(
    reply: impl Fn(usize) -> Option<&'static str> + Send + Sync + 'static,
    identity: impl Fn(usize) -> &'static str + Send + Sync + 'static,
    delay_response: Option<Duration>,
) -> Result<(Client, Witness, Arc<WireCounts>), Box<dyn std::error::Error + Send + Sync>> {
    let listener = http_wire::bind().await?;
    let address = listener.local_addr()?;
    let (records, observed) = mpsc::unbounded_channel();
    let reply = Arc::new(reply);
    let counts = Arc::new(WireCounts::default());
    let incoming = Arc::clone(&counts);
    let identity = Arc::new(identity);
    let server = ConcurrentHttpServer::start(listener, move |mut stream, bytes| {
        let records = records.clone();
        let reply = Arc::clone(&reply);
        let identity = Arc::clone(&identity);
        let incoming = Arc::clone(&incoming);
        async move {
            let request = std::str::from_utf8(&bytes)?;
            let line = request.lines().next().unwrap_or_default();
            let mut fields = line.split_whitespace();
            let (Some(method), Some(path)) = (fields.next(), fields.next()) else {
                return Err("missing request fields".into());
            };
            if method != "GET" && !(method == "POST" && path == "/rest/system/upgrade") {
                return Err("unexpected upgrade method".into());
            }
            let body = match path {
                "/rest/system/ping" => r#"{"ping":"pong"}"#.to_owned(),
                "/rest/system/version" => {
                    incoming.version.fetch_add(1, Ordering::SeqCst);
                    r#"{"version":"v2.33.2","os":"darwin","arch":"arm64"}"#.to_owned()
                }
                "/rest/system/status" => {
                    let id = identity(incoming.status.fetch_add(1, Ordering::SeqCst));
                    format!(r#"{{"myID":"{id}"}}"#)
                }
                "/rest/system/upgrade" => {
                    records.send(method.to_owned())?;
                    if let Some(reply) = reply(incoming.query.fetch_add(1, Ordering::SeqCst)) {
                        if let Some(delay) = delay_response {
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                        } else {
                            incoming.arrived.notify_one();
                            incoming.release.notified().await;
                        }
                        stream.write_all(reply.as_bytes()).await?;
                    } else {
                        match stream.read_u8().await {
                            Err(e) if http_wire::net::is_client_disconnect(&e) => {
                                incoming.closed.fetch_add(1, Ordering::SeqCst);
                            }
                            Err(e) => return Err(e.into()),
                            Ok(_) => return Err("unexpected upgrade body".into()),
                        }
                    }
                    return Ok(());
                }
                _ => panic!("unexpected synthetic upgrade route"),
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await?;
            Ok(())
        }
    });
    let client = Client::connect(ConnectOptions::new(
        ManagementEndpoint::http(&format!("http://{address}"))?,
        ApiKey::new("synthetic-upgrade-key")?,
    ))
    .await?;
    Ok((
        client,
        Witness {
            server,
            records: observed,
        },
        counts,
    ))
}

const RELEASE: &str = concat!(
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 72\r\n\r\n",
    "{\"running\":\"v2.33.2\",\"latest\":\"v2.33.3\",\"newer\":true,\"majorNewer\":false}"
);
const FORBIDDEN: &str = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const NO_RELEASE: &str = concat!(
    "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 36\r\n\r\n",
    "couldn't find a release to download\n"
);

#[tokio::test]
async fn opted_in_version_query_recovers_one_timeout_and_keeps_its_evidence(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (client, observed) = peer_with_replies(|attempt| (attempt == 1).then_some(RELEASE)).await?;
    let report = client
        .with_transient_read_retries()
        .upgrades()
        .query_provider(OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap(),
        ))
        .await?;
    let first = report
        .first_failed_attempt
        .as_ref()
        .ok_or("missing first attempt")?;
    assert!(matches!(first.source, Error::Timeout { .. }));
    assert_eq!(first.receipt.outcome(), UpgradeOutcome::QueryFailed);
    assert_eq!(
        first.receipt.operation_id(),
        report.final_attempt.receipt.operation_id()
    );
    assert_eq!(report.final_attempt.result?.latest, "v2.33.3");
    assert_eq!(observed.finish().await?, ["GET", "GET"]);
    Ok(())
}

#[tokio::test]
async fn per_operation_opt_out_and_complete_denial_send_only_one_query(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for (source, disable) in [(None, true), (Some(FORBIDDEN), false)] {
        let (client, observed) =
            peer_with_replies(move |attempt| if attempt == 0 { source } else { Some(RELEASE) })
                .await?;
        let options =
            OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap());
        let options = if disable {
            options.without_read_retry()
        } else {
            options
        };
        let report = client
            .with_transient_read_retries()
            .upgrades()
            .query_provider(options)
            .await?;
        assert!(report.first_failed_attempt.is_none());
        if disable {
            assert!(matches!(
                report.final_attempt.result,
                Err(Error::Timeout { .. })
            ));
        } else {
            assert!(matches!(
                report.final_attempt.result,
                Err(Error::AccessDenied { .. })
            ));
        }
        assert_eq!(observed.finish().await?, ["GET"]);
    }
    Ok(())
}

#[tokio::test]
async fn slow_viable_query_and_native_no_release_stop_after_one_request(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for reply in [RELEASE, NO_RELEASE] {
        let (client, observed) = peer_with_behavior(
            move |_| Some(reply),
            |_| DEVICE,
            Some(Duration::from_millis(125)),
        )
        .await?;
        let report = client
            .with_transient_read_retries()
            .upgrades()
            .query_provider(OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap(),
            ))
            .await?;
        assert!(report.first_failed_attempt.is_none());
        if reply == RELEASE {
            assert!(report.final_attempt.result.is_ok());
        } else {
            assert!(matches!(
                report.final_attempt.result,
                Err(Error::UpgradeReleaseUnavailable { .. })
            ));
        }
        assert_eq!(observed.finish().await?, ["GET"]);
    }
    Ok(())
}

#[tokio::test]
async fn a_slow_initial_response_can_finish_before_the_reserved_retry_window(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for enable in [false, true] {
        let (client, requests, gate) = measured_peer(|_| Some(RELEASE), |_| DEVICE, None).await?;
        let client = if enable {
            client.with_transient_read_retries()
        } else {
            client
        };
        let query = client.upgrades().query_provider(OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap(),
        ));
        tokio::pin!(query);
        tokio::select! {
            _ = gate.arrived.notified() => (),
            _ = &mut query => panic!("query ended before the response gate"),
        }
        // Hold the initial response while another independent operation completes.
        let (other, witness) = peer(Some(RELEASE)).await?;
        other
            .upgrades()
            .query_provider_once(verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap())
            .await?
            .result?;
        assert_eq!(witness.finish().await?, ["GET"]);
        assert_eq!(gate.query.load(Ordering::SeqCst), 1);
        gate.release.notify_one();
        let report = query.await?;
        assert!(report.first_failed_attempt.is_none(), "{report:?}");
        assert_eq!(report.final_attempt.result?.latest, "v2.33.3");
        assert_eq!(requests.finish().await?, ["GET"]);
    }
    Ok(())
}

#[tokio::test]
async fn bounded_read_retries_never_query_a_replacement_identity(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (client, observed) = peer_with_behavior(
        |attempt| (attempt == 1).then_some(RELEASE),
        |status| {
            if status < 2 {
                DEVICE
            } else {
                OTHER_DEVICE
            }
        },
        Some(Duration::ZERO),
    )
    .await?;
    let report = client
        .with_transient_read_retries()
        .upgrades()
        .query_provider(OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap(),
        ))
        .await?;
    assert!(matches!(
        report
            .first_failed_attempt
            .as_ref()
            .map(|item| &item.source),
        Some(Error::Timeout { .. })
    ));
    assert_eq!(
        report.final_attempt.receipt.dispatch(),
        UpgradeDispatch::Preparing
    );
    assert!(matches!(
        report.final_attempt.result,
        Err(Error::IdentityMismatch { .. })
    ));
    assert_eq!(observed.finish().await?, ["GET"]);
    Ok(())
}

// Require all first attempts to be in flight while the independent endpoint runs.
async fn healthy_during_fault<const N: usize>(
    client: &Client,
    count: usize,
    peers: [&WireCounts; N],
) -> (Vec<u64>, usize) {
    tokio::time::timeout(DEADLINE, async {
        while peers
            .iter()
            .map(|p| p.query.load(Ordering::SeqCst))
            .sum::<usize>()
            < count
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("fault burst did not reach server");
    let result = run_read_burst(client, count, DEADLINE).await;
    assert!(
        peers.iter().all(|p| p.closed.load(Ordering::SeqCst) == 0),
        "faulted requests closed before independent burst completed"
    );
    result
}

async fn run_read_burst(client: &Client, count: usize, budget: Duration) -> (Vec<u64>, usize) {
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..count {
        let client = client.clone();
        tasks.spawn(async move {
            let start = tokio::time::Instant::now();
            let report = client
                .upgrades()
                .query_provider(OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(budget).unwrap(),
                ))
                .await
                .unwrap();
            (
                start.elapsed().as_micros().try_into().unwrap(),
                report.final_attempt.result.is_ok(),
            )
        });
    }
    let mut elapsed = Vec::with_capacity(count);
    let mut successes = 0;
    while let Some(result) = tasks.join_next().await {
        let (duration, success) = result.unwrap();
        elapsed.push(duration);
        successes += usize::from(success);
    }
    elapsed.sort_unstable();
    (elapsed, successes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calibrate_transient_read_burst_with_independent_endpoint(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    const CALLS: usize = 16;
    let (healthy, normal_records, healthy_routes) =
        measured_peer(|_| Some(RELEASE), |_| OTHER_DEVICE, Some(Duration::ZERO)).await?;
    const CALIBRATION_DEVICE: &str =
        "GGGGGGG-GGGGGGG-GGGGGGG-GGGGGGG-GGGGGGG-GGGGGGG-GGGGGGG-GGGGGGG";
    let (silent, silent_records, silent_routes) =
        measured_peer(|_| None, |_| CALIBRATION_DEVICE, Some(Duration::ZERO)).await?;
    let silent = silent.with_transient_read_retries();
    let (normal, normal_successes) = run_read_burst(&healthy, CALLS, DEADLINE).await;
    let baseline = healthy_routes.after_handshake();
    assert_eq!(baseline, [CALLS; 3]);
    let ((paired, paired_successes), (fault, fault_successes)) = tokio::join!(
        healthy_during_fault(&healthy, CALLS, [&silent_routes]),
        run_read_burst(&silent, CALLS, DEADLINE),
    );
    normal_records.finish().await?;
    silent_records.finish().await?;
    let healthy_increment = healthy_routes.after_handshake().map(|n| n - CALLS);
    let fault_routes = silent_routes.after_handshake();
    println!(
        "retry calibration {}",
        serde_json::json!({
            "operations_per_endpoint":CALLS, "deadline_ms":DEADLINE.as_millis(),
            "route_order":["version","status","provider"], "healthy_alone_routes":baseline,
            "healthy_with_fault_routes":healthy_increment, "persistent_fault_routes":fault_routes,
            "healthy_alone_us":normal, "healthy_with_fault_us":paired, "persistent_fault_us":fault,
            "successes":[normal_successes, paired_successes, fault_successes]
        })
    );
    assert_eq!(normal_successes, CALLS);
    assert_eq!(paired_successes, CALLS);
    assert_eq!(fault_successes, 0);
    assert_eq!(healthy_increment, [CALLS; 3]);
    assert!(fault_routes
        .iter()
        .all(|&calls| (CALLS..=CALLS * 2).contains(&calls)));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_retry_budget_bounds_paired_bursts_and_recovers_transient_reads(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    const CALLS: usize = 16;
    const EXTRA: usize = 4;
    // Each pair has a separate synthetic native identity, so one timed slot's
    // rolling window does not contaminate the next deliberate control.
    let identities = [
        "CCCCCCH-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC",
        "CCCCCCJ-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC",
        "CCCCCCK-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC",
        "CCCCCCL-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC",
        "CCCCCCM-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC",
        "CCCCCCN-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC",
    ];
    // Freeze two opposite orders for the persistent failure, then exercise
    // the same recoverable input with the preference both off and on.
    for (slot, (enabled, transient)) in [
        (false, false),
        (true, false),
        (true, false),
        (false, false),
        (false, true),
        (true, true),
    ]
    .into_iter()
    .enumerate()
    {
        let (healthy, _healthy_records, healthy_routes) =
            measured_peer(|_| Some(RELEASE), |_| OTHER_DEVICE, Some(Duration::ZERO)).await?;
        let selected_device = identities[slot];
        let (fault, _fault_records, fault_routes) = measured_peer(
            move |query| (transient && query >= CALLS).then_some(RELEASE),
            move |_| selected_device,
            Some(Duration::ZERO),
        )
        .await?;
        let fault = if enabled {
            fault.with_transient_read_retries()
        } else {
            fault
        };
        let ((healthy_us, healthy_success), (fault_us, recovered)) = tokio::join!(
            healthy_during_fault(&healthy, CALLS, [&fault_routes]),
            run_read_burst(&fault, CALLS, DEADLINE),
        );
        _healthy_records.finish().await?;
        _fault_records.finish().await?;
        let healthy_counts = healthy_routes.after_handshake();
        let fault_counts = fault_routes.after_handshake();
        println!(
            "retry burst {}",
            serde_json::json!({
                "slot":slot + 1, "enabled":enabled, "transient":transient,
                "initial_transient_failures":CALLS, "healthy_success":healthy_success,
                "operations_recovered":recovered, "healthy_route_counts":healthy_counts,
                "fault_route_counts":fault_counts, "healthy_elapsed_us":healthy_us,
                "fault_elapsed_us":fault_us
            })
        );
        assert_eq!(healthy_success, CALLS);
        assert_eq!(healthy_counts, [CALLS; 3]);
        assert_eq!(
            fault_counts,
            [if enabled { CALLS + EXTRA } else { CALLS }; 3]
        );

        assert_eq!(recovered, if enabled && transient { EXTRA } else { 0 });
    }
    Ok(())
}

#[tokio::test]
async fn permanent_silence_stops_at_one_retry_and_cancellation_stops_during_backoff(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    const CANCELLATION_DEVICE: &str =
        "TTTTTTT-TTTTTTT-TTTTTTT-TTTTTTT-TTTTTTT-TTTTTTT-TTTTTTT-TTTTTTT";
    let (client, calls) =
        peer_with_behavior(|_| None, |_| CANCELLATION_DEVICE, Some(Duration::ZERO)).await?;
    let report = client
        .with_transient_read_retries()
        .upgrades()
        .query_provider(OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap(),
        ))
        .await?;
    assert!(report.first_failed_attempt.is_some());
    assert!(matches!(
        report.final_attempt.result,
        Err(Error::Timeout { .. })
    ));
    assert_eq!(calls.finish().await?, ["GET", "GET"]);

    let (client, calls) =
        peer_with_behavior(|_| None, |_| CANCELLATION_DEVICE, Some(Duration::ZERO)).await?;
    let (cancel, signal) = watch::channel(false);
    let (progress, mut phases) = mpsc::channel(8);
    let client = client.with_transient_read_retries();
    let job = client.upgrades().query_provider(
        OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap())
            .cancel_wait_on(signal)
            .report_progress_to(progress),
    );
    let (report, observed_wait) = tokio::join!(job, async {
        tokio::time::timeout(DEADLINE, async {
            while let Some(phase) = phases.recv().await {
                if phase == OperationPhase::WaitingToRetry {
                    cancel.send(true).unwrap();
                    return true;
                }
            }
            false
        })
        .await
    });
    assert!(observed_wait?);
    let report = report?;
    assert!(report.first_failed_attempt.is_some());
    assert!(matches!(
        report.final_attempt.result,
        Err(Error::Cancelled { .. })
    ));
    assert_eq!(
        report.final_attempt.receipt.dispatch(),
        UpgradeDispatch::Preparing
    );
    assert_eq!(phases.try_recv()?, OperationPhase::Finished);
    assert_eq!(calls.finish().await?, ["GET"]);
    Ok(())
}

#[tokio::test]
async fn full_or_closed_progress_queue_does_not_delay_the_query(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for close in [false, true] {
        let (client, requests) = peer(Some(RELEASE)).await?;
        let (progress, receiver) = mpsc::channel(1);
        progress.try_send(OperationPhase::Checking)?;
        let _undrained = if close {
            drop(receiver);
            None
        } else {
            Some(receiver)
        };
        let report = client
            .upgrades()
            .query_provider(
                OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap())
                    .report_progress_to(progress),
            )
            .await?;
        assert!(report.final_attempt.result.is_ok());
        assert_eq!(requests.finish().await?, ["GET"]);
    }
    Ok(())
}

#[tokio::test]
async fn query_expiry_reports_no_installation(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (client, observed) = peer(None).await?;
    let attempt = client
        .upgrades()
        .query_provider_once(verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap())
        .await?;
    assert!(matches!(attempt.result, Err(Error::Timeout { .. })));
    assert_eq!(attempt.receipt.outcome(), UpgradeOutcome::QueryFailed);
    assert_eq!(
        attempt.receipt.dispatch(),
        UpgradeDispatch::Http {
            status: None,
            complete: false
        }
    );
    assert_eq!(observed.finish().await?, ["GET"]);
    Ok(())
}

#[tokio::test]
async fn installation_preserves_distinct_application_response_stages(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for (reply, status, complete, outcome) in [
        ("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", 403, true, UpgradeOutcome::Rejected),
        ("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 20\r\n\r\n", 403, false, UpgradeOutcome::Unknown),
        ("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 19\r\n\r\n{\"ok\":\"restarting\"}", 200, true, UpgradeOutcome::Acknowledged),
        ("HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 36\r\n\r\ncouldn't find a release to download\n", 500, true, UpgradeOutcome::ReleaseUnavailable),
    ] {
        let (client, observed) = peer(Some(reply)).await?;
        let attempt = client.upgrades().request_provider_upgrade(verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap()).await?;
        assert_eq!(attempt.receipt.dispatch(), UpgradeDispatch::Http { status: Some(status), complete });
        assert_eq!(attempt.receipt.outcome(), outcome);
        match outcome {
            UpgradeOutcome::Rejected => assert!(matches!(attempt.result, Err(Error::AccessDenied { .. }))),
            UpgradeOutcome::Unknown => assert!(matches!(attempt.result, Err(Error::MutationOutcomeUnknown { .. }))),
            UpgradeOutcome::ReleaseUnavailable => assert!(matches!(attempt.result, Err(Error::UpgradeReleaseUnavailable { .. }))),
            UpgradeOutcome::Acknowledged => assert!(attempt.result.is_ok()),
            other => panic!("unexpected expected outcome {other:?}"),
        }
assert_eq!(observed.finish().await?, ["POST"]);
    }
    Ok(())
}

#[tokio::test]
async fn fixed_archive_preflight_preserves_legacy_error_and_sends_no_upgrade_request(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (client, observed) = peer(None).await?;
    let target = verysync_sidecar::releases::official_programs()?
        .into_iter()
        .next()
        .ok_or("fixed catalog is empty")?;
    assert!(matches!(
        verysync_sidecar::LocalAbsolutePath::parse("relative-archive.zip"),
        Err(Error::InvalidInput { .. })
    ));
    let empty = tempfile::NamedTempFile::new()?;
    let attempt = client
        .upgrades()
        .upload_archive(
            verysync_sidecar::LocalAbsolutePath::parse(empty.path())?,
            &target,
            verysync_sidecar::NonZeroTimeout::new(DEADLINE).unwrap(),
        )
        .await?;
    assert!(matches!(attempt.result, Err(Error::InvalidArtifact { .. })));
    assert_eq!(attempt.receipt.outcome(), UpgradeOutcome::NotSubmitted);
    assert_eq!(attempt.receipt.dispatch(), UpgradeDispatch::Preparing);
    assert_eq!(
        attempt.receipt.archive_sha256(),
        Some(target.archive_sha256())
    );
    assert!(observed.finish().await?.is_empty());
    assert!(!format!("{:?}", attempt.receipt).contains("synthetic-upgrade-key"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn distinct_clients_for_the_same_authenticated_device_share_four_extra_reads(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    const SAME_DEVICE: &str = "ZZZZZZZ-ZZZZZZZ-ZZZZZZZ-ZZZZZZZ-ZZZZZZZ-ZZZZZZZ-ZZZZZZZ-ZZZZZZZ";
    let (a, a_records, routes_a) =
        measured_peer(|_| None, |_| SAME_DEVICE, Some(Duration::ZERO)).await?;
    let (b, b_records, routes_b) =
        measured_peer(|_| None, |_| SAME_DEVICE, Some(Duration::ZERO)).await?;
    let (healthy, healthy_records, routes_healthy) =
        measured_peer(|_| Some(RELEASE), |_| OTHER_DEVICE, Some(Duration::ZERO)).await?;
    assert_eq!(a.instance().device_id, b.instance().device_id);
    assert_ne!(a.endpoint(), b.endpoint());
    let a = a.with_transient_read_retries();
    let b = b.with_transient_read_retries();
    let healthy = healthy.with_transient_read_retries();
    let (_, _, (healthy_us, successes)) = tokio::join!(
        run_read_burst(&a, 8, DEADLINE),
        run_read_burst(&b, 8, DEADLINE),
        healthy_during_fault(&healthy, 16, [&routes_a, &routes_b]),
    );
    a_records.finish().await?;
    b_records.finish().await?;
    healthy_records.finish().await?;
    let a_counts = routes_a.after_handshake();
    let b_counts = routes_b.after_handshake();
    assert_eq!(
        std::array::from_fn::<_, 3, _>(|index| a_counts[index] + b_counts[index]),
        [20; 3]
    );
    assert_eq!(routes_healthy.after_handshake(), [16; 3]);
    assert_eq!(successes, 16);

    println!("shared quota across independent clients actual_a_routes={a_counts:?} actual_b_routes={b_counts:?} healthy_routes={:?} healthy_max_us={:?}", routes_healthy.after_handshake(), healthy_us.last());
    Ok(())
}

#[path = "common/http_wire.rs"]
pub mod http_wire;

#[tokio::test]
#[ignore = "requires reopen_receipt built from the frozen package"]
async fn package_consumer_reopen_receipt_observes_current_program_read_only(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
    };
    use verysync_sidecar::managed::UpgradeReceipt;

    let executable = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE")
            .ok_or("missing VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE")?,
    );
    assert!(executable.is_absolute() && executable.is_file());
    let root = tempfile::tempdir()?;
    let state = root.path().join("state");
    let directory = fs::DirBuilder::new();
    #[cfg(unix)]
    let mut directory = directory;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory.create(&state)?;
    for (name, bytes) in [
        (
            ".verysync-sidecar-state",
            b"verysync-sidecar private state v1\n".as_slice(),
        ),
        (".verysync-sidecar-lease", b""),
        (".verysync-sidecar-identity", DEVICE.as_bytes()),
    ] {
        let mut file = tempfile::NamedTempFile::new_in(&state)?;
        file.write_all(bytes)?;
        file.persist(state.join(name))?;
    }
    let program = root.path().join("synthetic-program");
    let target = b"#!/bin/sh\n: > \"$START_MARKER\"\n";
    let previous = b"#!/bin/sh\n: > \"$START_MARKER\"\n# previous\n";
    let other = b"#!/bin/sh\n: > \"$START_MARKER\"\n# other\n";
    let marker = root.path().join("started");
    let receipt = UpgradeReceipt::decode(&serde_json::to_vec(&serde_json::json!({
        "schema_version":1, "operation_id":vec![1u8; 16], "device_id":DEVICE,
        "action":"management_archive", "started_at_unix_millis":1000,
        "timeout_millis":10000, "elapsed_millis":0, "dispatch":{"stage":"preparing"},
        "outcome":"not_submitted", "previous_program_sha256":Sha256::digest(previous).to_vec(),
        "target_program_sha256":Sha256::digest(target).to_vec()
    }))?)?
    .encode()?;
    let saved = root.path().join("before.json");
    fs::write(&saved, &receipt)?;
    let trap = http_wire::net::bind_loopback_excluding_default()?;
    trap.set_nonblocking(true)?;
    for (stage, image, fields) in [
        (
            "before-upload",
            target.as_slice(),
            "stage=before_upload final_outcome=none comparison=target",
        ),
        (
            "before-upload",
            previous.as_slice(),
            "stage=before_upload final_outcome=none comparison=previous",
        ),
        (
            "before-upload",
            other.as_slice(),
            "stage=before_upload final_outcome=none comparison=other",
        ),
        (
            "request-finished",
            target.as_slice(),
            "stage=request_finished final_outcome=not_submitted comparison=target",
        ),
    ] {
        fs::write(&program, image)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
        }
        let log = tempfile::NamedTempFile::new_in(root.path())?;
        let output = log.reopen()?;
        let mut child = Command::new(&executable)
            .args(["current-program", stage])
            .arg(&saved)
            .arg(&program)
            .arg(&state)
            .arg(format!("http://{}/", trap.local_addr()?))
            .env("START_MARKER", &marker)
            .env("VERYSYNC_EXAMPLE_API_KEY", "synthetic-upgrade-key")
            .stdin(Stdio::null())
            .stdout(output.try_clone()?)
            .stderr(output)
            .spawn()?;
        let status = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok::<_, std::io::Error>(status);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        if status.is_err() {
            child.kill()?;
            child.wait()?;
        }
        assert!(
            matches!(trap.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
        assert!(status??.success());
        assert!(!marker.try_exists()?);
        assert!(fs::read(&saved)? == receipt);
        assert!(fs::read(&program)? == image);
        let output = fs::read_to_string(log.path())?;
        assert!(!output.contains("synthetic-upgrade-key") && !output.contains(DEVICE));
        let summaries = output
            .lines()
            .filter(|line| line.starts_with("reopen_receipt "));
        let expected = format!("reopen_receipt mode=current-program {fields}");
        assert!(summaries.eq([expected.as_str()]), "expected {fields}");
        println!("Packaged observation mode=current-program requests=0 starts=0 redacted=true");
    }
    Ok(())
}
