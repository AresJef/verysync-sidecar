//! The fault injector and byte witness run outside the SDK.

use crate::concurrent_http::ConcurrentHttpServer as Server;
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::{mount, options, resource_faults, TestResult};
use serde::Serialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use verysync_sidecar::{
    files::ResourceArchiveFormat, files::ResourceTransferOptions, files::VerifiedDownloadOptions,
    raw::RawMethod, raw::RawRequest, raw::RequestEffect, Client, ConnectOptions, ManagedInstance,
    ManagementEndpoint, OperationCompletion, OperationOptions,
};

const TOTAL: u64 = 2 * 1024 * 1024 + 17;
const CUT: u64 = 1536 * 1024;
const SOURCE: &str = "resume-synthetic-original.bin";

#[derive(Clone, Copy)]
enum FirstFault {
    Close,
    HoldUntilDeadline,
    Replace,
    AlterPrefix,
    WrongSuffix,
    Checkpoint,
}

#[derive(Debug, Serialize)]
struct DataRequest {
    requested_range: Option<String>,
    native_status: u16,
    native_range: Option<String>,
    forwarded_range: Option<String>,
    forwarded_bytes: u64,
}

struct TransferWitness {
    client: Client,
    records: Arc<Mutex<Vec<DataRequest>>>,
    task: Server,
}

impl TransferWitness {
    async fn start(
        core: &ManagedInstance,
        source: PathBuf,
        output_root: PathBuf,
        fault: FirstFault,
    ) -> TestResult<Self> {
        let listener = crate::http_wire::bind().await?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
        let raw = core
            .client()
            .raw_request(RawRequest::new(
                RawMethod::Get,
                ["rest", "config", "gui"],
                RequestEffect::ReadOnly,
            )?)
            .await?;
        assert_eq!(raw.status(), 200);
        let native: serde_json::Value = serde_json::from_slice(raw.body_bytes())?;
        let key_text = native["apiKey"]
            .as_str()
            .ok_or("owned fixture key missing")?;
        let key = verysync_sidecar::ApiKey::new(key_text)?;
        let mut authorized = reqwest::header::HeaderValue::from_str(key_text)?;
        authorized.set_sensitive(true);
        let checkpoint = matches!(fault, FirstFault::Checkpoint);
        let upstream_response_timeout = Duration::from_secs(if checkpoint { 300 } else { 30 });
        let builder = crate::http_proxy::upstream(upstream_response_timeout);
        #[cfg(unix)]
        let (builder, origin) = (
            builder.unix_socket(
                core.client()
                    .endpoint()
                    .socket_path()
                    .ok_or("private Unix socket required")?,
            ),
            "http://localhost/".parse::<reqwest::Url>()?,
        );
        #[cfg(windows)]
        let origin = core
            .client()
            .endpoint()
            .http_url()
            .ok_or("private loopback endpoint required")?
            .clone();
        let transport = builder.build()?;
        let records = Arc::new(Mutex::new(Vec::new()));
        let observed = records.clone();
        let phase = Arc::new(tokio::sync::Mutex::new(0));
        let task = Server::with_timeout(
            listener,
            upstream_response_timeout,
            move |mut socket, frame| {
                let (phase, observed) = (phase.clone(), observed.clone());
                let (source, output_root) = (source.clone(), output_root.clone());
                let (transport, origin, authorized) =
                    (transport.clone(), origin.clone(), authorized.clone());
                async move {
                    let (route, range) = request(&frame, &authorized)?;
                    // Serialize the staged file edits with the response they belong to.
                    let mut phase = phase.lock().await;
                    let is_data = route.path().starts_with("/rest/f/api/raw/");
                    if is_data || route.path().starts_with("/rest/f/api/resources/") {
                        assert!(route.path().ends_with(SOURCE), "unexpected fixture file");
                        if is_data {
                            assert_eq!(route.query(), Some("algo=none"));
                        } else {
                            assert_eq!(route.query(), Some("checksum=sha256"));
                            if *phase == 1 && matches!(fault, FirstFault::AlterPrefix) {
                                let dir = fs::read_dir(&output_root)?
                                    .filter_map(std::result::Result::ok)
                                    .find(|e| {
                                        e.file_name()
                                            .to_string_lossy()
                                            .starts_with(".verysync-download-")
                                    })
                                    .ok_or("private file was not staged")?;
                                let mut file = fs::OpenOptions::new()
                                    .write(true)
                                    .open(dir.path().join("download.part"))?;
                                file.write_all(b"corrupted prefix")?;
                                file.sync_all()?;
                                *phase = 2;
                            }
                        }
                    } else if !matches!(
                        route.path(),
                        "/rest/system/status" | "/rest/system/version"
                    ) {
                        return Err("unexpected route for the owned transfer fixture".into());
                    }
                    let mut outgoing = crate::http_proxy::forward(
                        &transport,
                        &origin,
                        reqwest::Method::GET,
                        &route,
                        &authorized,
                    );
                    if let Some(range) = &range {
                        outgoing = outgoing.header("Range", range);
                    }
                    let mut head = outgoing.send().await?;
                    let native_status = head.status().as_u16();
                    let native_range = head
                        .headers()
                        .get("content-range")
                        .map(|h| h.to_str().map(str::to_owned))
                        .transpose()?;
                    let length = head
                        .content_length()
                        .ok_or("native fixture did not report content length")?;
                    let mut headers = format!(
                    "HTTP/1.1 {native_status} Fixture\r\nConnection: close\r\nContent-Length: {length}\r\n"
                );
                    if let Some(value) = head.headers().get("content-type") {
                        headers.push_str(&format!("Content-Type: {}\r\n", value.to_str()?));
                    }
                    let forwarded_range = native_range.as_ref().map(|value| {
                        if matches!(fault, FirstFault::WrongSuffix) {
                            format!("bytes {CUT}-{}/{}", TOTAL - 1, TOTAL + 1)
                        } else {
                            value.clone()
                        }
                    });
                    if let Some(value) = &forwarded_range {
                        headers.push_str(&format!("Content-Range: {value}\r\n"));
                    }
                    headers.push_str("\r\n");
                    socket.write_all(headers.as_bytes()).await?;
                    let truncate = is_data && *phase == 0;
                    let cut = if checkpoint { LARGE_CUT } else { CUT };
                    let limit = if truncate { cut } else { length };
                    let offered =
                        if is_data && matches!(fault, FirstFault::WrongSuffix) && range.is_some() {
                            0
                        } else if checkpoint && is_data {
                            let offset = if truncate { 0 } else { LARGE_CUT };
                            forward_checkpoint(&mut socket, &mut head, &output_root, offset, limit)
                                .await?
                        } else {
                            forward(&mut socket, &mut head, limit, is_data).await?
                        };
                    if truncate {
                        assert_eq!(offered, cut);
                        *phase = 1;
                        if matches!(fault, FirstFault::Replace) {
                            let original_time = fs::metadata(&source)?.modified()?;
                            let mut replacement = fs::OpenOptions::new()
                                .write(true)
                                .truncate(true)
                                .open(&source)?;
                            io::copy(&mut io::repeat(249).take(TOTAL), &mut replacement)?;
                            replacement
                                .set_times(fs::FileTimes::new().set_modified(original_time))?;
                            replacement.sync_all()?;
                            assert_eq!(replacement.metadata()?.len(), TOTAL);
                            assert_eq!(replacement.metadata()?.modified()?, original_time);
                        }
                        if !checkpoint {
                            tokio::time::sleep(Duration::from_millis(30)).await;
                        }
                    }
                    if is_data {
                        observed.lock().unwrap().push(DataRequest {
                            requested_range: range,
                            native_status,
                            native_range,
                            forwarded_range,
                            forwarded_bytes: offered,
                        });
                    }
                    if truncate && matches!(fault, FirstFault::HoldUntilDeadline) {
                        // The response remains incomplete until the caller's deadline closes it.
                        let mut byte = [0; 1];
                        assert_eq!(
                            tokio::time::timeout(Duration::from_secs(8), socket.read(&mut byte))
                                .await??,
                            0
                        );
                    }
                    crate::test_net::shutdown_best_effort(socket.shutdown().await)?;
                    Ok(())
                }
            },
        );
        let client = Client::connect(
            ConnectOptions::new(endpoint, key)
                .expected_device_id(core.client().instance().device_id.clone()),
        )
        .await?;
        Ok(Self {
            client,
            records,
            task,
        })
    }

    async fn finish(self) -> TestResult<Vec<DataRequest>> {
        tokio::time::timeout(Duration::from_secs(5), self.task.finish()).await??;
        Ok(std::mem::take(&mut *self.records.lock().unwrap()))
    }
}

fn request(
    frame: &[u8],
    key: &reqwest::header::HeaderValue,
) -> TestResult<(reqwest::Url, Option<String>)> {
    let (text, body) = crate::http_wire::parts(frame)?;
    assert!(body.is_empty());
    let mut lines = text.lines();
    let mut first = lines.next().ok_or("missing request")?.split_whitespace();
    assert_eq!(first.next(), Some("GET"));
    let route = first.next().ok_or("missing request target")?;
    assert!(route.starts_with('/') && !route.starts_with("//"));
    let mut authorized = false;
    let mut range = None;
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("x-api-key") {
            authorized = value.trim().as_bytes() == key.as_bytes();
        }
        if name.eq_ignore_ascii_case("range") {
            range = Some(value.trim().to_owned());
        }
    }
    assert!(authorized, "missing isolated fixture credential");
    Ok((
        reqwest::Url::parse(&format!("http://localhost{route}"))?,
        range,
    ))
}

async fn forward(
    socket: &mut TcpStream,
    source: &mut reqwest::Response,
    bound: u64,
    shaped: bool,
) -> TestResult<u64> {
    let mut count = 0;
    let start = tokio::time::Instant::now();
    while count < bound {
        let chunk = source
            .chunk()
            .await?
            .ok_or("native fixture body ended early")?;
        let size = (bound - count).min(chunk.len() as u64) as usize;
        socket.write_all(&chunk[..size]).await?;
        count += size as u64;
        if shaped {
            // Both policies share the same fixed wire pacing: 125 ns per byte.
            tokio::time::sleep_until(start + Duration::from_nanos(count * 125)).await;
        }
    }
    Ok(count)
}

fn limits(resume: bool) -> VerifiedDownloadOptions {
    let options = VerifiedDownloadOptions::with_operation(
        verysync_sidecar::ByteLimit::new(TOTAL).unwrap(),
        OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap(),
        ),
    );
    if resume {
        options.resume_once()
    } else {
        options
    }
}

#[tokio::test]
async fn verified_download_native_resumes_only_matching_versions() -> TestResult {
    use verysync_sidecar::{
        operation::{
            ErrorStage, OperationDispatch, OperationNextStep, OperationObservation, Precondition,
        },
        Error,
    };
    let root = tempfile::Builder::new().prefix("vsdl-").tempdir()?;
    let mut core = ManagedInstance::start(options(&root.path().join("c"))?).await?;
    let result: TestResult = async {
        let (profile, volume, _) = mount(&core).await?;
        let source = profile.join(SOURCE);
        let resource = volume.child(&verysync_sidecar::files::PathSegment::parse(SOURCE).unwrap())?;
        for (index, label, fault, enable) in [
            (0, "enabled-before", FirstFault::Close, true),
            (1, "disabled-restart", FirstFault::Close, false),
            (2, "enabled-after", FirstFault::Close, true),
            (
                3,
                "same-size-and-mtime-replacement",
                FirstFault::Replace,
                true,
            ),
            (4, "corrupt-staging", FirstFault::AlterPrefix, true),
            (5, "wrong-suffix-total", FirstFault::WrongSuffix, true),
        ] {
            let (pattern, expected) = resource_faults::write_pattern(&source, TOTAL)?;
            let output_root = root.path().join(format!("case-{index}"));
            fs::create_dir(&output_root)?;
            let destination = output_root.join("new.bin");
            let witness =
                TransferWitness::start(&core, source.clone(), output_root.clone(), fault).await?;
            let start = Instant::now();
            let first = witness
                .client
                .files().download_file_and_verify(&resource, &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(), limits(enable))
                .await?;
            assert_eq!(first.source_sha256, Some(expected), "{label}: {first:?}");
            let mut restarted = false;
            if matches!(fault, FirstFault::Close) {
                let mut report = first;
                if !enable {
                    assert!(!destination.exists());
                    assert_eq!(report.completion(), OperationCompletion::PartiallyCompleted);
                    assert_eq!(report.data_requests, 1);
                    assert_retained_prefix(&report, &pattern)?;
                    restarted = true;
                    report = witness
                        .client
                        .files().download_file_and_verify(&resource, &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(), limits(false))
                        .await?;
                    assert_eq!(report.data_requests, 1);
                } else {
                    assert_eq!(report.data_requests, 2, "{report:?}");
                    assert!(report.initial_error.is_some());
                    assert_eq!(
                        report.resumed_range.map(|r| (r.first(), r.last())),
                        Some((CUT, TOTAL - 1))
                    );
                }
                assert_eq!(
                    report.completion(),
                    OperationCompletion::Completed,
                    "{report:?}"
                );
                assert!(report.cleanup_error.is_none() && report.retained_staging_path().is_none());
                assert_eq!(
                    report.completed.as_ref().map(|r| (r.bytes, r.sha256)),
                    Some((TOTAL, expected))
                );
                let summary = report.operation_summary();
                assert_eq!(summary.dispatch, OperationDispatch::NotApplicable);
                assert_eq!(summary.observation, OperationObservation::OriginalOperation);
                assert_eq!(summary.effect.map(|file| (file.bytes, file.sha256)), Some((TOTAL, expected)));
                assert_eq!(summary.next_step, OperationNextStep::Done);
                println!("workflow {label}: {report} {}", summary.next_step);
                let destination_file = resource_faults::verify_pattern(&destination, &pattern, TOTAL)?;
                let source_file = resource_faults::verify_pattern(&source, &pattern, TOTAL)?;
                assert_eq!(destination_file, source_file);
                assert_eq!(source_file, (TOTAL, expected));
                let hash = |bytes: &[u8; 32]| {
                    bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
                };
                println!(
                    "Verified single-file effect: case={label} {}",
                    serde_json::json!({"source": {"bytes":source_file.0,"sha256":hash(&source_file.1)},
                        "destination": {"bytes":destination_file.0,"sha256":hash(&destination_file.1)}})
                );
            } else {
                assert!(!destination.try_exists()?);
                assert_eq!(
                    first.completion(),
                    OperationCompletion::PartiallyCompleted,
                    "{first:?}"
                );
                assert_eq!(first.staged_bytes, CUT, "{first:?}");
                assert!(matches!(first.initial_error, Some(Error::Transport { .. })));
                assert!(first.cleanup_error.is_none() && first.completed.is_none());
                let refusal = first.error.as_ref().ok_or("missing refusal")?;
                assert!(matches!(refusal, Error::PreconditionFailed {
                    condition: Precondition::TransferContract, ..
                }), "{label}: {refusal:?}");
                match fault {
                    FirstFault::Replace => {
                        assert_eq!(refusal.stage(), ErrorStage::Preflight);
                        let (bytes, digest) = resource_faults::verify_pattern(&source, &[249], TOTAL)?;
                        assert_eq!(bytes, TOTAL);
                        assert_ne!(digest, expected);
                    }
                    FirstFault::AlterPrefix => {
                        assert_eq!(refusal.stage(), ErrorStage::Preflight);
                        let staged = first.retained_staging_path().ok_or("missing altered staging file")?;
                        let mut file = fs::File::open(staged)?;
                        assert_eq!(file.metadata()?.len(), CUT);
                        let mut prefix = [0; b"corrupted prefix".len()];
                        file.read_exact(&mut prefix)?;
                        assert_eq!(&prefix, b"corrupted prefix");
                    }
                    FirstFault::WrongSuffix => {
                        assert_eq!(refusal.stage(), ErrorStage::Receive);
                        assert_eq!(refusal.http_status(), Some(206));
                    }
                    FirstFault::Close | FirstFault::HoldUntilDeadline | FirstFault::Checkpoint => unreachable!(),
                }
                assert_eq!(first.data_requests, if matches!(fault, FirstFault::WrongSuffix) { 2 } else { 1 });
                let summary = first.operation_summary();
                assert!(summary.effect.is_none());
                assert_eq!(summary.observation, OperationObservation::Unverified);
                let next_step = if matches!(fault, FirstFault::AlterPrefix) {
                    OperationNextStep::CheckLocalDestination
                } else {
                    OperationNextStep::ReviewBeforeNewOperation
                };
                assert_eq!(summary.next_step, next_step);
                println!("workflow {label}: {first} {}", summary.next_step);
                if matches!(fault, FirstFault::Replace | FirstFault::WrongSuffix) {
                    assert_retained_prefix(&first, &pattern)?;
                }
            }
            let elapsed = start.elapsed();
            let recorded = witness.finish().await?;
            let suffix = matches!(fault, FirstFault::WrongSuffix)
                || (matches!(fault, FirstFault::Close) && enable);
            assert_eq!(recorded.len(), if suffix || restarted { 2 } else { 1 });
            assert_eq!(recorded[0].forwarded_bytes, CUT);
            assert_eq!(recorded[0].native_status, 200);
            assert!(recorded[0].requested_range.is_none());
            if suffix {
                let observed = &recorded[1];
                assert_eq!(observed.native_status, 206);
                assert_eq!(
                    observed.requested_range,
                    Some(format!("bytes={CUT}-{}", TOTAL - 1))
                );
                assert_eq!(
                    observed.native_range,
                    Some(format!("bytes {CUT}-{}/{TOTAL}", TOTAL - 1))
                );
                let expected_bytes = if matches!(fault, FirstFault::WrongSuffix) {
                    assert_eq!(observed.forwarded_range, Some(format!("bytes {CUT}-{}/{}", TOTAL - 1, TOTAL + 1)));
                    0
                } else {
                    TOTAL - CUT
                };
                assert_eq!(observed.forwarded_bytes, expected_bytes);
            }
            if restarted {
                assert_eq!(recorded[1].native_status, 200);
                assert!(recorded[1].requested_range.is_none());
                assert_eq!(recorded[1].forwarded_bytes, TOTAL);
            }
            println!(
                "Verified single-file witness: case={label} elapsed_us={} requests={}",
                elapsed.as_micros(),
                serde_json::to_string(&recorded)?
            );
        }
        let (pattern, _) = resource_faults::write_pattern(&source, TOTAL)?;
        let deadline_root = root.path().join("deadline");
        fs::create_dir(&deadline_root)?;
        let destination = deadline_root.join("new.bin");
        let witness =
            TransferWitness::start(&core, source, deadline_root, FirstFault::HoldUntilDeadline)
                .await?;
        let report = witness
            .client
            .files().download_file_and_verify(
                &resource,
                &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
                VerifiedDownloadOptions::with_operation(verysync_sidecar::ByteLimit::new(TOTAL).unwrap(), OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap()))
                    .resume_once(),
            )
            .await?;
        assert_eq!(report.data_requests, 1);
        assert!(matches!(
            report.error,
            Some(verysync_sidecar::Error::Timeout { .. })
        ));
        assert_eq!(report.completion(), OperationCompletion::PartiallyCompleted);
        assert!(!destination.exists());
        assert_retained_prefix(&report, &pattern)?;
        let recorded = witness.finish().await?;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].forwarded_bytes, CUT);
        println!(
            "Verified single-file witness: case=total-deadline requests={}",
            serde_json::to_string(&recorded)?
        );
        Ok(())
    }
    .await;
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    root.close()?;
    println!("Verified single-file owned exit and fixture removal: true");
    result
}

fn assert_retained_prefix(
    report: &verysync_sidecar::files::VerifiedDownloadReport,
    pattern: &[u8],
) -> TestResult {
    let retained = report
        .retained_staging_path()
        .ok_or("no private prefix retained")?;
    assert_eq!(
        resource_faults::verify_pattern(retained, pattern, TOTAL)?.0,
        CUT
    );
    Ok(())
}

#[tokio::test]
async fn verified_download_native_empty_zip_and_preflight() -> TestResult {
    let root = tempfile::Builder::new().prefix("vsde-").tempdir()?;
    let mut core = ManagedInstance::start(options(&root.path().join("c"))?).await?;
    let result: TestResult = async {
        let (profile, volume, _) = mount(&core).await?;
        fs::create_dir(profile.join("archive-source"))?;
        fs::write(profile.join("archive-source").join("only"), b"synthetic")?;
        let archive = root.path().join("original.zip");
        core.client().files().download_resource_archive(
            &volume.clone().child(&verysync_sidecar::files::PathSegment::parse("archive-source").unwrap())?, ResourceArchiveFormat::Zip,
            &verysync_sidecar::LocalAbsolutePath::parse(&archive).unwrap(), &ResourceTransferOptions::default(),
        ).await?;
        let archive = fs::read(archive)?;
        for (name, data) in [("empty", b"".as_slice()), ("valid.zip", archive.as_slice())] {
            fs::write(profile.join(name), data)?;
            let destination = root.path().join(name);
            let report = core.client().files().download_file_and_verify(
                &volume.clone().child(&verysync_sidecar::files::PathSegment::parse(name).unwrap())?, &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(), limits(true),
            ).await?;
            assert_eq!(report.completion(), OperationCompletion::Completed, "{name}: {report:?}");
            assert_eq!(report.data_requests, 1);
            assert_eq!(fs::read(destination)?, data);
        }
        let absent = root.path().join("disallowed");
        let directory = core.client().files().download_file_and_verify(
            &volume.clone().child(&verysync_sidecar::files::PathSegment::parse("archive-source").unwrap())?, &verysync_sidecar::LocalAbsolutePath::parse(&absent).unwrap(), limits(true),
        ).await?;
        assert_eq!(directory.data_requests, 0);
        assert_eq!(directory.completion(), OperationCompletion::GoalNotMet);
        assert!(!absent.exists());
        let sentinel = root.path().join("already-exists");
        fs::write(&sentinel, b"keep")?;
        let existed = core.client().files().download_file_and_verify(
            &volume.clone().child(&verysync_sidecar::files::PathSegment::parse("valid.zip").unwrap())?, &verysync_sidecar::LocalAbsolutePath::parse(&sentinel).unwrap(), limits(true),
        ).await?;
        assert_eq!(existed.data_requests, 0);
        assert_eq!(fs::read(sentinel)?, b"keep");
        let (_cancel, cancelled) = tokio::sync::watch::channel(true);
        let cancellation = VerifiedDownloadOptions::with_operation(verysync_sidecar::ByteLimit::new(TOTAL).unwrap(), OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap()).cancel_wait_on(cancelled)).resume_once();
        let file = volume.child(&verysync_sidecar::files::PathSegment::parse("valid.zip").unwrap())?;
        let wrong_digest = core.client().files().download_file_and_verify(
            &file, &verysync_sidecar::LocalAbsolutePath::parse(&absent).unwrap(), limits(true).expected_sha256([0; 32]),
        ).await?;
        assert_eq!(wrong_digest.data_requests, 0);
        assert_eq!(wrong_digest.completion(), OperationCompletion::GoalNotMet);
        assert!(!absent.exists());
        let cancelled = core.client().files().download_file_and_verify(
            &file, &verysync_sidecar::LocalAbsolutePath::parse(&absent).unwrap(), cancellation,
        ).await?;
        assert_eq!(cancelled.data_requests, 0);
        assert!(matches!(cancelled.error, Some(verysync_sidecar::Error::Cancelled { .. })));
        assert!(!absent.exists());
        println!("Verified single-file readback: empty=true archive_file=true directory_zero_data=true existing_unchanged=true digest_mismatch_zero_data=true cancelled_zero_data=true");
        Ok(())
    }.await;
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    root.close()?;
    println!("Verified single-file basic fixture owned exit and removal: true");
    result
}

/// One native file response that is held at a verified partial body, plus a lost body reply.
pub(super) async fn continuous_download_faults(
    core: &ManagedInstance,
    profile: &std::path::Path,
    volume: &verysync_sidecar::files::ResourcePath,
    root: &std::path::Path,
) -> TestResult<serde_json::Value> {
    use verysync_sidecar::{
        managed::inspect_download_staging, managed::reclaim_download_staging,
        managed::DownloadStagingReclaim, managed::DownloadStagingState,
    };

    let source = profile.join(SOURCE);
    let (pattern, expected) = resource_faults::write_pattern(&source, TOTAL)?;
    let remote = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse(SOURCE).unwrap())?;
    let mut evidence = Vec::new();
    for (name, abort) in [("cancel", false), ("abort", true)] {
        let isolated = root.join(name);
        fs::create_dir(&isolated)?;
        let output = isolated.join("not-committed.bin");
        let witness = TransferWitness::start(
            core,
            source.clone(),
            isolated.clone(),
            FirstFault::HoldUntilDeadline,
        )
        .await?;
        let client = witness.client.clone();
        let destination = output.clone();
        let resource = remote.clone();
        let (cancel, signal) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            client
                .files()
                .download_file_and_verify(
                    &resource,
                    &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
                    VerifiedDownloadOptions::with_operation(
                        verysync_sidecar::ByteLimit::new(TOTAL).unwrap(),
                        OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap(),
                        )
                        .cancel_wait_on(signal),
                    ),
                )
                .await
        });
        let staged_path = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                for candidate in fs::read_dir(&isolated)? {
                    let partial = candidate?.path().join("download.part");
                    if fs::metadata(&partial).is_ok_and(|file| file.len() == CUT) {
                        return TestResult::Ok(partial);
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await??;
        let data = resource_faults::verify_pattern(&staged_path, &pattern, CUT)?;
        assert_eq!(data.0, CUT);
        if abort {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            cancel.send(true)?;
            let report = task.await??;
            assert!(matches!(
                report.error,
                Some(verysync_sidecar::Error::Cancelled { .. })
            ));
            assert_eq!(report.retained_staging_path(), Some(staged_path.as_path()));
        }
        let traffic = witness.finish().await?;
        assert_eq!(traffic.len(), 1);
        assert_eq!(
            (traffic[0].native_status, traffic[0].forwarded_bytes),
            (200, CUT)
        );
        assert!(!output.exists());
        let mut inventory = inspect_download_staging(
            verysync_sidecar::LocalAbsolutePath::parse(&isolated).unwrap(),
            Default::default(),
        )
        .await?
        .entries;
        assert_eq!(inventory.len(), 1);
        let entry = inventory.remove(0);
        if abort {
            assert_eq!(entry.state, DownloadStagingState::Abandoned);
            assert_eq!(entry.bytes, Some(CUT));
            assert_eq!(
                reclaim_download_staging(
                    verysync_sidecar::LocalAbsolutePath::parse(&isolated).unwrap(),
                    &entry.id
                )
                .await?,
                DownloadStagingReclaim::Reclaimed
            );
        } else {
            assert_eq!(entry.state, DownloadStagingState::RetainedByCaller);
            assert_eq!(
                reclaim_download_staging(
                    verysync_sidecar::LocalAbsolutePath::parse(&isolated).unwrap(),
                    &entry.id
                )
                .await?,
                DownloadStagingReclaim::Preserved(DownloadStagingState::RetainedByCaller)
            );
            fs::remove_dir_all(
                staged_path
                    .parent()
                    .ok_or("missing private staging parent")?,
            )?;
        }
        assert!(inspect_download_staging(
            verysync_sidecar::LocalAbsolutePath::parse(&isolated).unwrap(),
            Default::default()
        )
        .await?
        .entries
        .is_empty());
        fs::remove_dir(&isolated)?;
        evidence.push(serde_json::json!({
            "fault": name,
            "native_status": traffic[0].native_status,
            "data_requests": traffic.len(),
            "verified_prefix": CUT,
            "verified_prefix_sha256": data.1,
            "final_exists": false,
            "record_state": format!("{:?}", entry.state),
        }));
    }
    let output = root.join("recovered.bin");
    let witness =
        TransferWitness::start(core, source.clone(), root.to_owned(), FirstFault::Close).await?;
    let report = witness
        .client
        .files()
        .download_file_and_verify(
            &remote,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            limits(true),
        )
        .await?;
    let traffic = witness.finish().await?;
    assert_eq!(traffic.len(), 2);
    assert_eq!(traffic[0].forwarded_bytes, CUT);
    assert_eq!(traffic[1].native_status, 206);
    assert!(report.initial_error.is_some());
    assert!(report.cleanup_error.is_none());
    assert_eq!(
        report.completed.map(|file| (file.bytes, file.sha256)),
        Some((TOTAL, expected))
    );
    assert_eq!(
        resource_faults::verify_pattern(&output, &pattern, TOTAL)?,
        (TOTAL, expected)
    );
    fs::remove_file(output)?;
    fs::remove_file(source)?;
    evidence.push(serde_json::json!({
        "fault": "body_reply_interrupted",
        "data_requests": traffic.len(),
        "suffix_status": traffic[1].native_status,
        "sha256": expected,
        "bytes": TOTAL,
        "modifying_requests": 0,
    }));
    Ok(evidence.into())
}

const GIB: u64 = 1 << 30;
const LARGE_CUT: u64 = 768 << 20;
const BATCH: u64 = 4 << 20;

// Replay the same wire data through two write controls. The 512 KiB control
// models continuously ready v1 data, without counting any network stalls.
async fn control_write(mut file: fs::File, block: Vec<u8>) -> TestResult<fs::File> {
    Ok(tokio::task::spawn_blocking(move || {
        file.write_all(&block)?;
        Ok::<_, io::Error>(file)
    })
    .await??)
}

async fn forward_checkpoint(
    socket: &mut TcpStream,
    source: &mut reqwest::Response,
    root: &std::path::Path,
    offset: u64,
    length: u64,
) -> TestResult<u64> {
    let entries = verysync_sidecar::managed::inspect_download_staging(
        verysync_sidecar::LocalAbsolutePath::parse(root).unwrap(),
        Default::default(),
    )
    .await?
    .entries;
    let [entry] = entries.as_slice() else {
        return Err("expected one active checkpoint".into());
    };
    let staging = root.join(format!(".verysync-download-{}", (entry.id).as_str()));
    let payload = staging.join("download.part");
    let pending = staging.join("pending.batch");
    let mut per_chunk = tempfile::tempfile_in(root)?;
    let mut ready = tempfile::tempfile_in(root)?;
    let mut sent = 0;
    let mut chunks = 0;
    let mut ready_writes = 0;
    let mut commits = 0;
    let mut journal_bytes = 0;
    let mut batch = Vec::with_capacity(BATCH as usize);
    while sent < length {
        let chunk = source
            .chunk()
            .await?
            .ok_or("short native checkpoint response")?;
        let count = chunk.len().min((length - sent) as usize);
        let mut bytes = &chunk[..count];
        per_chunk = control_write(per_chunk, bytes.to_vec()).await?;
        chunks += 1;
        while !bytes.is_empty() {
            let n = bytes.len().min(BATCH as usize - batch.len());
            batch.extend_from_slice(&bytes[..n]);
            socket.write_all(&bytes[..n]).await?;
            sent += n as u64;
            bytes = &bytes[n..];
            if batch.len() == BATCH as usize {
                // Backpressure prevents the next commit from reusing this WAL
                // before we observe both the payload growth and journal bytes.
                tokio::time::timeout(Duration::from_secs(10), async {
                    while fs::metadata(&payload)?.len() < offset + sent {
                        tokio::task::yield_now().await;
                    }
                    Ok::<_, io::Error>(())
                })
                .await??;
                assert_eq!(fs::metadata(&payload)?.len(), offset + sent);
                assert_eq!(fs::metadata(&pending)?.len(), BATCH);
                let wal = fs::read(&pending)?;
                assert!(wal == batch);
                journal_bytes += wal.len() as u64;
                commits += 1;
                for block in batch.chunks(512 * 1024) {
                    ready = control_write(ready, block.to_vec()).await?;
                    ready_writes += 1;
                }
                batch.clear();
            }
        }
    }
    assert!(batch.is_empty());
    assert_eq!(per_chunk.metadata()?.len(), sent);
    assert_eq!(ready.metadata()?.len(), sent);
    assert_eq!(commits * BATCH, sent);
    assert_eq!(journal_bytes, sent);
    assert_eq!(ready_writes * (512 << 10), sent);
    println!("Checkpoint write controls offset={offset} bytes={sent} native_chunk_tasks={chunks} ready_512k_tasks={ready_writes} observed_4m_batches={commits} wal_bytes={journal_bytes} logical_data_amplification={}",(sent+journal_bytes) as f64/sent as f64);
    Ok(sent)
}

// Keep connection drivers running during synchronous multi-GiB fixture verification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verified_download_native_checkpoint_resumes_one_gibibyte() -> TestResult {
    use verysync_sidecar::managed::{inspect_download_staging, DownloadCheckpoint};
    let root = tempfile::Builder::new().prefix("vslarge-").tempdir()?;
    let mut core = ManagedInstance::start(options(&root.path().join("c"))?).await?;
    let result: TestResult = async {
        let (profile, volume, _) = mount(&core).await?;
        let source = profile.join(SOURCE);
        let resource =
            volume.child(&verysync_sidecar::files::PathSegment::parse(SOURCE).unwrap())?;
        let (pattern, expected) = resource_faults::write_pattern(&source, GIB)?;
        let output_root = root.path().join("downloads");
        fs::create_dir(&output_root)?;
        let destination = output_root.join("new.bin");
        let witness = TransferWitness::start(
            &core,
            source.clone(),
            output_root.clone(),
            FirstFault::Checkpoint,
        )
        .await?;
        let budget = || {
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(300)).unwrap(),
            )
        };
        let files = witness.client.files();
        let receipt = files
            .prepare_resumable_download(
                &resource,
                &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
                verysync_sidecar::files::ResumableDownloadOptions::with_operation(
                    verysync_sidecar::ByteLimit::new(GIB).unwrap(),
                    budget(),
                ),
            )
            .await?;
        let ticket = root.path().join("receipt");
        let mut saved = fs::File::create_new(&ticket)?;
        saved.write_all(receipt.as_bytes())?;
        saved.sync_all()?;
        drop(saved);
        let error = witness
            .client
            .files()
            .download_from_checkpoint(
                &resource,
                &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
                &receipt,
                budget(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, verysync_sidecar::Error::Transport { .. }),
            "{error:?}"
        );
        assert!(!destination.try_exists()?);
        let part = output_root
            .join(format!(
                ".verysync-download-{}",
                (receipt.staging_id().as_str())
            ))
            .join("download.part");
        assert_eq!(
            resource_faults::verify_pattern(&part, &pattern, LARGE_CUT)?.0,
            LARGE_CUT
        );
        let raw = fs::read(ticket)?;
        assert_eq!(raw.len(), 49);
        let reopened = DownloadCheckpoint::from_bytes(&raw)?;
        let report = witness
            .client
            .files()
            .download_from_checkpoint(
                &resource,
                &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
                &reopened,
                budget(),
            )
            .await?;
        assert!(report.cleanup_error.is_none());
        assert_eq!(
            report.completed.map(|file| (file.bytes, file.sha256)),
            Some((GIB, expected))
        );
        let requests = witness.finish().await?;
        assert_eq!(requests.len(), 2);
        for (row, start, count) in [
            (&requests[0], 0, LARGE_CUT),
            (&requests[1], LARGE_CUT, GIB - LARGE_CUT),
        ] {
            assert_eq!(
                row.requested_range,
                Some(format!("bytes={start}-{}", GIB - 1))
            );
            assert_eq!(row.native_status, 206);
            assert_eq!(
                row.native_range,
                Some(format!("bytes {start}-{}/{GIB}", GIB - 1))
            );
            assert_eq!(row.forwarded_bytes, count);
        }
        assert_eq!(
            resource_faults::verify_pattern(&destination, &pattern, GIB)?,
            (GIB, expected)
        );
        assert_eq!(
            resource_faults::verify_pattern(&source, &pattern, GIB)?,
            (GIB, expected)
        );
        assert!(inspect_download_staging(
            verysync_sidecar::LocalAbsolutePath::parse(&output_root).unwrap(),
            Default::default()
        )
        .await?
        .entries
        .is_empty());
        assert_eq!(fs::read_dir(&output_root)?.count(), 1);
        println!(
            "Verified checkpoint bytes={GIB} sha256={expected:02x?} requests={}",
            serde_json::to_string(&requests)?
        );
        Ok(())
    }
    .await;
    let exit = core
        .shutdown(OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    root.close()?;
    result
}
