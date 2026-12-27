//! Public checkpoint API against independently scripted management and body exchanges.
use super::{
    identity, inspect_download_staging, linux_version, one_entry, staged_file, Client, Duration,
    Error, OperationOptions, Path, PathStyle, Reply, ResourcePath, ResourceVolumeId,
    ScriptedServer, TestResult, VerifiedDownloadOptions,
};
use sha2::{Digest, Sha256};
use std::{fs, io::Write};
use verysync_sidecar::managed::{
    discard_download_checkpoint, DownloadCheckpoint, DownloadStagingReclaim,
};

const CUT: usize = 1536 * 1024;
const TOTAL: usize = 2 * CUT;

fn budget() -> OperationOptions {
    OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap())
}

fn item() -> TestResult<ResourcePath> {
    Ok(
        ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
            .child(&verysync_sidecar::files::PathSegment::parse("item").unwrap())?,
    )
}

fn metadata(data: &[u8], modified: &str) -> Reply {
    Reply::json(serde_json::json!({
        "path":"item","name":"item","size":data.len(),"mode":420,"modified":modified,
        "isDir":false,"checksums":{"sha256":format!("{:x}", Sha256::digest(data))}
    }))
}

fn body(data: &[u8], start: usize) -> Reply {
    Reply {
        status: 206,
        headers: format!(
            "Content-Range: bytes {start}-{}/{}\r\n",
            data.len() - 1,
            data.len()
        ),
        body: data[start..].to_vec(),
        delay: Duration::ZERO,
    }
}

async fn prepare(output: &Path, data: &[u8]) -> TestResult<DownloadCheckpoint> {
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        metadata(data, "initial"),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let receipt = client
        .files()
        .prepare_resumable_download(
            &item()?,
            &verysync_sidecar::LocalAbsolutePath::parse(output).unwrap(),
            verysync_sidecar::files::ResumableDownloadOptions::with_operation(
                verysync_sidecar::ByteLimit::new(TOTAL as u64).unwrap(),
                budget(),
            ),
        )
        .await?;
    assert!(server.wire.snapshot().bodies.is_empty());
    assert_eq!(server.finish().await?.len(), 5);
    Ok(receipt)
}

fn attempt(data: &[u8]) -> Vec<Reply> {
    vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        metadata(data, "later"),
    ]
}

async fn resume(
    server: &ScriptedServer,
    output: &Path,
    receipt: &DownloadCheckpoint,
    options: OperationOptions,
) -> verysync_sidecar::Result<verysync_sidecar::files::VerifiedDownloadReport> {
    let client = Client::connect(server.options()?).await?;
    client
        .files()
        .download_from_checkpoint(
            &item().unwrap(),
            &verysync_sidecar::LocalAbsolutePath::parse(output).unwrap(),
            receipt,
            options,
        )
        .await
}

async fn check_range(
    server: ScriptedServer,
    start: usize,
    total: usize,
    sent: usize,
) -> TestResult {
    let wire = server.wire.clone();
    let requests = server.finish().await?;
    let rows = wire.snapshot();
    let [raw] = rows.bodies.as_slice() else {
        return Err("expected exactly one body".into());
    };
    assert_eq!(raw.written_body_bytes, sent);
    let request = requests[raw.request_no - 1].to_ascii_lowercase();
    assert!(request
        .lines()
        .any(|line| line == "accept-encoding: identity"));
    let ranges: Vec<_> = request
        .lines()
        .filter(|line| line.starts_with("range:"))
        .collect();
    assert_eq!(ranges, [format!("range: bytes={start}-{}", total - 1)]);
    Ok(())
}

fn data() -> Vec<u8> {
    let mut bytes = vec![23; TOTAL];
    bytes[CUT..].fill(77);
    bytes
}

async fn complete_suffix(root: &Path, receipt: &DownloadCheckpoint) -> TestResult {
    let output = root.join("output");
    let bytes = data();
    assert!(!output.try_exists()?);
    assert_eq!(
        fs::read(staged_file(root, &one_entry(root).await?.id))?,
        bytes[..CUT]
    );
    let mut replies = attempt(&bytes);
    replies.extend([
        identity(),
        body(&bytes, CUT),
        linux_version(),
        identity(),
        metadata(&bytes, "final"),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let report = resume(&server, &output, receipt, budget()).await?;
    assert!(report.completed.is_some() && report.cleanup_error.is_none());
    check_range(server, CUT, TOTAL, TOTAL - CUT).await?;
    assert_eq!(fs::read(output)?, bytes);
    assert!(inspect_download_staging(
        verysync_sidecar::LocalAbsolutePath::parse(root).unwrap(),
        Default::default()
    )
    .await?
    .entries
    .is_empty());
    Ok(())
}

pub(super) async fn save_prefix(root: &Path) -> TestResult {
    let bytes = data();
    let output = root.join("output");
    let receipt = prepare(&output, &bytes).await?;
    let mut file = fs::File::create_new(root.join("ticket"))?;
    file.write_all(receipt.as_bytes())?;
    file.sync_all()?;
    let mut partial = body(&bytes, 0);
    partial
        .headers
        .push_str(&format!("Content-Length: {TOTAL}\r\n"));
    partial.body.truncate(CUT);
    let mut replies = attempt(&bytes);
    replies.extend([identity(), partial]);
    let server = ScriptedServer::start(replies).await?;
    assert!(matches!(
        resume(&server, &output, &receipt, budget()).await,
        Err(Error::Transport { .. })
    ));
    check_range(server, 0, TOTAL, CUT).await
}

#[tokio::test]
async fn another_process_resumes_only_the_missing_suffix() -> TestResult {
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("resume-transfer"), [])?;
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", super::CHILD])
        .env(super::CHILD_ROOT, root.path())
        .output()?;
    assert!(child.status.success(), "{child:?}");
    let passed = format!("test {} ... ok", super::CHILD);
    assert!(std::str::from_utf8(&child.stdout)?
        .lines()
        .any(|line| line == passed));
    let raw = fs::read(root.path().join("ticket"))?;
    assert_eq!(raw.len(), 49);
    complete_suffix(root.path(), &DownloadCheckpoint::from_bytes(&raw)?).await
}

#[tokio::test]
async fn source_drift_preserves_the_prefix_and_replacement_is_rechecked() -> TestResult {
    let root = tempfile::tempdir()?;
    save_prefix(root.path()).await?;
    let output = root.path().join("output");
    let receipt = DownloadCheckpoint::from_bytes(&fs::read(root.path().join("ticket"))?)?;
    let part = staged_file(root.path(), &one_entry(root.path()).await?.id);
    let original = data();
    let mut replacement = original.clone();
    replacement[CUT..].fill(9);
    let snapshot = || -> TestResult<_> {
        let mut state = std::collections::BTreeMap::new();
        for entry in fs::read_dir(part.parent().unwrap())? {
            let entry = entry?;
            state.insert(entry.file_name(), fs::read(entry.path())?);
        }
        Ok(state)
    };
    let before = snapshot()?;
    for drift in [&replacement[..], &original[..CUT]] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            metadata(drift, "initial"),
        ])
        .await?;
        assert!(matches!(
            resume(&server, &output, &receipt, budget()).await,
            Err(Error::DownloadSourceChanged { staging_id, data_requests: 0, .. }) if staging_id == receipt.staging_id()
        ));
        assert!(server.wire.snapshot().bodies.is_empty());
        assert_eq!(server.finish().await?.len(), 5);
        assert_eq!(snapshot()?, before);
        assert!(!output.try_exists()?);
    }
    let mut replies = attempt(&original);
    replies.extend([
        identity(),
        body(&replacement, CUT),
        linux_version(),
        identity(),
        metadata(&replacement, "later"),
    ]);
    let server = ScriptedServer::start(replies).await?;
    assert!(matches!(
        resume(&server, &output, &receipt, budget()).await,
        Err(Error::DownloadSourceChanged { staging_id, data_requests: 1, .. }) if staging_id == receipt.staging_id()
    ));
    check_range(server, CUT, TOTAL, TOTAL - CUT).await?;
    assert_eq!(fs::read(part)?, replacement);
    assert!(!output.try_exists()?);
    assert_eq!(
        discard_download_checkpoint(
            verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            &receipt
        )
        .await?,
        DownloadStagingReclaim::Reclaimed
    );
    Ok(())
}

#[tokio::test]
async fn invalid_intervals_and_framing_never_publish() -> TestResult {
    let bytes = b"abcdef";
    let valid = "Content-Range: bytes 0-5/6\r\n";
    for (status, headers, payload) in [
        (200, valid, "abcdef"),
        (416, "", ""),
        (206, "Content-Range: bytes 1-5/6\r\n", "abcdef"),
        (206, &format!("{valid}{valid}"), "abcdef"),
        (206, valid, "abcdefg"),
        (206, &format!("{valid}Content-Length: 6\r\n"), "abc"),
    ] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("output");
        let receipt = prepare(&output, bytes).await?;
        let mut replies = attempt(bytes);
        replies.extend([
            identity(),
            Reply {
                status,
                headers: headers.into(),
                body: payload.as_bytes().to_vec(),
                delay: Duration::ZERO,
            },
        ]);
        let server = ScriptedServer::start(replies).await?;
        let error = resume(&server, &output, &receipt, budget())
            .await
            .unwrap_err();
        match status {
            416 => assert!(matches!(error,Error::Http { response, .. } if response.status()==416)),
            _ if payload == "abc" => assert!(matches!(error, Error::Transport { .. })),
            _ => assert!(matches!(error, Error::PreconditionFailed { .. })),
        }
        check_range(server, 0, bytes.len(), payload.len()).await?;
        assert!(!output.try_exists()?);
        assert_eq!(
            discard_download_checkpoint(
                verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                &receipt
            )
            .await?,
            DownloadStagingReclaim::Reclaimed
        );
    }
    Ok(())
}

#[tokio::test]
async fn empty_file_publishes_without_a_body_and_rejects_a_different_destination() -> TestResult {
    let root = tempfile::tempdir()?;
    let output = root.path().join("output");
    let receipt = prepare(&output, &[]).await?;
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    assert!(matches!(
        resume(&server, &root.path().join("other"), &receipt, budget()).await,
        Err(Error::DownloadCheckpointRejected { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    let server = ScriptedServer::start(attempt(&[])).await?;
    let report = resume(&server, &output, &receipt, budget()).await?;
    assert_eq!(report.completed.unwrap().bytes, 0);
    assert_eq!(report.data_requests, 0);
    assert_eq!(server.finish().await?.len(), 5);
    assert_eq!(fs::metadata(output)?.len(), 0);
    assert!(inspect_download_staging(
        verysync_sidecar::LocalAbsolutePath::parse(root.path()).unwrap(),
        Default::default()
    )
    .await?
    .entries
    .is_empty());
    Ok(())
}

// Hold the body at its midpoint. Cancellation follows a bounded interval in
// which the client must remain pending while draining the loopback prefix.
async fn interrupt(
    replies: Vec<Reply>,
    output: &Path,
    receipt: &DownloadCheckpoint,
    cancel: bool,
) -> TestResult<Error> {
    let (ready, arrived) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let gate = (replies.len(), ready, wait);
    let server = ScriptedServer::with_controls(replies, None, Some(gate)).await?;
    let (stop, signal) = tokio::sync::watch::channel(false);
    let options = OperationOptions::new(
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
    )
    .cancel_wait_on(signal);
    let error = {
        let download = resume(&server, output, receipt, options);
        tokio::pin!(download);
        tokio::select! {
            result = &mut download => return Err(format!("ended before gate: {result:?}").into()),
            ready = arrived => ready?,
        }
        if cancel {
            assert!(
                tokio::time::timeout(Duration::from_millis(300), &mut download)
                    .await
                    .is_err()
            );
            stop.send(true)?;
        }
        download.await.unwrap_err()
    };
    release.send(()).map_err(|_| "lost response gate")?;
    server.finish().await?;
    Ok(error)
}

fn assert_interruption(error: Error, cancel: bool) {
    if cancel {
        assert!(matches!(error, Error::Cancelled { .. }), "{error:?}");
    } else {
        assert!(matches!(error, Error::Timeout { .. }), "{error:?}");
    }
}

#[tokio::test]
async fn cancellation_and_deadline_preserve_a_partial_batch_before_publication() -> TestResult {
    let bytes = data();
    for cancel in [true, false] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("output");
        let receipt = prepare(&output, &bytes).await?;
        let mut replies = attempt(&bytes);
        replies.extend([identity(), body(&bytes, 0)]);
        assert_interruption(interrupt(replies, &output, &receipt, cancel).await?, cancel);
        complete_suffix(root.path(), &receipt).await?;
    }
    Ok(())
}

#[tokio::test]
async fn interrupted_final_source_check_leaves_a_verified_prefix_without_publication() -> TestResult
{
    let bytes = b"full interval";
    for cancel in [true, false] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("output");
        let receipt = prepare(&output, bytes).await?;
        let mut replies = attempt(bytes);
        replies.extend([
            identity(),
            body(bytes, 0),
            linux_version(),
            identity(),
            metadata(bytes, "final"),
        ]);
        assert_interruption(interrupt(replies, &output, &receipt, cancel).await?, cancel);
        assert!(!output.try_exists()?);
        assert_eq!(
            fs::read(staged_file(root.path(), &receipt.staging_id()))?,
            bytes
        );
        let server = ScriptedServer::start(attempt(bytes)).await?;
        let report = resume(&server, &output, &receipt, budget()).await?;
        assert_eq!(report.data_requests, 0);
        assert_eq!(server.finish().await?.len(), 5);
        assert_eq!(fs::read(&output)?, bytes);
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn pending_publication_never_relinks_and_interruption_preserves_uncertainty() -> TestResult {
    use std::os::unix::fs::MetadataExt;
    for target in ["linked", "missing", "occupied"] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("output");
        let receipt = prepare(&output, &[]).await?;
        let part = staged_file(root.path(), &one_entry(root.path()).await?.id);
        super::checkpoint_disk::mark_publication_pending(&part)?;
        let inode = fs::metadata(&part)?.ino();
        match target {
            "linked" => fs::hard_link(&part, &output)?,
            "occupied" => fs::write(&output, b"keep")?,
            _ => {}
        }
        if target == "linked" {
            for cancel in [true, false] {
                let error = interrupt(attempt(&[]), &output, &receipt, cancel).await?;
                let Error::MutationOutcomeUnknown { source, .. } = error else {
                    return Err(format!("lost publication uncertainty: {error:?}").into());
                };
                assert_interruption(*source, cancel);
                assert_eq!(fs::metadata(&output)?.ino(), inode);
            }
        }
        let server = ScriptedServer::start(attempt(&[])).await?;
        let result = resume(&server, &output, &receipt, budget()).await;
        assert_eq!(server.finish().await?.len(), 5);
        if target == "linked" {
            let report = result?;
            assert!(report.completed.is_some() && report.cleanup_error.is_none());
            assert_eq!(fs::metadata(&output)?.ino(), inode);
            assert_eq!(fs::metadata(&output)?.nlink(), 1);
            assert!(inspect_download_staging(
                verysync_sidecar::LocalAbsolutePath::parse(root.path()).unwrap(),
                Default::default()
            )
            .await?
            .entries
            .is_empty());
        } else {
            assert!(matches!(result, Err(Error::MutationOutcomeUnknown { .. })));
            assert_eq!(fs::metadata(&part)?.nlink(), 2);
            if target == "occupied" {
                assert_eq!(fs::read(&output)?, b"keep");
            } else {
                assert!(!output.try_exists()?);
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn checkpoint_options_and_output_leaf_are_checked_before_io() -> TestResult {
    let root = tempfile::tempdir()?;
    let (done, exited) = tokio::sync::oneshot::channel();
    let server =
        ScriptedServer::watch_for_extra_requests(vec![linux_version(), identity()], exited).await?;
    let client = Client::connect(server.options()?).await?;
    let _output = root.path().join("output");
    let options = || {
        verysync_sidecar::files::ResumableDownloadOptions::with_operation(
            verysync_sidecar::ByteLimit::new(10).unwrap(),
            budget(),
        )
    };
    assert!(matches!(
        verysync_sidecar::ByteLimit::new(0),
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        client
            .files()
            .prepare_resumable_download(
                &item()?,
                &verysync_sidecar::LocalAbsolutePath::parse(root.path().join("output/"))?,
                options()
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(fs::read_dir(root.path())?.count(), 0);
    done.send(()).map_err(|_| "unexpected request")?;
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn reused_connection_rejects_engine_drift_before_metadata() -> TestResult {
    let root = tempfile::tempdir()?;
    let output = root.path().join("output");
    let receipt = prepare(&output, b"original").await?;
    for changed_os in [false, true] {
        let mut replies = vec![linux_version(), identity()];
        for _ in 0..2 {
            if changed_os {
                replies.push(Reply::json(
                    serde_json::json!({"version":"v2.33.2","os":"darwin","arch":"amd64"}),
                ));
                replies.push(identity());
            } else {
                replies.push(Reply::json(
                    serde_json::json!({"version":"v2.34.0","os":"linux","arch":"amd64"}),
                ));
            }
        }
        let (done, exited) = tokio::sync::oneshot::channel();
        let server = ScriptedServer::watch_for_extra_requests(replies, exited).await?;
        let client = Client::connect(server.options()?).await?;
        let preparation = client
            .files()
            .prepare_resumable_download(
                &item()?,
                &verysync_sidecar::LocalAbsolutePath::parse(root.path().join("other")).unwrap(),
                verysync_sidecar::files::ResumableDownloadOptions::with_operation(
                    verysync_sidecar::ByteLimit::new(10).unwrap(),
                    budget(),
                ),
            )
            .await
            .unwrap_err();
        let reopen = client
            .files()
            .download_from_checkpoint(
                &item()?,
                &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                &receipt,
                budget(),
            )
            .await
            .unwrap_err();
        for error in [preparation, reopen] {
            if changed_os {
                assert!(matches!(error, Error::StateChanged { .. }));
            } else {
                assert!(matches!(error, Error::IncompatibleVersion { .. }));
            }
        }
        done.send(()).map_err(|_| "unexpected request")?;
        let requests = server.finish().await?;
        assert!(requests
            .iter()
            .all(|request| request.starts_with("GET /prefix/rest/system/")));
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.contains("/rest/system/version"))
                .count(),
            3
        );
        assert_eq!(one_entry(root.path()).await?.id, receipt.staging_id());
    }
    Ok(())
}

#[tokio::test]
async fn verified_intervals_reject_encoded_bytes_before_writing() -> TestResult {
    let bytes = b"abcdef";
    for encoding in [
        "gzip",
        "deflate",
        "br",
        "zstd",
        "gzip, identity",
        "identity\r\nContent-Encoding: identity",
        "idéntity",
    ] {
        for suffix in [false, true] {
            let root = tempfile::tempdir()?;
            let output = root.path().join("output");
            let mut reply = body(bytes, 0);
            let mut replies = if suffix {
                attempt(bytes)
            } else {
                reply.status = 200;
                reply.headers.clear();
                vec![
                    linux_version(),
                    identity(),
                    identity(),
                    metadata(bytes, "initial"),
                ]
            };
            reply
                .headers
                .push_str(&format!("Content-Encoding: {encoding}\r\n"));
            replies.extend([identity(), reply]);
            let server = ScriptedServer::start(replies).await?;
            let error = if suffix {
                let receipt = prepare(&output, bytes).await?;
                resume(&server, &output, &receipt, budget())
                    .await
                    .unwrap_err()
            } else {
                let client = Client::connect(server.options()?).await?;
                let report = client
                    .files()
                    .download_file_and_verify(
                        &item()?,
                        &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                        VerifiedDownloadOptions::with_operation(
                            verysync_sidecar::ByteLimit::new(10).unwrap(),
                            budget(),
                        ),
                    )
                    .await?;
                assert_eq!(report.staged_bytes, 0);
                report.error.ok_or("encoded full response accepted")?
            };
            assert!(matches!(
                error,
                Error::SafetyRejected {
                    rule: verysync_sidecar::operation::SafetyRule::TransparentDecoding,
                    ..
                }
            ));
            let requests = server.finish().await?;
            assert!(requests
                .last()
                .unwrap()
                .to_ascii_lowercase()
                .lines()
                .any(|line| line == "accept-encoding: identity"));
            assert_eq!(
                fs::metadata(staged_file(root.path(), &one_entry(root.path()).await?.id))?.len(),
                0
            );
            assert!(!output.try_exists()?);
        }
    }
    Ok(())
}

#[tokio::test]
async fn final_source_change_stops_publication_of_matching_bytes() -> TestResult {
    let root = tempfile::tempdir()?;
    let output = root.path().join("output");
    let bytes = b"original";
    let receipt = prepare(&output, bytes).await?;
    let mut replies = attempt(bytes);
    let mut interval = body(bytes, 0);
    interval.headers.push_str("Content-Encoding: IdEnTiTy\r\n");
    replies.extend([
        identity(),
        interval,
        linux_version(),
        identity(),
        metadata(b"replaced", "final"),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let error = resume(&server, &output, &receipt, budget())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::DownloadSourceChanged { staging_id, data_requests: 1, .. } if *staging_id == receipt.staging_id())
    );
    let rendered = format!("{error} {error:?}");
    assert!(
        !rendered.contains("output")
            && !rendered.contains("original")
            && !rendered.contains("replaced")
    );
    check_range(server, 0, bytes.len(), bytes.len()).await?;
    assert!(!output.try_exists()?);
    assert_eq!(
        fs::read(staged_file(root.path(), &receipt.staging_id()))?,
        bytes
    );
    assert_eq!(
        discard_download_checkpoint(
            verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            &receipt
        )
        .await?,
        DownloadStagingReclaim::Reclaimed
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn terminal_reopen_reports_uncertainty_before_payload_inspection() -> TestResult {
    use verysync_sidecar::managed::CheckpointIssue;
    for cleanup in [false, true] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("output");
        let receipt = prepare(&output, &[]).await?;
        let part = staged_file(root.path(), &receipt.staging_id());
        super::checkpoint_disk::mark_publication_pending(&part)?;
        if cleanup {
            // Advance the independent empty-file fixture by one terminal record.
            let marker = part.with_file_name("registration");
            let mut image = fs::read(&marker)?;
            let (published, next) = image[8192..].split_at_mut(4096);
            let size = u16::from_le_bytes([published[1], published[2]]) as usize;
            let record = std::str::from_utf8(&published[3..3 + size])?
                .replace("\"generation\":1", "\"generation\":2")
                .replace("PublicationPending", "CleanupPending");
            next[0] = published[0];
            next[1..3].copy_from_slice(&u16::try_from(record.len())?.to_le_bytes());
            next[3..3 + record.len()].copy_from_slice(record.as_bytes());
            let (payload, checksum) = next.split_at_mut(4096 - 32);
            checksum.copy_from_slice(&Sha256::digest(payload));
            fs::write(marker, image)?;
        }
        fs::remove_file(&part)?;
        fs::write(&output, b"replacement")?;
        let (done, exited) = tokio::sync::oneshot::channel();
        let server =
            ScriptedServer::watch_for_extra_requests(vec![linux_version(), identity()], exited)
                .await?;
        let error = resume(&server, &output, &receipt, budget())
            .await
            .unwrap_err();
        let Error::MutationOutcomeUnknown { source, .. } = error else {
            return Err(format!("lost terminal phase: {error:?}").into());
        };
        if cleanup {
            assert!(matches!(
                *source,
                Error::DownloadCheckpointRejected {
                    issue: CheckpointIssue::PublicationPending,
                    ..
                }
            ));
        }
        done.send(()).map_err(|_| "unexpected request")?;
        assert_eq!(server.finish().await?.len(), 2);
        assert_eq!(fs::read(&output)?, b"replacement");
        assert!(!part.try_exists()?);
    }
    Ok(())
}

#[tokio::test]
async fn preflight_refuses_an_occupied_target_before_the_final_source_read() -> TestResult {
    let root = tempfile::tempdir()?;
    let output = root.path().join("output");
    let bytes = b"original";
    let receipt = prepare(&output, bytes).await?;
    let mut replies = attempt(bytes);
    replies.extend([identity(), body(bytes, 0)]);
    let (ready, arrived) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let gate = (replies.len(), ready, wait);
    let server = ScriptedServer::with_controls(replies, None, Some(gate)).await?;
    let occupy = async {
        arrived.await?;
        fs::File::create_new(&output)?.write_all(b"keep")?;
        release.send(()).map_err(|_| "lost interval gate")?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (result, occupied) = tokio::join!(resume(&server, &output, &receipt, budget()), occupy);
    occupied?;
    assert!(
        matches!(result, Err(Error::LocalIo { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists)
    );
    check_range(server, 0, bytes.len(), bytes.len()).await?;
    assert_eq!(fs::read(&output)?, b"keep");
    assert_eq!(
        fs::read(staged_file(root.path(), &receipt.staging_id()))?,
        bytes
    );
    Ok(())
}

#[tokio::test]
async fn replayed_final_batch_requires_fresh_source_evidence_after_reread() -> TestResult {
    let bytes = b"abcdef";
    for retained in [0, 3, bytes.len()] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("output");
        let receipt = prepare(&output, bytes).await?;
        let part = staged_file(root.path(), &receipt.staging_id());

        // Keep a real committed final batch by refusing its final metadata read.
        let mut replies = attempt(bytes);
        replies.extend([
            identity(),
            body(bytes, 0),
            linux_version(),
            identity(),
            Reply::status(404),
        ]);
        let server = ScriptedServer::start(replies).await?;
        assert!(matches!(resume(&server, &output, &receipt, budget()).await,
            Err(Error::Http { response, .. }) if response.status() == 404));
        check_range(server, 0, bytes.len(), bytes.len()).await?;
        assert!(!output.try_exists()?);
        assert_eq!(fs::read(&part)?, bytes);
        assert_eq!(fs::read(part.with_file_name("pending.batch"))?, bytes);

        // Model a crash before, during or after appending the logged bytes.
        if retained < bytes.len() {
            fs::File::options()
                .write(true)
                .open(&part)?
                .set_len(retained as u64)?;
        }
        let mut replies = attempt(bytes);
        let (ready, arrived) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let gate = (replies.len(), ready, wait);
        if retained < bytes.len() {
            replies.extend([
                linux_version(),
                identity(),
                metadata(b"ghijkl", "replacement"),
            ]);
        }
        let server = ScriptedServer::with_deferred_reply(replies, gate).await?;
        let before_admission = async {
            arrived.await?;
            assert_eq!(fs::read(&part)?, bytes[..retained]);
            release.send(()).map_err(|_| "lost metadata gate")?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        };
        let (result, observed) = tokio::join!(
            resume(&server, &output, &receipt, budget()),
            before_admission
        );
        observed?;
        assert!(server.wire.snapshot().bodies.is_empty());
        let requests = server.finish().await?;
        if retained == bytes.len() {
            assert_eq!(requests.len(), 5);
            let report = result?;
            assert_eq!(report.data_requests, 0);
            assert!(report.completed.is_some() && report.cleanup_error.is_none());
            assert_eq!(fs::read(&output)?, bytes);
        } else {
            assert_eq!(requests.len(), 8);
            assert!(
                matches!(result, Err(Error::DownloadSourceChanged { staging_id, data_requests: 0, .. })
                if staging_id == receipt.staging_id())
            );
            assert!(!output.try_exists()?);
            assert_eq!(fs::read(&part)?, bytes);
            assert_eq!(one_entry(root.path()).await?.id, receipt.staging_id());
            assert_eq!(
                discard_download_checkpoint(
                    verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                    &receipt
                )
                .await?,
                DownloadStagingReclaim::Reclaimed
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn replay_refuses_a_changed_prefix_before_any_source_read() -> TestResult {
    use verysync_sidecar::managed::CheckpointIssue;
    let root = tempfile::tempdir()?;
    save_prefix(root.path()).await?;
    let receipt = DownloadCheckpoint::from_bytes(&fs::read(root.path().join("ticket"))?)?;
    let part = staged_file(root.path(), &receipt.staging_id());
    let mut changed = fs::read(&part)?;
    assert_eq!(changed.len(), CUT);
    changed[CUT / 2] ^= 1;
    fs::write(&part, &changed)?;
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let output = root.path().join("output");
    let error = resume(&server, &output, &receipt, budget())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::DownloadCheckpointRejected {
            issue: CheckpointIssue::Invalid,
            ..
        }
    ));
    assert_eq!(server.finish().await?.len(), 2);
    assert!(!output.try_exists()?);
    assert_eq!(fs::read(part)?, changed);
    Ok(())
}

#[tokio::test]
async fn missing_registration_preserves_the_native_not_found_leaf() -> TestResult {
    use std::error::Error as _;
    use verysync_sidecar::managed::CheckpointIssue;
    let root = tempfile::tempdir()?;
    let output = root.path().join("output");
    let receipt = prepare(&output, b"synthetic").await?;
    let destination = verysync_sidecar::LocalAbsolutePath::parse(&output)?;
    assert_eq!(
        discard_download_checkpoint(destination, &receipt).await?,
        DownloadStagingReclaim::Reclaimed
    );
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let error = resume(&server, &output, &receipt, budget())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::DownloadCheckpointRejected {
            issue: CheckpointIssue::Missing,
            ..
        }
    ));
    let leaf = error
        .source()
        .unwrap()
        .downcast_ref::<std::io::Error>()
        .unwrap();
    assert_eq!(leaf.kind(), std::io::ErrorKind::NotFound);
    assert!(leaf.raw_os_error().is_some());
    assert!(std::ptr::eq(leaf, error.io_error().unwrap()));
    assert_eq!(server.finish().await?.len(), 2);
    assert!(!output.try_exists()?);
    Ok(())
}
