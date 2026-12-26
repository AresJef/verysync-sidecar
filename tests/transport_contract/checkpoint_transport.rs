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
    OperationOptions::new(Duration::from_secs(15))
}

fn item() -> TestResult<ResourcePath> {
    Ok(
        ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
            .child("item")?,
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
        identity(),
        metadata(data, "initial"),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let receipt = client
        .files()
        .prepare_resumable_download(
            &item()?,
            output,
            VerifiedDownloadOptions::new(TOTAL as u64, budget()),
        )
        .await?;
    assert!(server.wire.snapshot().bodies.is_empty());
    assert_eq!(server.finish().await?.len(), 4);
    Ok(receipt)
}

fn attempt(data: &[u8]) -> Vec<Reply> {
    vec![
        linux_version(),
        identity(),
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
        .download_from_checkpoint(&item().unwrap(), output, receipt, options)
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
        fs::read(staged_file(root, &one_entry(root)?.id))?,
        bytes[..CUT]
    );
    let mut replies = attempt(&bytes);
    replies.extend([
        identity(),
        body(&bytes, CUT),
        identity(),
        metadata(&bytes, "final"),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let report = resume(&server, &output, receipt, budget()).await?;
    assert!(report.completed.is_some() && report.cleanup_error.is_none());
    check_range(server, CUT, TOTAL, TOTAL - CUT).await?;
    assert_eq!(fs::read(output)?, bytes);
    assert!(inspect_download_staging(root)?.is_empty());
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
    let part = staged_file(root.path(), &one_entry(root.path())?.id);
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
            identity(),
            metadata(drift, "initial"),
        ])
        .await?;
        assert!(matches!(
            resume(&server, &output, &receipt, budget()).await,
            Err(Error::DownloadSourceChanged)
        ));
        assert!(server.wire.snapshot().bodies.is_empty());
        assert_eq!(server.finish().await?.len(), 4);
        assert_eq!(snapshot()?, before);
        assert!(!output.try_exists()?);
    }
    let mut replies = attempt(&original);
    replies.extend([
        identity(),
        body(&replacement, CUT),
        identity(),
        metadata(&replacement, "later"),
    ]);
    let server = ScriptedServer::start(replies).await?;
    assert!(matches!(
        resume(&server, &output, &receipt, budget()).await,
        Err(Error::DownloadSourceChanged)
    ));
    check_range(server, CUT, TOTAL, TOTAL - CUT).await?;
    assert_eq!(fs::read(part)?, replacement);
    assert!(!output.try_exists()?);
    assert_eq!(
        discard_download_checkpoint(&output, &receipt)?,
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
            416 => assert!(matches!(error,Error::Http{response} if response.status()==416)),
            _ if payload == "abc" => assert!(matches!(error, Error::Transport { .. })),
            _ => assert!(matches!(error, Error::ResourceTransferRejected { .. })),
        }
        check_range(server, 0, bytes.len(), payload.len()).await?;
        assert!(!output.try_exists()?);
        assert_eq!(
            discard_download_checkpoint(&output, &receipt)?,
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
    assert_eq!(server.finish().await?.len(), 4);
    assert_eq!(fs::metadata(output)?.len(), 0);
    assert!(inspect_download_staging(root.path())?.is_empty());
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
    let options = OperationOptions::new(Duration::from_secs(3)).cancel_wait_on(signal);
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
        assert!(
            matches!(error, Error::OperationWaitCancelled { .. }),
            "{error:?}"
        );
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
        assert_eq!(server.finish().await?.len(), 4);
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
        let part = staged_file(root.path(), &one_entry(root.path())?.id);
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
        assert_eq!(server.finish().await?.len(), 4);
        if target == "linked" {
            let report = result?;
            assert!(report.completed.is_some() && report.cleanup_error.is_none());
            assert_eq!(fs::metadata(&output)?.ino(), inode);
            assert_eq!(fs::metadata(&output)?.nlink(), 1);
            assert!(inspect_download_staging(root.path())?.is_empty());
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
