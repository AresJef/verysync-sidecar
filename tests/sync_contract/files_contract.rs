//! Synthetic files contracts.

use crate::mock_server;
use mock_server::*;
#[path = "files_contract/upload_phase_contracts.rs"]
mod upload_phase_contracts;

#[tokio::test]
async fn verified_upload_observes_destination_after_lost_reply_without_replaying() -> TestResult {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceUploadConflict, files::ResourceVolumeId,
        files::VerifiedUploadOutcome, operation::OperationNextStep,
        operation::OperationObservation, operation::OperationReply, OperationOptions, PathStyle,
    };
    let root = tempfile::tempdir()?;
    let source = root.path().join("sample.bin");
    let content = b"bounded synthetic upload";
    std::fs::write(&source, content)?;
    let correct = format!("{:x}", Sha256::digest(content));
    for (response, digest, expected) in [
        (
            0,
            Some(correct.clone()),
            VerifiedUploadOutcome::CurrentMatches,
        ),
        (
            0,
            Some("f".repeat(64)),
            VerifiedUploadOutcome::CurrentDiffers,
        ),
        (403, None, VerifiedUploadOutcome::Rejected),
    ] {
        let mut replies = vec![
            linux_version(),
            identity(),
            identity(),
            Reply::status(404),
            identity(),
            Reply::status(response),
        ];
        if let Some(digest) = digest {
            replies.extend([
                identity(),
                Reply::json(json!({
                    "path":"/native/sample.bin","name":"sample.bin","size":content.len(),"mode":420,
                    "modified":"synthetic timestamp","isDir":false,"checksums":{"sha256":digest}
                })),
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let remote = ResourcePath::root(
            ResourceVolumeId::parse("dedicated-private")?,
            PathStyle::Unix,
        )
        .child(&verysync_sidecar::files::PathSegment::parse("sample.bin").unwrap())?;
        let report = client
            .files()
            .upload_file_and_verify(
                &remote,
                &verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
                ResourceUploadConflict::RejectExisting,
                verysync_sidecar::ByteLimit::new(1024).unwrap(),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(report.outcome, expected, "{report:?}");
        assert!(report.write.dispatched);
        assert_eq!(report.write.response_complete, response != 0);
        let summary = report.operation_summary();
        assert_eq!(summary.effect, expected);
        if response == 0 {
            assert_eq!(summary.reply, OperationReply::Unobserved);
            assert_eq!(summary.observation, OperationObservation::CurrentState);
        } else {
            assert_eq!(summary.next_step, OperationNextStep::CheckWriteAccess);
        }
        println!("workflow {expected:?}: {report} {}", summary.next_step);
        if response == 0 {
            assert!(matches!(
                report.original,
                Some(Err(Error::MutationOutcomeUnknown { .. }))
            ));
        }
        let seen = server.finish().await?;
        let writes: Vec<_> = seen.iter().filter(|r| r.starts_with("POST /prefix/rest/f/api/resources/dedicated-private/sample.bin?override=false ")).collect();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].ends_with(std::str::from_utf8(content)?));
        assert_eq!(std::fs::read(&source)?, content);
    }
    Ok(())
}

#[tokio::test]
async fn resource_download_rejects_wrong_ranges_and_preserves_partial_and_error_semantics(
) -> TestResult {
    use verysync_sidecar::{
        files::ResourceByteRange, files::ResourcePath, files::ResourceTransferOptions,
        files::ResourceVolumeId, PathStyle,
    };
    let body = |status, bytes: &[u8], headers: &str| Reply {
        status,
        body: bytes.to_vec(),
        headers: headers.into(),
        delay: Duration::ZERO,
    };
    let pairs = vec![
        body(200, b"abc", ""),
        body(206, b"bc", "Content-Range: bytes 0-1/3\r\n"),
        body(206, b"b", "Content-Range: bytes 1-2/3\r\n"),
        body(
            200,
            b"{\"error\":\"literal file bytes\"}",
            "Content-Type: application/json\r\n",
        ),
        body(401, KEY.as_bytes(), ""),
        body(403, KEY.as_bytes(), ""),
        body(404, KEY.as_bytes(), ""),
        body(206, b"abc", "Content-Range: bytes 0-2/3\r\n"),
        body(200, b"abcd", ""),
        body(200, b"abc", "Content-Range: bytes 0-2/4\r\n"),
    ];
    let mut replies = vec![linux_version(), identity()];
    for reply in pairs {
        replies.push(identity());
        replies.push(reply);
    }
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let path = ResourcePath::root(ResourceVolumeId::parse("private-volume")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("literal %.bin").unwrap())?;
    let root = tempfile::tempdir()?;
    let options = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(1024).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
    );
    for case in 0..10 {
        let output = root.path().join(format!("result-{case}.bin"));
        let range = if case < 3 {
            Some(ResourceByteRange::new(1, 2)?)
        } else {
            None
        };
        let opts = if case == 8 {
            options
                .clone()
                .max_bytes(verysync_sidecar::ByteLimit::new(2)?)
        } else {
            options.clone()
        };
        let result = client
            .files()
            .download_resource(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                range,
                &opts,
            )
            .await;
        if case == 3 {
            assert_eq!(
                std::fs::read(&output)?,
                b"{\"error\":\"literal file bytes\"}"
            );
            assert_eq!(result?.bytes, 30);
        } else {
            let error = result.unwrap_err();
            assert!(!format!("{error:?} {error}").contains(KEY));
            match case {
                8 => assert!(matches!(
                    error,
                    Error::LimitExceeded {
                        resource: verysync_sidecar::operation::LimitResource::TransferBytes,
                        limit: 2,
                        ..
                    }
                )),
                0 | 1 | 2 | 7 | 9 => {
                    assert!(matches!(error, Error::PreconditionFailed { .. }))
                }
                4 => assert!(matches!(error, Error::Authentication { status: 401, .. })),
                5 => assert!(
                    matches!(error,Error::AccessDenied { response, .. } if response.status()==403 && response.body_bytes()==KEY.as_bytes())
                ),
                6 => assert!(
                    matches!(error,Error::Http { response, .. } if response.status()==404 && response.body_bytes()==KEY.as_bytes())
                ),
                _ => unreachable!(),
            }
            // A contradictory Content-Length is rejected before local creation.
            assert!(!output.exists());
        }
    }
    let requests = server.finish().await?;
    assert_eq!(
        requests
            .iter()
            .filter(
                |r| r.starts_with("GET /prefix/rest/f/api/raw/private-volume/literal%20%25.bin ")
            )
            .count(),
        3
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with(
                "GET /prefix/rest/f/api/raw/private-volume/literal%20%25.bin?algo=none "
            ))
            .count(),
        7,
        "a complete single-file download must disable the native archive branch on its only GET"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.to_ascii_lowercase().contains("range: bytes=1-2\r\n"))
            .count(),
        3
    );
    Ok(())
}

#[tokio::test]
async fn resource_upload_keeps_unknown_ack_or_digest_outcomes_and_preflight_timeout_separate(
) -> TestResult {
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceTransferOptions, files::ResourceUploadConflict,
        files::ResourceVolumeId, PathStyle,
    };
    let ack = |bytes: &[u8]| Reply {
        status: 200,
        body: bytes.to_vec(),
        headers: String::new(),
        delay: Duration::ZERO,
    };
    let mut slow = identity();
    slow.delay = Duration::from_millis(100);
    let server=ScriptedServer::start(vec![
        linux_version(),identity(),
        identity(),ack(b"200 OK\n"),identity(),
        Reply::json(serde_json::json!({"path":"/private/target","name":"target","size":5,"mode":420,"modified":"native-value","isDir":false,"checksums":{"sha256":"00".repeat(32)}})),
        identity(),ack(KEY.as_bytes()),slow,
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let path = ResourcePath::root(ResourceVolumeId::parse("private-volume")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("target").unwrap())?;
    let root = tempfile::tempdir()?;
    let input = root.path().join("source.bin");
    std::fs::write(&input, b"hello")?;
    let options = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(5).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
    );
    assert!(
        matches!(client.files().upload_resource(&path,&verysync_sidecar::LocalAbsolutePath::parse(&input).unwrap(),ResourceUploadConflict::RejectExisting,&options).await,
        Err(Error::MutationOutcomeUnknown { source,.. }) if matches!(*source,Error::PreconditionFailed { .. }))
    );
    let error = client
        .files()
        .upload_resource(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&input).unwrap(),
            ResourceUploadConflict::Replace,
            &options,
        )
        .await
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert!(
        matches!(error,Error::MutationOutcomeUnknown { source,.. } if matches!(source.as_ref(),Error::InvalidResponse { response:Some(response),.. } if response.body_bytes()==KEY.as_bytes()))
    );
    assert!(matches!(
        client
            .files()
            .upload_resource(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&input).unwrap(),
                ResourceUploadConflict::Replace,
                &options
                    .clone()
                    .deadline(verysync_sidecar::NonZeroTimeout::new(
                        Duration::from_millis(20)
                    )?)
            )
            .await,
        Err(Error::Timeout { .. })
    ));
    assert_eq!(std::fs::read(&input)?, b"hello");
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 2);
    assert!(writes[0]
        .starts_with("POST /prefix/rest/f/api/resources/private-volume/target?override=false "));
    assert!(writes[1]
        .starts_with("POST /prefix/rest/f/api/resources/private-volume/target?override=true "));
    for request in writes {
        assert!(request
            .to_ascii_lowercase()
            .contains("content-length: 5\r\n"));
        assert!(request.ends_with("hello"));
    }
    Ok(())
}

async fn observe_short_prefix(observed: &std::path::Path) -> TestResult {
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match options.open(observed).await {
                Ok(mut file) => {
                    let len = file.metadata().await?.len();
                    assert!(len <= 3);
                    if len == 3 {
                        let mut prefix = [0; 3];
                        file.read_exact(&mut prefix).await?;
                        assert_eq!(&prefix, b"abc");
                        return Ok(());
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn direct_download_exposes_the_prefix_before_the_server_continues() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        files::{PathSegment, ResourcePath, ResourceTransferOptions, ResourceVolumeId},
        ByteLimit, LocalAbsolutePath, NonZeroTimeout, PathStyle,
    };
    let root = tempfile::tempdir()?;
    let output = LocalAbsolutePath::parse(root.path().join("file"))?;
    let (ready, prefix) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let mut reply = Reply::status(200);
    reply.body = b"abcdef".to_vec();
    let server = ScriptedServer::with_controls(
        vec![linux_version(), identity(), identity(), reply],
        None,
        Some((4, ready, wait)),
    )
    .await?;
    let client = Client::connect(server.options()?).await?;
    let remote = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix)
        .child(&PathSegment::parse("file")?)?;
    let options = ResourceTransferOptions::new(ByteLimit::new(6)?, NonZeroTimeout::from_secs(5)?);
    let files = client.files();
    let (result, observed) = tokio::join!(
        files.download_resource(&remote, &output, None, &options),
        async {
            tokio::time::timeout(Duration::from_secs(3), prefix).await??;
            observe_short_prefix(output.as_path()).await?;
            release.send(()).map_err(|_| "server exited early")?;
            TestResult::Ok(())
        }
    );
    observed?;
    let receipt = result?;
    assert_eq!(receipt.bytes, 6);
    assert_eq!(receipt.sha256, <[u8; 32]>::from(Sha256::digest(b"abcdef")));
    assert_eq!(std::fs::read(output.as_path())?, b"abcdef");
    assert_eq!(server.finish().await?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn direct_download_preserves_unaligned_large_bodies() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        files::{PathSegment, ResourcePath, ResourceTransferOptions, ResourceVolumeId},
        ByteLimit, LocalAbsolutePath, NonZeroTimeout, PathStyle,
    };
    let body: Vec<u8> = (0..1024 * 1024 + 137).map(|i| (i % 251) as u8).collect();
    let mut reply = Reply::status(200);
    reply.body = body.clone();
    let server =
        ScriptedServer::start(vec![linux_version(), identity(), identity(), reply]).await?;
    let client = Client::connect(server.options()?).await?;
    let root = tempfile::tempdir()?;
    let output = LocalAbsolutePath::parse(root.path().join("file"))?;
    let remote = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix)
        .child(&PathSegment::parse("file")?)?;
    let options = ResourceTransferOptions::new(
        ByteLimit::new(body.len() as u64)?,
        NonZeroTimeout::from_secs(5)?,
    );
    let receipt = client
        .files()
        .download_resource(&remote, &output, None, &options)
        .await?;
    assert_eq!(receipt.bytes, body.len() as u64);
    assert_eq!(receipt.sha256, <[u8; 32]>::from(Sha256::digest(&body)));
    assert_eq!(std::fs::read(output.as_path())?, body);
    assert_eq!(server.finish().await?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn direct_download_rejects_the_entire_excess_chunk() -> TestResult {
    let mut reply = Reply::status(200);
    reply.headers = "Transfer-Encoding: chunked\r\n".into();
    reply.body = b"3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n".to_vec();
    check_failed_stream(reply, b"abc", 5, true).await
}

#[tokio::test]
async fn direct_download_keeps_accepted_bytes_on_interrupted_large_bodies() -> TestResult {
    let prefix = vec![0x5a; 1024 * 1024 + 137];
    let mut short = Reply::status(200);
    short.headers = format!("Content-Length: {}\r\n", prefix.len() + 1);
    short.body = prefix.clone();
    let mut interrupted = Reply::status(200);
    interrupted.headers = "Transfer-Encoding: chunked\r\n".into();
    interrupted.body = format!("{:x}\r\n", prefix.len()).into_bytes();
    interrupted.body.extend_from_slice(&prefix);
    interrupted.body.extend_from_slice(b"\r\n");
    for reply in [short, interrupted] {
        check_failed_stream(reply, &prefix, prefix.len() as u64 + 1, false).await?;
    }
    Ok(())
}

async fn check_failed_stream(
    reply: Reply,
    prefix: &[u8],
    limit: u64,
    exceeded: bool,
) -> TestResult {
    use verysync_sidecar::{
        files::{PathSegment, ResourcePath, ResourceTransferOptions, ResourceVolumeId},
        operation::{LimitResource, OperationReply},
        ByteLimit, LocalAbsolutePath, NonZeroTimeout, PathStyle,
    };
    let remote = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix)
        .child(&PathSegment::parse("file")?)?;
    let options =
        ResourceTransferOptions::new(ByteLimit::new(limit)?, NonZeroTimeout::from_secs(5)?);
    for shared in [false, true]
        .into_iter()
        .take(if cfg!(unix) { 2 } else { 1 })
    {
        let root = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if shared { 0o755 } else { 0o700 };
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(mode))?;
        }
        let output = LocalAbsolutePath::parse(root.path().join("file"))?;
        let response = Reply {
            headers: reply.headers.clone(),
            body: reply.body.clone(),
            ..Reply::status(200)
        };
        let server =
            ScriptedServer::start(vec![linux_version(), identity(), identity(), response]).await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .files()
            .download_resource(&remote, &output, None, &options)
            .await
            .unwrap_err();
        assert_eq!(error.location().entry(), "FilesClient::download_resource");
        assert_eq!(
            error.reply(),
            Some(OperationReply::HttpHeaders { status: 200 })
        );
        if exceeded {
            assert!(matches!(
                error,
                Error::LimitExceeded {
                    resource: LimitResource::TransferBytes,
                    limit: 5,
                    ..
                }
            ));
        } else {
            assert!(matches!(error, Error::Transport { .. }));
        }
        if shared {
            assert!(matches!(
                error.secondary_error(),
                Some(Error::LocalIo { .. })
            ));
            assert_eq!(std::fs::read(output.as_path())?, prefix);
        } else {
            assert!(error.secondary_error().is_none());
            assert!(std::fs::read_dir(root.path())?.next().is_none());
        }
        assert_eq!(server.finish().await?.len(), 4);
    }
    Ok(())
}

#[tokio::test]
async fn streamed_download_checks_partial_output_cleanup_after_limit_and_transport_failure(
) -> TestResult {
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceTransferOptions, files::ResourceVolumeId, PathStyle,
    };
    for chunked in [false, true] {
        let root = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755))?;
        }
        let output = root.path().join("partial.bin");
        let observed = output.clone();
        let listener = http_wire::bind().await?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
        let server = tokio::spawn(async move {
            for stage in 0..4 {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
                http_wire::headers(&mut stream, 16384, Duration::from_secs(3)).await?;
                if stage < 3 {
                    let body = if stage == 0 {
                        serde_json::json!({"version":"v2.33.2","os":"linux","arch":"amd64"})
                    } else {
                        serde_json::json!({"myID":ID})
                    };
                    let bytes = serde_json::to_vec(&body)?;
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",bytes.len()).as_bytes()).await?;
                    stream.write_all(&bytes).await?;
                    continue;
                }
                if chunked {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n").await?;
                } else {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nabc").await?;
                }

                observe_short_prefix(&observed).await?;
                if chunked {
                    stream.write_all(b"3\r\ndef\r\n0\r\n\r\n").await?;
                }
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        });
        let client = Client::connect(ConnectOptions::new(endpoint, ApiKey::new(KEY)?)).await?;
        let path = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix)
            .child(&verysync_sidecar::files::PathSegment::parse("file").unwrap())?;
        let error = client
            .files()
            .download_resource(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                None,
                &ResourceTransferOptions::new(
                    verysync_sidecar::ByteLimit::new(if chunked { 4 } else { 1024 }).unwrap(),
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await
            .unwrap_err();
        assert_eq!(error.location().entry(), "FilesClient::download_resource");
        assert_eq!(
            error.reply(),
            Some(verysync_sidecar::operation::OperationReply::HttpHeaders { status: 200 })
        );
        if chunked {
            assert!(matches!(
                error,
                Error::LimitExceeded {
                    resource: verysync_sidecar::operation::LimitResource::TransferBytes,
                    limit: 4,
                    ..
                }
            ));
        } else {
            assert!(matches!(error, Error::Transport { .. }));
        }
        server.await??;
        #[cfg(unix)]
        {
            assert!(matches!(
                error.secondary_error(),
                Some(Error::LocalIo { .. })
            ));
            assert_eq!(tokio::fs::read(&output).await?, b"abc");
        }
        #[cfg(windows)]
        {
            assert!(error.secondary_error().is_none());
            assert!(tokio::fs::metadata(root.path()).await?.is_dir());
            assert_eq!(
                tokio::fs::symlink_metadata(&output)
                    .await
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn delivery_workflow_keeps_one_scan_when_the_receiver_denies_post_write_readback(
) -> TestResult {
    use verysync_sidecar::{
        folders::DeliveryBatch, folders::DeliveryEvidenceSource, folders::DeliveryFile,
        folders::DeliveryFileOutcome, folders::DeliveryVerification, DeviceId, FolderId,
        OperationCompletion, OperationOptions,
    };
    let receiver_id = ID.replacen('A', "B", 1);
    let version = linux_version;
    let source_status = || Reply::json(serde_json::json!({"myID":ID,"startTime":"private-sender"}));
    let receiver_status =
        || Reply::json(serde_json::json!({"myID":receiver_id,"startTime":"private-receiver"}));
    let folders = || {
        Reply::json(serde_json::json!({"folders":[{
            "id":"source","label":"synthetic sender","path":"/source","paused":false,
            "devices":[{"deviceID":receiver_id}]
        }]}))
    };
    let receiver_folders = || {
        Reply::json(serde_json::json!({"folders":[{
            "id":"recipient","label":"synthetic receiver","path":"/recipient","paused":false
        }]}))
    };
    let volumes = || {
        Reply::json(serde_json::json!([{"id":"owned","path":"/","name":"private","kind":"local"}]))
    };
    let completion = || Reply::json(serde_json::json!({}));
    let file = || {
        Reply::json(serde_json::json!({
            "path":"/source","name":"selected.bin","size":5,"mode":420,"modified":"native","isDir":false,
            "checksums":{"sha256":"11".repeat(32)}
        }))
    };
    let missing = || Reply {
        status: 404,
        ..completion()
    };
    let denied = || Reply {
        status: 403,
        ..completion()
    };
    let sender = ScriptedServer::start(vec![
        version(),
        source_status(), // connection
        source_status(), // scan generation
        version(),
        source_status(),
        folders(), // admit source
        source_status(),
        folders(),
        completion(), // preflight source progress
        version(),
        source_status(),
        folders(), // dispatch admission and associations
        folders(),
        source_status(),
        volumes(), // initial bound source mount
        source_status(),
        file(), // file length and digest
        folders(),
        source_status(),
        volumes(),
        folders(),
        source_status(), // final write guards
        completion(),    // original scan reply
        source_status(), // recheck generation
        version(),
        source_status(),
        folders(), // post-write admission
        source_status(),
        folders(),
        completion(),    // post-write source progress
        source_status(), // recheck generation after observation
    ])
    .await?;
    let receiver = ScriptedServer::start(vec![
        version(),
        receiver_status(), // connection
        version(),
        receiver_status(),
        receiver_status(), // read admission and original generation
        receiver_folders(),
        receiver_status(),
        volumes(),
        receiver_status(),
        missing(), // receiving file is genuinely absent in the first snapshot
        receiver_folders(),
        receiver_status(),
        volumes(),
        version(),
        receiver_status(),
        receiver_status(), // retained receiver identity/scope
        denied(),          // complete readback rejection after the sender was already answered
    ])
    .await?;
    let source = Client::connect(sender.options()?).await?;
    let target = Client::connect(receiver.options()?).await?;
    let target_id = DeviceId::parse(&receiver_id)?;
    let batch = DeliveryBatch::new(
        DeviceId::parse(ID)?,
        FolderId::parse("source")?,
        vec![DeliveryFile::new(
            &verysync_sidecar::RelativeSubpath::parse("selected.bin").unwrap(),
            5,
            [0x11; 32],
        )?],
        [(target_id.clone(), FolderId::parse("recipient")?)],
    )?;
    let report = source
        .sync()
        .scan_delivery_batch_and_verify(
            &batch,
            &[&target],
            &[],
            std::time::SystemTime::now(),
            DeliveryVerification::RequireReceiverReads,
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
            ),
        )
        .await?;
    assert_eq!(
        report.completion(),
        OperationCompletion::Unconfirmed,
        "{report:#?}"
    );
    assert!(report.write.dispatched && report.write.response_complete);
    assert_eq!(
        report
            .original
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map(|ack| ack.status()),
        Some(200)
    );
    let first = &report.before.recipients[&target_id].files[0];
    assert_eq!(first.outcome, DeliveryFileOutcome::Differs);
    assert_eq!(
        first.evidence[0].source,
        DeliveryEvidenceSource::RecipientRead
    );
    let latest = &report
        .observed
        .as_ref()
        .ok_or("no post-write receiver observation")?
        .recipients[&target_id];
    assert!(matches!(
        latest.read_error,
        Some(Error::AccessDenied { .. })
    ));
    assert_eq!(latest.files[0].outcome, DeliveryFileOutcome::Unobserved);
    let sent = sender.finish().await?;
    let received = receiver.finish().await?;
    assert_eq!(
        sent.iter().filter(|line| line.starts_with("POST ")).count(),
        1
    );
    assert!(sent[22].starts_with("POST /prefix/rest/db/scan?folder=source&sub=selected.bin "));
    assert!(received
        .last()
        .is_some_and(|line| line.starts_with("GET /prefix/rest/system/version ")));
    assert!(received.iter().all(|line| line.starts_with("GET ")));
    println!("delivery verification: native-shaped sender replied HTTP 200 to exactly one scan, initial receiver observation proved absence, later receiver HTTP 403 left delivery unconfirmed");
    Ok(())
}

#[tokio::test]
async fn file_priority_workflow_observes_delayed_queue_change_after_one_post() -> TestResult {
    use verysync_sidecar::{
        folders::FilePriorityState, FolderId, OperationCompletion, OperationOptions,
    };
    let version = linux_version;
    let status =
        || Reply::json(serde_json::json!({"myID":ID,"startTime":"private-priority-engine"}));
    let folder = || {
        Reply::json(
            serde_json::json!({"folders":[{"id":"reviewed","label":"synthetic","path":"/owned","paused":false}]}),
        )
    };
    let item = |name| serde_json::json!({"name":name,"type":"FILE_INFO_TYPE_FILE","size":5});
    let need = |first: bool| {
        let other = item("other.bin");
        let selected = item("selected.bin");
        let queue = if first {
            vec![selected, other]
        } else {
            vec![other, selected]
        };
        Reply::json(
            serde_json::json!({"page":1,"perpage":20,"queued":queue,"rest":[],"progress":[]}),
        )
    };
    for (label, ack_status, promoted_in_reply, later_pages, expected_state, expected_completion) in [
        (
            "delayed",
            200,
            true,
            vec![false, true],
            Some(FilePriorityState::FirstQueued),
            OperationCompletion::Completed,
        ),
        (
            "requeued",
            200,
            true,
            vec![false; 4],
            Some(FilePriorityState::Waiting),
            OperationCompletion::PartiallyCompleted,
        ),
        (
            "never promoted",
            200,
            false,
            vec![false; 4],
            Some(FilePriorityState::Waiting),
            OperationCompletion::GoalNotMet,
        ),
        (
            "denied",
            403,
            false,
            vec![],
            None,
            OperationCompletion::GoalNotMet,
        ),
    ] {
        let mut replies = vec![
            version(),
            status(), // connect
            version(),
            status(),
            status(),
            folder(), // preflight
            status(),
            folder(),
            need(false), // original queue
            folder(),
            status(), // recheck the target before the write
            Reply {
                status: ack_status,
                ..need(promoted_in_reply)
            }, // one original POST with its own reply
        ];
        for &selected_is_first in &later_pages {
            replies.extend([
                folder(),
                status(),
                status(),
                folder(),
                need(selected_is_first),
                folder(),
                status(),
            ]);
        }
        let receiver = ScriptedServer::start(replies).await?;
        let client = Client::connect(receiver.options()?).await?;
        let report = client
            .folders()
            .prioritize_file_and_verify(
                &FolderId::parse("reviewed")?,
                &verysync_sidecar::RelativeSubpath::parse("selected.bin").unwrap(),
                verysync_sidecar::PageSize::new(20)?,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(8)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(report.before, Some(FilePriorityState::Waiting));
        assert_eq!(
            report.completion(),
            expected_completion,
            "{label}: {report:?}"
        );
        assert_eq!(report.current, expected_state, "{label}");
        assert_eq!(
            report.original_position,
            match (ack_status, promoted_in_reply) {
                (200, true) => Some(FilePriorityState::FirstQueued),
                (200, false) => Some(FilePriorityState::Waiting),
                _ => None,
            }
        );
        assert!(report.write.dispatched && report.write.response_complete);
        assert_eq!(report.write.status, Some(ack_status));
        if ack_status == 403 {
            assert!(matches!(report.original, Err(Error::AccessDenied { .. })));
        } else {
            assert_eq!(
                report.original?.expect("original selected file").queued[0].name,
                if promoted_in_reply {
                    "selected.bin"
                } else {
                    "other.bin"
                }
            );
        }
        let requests = receiver.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.starts_with("POST /prefix/rest/db/prio?"))
                .count(),
            1,
            "{label}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.starts_with("GET /prefix/rest/db/need?"))
                .count(),
            1 + later_pages.len(),
            "{label}"
        );
        println!("file priority case {label}: one original POST, {} qualified observations after the reply", later_pages.len());
    }
    Ok(())
}

#[tokio::test]
async fn verified_download_rejects_native_nonregular_modes_before_creating_output() -> TestResult {
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceVolumeId, files::VerifiedDownloadOptions,
        OperationOptions, PathStyle,
    };
    let private = tempfile::tempdir()?;
    for (name, mode, is_dir) in [
        ("symbolic-link", 1u32 << 27, false),
        ("named-pipe", 1u32 << 25, false),
        ("directory", 1u32 << 31, true),
    ] {
        let status = mock_server::identity;
        let source = ScriptedServer::start(vec![
            linux_version(),
            status(),
            status(),
            Reply::json(serde_json::json!({
                "path":"/selected","name":name,"size":1,"mode":mode,"modified":"native","isDir":is_dir,
                "checksums":{"sha256":"11".repeat(32)}
            })),
        ]).await?;
        let client = Client::connect(source.options()?).await?;
        let destination = private.path().join(name);
        let path = ResourcePath::root(ResourceVolumeId::parse("synthetic")?, PathStyle::Unix)
            .child(&verysync_sidecar::files::PathSegment::parse(name).unwrap())?;
        let result = client
            .files()
            .download_file_and_verify(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
                VerifiedDownloadOptions::with_operation(
                    verysync_sidecar::ByteLimit::new(1024).unwrap(),
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
                    ),
                )
                .resume_once(),
            )
            .await?;
        assert!(
            result.retained_staging_path().is_none(),
            "{name}: {result:?}"
        );
        assert_eq!(result.data_requests, 0, "{name}: {result:?}");
        assert!(
            matches!(result.error, Some(Error::PreconditionFailed { .. })),
            "{name}: {result:?}"
        );
        assert!(!destination.exists(), "{name}");
        let requests = source.finish().await?;
        assert_eq!(requests.len(), 4);
        assert!(requests[3].starts_with("GET /prefix/rest/f/api/resources/"));
    }
    assert_eq!(std::fs::read_dir(private.path())?.count(), 0);
    println!("verified download refused each nonregular native source before opening a stream or staging directory");
    Ok(())
}

#[tokio::test]
async fn refused_resource_and_interrupted_resume_preserve_each_response() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        files::{ResourcePath, ResourceTransferOptions, ResourceVolumeId, VerifiedDownloadOptions},
        operation::{LimitResource, OperationReply},
        OperationOptions, PathStyle,
    };
    let path = ResourcePath::root(ResourceVolumeId::parse("synthetic")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("sample").unwrap())?;
    let root = tempfile::tempdir()?;
    let output = root.path().join("sample");
    let partial = |status| Reply {
        body: b"prefix".to_vec(),
        headers: "Content-Length: 4096\r\n".into(),
        ..Reply::status(status)
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        partial(503),
        identity(),
        Reply {
            body: vec![b'x'; 11],
            ..Reply::status(200)
        },
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let options = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(10).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
    );
    let refusal = client
        .files()
        .download_resource(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            None,
            &options,
        )
        .await
        .unwrap_err();
    assert_eq!(
        refusal.response().ok_or("missing prefix")?.body_bytes(),
        b"prefix"
    );
    for error in [
        &refusal,
        refusal.secondary_error().ok_or("missing body error")?,
    ] {
        assert_eq!(error.location().entry(), "FilesClient::download_resource");
        assert_eq!(error.http_status(), Some(503));
        assert_eq!(
            error.reply(),
            Some(OperationReply::HttpHeaders { status: 503 })
        );
        assert!(!error.is_transient_read_error());
    }
    let oversized = client
        .files()
        .download_resource(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            None,
            &options,
        )
        .await
        .unwrap_err();
    assert_eq!(
        oversized.location().entry(),
        "FilesClient::download_resource"
    );
    assert_eq!(
        oversized.reply(),
        Some(OperationReply::HttpHeaders { status: 200 })
    );
    assert!(matches!(
        oversized,
        Error::LimitExceeded {
            resource: LimitResource::TransferBytes,
            limit: 10,
            ..
        }
    ));
    assert!(!output.exists());
    assert_eq!(server.finish().await?.len(), 6);

    let mut contents = vec![b'x'; 4096];
    contents[..6].copy_from_slice(b"prefix");
    let metadata = Reply::json(serde_json::json!({
        "path":"/sample","name":"sample","size":4096,"mode":420,"modified":"native","isDir":false,
        "checksums":{"sha256":format!("{:x}",Sha256::digest(&contents))}
    }));
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        metadata,
        identity(),
        partial(200),
        identity(),
        Reply::status(403),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .files()
        .download_file_and_verify(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            VerifiedDownloadOptions::with_operation(
                verysync_sidecar::ByteLimit::new(4096).unwrap(),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            )
            .resume_once(),
        )
        .await?;
    assert_eq!(report.staged_bytes, 6);
    let first = report
        .initial_error
        .as_ref()
        .ok_or("missing interrupted response")?;
    assert_eq!(
        first.reply(),
        Some(OperationReply::HttpHeaders { status: 200 })
    );
    let last = report.error.as_ref().ok_or("missing metadata refusal")?;
    assert_eq!(
        last.reply(),
        Some(OperationReply::HttpComplete { status: Some(403) })
    );
    for error in [first, last] {
        assert_eq!(
            error.location().entry(),
            "FilesClient::download_file_and_verify"
        );
    }
    assert_eq!(server.finish().await?.len(), 8);
    Ok(())
}

#[tokio::test]
async fn staging_inventory_errors_identify_the_public_download_entry() -> TestResult {
    use verysync_sidecar::{
        files::{
            PathSegment, ResourcePath, ResourceVolumeId, ResumableDownloadOptions,
            VerifiedDownloadOptions,
        },
        operation::LimitResource,
        ByteLimit, LocalAbsolutePath, NonZeroTimeout, OperationOptions, PathStyle,
    };
    let root = tempfile::tempdir()?;
    for index in 0..=256 {
        std::fs::create_dir(root.path().join(format!(".verysync-download-{index:032x}")))?;
    }
    let output = LocalAbsolutePath::parse(root.path().join("sample"))?;
    let path = ResourcePath::root(ResourceVolumeId::parse("synthetic")?, PathStyle::Unix)
        .child(&PathSegment::parse("sample")?)?;
    let metadata = || {
        Reply::json(serde_json::json!({
            "path":"/sample","name":"sample","size":10,"mode":420,"modified":"native",
            "isDir":false,"checksums":{"sha256":"11".repeat(32)}
        }))
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        metadata(),
        linux_version(),
        identity(),
        metadata(),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let limit = ByteLimit::new(10).unwrap();
    let operation = || OperationOptions::new(NonZeroTimeout::new(Duration::from_secs(15)).unwrap());
    let report = client
        .files()
        .download_file_and_verify(
            &path,
            &output,
            VerifiedDownloadOptions::with_operation(limit, operation()),
        )
        .await?;
    let verified = report.error.ok_or("expected staging admission failure")?;
    let resumable = client
        .files()
        .prepare_resumable_download(
            &path,
            &output,
            ResumableDownloadOptions::with_operation(limit, operation()),
        )
        .await
        .unwrap_err();
    for (error, entry) in [
        (verified, "FilesClient::download_file_and_verify"),
        (resumable, "FilesClient::prepare_resumable_download"),
    ] {
        assert!(
            matches!(
                error,
                Error::LimitExceeded {
                    resource: LimitResource::InventoryEntries,
                    limit: 256,
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(error.location().entry(), entry);
    }
    assert!(!output.as_path().try_exists()?);
    assert_eq!(server.finish().await?.len(), 7);
    Ok(())
}

#[tokio::test]
async fn verified_download_distinguishes_limits_from_version_mismatches() -> TestResult {
    use verysync_sidecar::{
        files::{ResourcePath, ResourceVolumeId, VerifiedDownloadOptions},
        operation::{LimitResource, OperationReply},
        OperationOptions, PathStyle,
    };
    let path = ResourcePath::root(ResourceVolumeId::parse("synthetic")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("sample").unwrap())?;
    for (size, headers, body) in [
        (11, "", ""),
        (10, "", "abcdefghijk"),
        (
            10,
            "Transfer-Encoding: chunked\r\n",
            "b\r\nabcdefghijk\r\n0\r\n\r\n",
        ),
        (10, "", "abcdefghij"),
    ] {
        let mut replies = vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(serde_json::json!({
                "path":"/sample","name":"sample","size":size,"mode":420,"modified":"native","isDir":false,"checksums":{"sha256":"11".repeat(32)}
            })),
        ];
        if size == 10 {
            replies.extend([
                identity(),
                Reply {
                    headers: headers.into(),
                    body: body.as_bytes().to_vec(),
                    ..Reply::status(200)
                },
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let root = tempfile::tempdir()?;
        let output = root.path().join("verified");
        let report = client
            .files()
            .download_file_and_verify(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                VerifiedDownloadOptions::with_operation(
                    verysync_sidecar::ByteLimit::new(10).unwrap(),
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                    ),
                ),
            )
            .await?;
        let error = report.error.as_ref().ok_or("unexpected publication")?;
        if body == "abcdefghij" {
            assert!(matches!(error, Error::PreconditionFailed { .. }));
        } else {
            assert!(
                matches!(
                    error,
                    Error::LimitExceeded {
                        resource: LimitResource::TransferBytes,
                        limit: 10,
                        ..
                    }
                ),
                "{error:?}"
            );
            if size == 10 {
                assert_eq!(
                    error.reply(),
                    Some(OperationReply::HttpHeaders { status: 200 })
                );
            }
        }
        assert!(!output.exists());
        assert_eq!(server.finish().await?.len(), if size == 10 { 6 } else { 4 });
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn direct_download_cleanup_depends_on_the_verified_parent_and_never_follows_links(
) -> TestResult {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use verysync_sidecar::{
        files::{PathSegment, ResourcePath, ResourceTransferOptions, ResourceVolumeId},
        ByteLimit, LocalAbsolutePath, NonZeroTimeout, PathStyle,
    };
    let path = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix)
        .child(&PathSegment::parse("item")?)?;
    let options = ResourceTransferOptions::new(ByteLimit::new(100)?, NonZeroTimeout::from_secs(5)?);
    for mode in [0o700, 0o755] {
        let fixture = tempfile::tempdir()?;
        let parent = fixture.path().join("downloads");
        std::fs::create_dir(&parent)?;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode))?;
        let destination = LocalAbsolutePath::parse(parent.join("file"))?;
        let mut short = Reply::status(200);
        short.headers = "Content-Length: 20\r\n".into();
        short.body = b"partial".to_vec();
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            short,
            identity(),
            Reply::status(200),
            identity(),
            Reply::status(200),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .files()
            .download_resource(&path, &destination, None, &options)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Transport { .. }));
        if mode == 0o700 {
            assert!(error.secondary_error().is_none());
            assert!(!destination.as_path().try_exists()?);
        } else {
            assert!(matches!(
                error.secondary_error(),
                Some(Error::LocalIo { .. })
            ));
            assert_eq!(std::fs::read(destination.as_path())?, b"partial");
        }
        let complete = LocalAbsolutePath::parse(parent.join("complete"))?;
        client
            .files()
            .download_resource(&path, &complete, None, &options)
            .await?;
        assert_eq!(
            std::fs::metadata(complete.as_path())?.permissions().mode() & 0o777,
            0o600
        );
        let linked = LocalAbsolutePath::parse(parent.join("link"))?;
        let original = std::fs::read(complete.as_path())?;
        symlink(complete.as_path(), linked.as_path())?;
        assert!(matches!(
            client
                .files()
                .download_resource(&path, &linked, None, &options)
                .await,
            Err(Error::LocalIo { .. })
        ));
        assert_eq!(std::fs::read(complete.as_path())?, original);
        assert!(std::fs::symlink_metadata(linked.as_path())?.is_symlink());
        assert_eq!(server.finish().await?.len(), 8);
    }
    Ok(())
}
