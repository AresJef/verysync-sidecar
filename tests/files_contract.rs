//! Synthetic files contracts.

#[path = "common/mock_server.rs"]
pub mod mock_server;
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
        .child("sample.bin")?;
        let report = client
            .files()
            .upload_file_and_verify(
                &remote,
                &source,
                ResourceUploadConflict::RejectExisting,
                1024,
                OperationOptions::new(Duration::from_secs(3)),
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
        .child("literal %.bin")?;
    let root = tempfile::tempdir()?;
    let options = ResourceTransferOptions {
        max_bytes: 1024,
        deadline: Duration::from_secs(2),
    };
    for case in 0..10 {
        let output = root.path().join(format!("result-{case}.bin"));
        let range = if case < 3 {
            Some(ResourceByteRange::new(1, 2)?)
        } else {
            None
        };
        let opts = if case == 8 {
            ResourceTransferOptions {
                max_bytes: 2,
                ..options.clone()
            }
        } else {
            options.clone()
        };
        let result = client
            .files()
            .download_resource(&path, &output, range, &opts)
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
                0 | 1 | 2 | 7 | 8 | 9 => {
                    assert!(matches!(error, Error::ResourceTransferRejected { .. }))
                }
                4 => assert!(matches!(error, Error::Authentication { status: 401 })),
                5 => assert!(
                    matches!(error,Error::AccessDenied{response} if response.status()==403 && response.body_bytes()==KEY.as_bytes())
                ),
                6 => assert!(
                    matches!(error,Error::Http{response} if response.status()==404 && response.body_bytes()==KEY.as_bytes())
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
        .child("target")?;
    let root = tempfile::tempdir()?;
    let input = root.path().join("source.bin");
    std::fs::write(&input, b"hello")?;
    let options = ResourceTransferOptions {
        max_bytes: 5,
        deadline: Duration::from_secs(2),
    };
    assert!(
        matches!(client.files().upload_resource(&path,&input,ResourceUploadConflict::RejectExisting,&options).await,
        Err(Error::MutationOutcomeUnknown{source,..}) if matches!(*source,Error::ResourceTransferRejected{..}))
    );
    let error = client
        .files()
        .upload_resource(&path, &input, ResourceUploadConflict::Replace, &options)
        .await
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert!(
        matches!(error,Error::MutationOutcomeUnknown{source,..} if matches!(source.as_ref(),Error::InvalidResponse{response,..} if response.body_bytes()==KEY.as_bytes()))
    );
    assert!(matches!(
        client
            .files()
            .upload_resource(
                &path,
                &input,
                ResourceUploadConflict::Replace,
                &ResourceTransferOptions {
                    deadline: Duration::from_millis(20),
                    ..options
                }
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

#[tokio::test]
async fn streamed_download_retains_real_partial_files_after_chunk_limit_and_transport_failure(
) -> TestResult {
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceTransferOptions, files::ResourceVolumeId, PathStyle,
    };
    for chunked in [false, true] {
        let root = tempfile::tempdir()?;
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
                } else if chunked {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n").await?;
                    tokio::time::timeout(Duration::from_secs(2), async {
                        loop {
                            if tokio::fs::metadata(&observed)
                                .await
                                .is_ok_and(|m| m.len() == 3)
                            {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .await?;
                    let _ = stream.write_all(b"3\r\ndef\r\n0\r\n\r\n").await;
                } else {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nabc").await?;
                }
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        });
        let client = Client::connect(ConnectOptions::new(endpoint, ApiKey::new(KEY)?)).await?;
        let path = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix)
            .child("file")?;
        let error = client
            .files()
            .download_resource(
                &path,
                &output,
                None,
                &ResourceTransferOptions {
                    max_bytes: if chunked { 4 } else { 1024 },
                    deadline: Duration::from_secs(3),
                },
            )
            .await
            .unwrap_err();
        if chunked {
            assert!(matches!(error, Error::ResourceTransferRejected { .. }));
        } else {
            assert!(matches!(error, Error::Transport { .. }));
        }
        assert_eq!(tokio::fs::read(&output).await?, b"abc");
        server.await??;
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
        vec![DeliveryFile::new("selected.bin", 5, [0x11; 32])?],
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
            OperationOptions::new(Duration::from_secs(10)),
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
        folders::FilePriorityState, sync::ListPage, FolderId, OperationCompletion,
        OperationOptions, TargetPath,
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
                &TargetPath::remote(verysync_sidecar::PathStyle::Unix, "selected.bin")?,
                ListPage::new(1, 20)?,
                OperationOptions::new(Duration::from_secs(8)),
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
            .child(name)?;
        let result = client
            .files()
            .download_file_and_verify(
                &path,
                &destination,
                VerifiedDownloadOptions::new(1024, OperationOptions::new(Duration::from_secs(5)))
                    .resume_once(),
            )
            .await?;
        assert!(
            result.retained_staging_path().is_none(),
            "{name}: {result:?}"
        );
        assert_eq!(result.data_requests, 0, "{name}: {result:?}");
        assert!(
            matches!(result.error, Some(Error::ResourceTransferRejected { .. })),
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
