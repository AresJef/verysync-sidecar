//! Explicit peer-removal checkpoints and the separate read-only observation.
use super::*;
use verysync_sidecar::{
    operation::ControlOperationReceipt, operation::ControlSubmission, DeviceId,
};

fn peer() -> verysync_sidecar::Result<DeviceId> {
    DeviceId::parse(&ID.replacen('A', "B", 1))
}
fn record(id: &DeviceId, paused: bool) -> Reply {
    Reply::json(serde_json::json!({
        "devices":[{"deviceID":id.as_str(),"name":"synthetic","addresses":[],
                    "compression":"metadata","paused":paused,"other":KEY}],
        "folders":[{"id":"synthetic-registration","devices":[{"deviceID":id.as_str()}]}]
    }))
}

#[tokio::test]
async fn summary_keeps_acknowledged_delete_distinct_from_denied_readback() -> TestResult {
    use verysync_sidecar::{
        operation::OperationDispatch, operation::OperationNextStep,
        operation::OperationObservation, operation::OperationReply, OperationCompletion,
    };

    let peer = peer()?;
    let denied = Reply {
        status: 403,
        ..Reply::json(serde_json::json!({"error":"read permission required"}))
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        record(&peer, false),
        linux_version(),
        identity(),
        Reply::json(serde_json::json!({})),
        denied,
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .devices()
        .execute_removal(
            client
                .devices()
                .prepare_removal(&peer, verysync_sidecar::devices::DeviceRemovalMode::Direct)?,
            None,
        )
        .await;
    let summary = report.operation_summary();
    assert_eq!(summary.dispatch, OperationDispatch::Dispatched);
    assert_eq!(
        summary.reply,
        OperationReply::HttpComplete { status: Some(200) }
    );
    assert_eq!(summary.completion, OperationCompletion::Unconfirmed);
    assert_eq!(summary.observation, OperationObservation::Unverified);
    assert_eq!(summary.effect.registration_present, None);
    assert_eq!(summary.next_step, OperationNextStep::CheckReadAccess);
    assert!(matches!(
        summary.observation_error,
        Some(Error::MutationOutcomeUnknown { source, .. })
            if matches!(source.as_ref(), Error::AccessDenied { .. })
    ));
    println!("Device removal summary: {summary:?}");
    println!("Next step: {}", summary.next_step);
    let seen = server.finish().await?;
    assert_eq!(
        seen.iter()
            .filter(|request| request.starts_with("DELETE "))
            .count(),
        1
    );
    assert_eq!(seen.len(), 9);
    Ok(())
}

#[tokio::test]
async fn receipt_trace_device_diagnostic_distinguishes_native_license_code_from_http_denial(
) -> TestResult {
    use verysync_sidecar::{
        operation::OperationDiagnosticCause, operation::OperationNextStep,
        operation::OperationReply, OperationCompletion,
    };
    let peer = peer()?;
    for (status, body, cause) in [
        (
            200,
            serde_json::json!({"error":"synthetic permission failure","code":3000}),
            OperationDiagnosticCause::License { code: 3000 },
        ),
        (
            403,
            serde_json::json!({"error":"synthetic permission failure"}),
            OperationDiagnosticCause::Http { status: 403 },
        ),
    ] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            record(&peer, false),
            linux_version(),
            identity(),
            Reply {
                status,
                ..Reply::json(body)
            },
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .devices()
            .execute_removal(
                client
                    .devices()
                    .prepare_removal(&peer, verysync_sidecar::devices::DeviceRemovalMode::Direct)?,
                None,
            )
            .await;
        let summary = report.operation_summary();
        assert_eq!(
            summary.reply,
            OperationReply::HttpComplete {
                status: Some(status)
            }
        );
        assert_eq!(summary.completion, OperationCompletion::GoalNotMet);
        assert_eq!(summary.next_step, OperationNextStep::CheckWriteAccess);
        assert!(summary.observation_error.is_none());
        assert_eq!(
            OperationDiagnosticCause::from_error(summary.original_error.unwrap()),
            cause
        );
        assert_eq!(summary.effect.registration_present, None);
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 8);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("DELETE "))
                .count(),
            1
        );
        println!("section31 controlled device failure stage=original_delete http={status} cause={cause:?} complete=true delete_requests=1 readback_requests=0");
    }
    Ok(())
}

#[tokio::test]
async fn a_lost_delete_reply_survives_reopen_and_does_not_send_another_delete() -> TestResult {
    let peer = peer()?;
    let mut lost = Reply::json(serde_json::json!({}));
    lost.delay = Duration::from_millis(500);
    let submission = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        record(&peer, false),
        linux_version(),
        identity(),
        lost,
    ])
    .await?;
    let client = Client::connect(submission.options()?.request_timeout(
        verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(250)).unwrap(),
    ))
    .await?;
    let prepared = client
        .devices()
        .prepare_removal(&peer, verysync_sidecar::devices::DeviceRemovalMode::Direct)?;
    let mut written = Vec::new();
    let report = client
        .devices()
        .execute_removal(
            prepared,
            Some(verysync_sidecar::operation::CheckpointSink::new(
                |receipt| {
                    Box::pin({
                        written.push(receipt);
                        std::future::ready(Ok::<_, std::io::Error>(()))
                    })
                },
            )),
        )
        .await;
    assert_eq!(
        report.receipt.submission(),
        ControlSubmission::PossiblySubmitted
    );
    assert!(matches!(
        report.result,
        Err(Error::MutationOutcomeUnknown { .. })
    ));
    assert_eq!(written.len(), 2);
    assert_eq!(written[0].submission(), ControlSubmission::Prepared);
    assert_eq!(
        written[1].submission(),
        ControlSubmission::PossiblySubmitted
    );
    let requests = submission.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("DELETE ")).count(),
        1
    );
    assert!(requests[7].starts_with(&format!(
        "DELETE /prefix/rest/config/devices/{} ",
        peer.as_str()
    )));
    assert!(requests[..7].iter().all(|r| r.starts_with("GET ")));
    drop(client);

    let recovery = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"devices":[],"folders":[]})),
        linux_version(),
        identity(),
    ])
    .await?;
    let reopened = ControlOperationReceipt::decode(&written[1].encode()?)?;
    let observed = reopened.observe_device_removal(recovery.options()?).await?;
    assert!(observed.configuration_absent && observed.remaining_folder_associations.is_empty());
    assert_eq!(observed.identity.device_id().as_str(), ID);
    assert_eq!(reopened.submission(), ControlSubmission::PossiblySubmitted);
    let requests = recovery.finish().await?;
    assert_eq!(requests.len(), 6);
    assert!(requests.iter().all(|r| r.starts_with("GET ")));
    Ok(())
}

#[tokio::test]
async fn absence_of_disconnect_proof_keeps_acknowledged_pause_and_zero_deletes() -> TestResult {
    let peer = peer()?;
    let unavailable = Reply {
        status: 503,
        ..Reply::json(serde_json::json!({"error":KEY}))
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        record(&peer, false),
        linux_version(),
        identity(),
        Reply::json(serde_json::json!({})),
        record(&peer, true),
        identity(),
        unavailable,
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let prepared = client.devices().prepare_removal(
        &peer,
        verysync_sidecar::devices::DeviceRemovalMode::DisconnectFirst {
            timeout: Duration::from_secs(2),
        },
    )?;
    let report = client.devices().execute_removal(prepared, None).await;
    assert!(matches!(
        report.result,
        Err(Error::MutationOutcomeUnknown { .. })
    ));
    assert_eq!(report.receipt.submission(), ControlSubmission::NotSubmitted);
    let stages = report
        .receipt
        .device_removal_progress()
        .ok_or("device-stage receipt absent")?;
    assert_eq!(
        stages.pause_request,
        Some(ControlSubmission::Acknowledged { status: 200 })
    );
    assert!(!stages.disconnection_observed);
    assert!(!format!("{report:?}").contains(KEY));
    let requests = server.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
        1
    );
    assert!(!requests.iter().any(|r| r.starts_with("DELETE ")));
    Ok(())
}

#[tokio::test]
async fn explicit_removal_checkpoints_pause_then_connection_then_delete() -> TestResult {
    let peer = peer()?;
    let empty_registration = Reply::json(serde_json::json!({"devices":[],"folders":[]}));
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        record(&peer, false),
        linux_version(),
        identity(),
        Reply::json(serde_json::json!({})),
        record(&peer, true),
        identity(),
        Reply::json(serde_json::json!({"connections":{peer.as_str():{"connected":false}}})),
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"connections":{peer.as_str():{"connected":false}}})),
        Reply::json(serde_json::json!({})),
        identity(),
        empty_registration,
        linux_version(),
        identity(),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let prepared = client.devices().prepare_removal(
        &peer,
        verysync_sidecar::devices::DeviceRemovalMode::DisconnectFirst {
            timeout: Duration::from_secs(2),
        },
    )?;
    let mut checkpoints = Vec::new();
    let finished = client
        .devices()
        .execute_removal(
            prepared,
            Some(verysync_sidecar::operation::CheckpointSink::new(
                |receipt| {
                    Box::pin({
                        checkpoints.push(receipt);
                        std::future::ready(Ok::<_, std::io::Error>(()))
                    })
                },
            )),
        )
        .await;
    assert_eq!(checkpoints.len(), 3);
    assert_eq!(checkpoints[0].submission(), ControlSubmission::Prepared);
    assert_eq!(
        checkpoints[1]
            .device_removal_progress()
            .ok_or("stages absent")?
            .pause_request,
        Some(ControlSubmission::PossiblySubmitted)
    );
    let delete_checkpoint = ControlOperationReceipt::decode(&checkpoints[2].encode()?)?;
    assert_eq!(
        delete_checkpoint.submission(),
        ControlSubmission::PossiblySubmitted
    );
    let stages = delete_checkpoint
        .device_removal_progress()
        .ok_or("stages absent")?;
    assert!(stages.disconnection_observed);
    assert_eq!(
        stages.pause_request,
        Some(ControlSubmission::Acknowledged { status: 200 })
    );
    assert_eq!(
        finished.receipt.submission(),
        ControlSubmission::Acknowledged { status: 200 }
    );
    assert!(finished.result?.configuration_absent);
    let requests = server.finish().await?;
    let mutations: Vec<&str> = requests
        .iter()
        .filter(|line| !line.starts_with("GET "))
        .map(|line| line.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(mutations, ["PATCH", "DELETE"]);
    assert!(requests[10].starts_with("GET /prefix/rest/system/connections "));
    Ok(())
}

#[tokio::test]
async fn acknowledged_delete_and_failed_readback_are_reported_separately() -> TestResult {
    let peer = peer()?;
    let temporary_error = Reply {
        status: 503,
        ..Reply::json(serde_json::json!({"error":KEY}))
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        record(&peer, true),
        linux_version(),
        identity(),
        Reply::json(serde_json::json!({})),
        identity(),
        temporary_error,
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let prepared = client
        .devices()
        .prepare_removal(&peer, verysync_sidecar::devices::DeviceRemovalMode::Direct)?;
    let report = client.devices().execute_removal(prepared, None).await;
    assert!(
        matches!(report.result, Err(Error::MutationOutcomeUnknown { source, .. })
        if matches!(*source, Error::Http { .. }))
    );
    assert_eq!(
        report.receipt.submission(),
        ControlSubmission::Acknowledged { status: 200 }
    );
    assert_eq!(report.receipt.response_status(), Some(200));
    let requests = server.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| !r.starts_with("GET ")).count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn rejected_storage_checkpoint_and_target_change_prevent_delete() -> TestResult {
    let peer = peer()?;
    for changed in [false, true] {
        let mut replies = vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            record(&peer, true),
        ];
        if changed {
            replies.extend([
                linux_version(),
                Reply::json(serde_json::json!({"myID":peer.as_str()})),
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let prepared = client
            .devices()
            .prepare_removal(&peer, verysync_sidecar::devices::DeviceRemovalMode::Direct)?;
        let report = client
            .devices()
            .execute_removal(
                prepared,
                Some(verysync_sidecar::operation::CheckpointSink::new(
                    |receipt| {
                        Box::pin({
                            std::future::ready(
                                if !changed && receipt.submission() != ControlSubmission::Prepared {
                                    Err(std::io::Error::other(
                                        "private synthetic storage unavailable",
                                    ))
                                } else {
                                    Ok(())
                                },
                            )
                        })
                    },
                )),
            )
            .await;
        assert_eq!(report.receipt.submission(), ControlSubmission::NotSubmitted);
        match report.result {
            Err(Error::IdentityMismatch { .. }) if changed => {}
            Err(Error::CallbackFailed { .. }) if !changed => {}
            result => panic!("unexpected replacement or checkpoint outcome {result:?}"),
        }
        assert!(server.finish().await?.iter().all(|r| r.starts_with("GET ")));
    }
    Ok(())
}

#[tokio::test]
async fn completed_delete_rejection_keeps_the_legacy_error_and_actual_status() -> TestResult {
    let peer = peer()?;
    for status in [401, 403] {
        for detailed in [false, true] {
            let mut replies = vec![linux_version(), identity()];
            replies.push(linux_version());
            replies.extend([identity(), record(&peer, true)]);
            replies.extend([linux_version(), identity()]);
            replies.push(Reply {
                status,
                ..Reply::json(serde_json::json!({}))
            });
            let server = ScriptedServer::start(replies).await?;
            let client = Client::connect(server.options()?).await?;
            let error = if detailed {
                let prepared = client
                    .devices()
                    .prepare_removal(&peer, verysync_sidecar::devices::DeviceRemovalMode::Direct)?;
                let outcome = client.devices().execute_removal(prepared, None).await;
                assert_eq!(outcome.receipt.response_status(), Some(status));
                outcome.result.unwrap_err()
            } else {
                client
                    .devices()
                    .remove(
                        &peer,
                        verysync_sidecar::devices::DeviceRemovalMode::Direct,
                        verysync_sidecar::OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(
                                30,
                            ))
                            .unwrap(),
                        ),
                    )
                    .await
                    .unwrap_err()
            };
            assert!(matches!(
                (status, error),
                (401, Error::Authentication { .. }) | (403, Error::AccessDenied { .. })
            ));
            let requests = server.finish().await?;
            assert_eq!(
                requests.iter().filter(|r| r.starts_with("DELETE ")).count(),
                1
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn total_deadline_preserves_received_headers_when_delete_body_is_incomplete() -> TestResult {
    let peer = peer()?;
    let (signal_headers, headers_sent) = tokio::sync::oneshot::channel();
    let (release_body, hold_body) = tokio::sync::oneshot::channel();
    let disconnected =
        || Reply::json(serde_json::json!({"connections":{peer.as_str():{"connected":false}}}));
    let server = ScriptedServer::with_controls(
        vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            record(&peer, true),
            identity(),
            disconnected(),
            linux_version(),
            identity(),
            identity(),
            disconnected(),
            Reply::json(serde_json::json!({"acknowledged":true})),
        ],
        None,
        Some((12, signal_headers, hold_body)),
    )
    .await?;
    let client =
        Client::connect(server.options()?.request_timeout(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
        ))
        .await?;
    let operation = client.devices().prepare_removal(
        &peer,
        verysync_sidecar::devices::DeviceRemovalMode::DisconnectFirst {
            timeout: Duration::from_millis(600),
        },
    )?;
    let task = client.devices().execute_removal(operation, None);
    tokio::pin!(task);
    tokio::select! {
        result = &mut task => panic!("deadline before fixture sent headers: {result:?}"),
        ready = headers_sent => ready?,
    }
    let outcome = task.await;
    assert!(
        matches!(outcome.result, Err(Error::MutationOutcomeUnknown { source, .. })
        if matches!(*source, Error::Timeout { .. }))
    );
    assert_eq!(
        outcome.receipt.submission(),
        ControlSubmission::PossiblySubmitted
    );
    assert_eq!(outcome.receipt.response_status(), Some(200));
    release_body
        .send(())
        .map_err(|_| "synthetic body control ended early")?;
    let requests = server.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("DELETE ")).count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn reconnected_peer_during_checkpoint_never_reaches_delete() -> TestResult {
    let peer = peer()?;
    let state = |connected| {
        Reply::json(serde_json::json!({"connections":{peer.as_str():{"connected":connected}}}))
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        record(&peer, true),
        identity(),
        state(false),
        linux_version(),
        identity(),
        identity(),
        state(true),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let operation = client.devices().prepare_removal(
        &peer,
        verysync_sidecar::devices::DeviceRemovalMode::DisconnectFirst {
            timeout: Duration::from_secs(3),
        },
    )?;
    let report = client.devices().execute_removal(operation, None).await;
    assert!(matches!(
        report.result,
        Err(Error::StateChanged {
            kind: verysync_sidecar::operation::ChangeKind::Configuration,
            ..
        })
    ));
    assert_eq!(report.receipt.submission(), ControlSubmission::NotSubmitted);
    assert!(
        report
            .receipt
            .device_removal_progress()
            .ok_or("receipt absent")?
            .disconnection_observed
    );
    assert!(server
        .finish()
        .await?
        .iter()
        .all(|request| request.starts_with("GET ")));
    Ok(())
}

#[tokio::test]
async fn device_removal_attributes_denials_to_the_actual_request() -> TestResult {
    use verysync_sidecar::{
        operation::OperationDispatch, operation::OperationNextStep, operation::OperationReply,
    };

    let peer = peer()?;
    for (case, explicit, stage) in [
        ("registration-read", false, 5),
        ("delete", false, 8),
        ("registration-read-after-delete", false, 9),
        ("pause-write", true, 8),
        ("read-after-pause", true, 9),
    ] {
        let mut replies = vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            record(&peer, false),
            linux_version(),
            identity(),
            Reply::json(serde_json::json!({})),
            identity(),
        ];
        replies.truncate(stage);
        replies[stage - 1] = Reply {
            status: 403,
            ..Reply::json(serde_json::json!({"error":"controlled permission refusal"}))
        };
        let (finished, wait_for_client) = tokio::sync::oneshot::channel();
        let server = ScriptedServer::watch_for_extra_requests(replies, wait_for_client).await?;
        let client = Client::connect(server.options()?).await?;
        let prepared = if explicit {
            client.devices().prepare_removal(
                &peer,
                verysync_sidecar::devices::DeviceRemovalMode::DisconnectFirst {
                    timeout: Duration::from_secs(5),
                },
            )?
        } else {
            client
                .devices()
                .prepare_removal(&peer, verysync_sidecar::devices::DeviceRemovalMode::Direct)?
        };
        let report = client.devices().execute_removal(prepared, None).await;
        let summary = report.operation_summary();
        let next = if matches!(case, "delete" | "pause-write") {
            OperationNextStep::CheckWriteAccess
        } else {
            OperationNextStep::CheckReadAccess
        };
        assert_eq!(summary.next_step, next);
        assert_eq!(report.operation_summary().next_step, next);
        let cause = summary
            .original_error
            .or(summary.observation_error)
            .ok_or("missing reported denial")?;
        let original = if let Error::MutationOutcomeUnknown { source, .. } = cause {
            source.as_ref()
        } else {
            cause
        };
        assert!(
            matches!(original, Error::AccessDenied { response, .. } if response.status() == 403)
        );
        assert_eq!(summary.effect.registration_present, None);
        if !explicit && stage >= 8 {
            assert_eq!(summary.dispatch, OperationDispatch::Dispatched);
            assert_eq!(
                summary.reply,
                OperationReply::HttpComplete {
                    status: Some(if stage == 8 { 403 } else { 200 })
                }
            );
        } else {
            assert_eq!(summary.dispatch, OperationDispatch::NotDispatched);
            assert_eq!(summary.reply, OperationReply::Unobserved);
        }
        if explicit {
            let pause = report
                .receipt
                .device_removal_progress()
                .ok_or("missing pause evidence")?;
            assert_eq!(
                pause.pause_request,
                Some(if stage == 8 {
                    ControlSubmission::PossiblySubmitted
                } else {
                    ControlSubmission::Acknowledged { status: 200 }
                })
            );
            assert_eq!(
                pause.pause_response_status,
                Some(if stage == 8 { 403 } else { 200 })
            );
        }
        finished.send(()).map_err(|()| "finished signal lost")?;
        let requests = server.finish().await?;
        let methods: Vec<_> = requests
            .iter()
            .map(|request| request.split_whitespace().next().unwrap())
            .collect();
        let write = if explicit {
            Some("PATCH")
        } else if stage >= 8 {
            Some("DELETE")
        } else {
            None
        };
        assert_eq!(methods.len(), stage);
        assert!(methods.iter().enumerate().all(|(index, method)| {
            *method
                == if index == 7 {
                    write.unwrap_or("GET")
                } else {
                    "GET"
                }
        }));
        println!("section31.1 removal {case}: requests={methods:?} dispatch={:?} reply={:?} progress={:?} next={next:?} text={next} cause={cause}",
            summary.dispatch, summary.reply, report.receipt.device_removal_progress());
        if case == "registration-read-after-delete" {
            let reopened = ControlOperationReceipt::decode(&report.receipt.encode()?)?;
            let recovery = ScriptedServer::start(vec![
                linux_version(),
                identity(),
                identity(),
                Reply::json(serde_json::json!({"devices":[],"folders":[]})),
                linux_version(),
                identity(),
            ])
            .await?;
            let observed = reopened.observe_device_removal(recovery.options()?).await?;
            assert!(
                observed.configuration_absent && observed.remaining_folder_associations.is_empty()
            );
            let read_only = recovery.finish().await?;
            assert_eq!(read_only.len(), 6);
            assert!(read_only.iter().all(|request| request.starts_with("GET ")));
            println!("section31.1 removal recovered: reads=6 writes=0 registration_absent=true");
        }
    }
    Ok(())
}

#[tokio::test]
async fn download_distinguishes_origin_refusal_local_conflict_and_published_bytes() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceVolumeId, files::VerifiedDownloadOptions,
        operation::OperationNextStep, OperationOptions, PathStyle,
    };

    let data = b"controlled verified download";
    let digest: [u8; 32] = Sha256::digest(data).into();
    let configured = format!("{:x}", Sha256::digest(data));
    let metadata = || {
        Reply::json(serde_json::json!({
            "path":"item", "name":"item", "size":data.len(), "mode":420, "modified":"1970-01-01T00:00:00Z",
            "isDir":false, "checksums":{"sha256":configured}
        }))
    };
    let denied = || Reply {
        status: 403,
        ..Reply::json(serde_json::json!({"error":"controlled refusal"}))
    };
    let raw_body = |partial| Reply {
        body: if partial {
            data[..5].to_vec()
        } else {
            data.to_vec()
        },
        headers: format!(
            "Content-Length: {}\r\nContent-Type: application/octet-stream\r\n",
            data.len()
        ),
        ..Reply::json(serde_json::json!({}))
    };
    let resource = ResourcePath::root(ResourceVolumeId::parse("synthetic")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("item").unwrap())?;
    for case in [
        "metadata",
        "stream",
        "refused-after-prefix",
        "existing",
        "publish-conflict",
        "cleanup-failed",
        "clean",
    ] {
        let root = tempfile::tempdir()?;
        let destination = root.path().join("destination");
        let sentinel = root.path().join("sentinel");
        std::fs::write(&sentinel, b"untouched")?;
        let mut replies = vec![linux_version(), identity()];
        if case == "existing" {
            std::fs::write(&destination, b"previous")?;
        } else {
            replies.extend([
                identity(),
                if case == "metadata" {
                    denied()
                } else {
                    metadata()
                },
            ]);
            if case != "metadata" {
                replies.extend([
                    identity(),
                    if case == "stream" {
                        denied()
                    } else {
                        raw_body(case == "refused-after-prefix")
                    },
                ]);
                if case != "stream" {
                    replies.extend([
                        identity(),
                        if case == "refused-after-prefix" {
                            denied()
                        } else {
                            metadata()
                        },
                    ]);
                }
            }
        }
        let total = replies.len();
        let (server, competitor) = if matches!(case, "publish-conflict" | "cleanup-failed") {
            let (ready, after_read) = tokio::sync::oneshot::channel();
            let (release, after_write) = tokio::sync::oneshot::channel();
            let competing_path = destination.clone();
            let writer = tokio::spawn(async move {
                after_read.await?;
                if case == "cleanup-failed" {
                    let parent = competing_path
                        .parent()
                        .ok_or("missing private test directory")?;
                    let stage = download_stage_directory(parent)?;
                    std::fs::write(stage.join("cleanup-sentinel"), b"keep")?;
                } else {
                    std::fs::write(competing_path, b"previous")?;
                }
                release.send(()).map_err(|()| "release signal lost")?;
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            });
            (
                ScriptedServer::with_deferred_reply(replies, (total, ready, after_write)).await?,
                Some(writer),
            )
        } else {
            (ScriptedServer::start(replies).await?, None)
        };
        let client = Client::connect(server.options()?).await?;
        let opts = VerifiedDownloadOptions::with_operation(
            verysync_sidecar::ByteLimit::new(1024).unwrap(),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
            ),
        )
        .resume_once();
        let report = client
            .files()
            .download_file_and_verify(
                &resource,
                &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
                opts,
            )
            .await?;
        let summary = report.operation_summary();
        let requests = server.finish().await?;
        if let Some(writer) = competitor {
            writer.await??;
        }
        assert_eq!(requests.len(), total);
        assert!(requests.iter().all(|request| request.starts_with("GET ")));
        assert_eq!(
            usize::from(report.data_requests),
            requests
                .iter()
                .filter(|request| request.contains("/rest/f/api/raw/"))
                .count()
        );
        let next = match case {
            "existing" | "publish-conflict" | "cleanup-failed" => {
                OperationNextStep::CheckLocalDestination
            }
            "clean" => OperationNextStep::Done,
            _ => OperationNextStep::CheckReadAccess,
        };
        assert_eq!(summary.next_step, next);
        assert_eq!(report.operation_summary().next_step, next);
        assert_eq!(std::fs::read(&sentinel)?, b"untouched");
        let cleanup_failed = case == "cleanup-failed";
        assert_eq!(report.cleanup_error.is_some(), cleanup_failed);
        let retained = report.retained_staging_path();
        if next == OperationNextStep::CheckReadAccess {
            assert!(!destination.exists());
            assert!(matches!(
                summary.observation_error, Some(Error::AccessDenied { response, .. }) if response.status() == 403
            ));
            assert_eq!(report.data_requests, u8::from(case != "metadata"));
            if case == "refused-after-prefix" {
                assert!(report.initial_error.is_some());
                assert_eq!(report.staged_bytes, 5);
                assert_eq!(
                    std::fs::read(retained.ok_or("missing retained prefix")?)?,
                    &data[..5]
                );
            } else {
                assert_eq!(report.staged_bytes, 0);
                assert!(report.initial_error.is_none());
            }
        } else if matches!(case, "existing" | "publish-conflict") {
            assert_eq!(std::fs::read(&destination)?, b"previous");
            if case == "publish-conflict" {
                assert_eq!(report.data_requests, 1);
                assert_eq!(
                    std::fs::read(retained.ok_or("no retained file after publish collision")?)?,
                    data
                );
                assert!(matches!(report.error, Some(Error::LocalIo { .. })));
            } else {
                assert_eq!(report.data_requests, 0);
                assert!(retained.is_none());
            }
        } else {
            let actual = std::fs::read(&destination)?;
            assert_eq!(actual, data);
            let file = summary.effect.ok_or("missing verified byte receipt")?;
            assert_eq!(file.bytes, actual.len() as u64);
            assert_eq!(file.sha256, <[u8; 32]>::from(Sha256::digest(&actual)));
            assert_eq!(file.sha256, digest);
            assert_eq!(report.data_requests, 1);
            assert!(retained.is_none());
            if cleanup_failed {
                let stage = download_stage_directory(root.path())?;
                assert_eq!(std::fs::read(stage.join("cleanup-sentinel"))?, b"keep");
                assert!(!stage.join("download.part").exists());
                assert!(report
                    .to_string()
                    .contains("staging could not be fully removed"));
                assert!(matches!(report.cleanup_error, Some(Error::LocalIo { .. })));
            }
        }
        let entry_count = root.path().read_dir()?.count();
        assert_eq!(
            entry_count,
            1 + usize::from(destination.exists())
                + usize::from(retained.is_some() || cleanup_failed)
        );
        println!("section31.1 download {case}: requests={total} data_requests={} bytes_staged={} destination={} retained={} entries={entry_count} next={next:?} text={next} cause={:?} cleanup={:?} report={report}",
            report.data_requests, report.staged_bytes, destination.exists(), retained.is_some(),
            summary.observation_error, report.cleanup_error);
        root.close()?;
    }
    Ok(())
}

fn download_stage_directory(parent: &std::path::Path) -> TestResult<std::path::PathBuf> {
    let mut stages = Vec::new();
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".verysync-download-")
        {
            stages.push(entry.path());
        }
    }
    assert_eq!(stages.len(), 1);
    Ok(stages.remove(0))
}

#[test]
fn navigation_declarations_compile_through_the_public_crate() {
    use std::{future::Future, path::PathBuf};
    use verysync_sidecar::{
        local_api::LocalApiClient, managed::StateBackup, sync::EventStreamPolicy,
        sync::EventSubscription,
    };

    fn require_future<T>(_: impl Future<Output = verysync_sidecar::Result<T>>) {}
    fn verify_types(local: &LocalApiClient, folder: PathBuf, checksum: [u8; 32]) {
        require_future::<StateBackup>(StateBackup::open(
            verysync_sidecar::LocalAbsolutePath::parse(folder).unwrap(),
            checksum,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap(),
        ));
        require_future::<EventSubscription>(
            local.subscribe_index_events(EventStreamPolicy::default(), None),
        );
    }

    let _: fn(&LocalApiClient, PathBuf, [u8; 32]) = verify_types;
    println!("section31.1 navigation 09 and 37: the external caller types compile");
}
