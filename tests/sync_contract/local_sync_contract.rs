//! Synthetic local sync contracts.

use crate::mock_server;
use mock_server::*;

#[tokio::test]
async fn local_sync_target_syntax_subpaths_and_unbounded_pages_are_refused_before_requests(
) -> TestResult {
    use verysync_sidecar::{
        sync::CreateLocalSyncJob, sync::LocalSyncJobId, sync::LocalSyncJobPatch,
        sync::LocalSyncMode, PathStyle, TargetPath,
    };
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let unix = verysync_sidecar::sync::StorageTarget::new(
        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::remote(
            PathStyle::Unix,
            "/synthetic/source",
        )?),
        1,
        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
    )?;
    let windows = verysync_sidecar::sync::StorageTarget::new(
        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::remote(
            PathStyle::Windows,
            r"C:\synthetic\source",
        )?),
        1,
        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
    )?;
    for label in ["", "   ", "\t"] {
        assert!(CreateLocalSyncJob::new(
            label,
            unix.clone(),
            unix.clone(),
            LocalSyncMode::MirrorAToB {
                delete_extraneous: false
            }
        )
        .is_err());
        assert!(LocalSyncJobPatch::default()
            .label(label)
            .validate()
            .is_err());
    }
    let options = CreateLocalSyncJob::new(
        "explicit synthetic label",
        windows,
        unix.clone(),
        LocalSyncMode::MirrorAToB {
            delete_extraneous: false,
        },
    )?;
    assert!(matches!(
        client.local_sync().create_job(&options).await,
        Err(Error::InvalidInput { .. })
    ));
    for path in ["../escape", "/absolute", "a//b", "a/./b"] {
        assert!(verysync_sidecar::RelativeSubpath::parse(path).is_err());
    }
    for name in ["", "..", "a/b"] {
        assert!(verysync_sidecar::files::PathSegment::parse(name).is_err());
    }
    let job = LocalSyncJobId::parse("synthetic-job")?;
    for limit in [0, 1001] {
        assert!(matches!(
            verysync_sidecar::PageSize::new(limit),
            Err(Error::InvalidInput { .. })
        ));
    }
    assert!(matches!(
        verysync_sidecar::ListPage::new(0, 100),
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        client
            .local_sync()
            .update_job(&job, &LocalSyncJobPatch::default())
            .await,
        Err(Error::InvalidInput { .. })
    ));
    let two_way = CreateLocalSyncJob::new(
        "explicit two-way job",
        unix.clone(),
        unix.clone(),
        LocalSyncMode::Bidirectional {
            conflict_policy: verysync_sidecar::sync::LocalSyncConflictPolicy::Manual,
        },
    )?;
    assert_eq!(serde_json::to_value(two_way)?["deleteExtraneous"], false);
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn local_sync_scoped_put_preserves_credentials_unknown_fields_and_exact_item_encoding(
) -> TestResult {
    use verysync_sidecar::{sync::LocalSyncJobId, sync::LocalSyncJobPatch};
    let id = LocalSyncJobId::parse("private /?% job")?;
    let original = serde_json::json!({"jobId":id.as_str(),"label":"old private label","group":"retained group",
        "sideA":{"fsType":"basic","uri":"/private/source","transfers":2,"connectTimeoutSec":7},
        "sideB":{"fsType":"sftp","uri":"sftp://private.invalid/target","transfers":4,"password":"retained synthetic password"},
        "mode":"mirror_a_to_b","enabled":true,"syncOnStartup":false,"deleteExtraneous":false,
        "unknownSetting":{"future":true},"scheduleMode":"off"});
    let mut unknown = original.clone();
    unknown["sideA"]["unknownEndpoint"] = serde_json::json!({"value":7});
    let refused = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(unknown),
    ])
    .await?;
    let client = Client::connect(refused.options()?).await?;
    let result = client
        .local_sync()
        .update_job(
            &id,
            &LocalSyncJobPatch::default().label("new private label"),
        )
        .await;
    assert!(matches!(
        result,
        Err(verysync_sidecar::Error::InvalidInput { .. })
    ));
    assert!(refused
        .finish()
        .await?
        .iter()
        .all(|request| request.starts_with("GET ")));
    let mut updated = original.clone();
    updated["label"] = serde_json::json!("new private label");
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(original),
        identity(),
        Reply::json(updated.clone()),
        identity(),
        Reply::json(updated.clone()),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let result = client
        .local_sync()
        .update_job(
            &id,
            &LocalSyncJobPatch::default().label("new private label"),
        )
        .await?;
    assert!(result.requested_fields_match);
    assert_eq!(serde_json::to_value(&result.configuration)?, updated);
    let debug = format!("{result:?}");
    assert!(
        !debug.contains("password")
            && !debug.contains("private.invalid")
            && !debug.contains("private label")
    );
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("PUT "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 1);
    assert!(writes[0]
        .starts_with("PUT /prefix/rest/localsync/jobs/private%20%2F%3F%25%20job HTTP/1.1\r\n"));
    let body: serde_json::Value = serde_json::from_str(
        writes[0]
            .split_once("\r\n\r\n")
            .ok_or("request body absent")?
            .1,
    )?;
    assert_eq!(body, updated);
    Ok(())
}

#[tokio::test]
async fn local_sync_http_success_error_envelope_is_unknown_once_and_changed_identity_prevents_probe(
) -> TestResult {
    use verysync_sidecar::{PathStyle, TargetPath};
    let endpoint = verysync_sidecar::sync::StorageTarget::new(
        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::remote(
            PathStyle::Unix,
            "/synthetic/source",
        )?),
        1,
        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
    )?;
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(
            serde_json::json!({"error":"synthetic invalid endpoint","code":"future_native_code"}),
        ),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(
        matches!(client.local_sync().probe_storage_endpoint(&endpoint).await,Err(Error::MutationOutcomeUnknown { source,.. })if matches!(source.as_ref(),Error::Api { response,.. }if response.status()==200))
    );
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 1);
    let body: serde_json::Value = serde_json::from_str(
        writes[0]
            .split_once("\r\n\r\n")
            .ok_or("request body absent")?
            .1,
    )?;
    assert_eq!(
        body,
        serde_json::json!({"fsType":"basic","uri":"/synthetic/source","transfers":1,"connectTimeoutSec":0})
    );
    let other = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        Reply::json(serde_json::json!({"myID":other})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client.local_sync().probe_storage_endpoint(&endpoint).await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert_eq!(server.finish().await?.len(), 3);
    Ok(())
}

#[tokio::test]
async fn local_sync_selection_and_resolution_keep_native_shapes_and_exact_preview_identities(
) -> TestResult {
    use verysync_sidecar::{
        sync::LocalSyncActionRange, sync::LocalSyncConflictResolution, sync::LocalSyncConflictSide,
        sync::LocalSyncJobId, sync::LocalSyncPreviewId, sync::LocalSyncSelection,
    };
    let id = LocalSyncJobId::parse("job /%")?;
    let preview = LocalSyncPreviewId::parse("preview /%")?;
    let snapshot = |name: &str| serde_json::json!({"id":name,"jobId":id,"operationId":"operation","count":3,"expiresAt":"native-time","scanIssueCount":0});
    let old = snapshot(preview.as_str());
    let resolved = snapshot("replacement-preview");
    let totals = serde_json::json!({"resolvedConflicts":0,"permissionFiles":0,"copyFiles":1,"deleteFiles":0,"createDirectories":0,"deleteDirectories":0,"conflicts":0,"copyBytes":5});
    let receipt = serde_json::json!({"id":"run-identity","jobId":id,"started":"native-time","finished":"0001-01-01T00:00:00Z","count":1,"summary":{"completed":0,"failed":0,"skipped":0}});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(old.clone()),
        identity(),
        Reply::json(totals),
        identity(),
        Reply::json(old.clone()),
        identity(),
        Reply::json(receipt),
        identity(),
        Reply::json(old),
        identity(),
        Reply::json(resolved.clone()),
        identity(),
        Reply::json(resolved),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let selection = LocalSyncSelection::including(vec![LocalSyncActionRange::single(0)])?;
    assert_eq!(
        client
            .local_sync()
            .selection_summary(&id, &preview, &selection)
            .await?
            .copy_bytes,
        5
    );
    assert_eq!(
        client
            .local_sync()
            .run_preview(&id, &preview, &selection)
            .await?
            .count,
        1
    );
    let resolution = LocalSyncConflictResolution::at_path(
        &verysync_sidecar::RelativeSubpath::parse("private/\u{4e2d}\u{6587} %.txt")?,
        LocalSyncConflictSide::B,
    )?;
    assert!(!format!("{resolution:?}").contains("private"));
    let replaced = client
        .local_sync()
        .resolve_conflict(&id, &preview, &resolution)
        .await?;
    assert_eq!(replaced.id.as_str(), "replacement-preview");
    let requests = server.finish().await?;
    let posts = requests
        .iter()
        .filter(|r| r.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 3);
    assert!(posts[0].starts_with("POST /prefix/rest/localsync/jobs/job%20%2F%25/previews/preview%20%2F%25/selection-summary "));
    let body = |request: &String| -> TestResult<serde_json::Value> {
        Ok(serde_json::from_str(
            request.split_once("\r\n\r\n").ok_or("missing body")?.1,
        )?)
    };
    assert_eq!(
        body(posts[0])?,
        serde_json::json!({"all":false,"include":[[0,0]]})
    );
    assert_eq!(
        body(posts[1])?,
        serde_json::json!({"previewId":preview,"selection":{"all":false,"include":[[0,0]]}})
    );
    assert_eq!(
        body(posts[2])?,
        serde_json::json!({"path":"private/\u{4e2d}\u{6587} %.txt","recursive":false,"side":"b"})
    );
    Ok(())
}

#[tokio::test]
async fn local_sync_events_report_internal_sequence_holes_without_consuming_queue_tail(
) -> TestResult {
    use verysync_sidecar::{
        sync::EventGapReason, sync::LocalSyncEventOptions, sync::LocalSyncEventStreamItem,
    };
    let status = || Reply::json(serde_json::json!({"myID":ID,"startTime":"boot-a"}));
    let event = |sequence| serde_json::json!({"sequence":sequence,"jobId":"","type":"future_native_kind","time":"native-time","private":KEY});
    let server=ScriptedServer::start(vec![linux_version(),status(),status(),status(),Reply::json(serde_json::json!({"events":[event(1),event(3)],"cursor":3,"reset":false,"missed":false})),status()]).await?;
    let client = Client::connect(server.options()?).await?;
    let mut stream = client.local_sync().subscribe_events(
        LocalSyncEventOptions::default()
            .wait(verysync_sidecar::sync::LocalSyncEventWait::ImmediateZero)?,
    )?;
    assert!(
        matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Event{event,..}))if event.sequence==1&&event.kind=="future_native_kind")
    );
    assert_eq!(stream.cursor().last_sequence(), 1);
    assert_eq!(stream.buffered_items(), 2);
    assert!(
        matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Gap(g)))if g.reason==EventGapReason::MissingEvents&&g.previous.last_sequence()==1&&g.resume_from.last_sequence()==2)
    );
    assert!(
        matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Event{event,..}))if event.sequence==3)
    );
    assert_eq!(stream.cursor().last_sequence(), 3);
    assert!(!format!("{stream:?}").contains(KEY));
    assert_eq!(
        server
            .finish()
            .await?
            .iter()
            .filter(|r| r.contains("/rest/localsync/events?"))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn local_sync_empty_poll_and_cancellation_keep_the_full_consumed_cursor() -> TestResult {
    use verysync_sidecar::sync::LocalSyncEventOptions;
    let status = || Reply::json(serde_json::json!({"myID":ID,"startTime":"boot-observed"}));
    let (new_poll, observed) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::with_signal(
        vec![
            linux_version(),
            status(),
            status(),
            status(),
            Reply::json(serde_json::json!({"events":[],"cursor":0,"reset":false,"missed":false})),
            status(),
            status(),
        ],
        Some((7, new_poll)),
    )
    .await?;
    let client = Client::connect(server.options()?).await?;
    let mut stream = client.local_sync().subscribe_events(
        LocalSyncEventOptions::default()
            .wait(verysync_sidecar::sync::LocalSyncEventWait::ImmediateZero)?,
    )?;
    let before = stream.cursor().clone();
    let cancellation = stream.cancellation_handle();
    let cancel = tokio::spawn(async move {
        observed.await?;
        cancellation.cancel();
        Ok::<_, tokio::sync::oneshot::error::RecvError>(())
    });
    assert!(stream.next().await.is_none());
    cancel.await??;
    assert_eq!(stream.cursor().device_id(), before.device_id());
    assert_eq!(
        stream.cursor().engine_started_at(),
        before.engine_started_at()
    );
    assert_eq!(stream.cursor().last_sequence(), before.last_sequence());
    assert_eq!(stream.buffered_items(), 0);
    assert_eq!(server.finish().await?.len(), 7);
    println!("Local Sync consumption evidence: the empty poll was processed and the whole cursor remained unchanged after cancellation.");
    Ok(())
}

#[tokio::test]
async fn local_sync_new_start_time_warns_before_resuming_after_delivered_unknown_events(
) -> TestResult {
    use verysync_sidecar::{
        sync::EventGapReason, sync::LocalSyncEventOptions, sync::LocalSyncEventStreamItem,
    };
    let unknown = mock_server::identity;
    let known = || Reply::json(serde_json::json!({"myID":ID,"startTime":"boot-known"}));
    let batch = |sequence, kind| {
        Reply::json(serde_json::json!({
            "events":[{"sequence":sequence,"jobId":"","type":kind,"time":"native-time"}],
            "cursor":sequence,"reset":false,"missed":false
        }))
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        unknown(),
        unknown(),
        unknown(),
        batch(1, "initial-event"),
        unknown(),
        known(),
        known(),
        batch(2, "discard-without-known-continuity"),
        known(),
        known(),
        known(),
        batch(1, "first-event-on-observed-engine"),
        known(),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let mut stream = client.local_sync().subscribe_events(
        LocalSyncEventOptions::default()
            .wait(verysync_sidecar::sync::LocalSyncEventWait::ImmediateZero)?,
    )?;
    assert!(matches!(stream.next().await,
        Some(Ok(LocalSyncEventStreamItem::Event { event, .. })) if event.kind == "initial-event"
    ));
    let previous = stream.cursor().clone();
    assert_eq!(previous.last_sequence(), 1);
    assert!(previous.engine_started_at().is_none());
    assert!(
        matches!(stream.next().await, Some(Ok(LocalSyncEventStreamItem::Gap(g)))
            if g.reason == EventGapReason::EngineStartTimeChanged
            && g.previous.device_id() == previous.device_id()
            && g.previous.engine_started_at() == previous.engine_started_at()
            && g.previous.last_sequence() == previous.last_sequence()
            && g.resume_from.last_sequence() == 0
            && g.resume_from.engine_started_at() == Some("boot-known")
        )
    );
    assert!(matches!(stream.next().await,
        Some(Ok(LocalSyncEventStreamItem::Event { event, cursor }))
        if event.kind == "first-event-on-observed-engine" && cursor.last_sequence() == 1
        && cursor.engine_started_at() == Some("boot-known")
    ));
    assert_eq!(server.finish().await?.len(), 14);
    println!("Local Sync consumption evidence: unknown generation event, continuity gap, then the new generation's first event.");
    Ok(())
}

#[tokio::test]
async fn local_sync_event_schema_failure_reports_gap_then_terminal_error_without_retry(
) -> TestResult {
    use verysync_sidecar::{
        sync::EventGapReason, sync::LocalSyncEventOptions, sync::LocalSyncEventStreamItem,
    };
    let status = || Reply::json(serde_json::json!({"myID":ID,"startTime":"boot-a"}));
    let server = ScriptedServer::start(vec![
        linux_version(),
        status(),
        status(),
        status(),
        Reply::json(serde_json::json!({"events":[],"cursor":0,"reset":false})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let mut stream = client
        .local_sync()
        .subscribe_events(LocalSyncEventOptions::default())?;
    assert!(
        matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Gap(g)))if g.reason==EventGapReason::BatchUnavailable)
    );
    assert!(matches!(
        stream.next().await,
        Some(Err(Error::InvalidResponse { .. }))
    ));
    assert!(stream.next().await.is_none());
    assert_eq!(
        server
            .finish()
            .await?
            .iter()
            .filter(|r| r.contains("/rest/localsync/events?"))
            .count(),
        1
    );
    Ok(())
}
#[tokio::test]
async fn local_sync_event_observation_change_discards_cross_generation_batch() -> TestResult {
    use verysync_sidecar::{
        sync::EventGapReason, sync::LocalSyncEventOptions, sync::LocalSyncEventStreamItem,
    };
    let status = |boot: &str| Reply::json(serde_json::json!({"myID":ID,"startTime":boot}));
    let server=ScriptedServer::start(vec![linux_version(),status("boot-a"),status("boot-a"),status("boot-a"),Reply::json(serde_json::json!({"events":[{"sequence":1,"jobId":"","type":"run_finished","time":"native-time"}],"cursor":1,"reset":false,"missed":false})),status("boot-b")]).await?;
    let client = Client::connect(server.options()?).await?;
    let mut stream = client
        .local_sync()
        .subscribe_events(LocalSyncEventOptions::default())?;
    assert!(
        matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Gap(g)))if g.reason==EventGapReason::ObservationChanged&&g.resume_from.last_sequence()==0&&g.resume_from.engine_started_at()==Some("boot-b"))
    );
    assert_eq!(stream.buffered_items(), 0);
    assert_eq!(server.finish().await?.len(), 6);
    Ok(())
}

#[tokio::test]
async fn local_sync_control_wrong_operation_never_posts_and_unknown_ack_never_retries() -> TestResult
{
    use verysync_sidecar::{
        sync::LocalSyncJobId, sync::LocalSyncOperationControl, sync::LocalSyncOperationId,
    };
    for wrong in [true, false] {
        let mut replies = vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(
                serde_json::json!({"jobId":"job","state":"running","operationId":"current-operation"}),
            ),
        ];
        if !wrong {
            replies.extend([
                identity(),
                Reply::json(serde_json::json!({"unrecognized":KEY})),
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let id = LocalSyncJobId::parse("job")?;
        let operation = LocalSyncOperationId::parse(if wrong {
            "stale-operation"
        } else {
            "current-operation"
        })?;
        let result = client
            .local_sync()
            .control_operation(&id, &operation, LocalSyncOperationControl::Stop)
            .await;
        if wrong {
            assert!(matches!(result, Err(Error::InvalidInput { .. })));
        } else {
            assert!(matches!(result, Err(Error::MutationOutcomeUnknown { .. })));
        }
        assert_eq!(
            server
                .finish()
                .await?
                .iter()
                .filter(|r| r.starts_with("POST "))
                .count(),
            usize::from(!wrong)
        );
    }
    Ok(())
}
#[tokio::test]
async fn local_sync_events_excessive_or_nonmonotonic_batches_fail_without_truncation() -> TestResult
{
    use verysync_sidecar::{
        sync::EventGapReason, sync::LocalSyncEventOptions, sync::LocalSyncEventStreamItem,
    };
    for sequences in [vec![1, 2], vec![2, 1], vec![0]] {
        let status = || Reply::json(serde_json::json!({"myID":ID,"startTime":"boot-a"}));
        let events=sequences.iter().map(|sequence|serde_json::json!({"sequence":sequence,"type":"native-kind","time":"native-time"})).collect::<Vec<_>>();
        let server = ScriptedServer::start(vec![
            linux_version(),
            status(),
            status(),
            status(),
            Reply::json(
                serde_json::json!({"events":events,"cursor":2,"reset":false,"missed":false}),
            ),
            status(),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let mut stream = client
            .local_sync()
            .subscribe_events(LocalSyncEventOptions::default().max_events(1)?)?;
        assert!(
            matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Gap(g)))if g.reason==EventGapReason::BatchUnavailable)
        );
        assert!(matches!(
            stream.next().await,
            Some(Err(Error::InvalidResponse { .. }))
        ));
        assert!(stream.next().await.is_none());
        assert_eq!(stream.cursor().last_sequence(), 0);
        assert_eq!(server.finish().await?.len(), 6);
    }
    Ok(())
}

#[tokio::test]
async fn local_sync_native_reset_and_missed_flags_remain_explicit_when_resuming() -> TestResult {
    use verysync_sidecar::{
        sync::EventGapReason, sync::LocalSyncEventCursor, sync::LocalSyncEventOptions,
        sync::LocalSyncEventStreamItem,
    };
    for reset in [true, false] {
        let sequence = if reset { 5 } else { 8 };
        let last = if reset { 7 } else { 1 };
        let status = || Reply::json(serde_json::json!({"myID":ID,"startTime":"boot-a"}));
        let server=ScriptedServer::start(vec![linux_version(),status(),status(),status(),Reply::json(serde_json::json!({"events":[{"sequence":sequence,"type":"native-kind","time":"native-time"}],"cursor":sequence,"reset":reset,"missed":!reset})),status()]).await?;
        let client = Client::connect(server.options()?).await?;
        let cursor = LocalSyncEventCursor::new(
            client.instance().device_id.clone(),
            Some("boot-a".into()),
            last,
        )
        .unwrap();
        let mut stream = client
            .local_sync()
            .subscribe_events(LocalSyncEventOptions::default().resume_from(cursor)?)?;
        assert!(
            matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Gap(g)))if g.reason==EventGapReason::ResumedContinuityUnverified)
        );
        let expected = if reset {
            EventGapReason::CursorReset
        } else {
            EventGapReason::MissingEvents
        };
        assert!(
            matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Gap(g)))if g.reason==expected&&g.previous.last_sequence()==last&&g.resume_from.last_sequence()==sequence-1)
        );
        assert!(
            matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Event{event,..}))if event.sequence==sequence)
        );
        assert_eq!(stream.cursor().last_sequence(), sequence);
        assert_eq!(server.finish().await?.len(), 6);
    }
    Ok(())
}

#[tokio::test]
async fn local_sync_automation_put_reports_normalization_and_preserves_unselected_private_options(
) -> TestResult {
    use verysync_sidecar::{
        sync::LocalSyncCalendarRule, sync::LocalSyncJobId, sync::LocalSyncJobPatch,
        sync::LocalSyncSchedule,
    };
    let id = LocalSyncJobId::parse("synthetic-job")?;
    let original = serde_json::json!({"jobId":id.as_str(),"label":"unchanged","sideA":{"fsType":"basic","uri":"/source","transfers":2},"sideB":{"fsType":"sftp","uri":"sftp://private.invalid/root","transfers":4,"password":"retained secret"},"mode":"mirror_a_to_b","enabled":false,"syncOnStartup":false,"deleteExtraneous":false,"watchChanges":false,"watchCheckIntervalMin":10,"scheduleMode":"off","scheduleIntervalSec":0,"futureSetting":{"keep":7}});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(original.clone()),
        identity(),
        Reply::json(original.clone()),
        identity(),
        Reply::json(original.clone()),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let patch = LocalSyncJobPatch::default()
        .watch_policy(verysync_sidecar::sync::LocalSyncWatchPolicy::Enabled {
            check_interval_minutes: 10,
        })
        .schedule(LocalSyncSchedule::interval(60)?)
        .schedule(LocalSyncSchedule::calendar(
            vec![LocalSyncCalendarRule::new(
                vec![1, 7],
                vec!["12:34".to_owned()],
            )?],
            verysync_sidecar::sync::ScheduleTimezone::named("UTC")?,
        )?);
    let result = client.local_sync().update_job(&id, &patch).await?;
    assert!(!result.requested_fields_match);
    assert_eq!(result.configuration.watch_changes, Some(false));
    assert_eq!(result.configuration.schedule_mode.as_deref(), Some("off"));
    assert_eq!(serde_json::to_value(result.configuration)?, original);
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 8);
    let writes: Vec<_> = requests.iter().filter(|x| x.starts_with("PUT ")).collect();
    assert_eq!(writes.len(), 1);
    let body: serde_json::Value =
        serde_json::from_str(writes[0].split("\r\n\r\n").nth(1).ok_or("missing body")?)?;
    assert_eq!(body["watchChanges"], true);
    assert_eq!(body["scheduleMode"], "calendar");
    assert_eq!(body["scheduleTimezone"], "UTC");
    assert_eq!(
        body["scheduleCalendar"][0]["weekdays"],
        serde_json::json!([1, 7])
    );
    assert_eq!(
        body["scheduleCalendar"][0]["times"],
        serde_json::json!(["12:34"])
    );
    assert_eq!(body["scheduleIntervalSec"], 0);
    assert_eq!(body["futureSetting"], original["futureSetting"]);
    assert_eq!(body["sideB"]["password"], "retained secret");
    assert_eq!(body["enabled"], false);
    Ok(())
}

fn local_sync_repair_job_fixture() -> serde_json::Value {
    serde_json::json!({"jobId":"synthetic-job","label":"reviewed","sideA":{"fsType":"basic","uri":"/reviewed/a","transfers":2},"sideB":{"fsType":"sftp","uri":"sftp://private.invalid/root","transfers":4,"password":"retained secret"},"mode":"bisync","enabled":true,"syncOnStartup":false,"deleteExtraneous":false,"watchChanges":false,"scheduleMode":"off","futureSetting":{"keep":7}})
}
#[tokio::test]
async fn local_sync_repair_refuses_stale_reviewed_settings_active_work_and_non_two_way_baselines(
) -> TestResult {
    use verysync_sidecar::sync::LocalSyncJob;
    let original = local_sync_repair_job_fixture();
    let expected: LocalSyncJob = serde_json::from_value(original.clone())?;
    let version = linux_version;
    let mut changed = original.clone();
    changed["sideA"]["uri"] = "/unreviewed/other".into();
    let server = ScriptedServer::start(vec![
        version(),
        identity(),
        identity(),
        Reply::json(changed),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client.local_sync().rebuild_markers(&expected).await,
        Err(Error::InvalidInput { .. })
    ));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 4);
    assert!(!requests.iter().any(|r| r.starts_with("POST ")));
    for state in [
        "scanning",
        "running",
        "paused",
        "canceling",
        "unknown-future",
    ] {
        let status = serde_json::json!({"jobId":"synthetic-job","state":state});
        let server = ScriptedServer::start(vec![
            version(),
            identity(),
            identity(),
            Reply::json(original.clone()),
            identity(),
            Reply::json(status),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        assert!(matches!(
            client.local_sync().recover_baseline(&expected).await,
            Err(Error::InvalidInput { .. })
        ));
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 6);
        assert!(!requests.iter().any(|r| r.starts_with("POST ")));
    }
    let mut mirror = original;
    mirror["mode"] = "mirror_a_to_b".into();
    let mirror: LocalSyncJob = serde_json::from_value(mirror)?;
    let server = ScriptedServer::start(vec![version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client.local_sync().recover_baseline(&mirror).await,
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}
#[tokio::test]
async fn local_sync_marker_unknown_ack_is_one_confirmed_snapshot_post_without_retry() -> TestResult
{
    use verysync_sidecar::sync::LocalSyncJob;
    let original = local_sync_repair_job_fixture();
    let expected: LocalSyncJob = serde_json::from_value(original.clone())?;
    let server=ScriptedServer::start(vec![linux_version(),identity(),identity(),Reply::json(original.clone()),identity(),Reply::json(serde_json::json!({"jobId":"synthetic-job","state":"error","lastError":"endpoint a: synchronization folder marker missing"})),identity(),Reply::json(serde_json::json!({"unknownAck":true}))]).await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client.local_sync().rebuild_markers(&expected).await,
        Err(Error::MutationOutcomeUnknown { .. })
    ));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 8);
    let writes: Vec<_> = requests.iter().filter(|r| r.starts_with("POST ")).collect();
    assert_eq!(writes.len(), 1);
    assert!(
        writes[0].starts_with("POST /prefix/rest/localsync/jobs/synthetic-job/markers/rebuild ")
    );
    let body: serde_json::Value =
        serde_json::from_str(writes[0].split("\r\n\r\n").nth(1).ok_or("missing body")?)?;
    assert_eq!(body, serde_json::json!({"confirmed":true,"job":original}));
    Ok(())
}
#[tokio::test]
async fn local_sync_baseline_wrong_ack_job_or_changed_preview_is_unknown_without_run() -> TestResult
{
    use verysync_sidecar::sync::LocalSyncJob;
    for wrong_job in [true, false] {
        let original = local_sync_repair_job_fixture();
        let expected: LocalSyncJob = serde_json::from_value(original.clone())?;
        let preview = serde_json::json!({"jobId":if wrong_job {"different-job"} else {"synthetic-job"},"id":"recovery-preview","operationId":"recovery-operation","count":1,"scanIssueCount":0,"expiresAt":"2099-01-01T00:00:00Z"});
        let mut replies = vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(original),
            identity(),
            Reply::json(serde_json::json!({"jobId":"synthetic-job","state":"idle"})),
            identity(),
            Reply::json(preview),
        ];
        if !wrong_job {
            replies.push(identity());
            replies.push(Reply::json(serde_json::json!({"jobId":"synthetic-job","id":"replacement-preview","operationId":"recovery-operation","count":1,"scanIssueCount":0,"expiresAt":"2099-01-01T00:00:00Z"})));
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        assert!(matches!(
            client.local_sync().recover_baseline(&expected).await,
            Err(Error::MutationOutcomeUnknown { .. })
        ));
        let requests = server.finish().await?;
        assert_eq!(requests.len(), if wrong_job { 8 } else { 10 });
        let writes: Vec<_> = requests.iter().filter(|r| r.starts_with("POST ")).collect();
        assert_eq!(writes.len(), 1);
        assert!(writes[0]
            .starts_with("POST /prefix/rest/localsync/jobs/synthetic-job/baseline/recover "));
        assert!(!requests.iter().any(|r| r.contains("/run ")));
    }
    Ok(())
}

#[tokio::test]
async fn local_sync_complete_patch_refuses_incompatible_fresh_settings_and_target_syntax(
) -> TestResult {
    use verysync_sidecar::{sync::LocalSyncJobId, sync::LocalSyncJobPatch, PathStyle, TargetPath};
    let version = linux_version;
    let id = LocalSyncJobId::parse("synthetic-job")?;
    for case in 0..4 {
        let mut original = local_sync_repair_job_fixture();
        match case {
            0 => original["deleteExtraneous"] = true.into(),
            1 => original["mode"] = "invalid-mirror".into(),
            2 => {
                original["mode"] = "bisync".into();
                original["deleteExtraneous"] = true.into();
            }
            _ => original["mode"] = "unknown-future".into(),
        }
        let patch = LocalSyncJobPatch::default().enabled(false);
        let server = ScriptedServer::start(vec![
            version(),
            identity(),
            identity(),
            Reply::json(original),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        assert!(matches!(
            client.local_sync().update_job(&id, &patch).await,
            Err(Error::InvalidInput { .. })
        ));
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 4);
        assert!(!requests.iter().any(|r| r.starts_with("PUT ")));
    }
    let server = ScriptedServer::start(vec![version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let windows = verysync_sidecar::sync::StorageTarget::new(
        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::remote(
            PathStyle::Windows,
            r"C:\synthetic\new",
        )?),
        1,
        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
    )?;
    assert!(matches!(
        client
            .local_sync()
            .update_job(&id, &LocalSyncJobPatch::default().target_a(windows))
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}
#[tokio::test]
async fn local_sync_endpoint_replacement_keeps_other_secrets_and_known_cleared_ignore_null(
) -> TestResult {
    use verysync_sidecar::{sync::LocalSyncJobId, sync::LocalSyncJobPatch, PathStyle, TargetPath};
    let original = local_sync_repair_job_fixture();
    let mut updated = original.clone();
    updated["sideA"] = serde_json::json!({"fsType":"basic","uri":"/new/synthetic","transfers":3,"connectTimeoutSec":0,"nativeDefault":7});
    updated["ignoreLines"] = serde_json::Value::Null;
    updated["parallelFileOps"] = 2.into();
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(original.clone()),
        identity(),
        Reply::json(updated.clone()),
        identity(),
        Reply::json(updated.clone()),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let endpoint = verysync_sidecar::sync::StorageTarget::new(
        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::remote(
            PathStyle::Unix,
            "/new/synthetic",
        )?),
        3,
        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
    )?;
    let result = client
        .local_sync()
        .update_job(
            &LocalSyncJobId::parse("synthetic-job")?,
            &LocalSyncJobPatch::default()
                .target_a(endpoint)
                .ignore_lines(Vec::new())
                .parallel_file_operations(2),
        )
        .await?;
    assert!(result.requested_fields_match);
    assert_eq!(serde_json::to_value(result.configuration)?, updated);
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 8);
    let writes: Vec<_> = requests.iter().filter(|r| r.starts_with("PUT ")).collect();
    assert_eq!(writes.len(), 1);
    let body: serde_json::Value =
        serde_json::from_str(writes[0].split("\r\n\r\n").nth(1).ok_or("missing body")?)?;
    assert_eq!(
        body["sideA"],
        serde_json::json!({"fsType":"basic","uri":"/new/synthetic","transfers":3,"connectTimeoutSec":0})
    );
    assert_eq!(body["sideB"], original["sideB"]);
    assert_eq!(body["futureSetting"], original["futureSetting"]);
    assert_eq!(body["ignoreLines"], serde_json::json!([]));
    Ok(())
}

#[tokio::test]
async fn local_sync_complete_failed_run_is_data_while_error_envelopes_still_fail() -> TestResult {
    use verysync_sidecar::sync::LocalSyncJobId;
    for shape in ["complete", "error-only", "malformed", "wrong-job"] {
        let mut body = serde_json::json!({"id":"native-run","jobId":"job","started":"native-start","finished":"native-finish","count":4,"summary":{"completed":2,"failed":2,"skipped":0},"cancelled":true,"error":format!("synthetic write failed {KEY}")});
        match shape {
            "error-only" => body = serde_json::json!({"error":"synthetic unavailable"}),
            "malformed" => {
                body.as_object_mut().unwrap().remove("summary");
            }
            "wrong-job" => body["jobId"] = serde_json::json!("another-job"),
            _ => (),
        }
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(body),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let result = client
            .local_sync()
            .run(&LocalSyncJobId::parse("job")?)
            .await;
        match shape {
            "complete" => {
                let run = result?;
                assert_eq!(run.summary.failed, 2);
                assert_eq!(run.cancelled, Some(true));
                assert!(run
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains(KEY)));
                assert!(!format!("{run:?}").contains(KEY));
            }
            "wrong-job" => assert!(matches!(result, Err(Error::InvalidInput { .. }))),
            _ => assert!(matches!(result, Err(Error::Api { .. }))),
        }
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 4);
        assert!(
            requests
                .last()
                .unwrap()
                .starts_with("GET /prefix/rest/localsync/jobs/job/run "),
            "request line {:?}",
            requests.last().unwrap().lines().next()
        );
    }
    Ok(())
}

#[tokio::test]
async fn invalid_utf8_in_failed_run_summary_does_not_authorize_a_second_post() -> TestResult {
    use verysync_sidecar::sync::{LocalSyncJobId, LocalSyncPreviewId, LocalSyncSelection};
    let preview = Reply::json(
        serde_json::json!({"id":"preview","jobId":"job","operationId":"operation","count":1,"expiresAt":"native-time","scanIssueCount":0}),
    );
    let mut run = Reply::json(
        serde_json::json!({"id":"run","jobId":"job","started":"native-time","finished":"0001-01-01T00:00:00Z","count":1,"error":"native failure","summary":{"completed":0,"failed":0,"skipped":0,"ext":"X"}}),
    );
    let index = run.body.iter().position(|&b| b == b'X').unwrap();
    run.body[index] = 0xff;
    let body = run.body.clone();
    let (finished, exited) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(
        vec![
            linux_version(),
            identity(),
            identity(),
            preview,
            identity(),
            run,
        ],
        exited,
    )
    .await?;
    let client = Client::connect(server.options()?).await?;
    let error = client
        .local_sync()
        .run_preview(
            &LocalSyncJobId::parse("job")?,
            &LocalSyncPreviewId::parse("preview")?,
            &LocalSyncSelection::all(),
        )
        .await
        .unwrap_err();
    finished.send(()).map_err(|_| "traffic observer stopped")?;
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(matches!(
        error.operation_cause(),
        Error::InvalidResponse { .. }
    ));
    assert_eq!(error.http_status(), Some(200));
    assert_eq!(error.response().unwrap().body_bytes(), body);
    let traffic = server.finish().await?;
    assert_eq!(traffic.len(), 6);
    assert!(traffic[..5]
        .iter()
        .all(|request| request.starts_with("GET ")));
    assert!(traffic[5].starts_with("POST "));
    Ok(())
}

#[tokio::test]
async fn cancellation_releases_buffered_frames_without_acknowledging_the_tail() -> TestResult {
    use verysync_sidecar::sync::{LocalSyncEventOptions, LocalSyncEventStreamItem};
    let boot = || Reply::json(serde_json::json!({"myID":ID,"startTime":"boot"}));
    let events:Vec<_>=(1..=3).map(|sequence|serde_json::json!({"sequence":sequence,"time":"now","type":"future","private":KEY.repeat(64)})).collect();
    let batch =
        Reply::json(serde_json::json!({"events":events,"cursor":3,"reset":false,"missed":false}));
    let server =
        ScriptedServer::start(vec![linux_version(), boot(), boot(), boot(), batch, boot()]).await?;
    let client = Client::connect(server.options()?).await?;
    let mut stream = client
        .local_sync()
        .subscribe_events(LocalSyncEventOptions::default())?;
    assert!(
        matches!(stream.next().await,Some(Ok(LocalSyncEventStreamItem::Event{event,..})) if event.sequence==1)
    );
    assert_eq!(stream.buffered_items(), 2);
    assert!(stream.buffered_bytes() > 0);
    stream.cancellation_handle().cancel();
    assert_eq!(stream.buffered_items(), 0);
    assert_eq!(stream.buffered_bytes(), 0);
    assert!(stream.next().await.is_none());
    assert_eq!(stream.cursor().last_sequence(), 1);
    assert_eq!(server.finish().await?.len(), 6);
    Ok(())
}

#[tokio::test]
async fn storage_directory_and_conflict_scopes_preserve_unix_backslashes() -> TestResult {
    use verysync_sidecar::{
        files::PathSegment, folders::FolderScope, sync::*, PathStyle, RelativeSubpath, TargetPath,
    };
    let target = StorageTarget::new(
        StorageBackend::Basic(TargetPath::remote(PathStyle::Unix, "/source")?),
        1,
        NativeTimeoutOverride::NativeDefault,
    )?;
    let name = PathSegment::parse(r"a\b")?;
    let entry =
        serde_json::json!({"path":name.as_str(),"directory":true,"size":0,"modified":"now"});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(entry.clone()),
        identity(),
        Reply::json(serde_json::json!({"path":"","entries":[entry]})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let created = client
        .local_sync()
        .create_storage_directory(&target, &FolderScope::Root, &name)
        .await?;
    assert_eq!(created.path, name.as_str());
    let requests = server.finish().await?;
    let body: serde_json::Value =
        serde_json::from_str(requests[3].split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    assert_eq!(body["name"], name.as_str());
    let exact = LocalSyncConflictResolution::at_path(
        &RelativeSubpath::parse(name.as_str())?,
        LocalSyncConflictSide::A,
    )?;
    let root = LocalSyncConflictResolution::subtree(&FolderScope::Root, LocalSyncConflictSide::B)?;
    assert_eq!(serde_json::to_value(exact)?["path"], name.as_str());
    assert_eq!(serde_json::to_value(root)?["path"], "");
    Ok(())
}

#[tokio::test]
async fn directory_paths_follow_the_backend_namespace() -> TestResult {
    use verysync_sidecar::{
        files::PathSegment, folders::FolderScope, sync::*, PathStyle, RelativeSubpath, TargetPath,
    };
    let windows =
        || Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"}));
    let basic_windows = StorageBackend::Basic(TargetPath::remote(PathStyle::Windows, r"C:\data")?);
    let basic_unix = StorageBackend::Basic(TargetPath::remote(PathStyle::Unix, "/data")?);
    let sftp = StorageBackend::Sftp {
        uri: StorageRemoteUri::parse(StorageProtocol::Sftp, "sftp://host/data")?,
        key: None,
        channels: None,
        compression: None,
        insecure_tls: None,
    };
    for (version, backend, parent, leaf) in [
        (windows(), basic_windows, "records/2026", "reports"),
        (linux_version(), basic_unix, r"old\records", r"records\2026"),
        (windows(), sftp, r"old\records", r"records\2026"),
    ] {
        let target = StorageTarget::new(backend, 1, NativeTimeoutOverride::NativeDefault)?;
        let scope = FolderScope::Subpath(RelativeSubpath::parse(parent)?);
        let name = PathSegment::parse(leaf)?;
        let expected = format!("{parent}/{leaf}");
        let entry = serde_json::json!({"path":expected,"directory":true,"size":0,"modified":"now"});
        let server = ScriptedServer::start(vec![
            version,
            identity(),
            identity(),
            Reply::json(entry.clone()),
            identity(),
            Reply::json(serde_json::json!({"path":parent,"entries":[entry]})),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let created = client
            .local_sync()
            .create_storage_directory(&target, &scope, &name)
            .await?;
        assert_eq!(created.path, expected);
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 6);
        let body = |index: usize| -> TestResult<serde_json::Value> {
            Ok(serde_json::from_str(
                requests[index]
                    .split_once("\r\n\r\n")
                    .ok_or("missing body")?
                    .1,
            )?)
        };
        let mkdir = body(3)?;
        assert_eq!(mkdir["parent"], parent);
        assert_eq!(mkdir["name"], leaf);
        assert_eq!(body(5)?["path"], parent);
    }
    Ok(())
}

async fn check_timeout_readback(
    target: verysync_sidecar::sync::StorageTarget,
    readback: Option<serde_json::Value>,
    matches: bool,
) -> TestResult {
    use verysync_sidecar::{sync::*, PathStyle, TargetPath};
    let source = StorageTarget::new(
        StorageBackend::Basic(TargetPath::remote(PathStyle::Unix, "/source")?),
        1,
        NativeTimeoutOverride::NativeDefault,
    )?;
    let options = CreateLocalSyncJob::new(
        "reviewed",
        source,
        target.clone(),
        LocalSyncMode::MirrorAToB {
            delete_extraneous: false,
        },
    )?;
    let mut observed = serde_json::to_value(&options)?;
    observed["jobId"] = "synthetic-job".into();
    let requested = observed["sideB"].clone();
    assert!(requested["connectTimeoutSec"].is_u64());
    for side in ["sideA", "sideB"] {
        observed[side]
            .as_object_mut()
            .ok_or("missing endpoint")?
            .remove("connectTimeoutSec");
    }
    if let Some(timeout) = readback {
        observed["sideB"]["connectTimeoutSec"] = timeout;
    }
    let original = local_sync_repair_job_fixture();
    let mut updated = original.clone();
    updated["sideB"] = observed["sideB"].clone();
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(observed.clone()),
        identity(),
        Reply::json(observed),
        identity(),
        Reply::json(original),
        identity(),
        Reply::json(updated.clone()),
        identity(),
        Reply::json(updated),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let created = client.local_sync().create_job(&options).await;
    if matches {
        created?;
    } else {
        assert!(
            matches!(created, Err(Error::MutationOutcomeUnknown { source, .. })
            if matches!(source.as_ref(), Error::InvalidInput { .. }))
        );
    }
    let updated = client
        .local_sync()
        .update_job(
            &LocalSyncJobId::parse("synthetic-job")?,
            &LocalSyncJobPatch::default().target_b(target),
        )
        .await?;
    assert_eq!(updated.requested_fields_match, matches);
    let requests = server.finish().await?;
    for method in ["POST ", "PUT "] {
        let mut writes = requests
            .iter()
            .filter(|request| request.starts_with(method));
        let write = writes.next().ok_or("missing write")?;
        assert!(writes.next().is_none());
        let body: serde_json::Value =
            serde_json::from_str(write.split_once("\r\n\r\n").ok_or("missing body")?.1)?;
        assert_eq!(body["sideB"], requested);
    }
    Ok(())
}

#[tokio::test]
async fn local_sync_create_and_update_accept_omitted_default_timeouts() -> TestResult {
    use verysync_sidecar::{sync::*, PathStyle, TargetPath};
    for backend in [
        StorageBackend::Basic(TargetPath::remote(PathStyle::Unix, "/target")?),
        StorageBackend::Ftp(StorageRemoteUri::parse(
            StorageProtocol::Ftp,
            "ftp://host/target",
        )?),
        StorageBackend::Smb {
            uri: StorageRemoteUri::parse(StorageProtocol::Smb, "smb://host/share")?,
            guest: None,
            domain: None,
        },
        StorageBackend::Sftp {
            uri: StorageRemoteUri::parse(StorageProtocol::Sftp, "sftp://host/target")?,
            key: None,
            channels: None,
            compression: None,
            insecure_tls: None,
        },
        StorageBackend::WebDav {
            uri: StorageRemoteUri::parse(StorageProtocol::WebDav, "https://host/target")?,
            insecure_tls: None,
        },
    ] {
        let target = StorageTarget::new(backend, 1, NativeTimeoutOverride::NativeDefault)?;
        check_timeout_readback(target.clone(), None, true).await?;
        check_timeout_readback(target, Some(0.into()), true).await?;
    }
    Ok(())
}

#[tokio::test]
async fn local_sync_create_and_update_detect_timeout_drift() -> TestResult {
    use verysync_sidecar::{sync::*, PathStyle, TargetPath};
    let backend = StorageBackend::Basic(TargetPath::remote(PathStyle::Unix, "/target")?);
    let target = StorageTarget::new(backend.clone(), 1, NativeTimeoutOverride::NativeDefault)?;
    for timeout in [
        serde_json::Value::Null,
        false.into(),
        "0".into(),
        0.0.into(),
        7.into(),
    ] {
        check_timeout_readback(target.clone(), Some(timeout), false).await?;
    }
    let explicit = StorageTarget::new(
        backend,
        1,
        NativeTimeoutOverride::Seconds(std::num::NonZeroU16::new(7).ok_or("zero timeout")?),
    )?;
    check_timeout_readback(explicit, None, false).await
}

#[tokio::test]
async fn mirror_workflow_reconciles_empty_policy_and_skips_an_unchanged_registration() -> TestResult
{
    use verysync_sidecar::{sync::*, NonZeroTimeout, OperationOptions};
    let patch = LocalSyncJobPatch::default().mode(LocalSyncMode::MirrorAToB {
        delete_extraneous: false,
    });
    let observation = |job: &serde_json::Value| {
        [
            generation_status(),
            identity(),
            Reply::json(serde_json::json!([job])),
            identity(),
            Reply::json(job.clone()),
            generation_status(),
        ]
    };
    for (unchanged, policy, matches) in [
        (true, "", true),
        (false, "", true),
        (false, "manual", false),
    ] {
        let mut original = local_sync_repair_job_fixture();
        original["conflictPolicy"] = "manual".into();
        let mut current = original.clone();
        current["mode"] = "mirror_a_to_b".into();
        current["conflictPolicy"] = policy.into();
        if unchanged {
            original = current.clone();
        }
        let mut replies = vec![linux_version(), identity(), linux_version(), identity()];
        replies.extend(observation(&original));
        if !unchanged {
            replies.push(Reply::json(current.clone()));
            replies.extend(observation(&current));
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .local_sync()
            .change_registration_and_verify(
                LocalSyncRegistrationChange::Update {
                    expected: &serde_json::from_value(original)?,
                    patch: &patch,
                },
                OperationOptions::new(NonZeroTimeout::from_secs(5)?),
            )
            .await?;
        assert_eq!(report.original?.is_some(), !unchanged);
        assert!(report.observation_error.is_none());
        assert_eq!(report.requested_fields_match, Some(matches));
        let requests = server.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("PUT "))
                .count(),
            usize::from(!unchanged)
        );
    }
    Ok(())
}
