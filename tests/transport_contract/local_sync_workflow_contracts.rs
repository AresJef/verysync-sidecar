use super::*;
use serde_json::json;
use verysync_sidecar::{
    sync::LocalSyncJobId, sync::LocalSyncPreviewId, sync::LocalSyncRunOutcome,
    sync::LocalSyncSelection, sync::LocalSyncWorkflowOptions, OperationOptions,
};

fn connection() -> Vec<Reply> {
    vec![linux_version(), identity()]
}

#[tokio::test]
async fn local_sync_registration_never_adopts_old_id_or_same_label_with_other_endpoints(
) -> TestResult {
    use verysync_sidecar::{
        sync::CreateLocalSyncJob, sync::LocalSyncMode,
        sync::LocalSyncRegistrationOutcome as Outcome, PathStyle, TargetPath,
    };
    let input = CreateLocalSyncJob::new(
        "synthetic repeated name",
        verysync_sidecar::sync::StorageTarget::new(
            verysync_sidecar::sync::StorageBackend::Basic(TargetPath::remote(
                PathStyle::Unix,
                "/fixture/from",
            )?),
            1,
            verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
        )?,
        verysync_sidecar::sync::StorageTarget::new(
            verysync_sidecar::sync::StorageBackend::Basic(TargetPath::remote(
                PathStyle::Unix,
                "/fixture/to",
            )?),
            1,
            verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
        )?,
        LocalSyncMode::MirrorAToB {
            delete_extraneous: false,
        },
    )?;
    let generation = || Reply::json(json!({"myID":ID,"startTime":"generation-one"}));
    let expected = serde_json::to_value(&input)?;
    let job = |id: &str, correct_fields: bool| {
        let mut fields = expected.clone();
        fields["jobId"] = id.into();
        if !correct_fields {
            fields["sideB"]["uri"] = "/fixture/different".into();
        }
        fields
    };
    for (name, want) in [
        (
            "one exact candidate",
            Outcome::MatchingNewRegistrationObserved,
        ),
        ("ambiguous", Outcome::Unconfirmed),
        ("old matching only", Outcome::Unconfirmed),
    ] {
        let old = job("old-id", true);
        let new = job("selected-new-id", true);
        let different = job("same-label-different-path", false);
        let mut replies = connection();
        replies.extend([
            linux_version(),
            generation(),
            generation(),
            generation(),
            Reply::json(json!([old])),
            generation(),
            Reply::status(0),
            generation(),
            generation(),
        ]);
        replies.push(Reply::json(match name {
            "one exact candidate" => json!([old, new, different]),
            "ambiguous" => json!([old, new, job("other-new-id", true)]),
            _ => json!([old, different]),
        }));
        if want == Outcome::MatchingNewRegistrationObserved {
            replies.extend([generation(), Reply::json(new), generation()]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .local_sync()
            .create_job_and_verify(
                &input,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(report.outcome, want, "{name}: {report:?}");
        let summary = report.operation_summary();
        assert_eq!(
            summary.reply,
            verysync_sidecar::operation::OperationReply::Unobserved
        );
        assert_eq!(summary.effect, want);
        println!("workflow {name}: {report} {}", summary.next_step);
        assert!(matches!(
            report.original,
            Err(Error::MutationOutcomeUnknown { .. })
        ));
        assert_eq!(
            report.observed.as_ref().map(|job| job.job_id.as_str()),
            (want == Outcome::MatchingNewRegistrationObserved).then_some("selected-new-id")
        );
        let seen = server.finish().await?;
        assert_eq!(
            seen.iter()
                .filter(|r| r.starts_with("POST /prefix/rest/localsync/jobs "))
                .count(),
            1
        );
    }
    Ok(())
}

fn plan(id: &str, expires: &str) -> Reply {
    Reply::json(json!({
        "id":id,"jobId":"job-a","operationId":"preview-producer","count":2,
        "expiresAt":expires,"scanIssueCount":0
    }))
}

fn run(id: &str, completed: u64, failed: u64, finished: bool) -> Reply {
    Reply::json(json!({
        "id":id,"jobId":"job-a","started":"2026-01-02T03:04:05Z",
        "finished":if finished {"2026-01-02T03:05:00Z"} else {"0001-01-01T00:00:00Z"},
        "count":if finished {2} else {0},"summary":{"completed":completed,"failed":failed,"skipped":0},
        "cancelled":false
    }))
}

#[tokio::test]
async fn local_sync_business_reports_exact_pages_and_preserves_partial_failures() -> TestResult {
    for (name, outcome, finished, pages) in [
        (
            "success",
            LocalSyncRunOutcome::Completed,
            Some("run-a"),
            true,
        ),
        (
            "partially failed",
            LocalSyncRunOutcome::PartiallyCompleted,
            Some("run-a"),
            true,
        ),
        (
            "newer run",
            LocalSyncRunOutcome::Unconfirmed,
            Some("run-b"),
            false,
        ),
        (
            "lost response",
            LocalSyncRunOutcome::Unconfirmed,
            None,
            false,
        ),
    ] {
        let failed = u64::from(name == "partially failed");
        let mut replies = connection();
        replies.extend([
            identity(),
            plan("preview-a", "2090-01-01T00:00:00Z"),
            identity(),
        ]);
        replies.push(match name {
            "lost response" => Reply::status(0),
            _ => run("run-a", 0, 0, false),
        });
        if let Some(finished_id) = finished {
            if name == "success" {
                replies.extend([identity(), run("run-a", 0, 0, false)]);
            }
            replies.extend([identity(), run(finished_id, 2 - failed, failed, true)]);
        }
        if pages {
            for action in [0, 1] {
                replies.extend([
                    identity(),
                    Reply::json(json!([{"actionId":action,"path":"fixture","kind":"copy","bytes":7,
                        "error":if failed != 0 && action == 1 {Some("controlled failure")} else {None}
                    }])),
                    identity(),
                    run("run-a", 2 - failed, failed, true),
                ]);
            }
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .local_sync()
            .execute_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                &LocalSyncSelection::all(),
                LocalSyncWorkflowOptions::new(
                    2,
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                    ),
                )
                .page_size(verysync_sidecar::PageSize::new(1).unwrap()),
            )
            .await?;
        assert_eq!(report.outcome, outcome, "{name}: {report:?}");
        assert!(report.write.dispatched);
        assert_eq!(report.write.response_complete, name != "lost response");
        assert_eq!(report.results.len(), if pages { 2 } else { 0 });
        assert_eq!(report.receipt.is_some(), name != "lost response");
        if pages {
            assert_eq!(report.terminal.as_ref().unwrap().summary.failed, failed);
        } else {
            assert!(report.terminal.is_none());
        }
        let requests = server.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.starts_with("POST /prefix/rest/localsync/jobs/job-a/run "))
                .count(),
            1
        );
        let reads: Vec<_> = requests
            .iter()
            .filter(|r| r.contains("/results?"))
            .collect();
        assert_eq!(reads.len(), if pages { 2 } else { 0 });
        if pages {
            for (offset, request) in reads.iter().enumerate() {
                assert!(
                    request.contains(&format!("/runs/run-a/results?offset={offset}&limit=1 ")),
                    "{request}"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn rejected_or_expired_local_sync_preview_never_submits_run() -> TestResult {
    for (id, expiry, max) in [
        ("older-preview", "2090-01-01T00:00:00Z", 2),
        ("preview-a", "2006-01-01T00:00:00Z", 2),
        ("preview-a", "2090-01-01T00:00:00Z", 1),
    ] {
        let mut replies = connection();
        replies.extend([identity(), plan(id, expiry)]);
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .local_sync()
            .execute_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                &LocalSyncSelection::all(),
                LocalSyncWorkflowOptions::new(
                    max,
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                    ),
                ),
            )
            .await?;
        assert_eq!(report.outcome, LocalSyncRunOutcome::NotSubmitted);
        assert!(!report.write.dispatched);
        assert!(server.finish().await?.iter().all(|r| r.starts_with("GET ")));
    }
    Ok(())
}

#[tokio::test]
async fn local_sync_run_control_does_not_adopt_a_replacement_operation() -> TestResult {
    use verysync_sidecar::{
        sync::LocalSyncOperationControl, sync::LocalSyncOperationId,
        sync::LocalSyncRunControlOutcome, sync::LocalSyncRunId,
    };
    let generation = || Reply::json(json!({"myID": ID, "startTime": "generation-one"}));
    let status = |operation: &str, state: &str, cancelled: bool| {
        Reply::json(json!({
            "jobId":"job-a","operationId":operation,"state":state,"lastRunCancelled":cancelled,
        }))
    };
    let cancelled = || {
        Reply::json(json!({
            "id":"run-a","jobId":"job-a","started":"2026-01-02T03:04:05Z",
            "finished":"2026-01-02T03:05:00Z","count":2,
            "summary":{"completed":1,"failed":0,"skipped":1},"cancelled":true,
        }))
    };
    let version = linux_version;
    for (case, outcome) in [
        ("normal", LocalSyncRunControlOutcome::Observed),
        ("lost reply", LocalSyncRunControlOutcome::Observed),
        ("headers only", LocalSyncRunControlOutcome::Observed),
        ("complete refusal", LocalSyncRunControlOutcome::Rejected),
        ("replacement", LocalSyncRunControlOutcome::Unconfirmed),
        ("wrong before", LocalSyncRunControlOutcome::NotSubmitted),
        ("already", LocalSyncRunControlOutcome::AlreadyMatched),
    ] {
        let own = "operation-a";
        let mut replies = connection();
        replies.extend([version(), identity(), generation(), identity()]);
        replies.push(status(
            if case == "wrong before" {
                "operation-b"
            } else {
                own
            },
            if case == "already" { "idle" } else { "running" },
            case == "already",
        ));
        if case != "wrong before" {
            replies.extend([
                identity(),
                if case == "already" {
                    cancelled()
                } else {
                    run("run-a", 0, 0, false)
                },
                generation(),
            ]);
        }
        if !matches!(case, "wrong before" | "already") {
            replies.push(match case {
                "lost reply" => Reply::status(0),
                "headers only" => Reply {
                    body: Vec::new(),
                    headers: "Content-Length: 2\r\n".to_owned(),
                    ..Reply::json(json!({}))
                },
                "complete refusal" => Reply {
                    status: 403,
                    ..Reply::json(json!({"error":"synthetic refusal"}))
                },
                _ => Reply::json(json!({})),
            });
            if case != "complete refusal" {
                replies.extend([
                    generation(),
                    identity(),
                    status(
                        if case == "replacement" {
                            "operation-b"
                        } else {
                            own
                        },
                        "idle",
                        true,
                    ),
                ]);
                if case != "replacement" {
                    replies.extend([identity(), cancelled(), generation()]);
                }
            }
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .local_sync()
            .control_run(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncOperationId::parse(own)?,
                &LocalSyncRunId::parse("run-a")?,
                LocalSyncOperationControl::Stop,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(report.outcome, outcome, "{case}: {report:?}");
        assert_eq!(
            report.write.dispatched,
            !matches!(case, "wrong before" | "already")
        );
        if matches!(case, "lost reply" | "headers only") {
            assert!(matches!(
                &report.original,
                Err(Error::MutationOutcomeUnknown { .. })
            ));
        }
        if case == "headers only" {
            assert_eq!(report.write.status, Some(200));
            assert!(!report.write.response_complete);
        }
        if case == "complete refusal" {
            assert!(report.write.response_complete);
            assert!(matches!(report.original, Err(Error::AccessDenied { .. })));
            assert!(report.observed_run.is_none());
        }
        if matches!(case, "normal" | "lost reply" | "headers only" | "already") {
            assert_eq!(
                report.observed_run.as_ref().and_then(|run| run.cancelled),
                Some(true)
            );
        }
        let requests = server.finish().await?;
        println!(
            "workflow {case}: Stop evidence={:?}, outcome={:?}, requests={}",
            report.write,
            report.outcome,
            requests.len()
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            usize::from(!matches!(case, "wrong before" | "already"))
        );
    }
    Ok(())
}

fn run_terminal(id: &str, count: u64, completed: u64, failed: u64, skipped: u64) -> Reply {
    Reply::json(json!({
        "id":id,"jobId":"job-a","started":"2026-01-02T03:04:05Z",
        "finished":"2026-01-02T03:05:00Z","count":count,
        "summary":{"completed":completed,"failed":failed,"skipped":skipped},
        "cancelled":false
    }))
}

fn run_action(id: u64, error: Option<&str>) -> serde_json::Value {
    json!({"actionId":id,"path":format!("fixture-{id}"),"kind":"copy","bytes":7,"error":error})
}

#[tokio::test]
async fn selected_action_identity_and_native_summary_must_agree() -> TestResult {
    use verysync_sidecar::sync::LocalSyncActionRange;
    use LocalSyncRunOutcome as Outcome;
    let include = LocalSyncSelection::including(vec![LocalSyncActionRange::single(1)])?;
    let exclude = LocalSyncSelection::all_except(vec![LocalSyncActionRange::single(0)])?;
    let all = LocalSyncSelection::all();
    let single = || run_terminal("run-a", 1, 1, 0, 1);
    let double = || run_terminal("run-a", 2, 2, 0, 0);
    for (name, selection, terminal, pages, expected, verified) in [
        (
            "right include",
            &include,
            single(),
            vec![Some(run_action(1, None))],
            Outcome::Completed,
            vec![1],
        ),
        (
            "wrong equal-count member",
            &include,
            single(),
            vec![Some(run_action(0, None))],
            Outcome::Unconfirmed,
            vec![],
        ),
        (
            "error contradicts summary",
            &include,
            single(),
            vec![Some(run_action(1, Some("private-synthetic-error")))],
            Outcome::Unconfirmed,
            vec![1],
        ),
        (
            "right exclude",
            &exclude,
            single(),
            vec![Some(run_action(1, None))],
            Outcome::Completed,
            vec![1],
        ),
        (
            "right all",
            &all,
            double(),
            vec![Some(run_action(1, None)), Some(run_action(0, None))],
            Outcome::Completed,
            vec![1, 0],
        ),
        (
            "mixed action results",
            &all,
            run_terminal("run-a", 2, 1, 1, 0),
            vec![
                Some(run_action(0, None)),
                Some(run_action(1, Some("private-synthetic-error"))),
            ],
            Outcome::PartiallyCompleted,
            vec![0, 1],
        ),
        (
            "same row twice",
            &all,
            double(),
            vec![Some(run_action(0, None)), Some(run_action(0, None))],
            Outcome::PartiallyCompleted,
            vec![0],
        ),
        (
            "missing second row",
            &all,
            double(),
            vec![Some(run_action(0, None)), None],
            Outcome::PartiallyCompleted,
            vec![0],
        ),
        (
            "out of preview",
            &all,
            double(),
            vec![Some(run_action(0, None)), Some(run_action(2, None))],
            Outcome::PartiallyCompleted,
            vec![0],
        ),
    ] {
        let mut replies = connection();
        replies.extend([
            identity(),
            plan("preview-a", "2090-01-01T00:00:00Z"),
            identity(),
            run("run-a", 0, 0, false),
            identity(),
            terminal,
        ]);
        let reads = pages.len();
        for page in pages {
            let missing = page.is_none();
            replies.extend([
                identity(),
                Reply::json(json!(page.into_iter().collect::<Vec<_>>())),
            ]);
            let final_state = if std::ptr::eq(selection, &all) {
                if name == "mixed action results" {
                    run_terminal("run-a", 2, 1, 1, 0)
                } else {
                    double()
                }
            } else {
                single()
            };
            replies.extend([identity(), final_state]);
            if missing {
                break;
            }
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .local_sync()
            .execute_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                selection,
                LocalSyncWorkflowOptions::new(
                    2,
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                    ),
                )
                .page_size(verysync_sidecar::PageSize::new(1).unwrap()),
            )
            .await?;
        let actual = report
            .results
            .iter()
            .map(|r| r.action_id)
            .collect::<Vec<_>>();
        println!(
            "workflow {name}: outcome={:?} actual={actual:?} detail={:?} user_output={report}",
            report.outcome, report.observation_error
        );
        assert_eq!(report.outcome, expected, "{name}");
        assert_eq!(actual, verified, "{name}");
        assert!(!format!("{report:?} {report}").contains("private-synthetic-error"));
        let requests = server.finish().await?;
        let run_posts = requests
            .iter()
            .filter(|r| r.starts_with("POST /prefix/rest/localsync/jobs/job-a/run "))
            .collect::<Vec<_>>();
        assert_eq!(run_posts.len(), 1, "{name}");
        assert_eq!(
            requests.iter().filter(|r| r.contains("/results?")).count(),
            reads
        );
        let (_, raw_body) = run_posts[0]
            .split_once("\r\n\r\n")
            .ok_or("missing run body")?;
        let body: serde_json::Value = serde_json::from_str(raw_body)?;
        assert_eq!(body["selection"], serde_json::to_value(selection)?);
        assert_eq!(body["previewId"], "preview-a");
        println!("workflow {name}: one Run POST with requested selection, {reads} results GET");
    }
    Ok(())
}

// Captured by calling encode() on the original RC14 public workflow.
const RC14_SUBSET_RECEIPT: &[u8] = br#"{"schema":1,"device":"AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA","version_sha256":[5,244,74,187,105,144,210,109,88,61,127,183,2,28,207,81,1,225,62,45,129,212,23,140,41,216,83,34,229,141,129,191],"job":"job-a","preview":"preview-a","run":"run-a","started":"2026-01-02T03:04:05Z","selection_count":1,"preview_count":2}"#;

#[tokio::test]
async fn rc14_receipt_is_read_only_and_reports_unknown_selection() -> TestResult {
    use verysync_sidecar::sync::LocalSyncRunReceipt;
    let old = LocalSyncRunReceipt::decode(RC14_SUBSET_RECEIPT)?;
    assert_eq!(old.encode()?, RC14_SUBSET_RECEIPT);
    let old: LocalSyncRunReceipt = LocalSyncRunReceipt::decode(RC14_SUBSET_RECEIPT)?;
    let single = || run_terminal("run-a", 1, 1, 0, 1);
    let mut replies = connection();
    replies.extend(connection());
    replies.extend([
        identity(),
        single(),
        identity(),
        Reply::json(json!([run_action(1, None)])),
        identity(),
        single(),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .local_sync()
        .observe_execution(
            &old,
            LocalSyncWorkflowOptions::new(
                2,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            ),
        )
        .await?;
    assert_eq!(report.outcome, LocalSyncRunOutcome::Unconfirmed);
    assert_eq!(report.terminal.as_ref().unwrap().summary.completed, 1);
    assert_eq!(report.results[0].action_id, 1);
    assert!(report.selected_summary.is_none() && report.initial.is_none());
    assert!(
        !report.write.dispatched && server.finish().await?.iter().all(|r| r.starts_with("GET "))
    );
    assert!(report.to_string().contains("older receipt"));
    println!("workflow original RC14 schema-1 round trip, retained 1 row, original selection unknown, POST=0, {report}");
    Ok(())
}

#[test]
fn receipt_accepts_exact_range_bound_and_rejects_bad_or_oversize_proof() -> TestResult {
    use verysync_sidecar::sync::LocalSyncRunReceipt;
    let mut raw: serde_json::Value = serde_json::from_slice(RC14_SUBSET_RECEIPT)?;
    raw["schema"] = json!(2);
    raw["preview_count"] = json!(u64::MAX);
    raw["selection_count"] = json!(10_000);
    let range_list: Vec<_> = (0..10_000)
        .map(|n| {
            let id = u64::MAX - 20_000 + n * 2;
            [id, id]
        })
        .collect();
    raw["selection"] = json!({"all": false, "ranges":range_list});
    let bytes = serde_json::to_vec(&raw)?;
    assert!(bytes.len() > 32 * 1024 && bytes.len() < 448 * 1024);
    let receipt = LocalSyncRunReceipt::decode(&bytes)?;
    let roundtrip: serde_json::Value = serde_json::from_slice(&receipt.encode()?)?;
    assert_eq!(roundtrip, raw);
    let mut changed = raw.clone();
    changed["selection"]["ranges"][1] = changed["selection"]["ranges"][0].clone();
    assert!(LocalSyncRunReceipt::decode(&serde_json::to_vec(&changed)?).is_err());
    changed = raw.clone();
    changed["selection"]["ranges"][1] = json!([9, 8]);
    assert!(LocalSyncRunReceipt::decode(&serde_json::to_vec(&changed)?).is_err());
    changed = raw.clone();
    changed["selection"]["ranges"][9_999] = json!([u64::MAX, u64::MAX]);
    assert!(LocalSyncRunReceipt::decode(&serde_json::to_vec(&changed)?).is_err());
    changed = raw.clone();
    changed["selection_count"] = json!(1);
    assert!(LocalSyncRunReceipt::decode(&serde_json::to_vec(&changed)?).is_err());
    changed.as_object_mut().unwrap().remove("selection");
    assert!(LocalSyncRunReceipt::decode(&serde_json::to_vec(&changed)?).is_err());
    changed = raw;
    changed["schema"] = json!(3);
    assert!(LocalSyncRunReceipt::decode(&serde_json::to_vec(&changed)?).is_err());
    let mut oversized = bytes.clone();
    oversized.resize(448 * 1024 + 1, b' ');
    assert!(LocalSyncRunReceipt::decode(&oversized).is_err());
    let mut oversized_legacy = RC14_SUBSET_RECEIPT.to_vec();
    oversized_legacy.resize(32 * 1024 + 1, b' ');
    assert!(LocalSyncRunReceipt::decode(&oversized_legacy).is_err());
    println!("workflow valid 10000-range receipt encoded in {} bytes, range/version and encoded-size controls refused", bytes.len());
    Ok(())
}

fn run_generation(name: &str) -> Reply {
    Reply::json(json!({"myID":ID,"startTime":name}))
}

fn run_status(operation: &str, state: &str, cancelled: bool) -> Reply {
    Reply::json(json!({
        "jobId":"job-a","operationId":operation,"state":state,"lastRunCancelled":cancelled,
    }))
}

fn run_cancelled() -> Reply {
    Reply::json(json!({
        "id":"run-a","jobId":"job-a","started":"2026-01-02T03:04:05Z",
        "finished":"2026-01-02T03:05:00Z","count":0,
        "summary":{"completed":0,"failed":0,"skipped":2},"cancelled":true,
    }))
}

#[tokio::test]
async fn stop_reaches_original_run_while_same_client_is_awaiting_it() -> TestResult {
    use verysync_sidecar::{
        sync::LocalSyncOperationControl, sync::LocalSyncOperationId,
        sync::LocalSyncRunControlOutcome, sync::LocalSyncRunId,
    };
    let mut replies = connection();
    let generation = || run_generation("generation-one");
    replies.extend([
        identity(),
        plan("preview-a", "2090-01-01T00:00:00Z"),
        generation(),
        run("run-a", 0, 0, false),
        generation(),
        run_cancelled(),
    ]);
    let held_read = replies.len();
    replies.extend([
        connection().remove(0),
        generation(),
        generation(),
        generation(),
        run_status("operation-a", "running", false),
        generation(),
        run("run-a", 0, 0, false),
        generation(),
        Reply::json(json!({})),
        generation(),
        generation(),
        run_status("operation-a", "idle", true),
        generation(),
        run_cancelled(),
        generation(),
        generation(),
        run_cancelled(),
    ]);
    let (observe_pending, pending) = tokio::sync::oneshot::channel();
    let (finish_observation, release) = tokio::sync::oneshot::channel();
    let server =
        ScriptedServer::with_deferred_reply(replies, (held_read, observe_pending, release)).await?;
    let client = Client::connect(server.options()?).await?;
    let job = LocalSyncJobId::parse("job-a")?;
    let preview = LocalSyncPreviewId::parse("preview-a")?;
    let run_id = LocalSyncRunId::parse("run-a")?;
    let operation = LocalSyncOperationId::parse("operation-a")?;
    let selection = LocalSyncSelection::all();
    let wait_budget = Duration::from_secs(5);
    let stop_budget = Duration::from_millis(1600);
    let started = std::time::Instant::now();
    let waiting = client.local_sync().execute_preview(
        &job,
        &preview,
        &selection,
        LocalSyncWorkflowOptions::new(
            4,
            OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(wait_budget).unwrap()),
        ),
    );
    tokio::pin!(waiting);
    let control = async {
        pending.await?;
        let stopping = client
            .clone()
            .local_sync()
            .control_run(
                &job,
                &operation,
                &run_id,
                LocalSyncOperationControl::Stop,
                OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(stop_budget).unwrap()),
            )
            .await;
        println!(
            "workflow original observer held on run GET; Stop elapsed={:?}, wait remaining={:?}",
            started.elapsed(),
            wait_budget.saturating_sub(started.elapsed())
        );
        let _ = finish_observation.send(());
        let stop = stopping?;
        println!(
            "workflow held-observation Stop outcome={:?}, dispatched={}",
            stop.outcome, stop.write.dispatched
        );
        assert_eq!(
            stop.outcome,
            LocalSyncRunControlOutcome::Observed,
            "{stop:?}"
        );
        assert!(stop.write.dispatched && stop.write.response_complete);
        assert_eq!(stop.observed_run.as_ref().map(|run| &run.id), Some(&run_id));
        assert_eq!(
            stop.observed_run.as_ref().and_then(|run| run.cancelled),
            Some(true)
        );
        let summary = stop.operation_summary();
        assert_eq!(
            summary.observation,
            verysync_sidecar::operation::OperationObservation::OriginalOperation
        );
        assert_eq!(
            summary.next_step,
            verysync_sidecar::operation::OperationNextStep::Done
        );
        println!("workflow original run: {}", summary.next_step);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (waiting, stop) = tokio::join!(waiting, control);
    stop?;
    let waiting = waiting?;
    assert_eq!(
        waiting.outcome,
        LocalSyncRunOutcome::Cancelled,
        "{waiting:?}"
    );
    assert_eq!(waiting.terminal.as_ref().map(|run| &run.id), Some(&run_id));
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .enumerate()
        .filter(|(_, r)| r.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 2);
    assert!(writes[0]
        .1
        .starts_with("POST /prefix/rest/localsync/jobs/job-a/run "));
    assert!(requests[held_read - 1].starts_with("GET /prefix/rest/localsync/jobs/job-a/run "));
    assert!(writes[0].0 < held_read && held_read <= writes[1].0);
    assert!(writes[1]
        .1
        .starts_with("POST /prefix/rest/localsync/jobs/job-a/stop "));
    println!("workflow barrier order Run POST={} held run GET={} Stop POST={}; one of each write; both observers see cancelled run-a",
        writes[0].0+1, held_read, writes[1].0+1);
    Ok(())
}

#[tokio::test]
async fn wrong_run_generation_or_ended_run_never_sends_stop() -> TestResult {
    use verysync_sidecar::{
        sync::LocalSyncOperationControl, sync::LocalSyncOperationId,
        sync::LocalSyncRunControlOutcome, sync::LocalSyncRunId,
    };
    for (name, observed_run, generation, final_generation, ended) in [
        (
            "wrong run",
            "run-b",
            "generation-one",
            "generation-one",
            false,
        ),
        (
            "changed generation",
            "run-a",
            "generation-one",
            "generation-two",
            false,
        ),
        (
            "run predates engine",
            "run-a",
            "2026-01-03T00:00:00Z",
            "2026-01-03T00:00:00Z",
            false,
        ),
        (
            "already ended naturally",
            "run-a",
            "generation-one",
            "generation-one",
            true,
        ),
    ] {
        let initial = || run_generation(generation);
        let mut replies = connection();
        replies.extend([
            connection().remove(0),
            initial(),
            initial(),
            initial(),
            run_status("operation-a", if ended { "idle" } else { "running" }, false),
            initial(),
            run(observed_run, if ended { 2 } else { 0 }, 0, ended),
        ]);
        if observed_run == "run-a" {
            replies.push(run_generation(final_generation));
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .local_sync()
            .control_run(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncOperationId::parse("operation-a")?,
                &LocalSyncRunId::parse("run-a")?,
                LocalSyncOperationControl::Stop,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(
            report.outcome,
            LocalSyncRunControlOutcome::NotSubmitted,
            "{name}: {report:?}"
        );
        assert!(!report.write.dispatched);
        let summary = report.operation_summary();
        assert_eq!(
            summary.dispatch,
            verysync_sidecar::operation::OperationDispatch::NotDispatched
        );
        println!("workflow {name}: {}", summary.next_step);
        let requests = server.finish().await?;
        assert!(requests.iter().all(|request| request.starts_with("GET ")));
        println!("workflow {name}: Stop POST=0 ({:?})", report.original);
    }
    Ok(())
}

#[tokio::test]
async fn cancel_wait_sends_no_stop_and_pre_ack_lock_still_serializes_control() -> TestResult {
    use verysync_sidecar::{
        sync::LocalSyncOperationControl, sync::LocalSyncOperationId,
        sync::LocalSyncRunControlOutcome, sync::LocalSyncRunId,
    };
    for waiting_cancel_only in [true, false] {
        let mut replies = connection();
        replies.extend([
            identity(),
            plan("preview-a", "2090-01-01T00:00:00Z"),
            identity(),
            run("run-a", 0, 0, false),
        ]);
        let (ready, seen) = tokio::sync::oneshot::channel();
        let (release, finish) = tokio::sync::oneshot::channel();
        let server = if waiting_cancel_only {
            replies.extend([identity(), run("run-a", 0, 0, false)]);
            let index = replies.len();
            ScriptedServer::with_signal(replies, Some((index, ready))).await?
        } else {
            let index = replies.len();
            replies.extend([identity(), run_cancelled(), identity(), run_cancelled()]);
            ScriptedServer::with_deferred_reply(replies, (index, ready, finish)).await?
        };
        let client = Client::connect(server.options()?).await?;
        let (cancel, cancelled) = tokio::sync::watch::channel(false);
        let job = LocalSyncJobId::parse("job-a")?;
        let preview = LocalSyncPreviewId::parse("preview-a")?;
        let selection = LocalSyncSelection::all();
        let waiting = client.local_sync().execute_preview(
            &job,
            &preview,
            &selection,
            LocalSyncWorkflowOptions::new(
                2,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                )
                .cancel_wait_on(cancelled),
            ),
        );
        let action = async {
            seen.await?;
            if waiting_cancel_only {
                cancel.send(true)?;
            } else {
                let control = client
                    .clone()
                    .local_sync()
                    .control_run(
                        &job,
                        &LocalSyncOperationId::parse("operation-a")?,
                        &LocalSyncRunId::parse("run-a")?,
                        LocalSyncOperationControl::Stop,
                        OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(200))
                                .unwrap(),
                        ),
                    )
                    .await?;
                assert_eq!(control.outcome, LocalSyncRunControlOutcome::NotSubmitted);
                assert!(matches!(control.original, Err(Error::Timeout { .. })));
                assert!(!control.write.dispatched);
                let _ = release.send(());
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        };
        let (waiting, action) = tokio::join!(waiting, action);
        action?;
        let waiting = waiting?;
        if waiting_cancel_only {
            assert!(matches!(
                waiting.observation_error,
                Some(Error::Cancelled { .. })
            ));
        } else {
            assert_eq!(waiting.outcome, LocalSyncRunOutcome::Cancelled);
        }
        let requests = server.finish().await?;
        let writes = requests
            .iter()
            .filter(|r| r.starts_with("POST "))
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].starts_with("POST /prefix/rest/localsync/jobs/job-a/run "));
        println!("workflow cancel only={waiting_cancel_only}, Run POST=1 Stop POST=0");
    }
    Ok(())
}

#[tokio::test]
async fn changed_generation_cannot_supply_result_pages_for_original_receipt() -> TestResult {
    let mut replies = connection();
    replies.extend([
        identity(),
        plan("preview-a", "2090-01-01T00:00:00Z"),
        run_generation("first"),
        run("run-a", 0, 0, false),
        run_generation("first"),
        run_terminal("run-a", 2, 2, 0, 0),
        run_generation("second"),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .local_sync()
        .execute_preview(
            &LocalSyncJobId::parse("job-a")?,
            &LocalSyncPreviewId::parse("preview-a")?,
            &LocalSyncSelection::all(),
            LocalSyncWorkflowOptions::new(
                2,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            ),
        )
        .await?;
    assert_eq!(report.outcome, LocalSyncRunOutcome::Unconfirmed);
    assert!(report.results.is_empty() && report.terminal.is_none());
    assert!(report.to_string().contains("generation changed"));
    let seen = server.finish().await?;
    assert!(seen.iter().all(|r| !r.contains("/results?")));
    assert_eq!(seen.iter().filter(|r| r.starts_with("POST ")).count(), 1);
    println!("workflow no result read from replaced generation, Run POST=1 Stop POST=0, {report}");
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObservationBoundary {
    Same,
    ChangedGeneration,
    MissingGeneration,
    ChangedRun,
    ChangedSnapshot,
    IdentityChanged,
    ReadFailed,
    Deadline,
}

impl ObservationBoundary {
    fn check_error(self, error: &Error) {
        match self {
            Self::ChangedGeneration
            | Self::MissingGeneration
            | Self::ChangedRun
            | Self::ChangedSnapshot => {
                assert!(matches!(error, Error::InvalidInput { .. }));
            }
            Self::IdentityChanged => assert!(matches!(error, Error::IdentityMismatch { .. })),
            Self::ReadFailed => {
                assert!(matches!(error, Error::Http { response, .. } if response.status() == 503))
            }
            Self::Deadline => assert!(matches!(error, Error::Timeout { .. })),
            Self::Same => unreachable!(),
        }
    }
}

#[tokio::test]
async fn result_pages_only_credit_the_acknowledged_generation_and_run() -> TestResult {
    use std::error::Error as _;
    use verysync_sidecar::{sync::LocalSyncActionRange, OperationCompletion};

    use ObservationBoundary::*;
    let generation = || run_generation("generation-one");
    let terminal = || run_terminal("run-a", 3, 3, 0, 1);
    let selection = LocalSyncSelection::including(vec![
        LocalSyncActionRange::single(0),
        LocalSyncActionRange::new(2, 3)?,
    ])?;
    let action_ids = [0, 2, 3];

    for (name, boundary, disputed) in [
        ("A1 first page changes generation", ChangedGeneration, 0),
        ("A2 second page changes generation", ChangedGeneration, 1),
        ("A3 three verified pages", Same, 3),
        ("second page cannot read generation", MissingGeneration, 1),
        ("second page changes run", ChangedRun, 1),
        ("first page changes device", IdentityChanged, 0),
        ("second page post-read HTTP 503", ReadFailed, 1),
        ("first page post-read hits original deadline", Deadline, 0),
    ] {
        let mut replies = connection();
        replies.extend([
            identity(),
            Reply::json(json!({
                "id":"preview-a","jobId":"job-a","operationId":"preview-producer","count":4,
                "expiresAt":"2090-01-01T00:00:00Z","scanIssueCount":0
            })),
            generation(),
            run("run-a", 0, 0, false),
            generation(),
            terminal(),
        ]);
        let mut page_offsets = Vec::new();
        for (offset, id) in action_ids.iter().enumerate() {
            page_offsets.push(offset);
            replies.extend([generation(), Reply::json(json!([run_action(*id, None)]))]);
            if offset == disputed {
                match boundary {
                    ChangedGeneration => replies.push(run_generation("generation-two")),
                    MissingGeneration => replies.push(identity()),
                    ChangedRun => {
                        replies.extend([generation(), run_terminal("run-b", 3, 3, 0, 1)]);
                    }
                    IdentityChanged => replies.push(Reply::json(json!({
                        "myID": "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB",
                        "startTime": "generation-one",
                    }))),
                    ReadFailed => replies.extend([generation(), Reply::status(503)]),
                    Deadline => replies.extend([
                        generation(),
                        Reply {
                            delay: Duration::from_secs(3),
                            ..terminal()
                        },
                    ]),
                    Same | ChangedSnapshot => unreachable!(),
                }
                break;
            }
            replies.extend([generation(), terminal()]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let time_limit = if boundary == Deadline { 2 } else { 8 };
        let report = client
            .local_sync()
            .execute_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                &selection,
                LocalSyncWorkflowOptions::new(
                    4,
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(time_limit))
                            .unwrap(),
                    ),
                )
                .page_size(verysync_sidecar::PageSize::new(1).unwrap()),
            )
            .await?;
        let seen = server.finish().await?;
        let requests: Vec<_> = seen.iter().map(|r| r.lines().next().unwrap()).collect();
        let pages: Vec<_> = requests
            .iter()
            .filter(|r| r.contains("/results?"))
            .collect();
        let writes: Vec<_> = requests
            .iter()
            .copied()
            .filter(|r| !r.starts_with("GET "))
            .collect();
        let retained: Vec<_> = report.results.iter().map(|row| row.action_id).collect();
        let debug = format!("{report:?}");
        println!(
            "result_pages {name}: retained={retained:?} outcome={:?} completion={:?} original={:?} write={:?} selected_summary={:?} observation={:?} cause={:?} display={report} debug={debug}",
            report.outcome, report.completion(), report.initial, report.write,
            report.selected_summary, report.observation_error,
            report.observation_error.as_ref().and_then(|error| error.source()),
        );
        for (i, request) in requests.iter().enumerate() {
            println!("result_pages {name} request {} {request}", i + 1);
        }
        assert_eq!(retained, action_ids[..disputed], "{name}");
        let effect = report.operation_summary().effect;
        assert_eq!(effect.verified_completed, disputed as u64, "{name}");
        assert_eq!(effect.observed_rows, disputed, "{name}");
        assert_eq!(effect.terminal_verified, disputed > 0, "{name}");
        assert_eq!(
            writes,
            ["POST /prefix/rest/localsync/jobs/job-a/run HTTP/1.1"]
        );
        assert!(report.write.dispatched && report.write.response_complete);
        assert_eq!(
            report
                .initial
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .id
                .as_str(),
            "run-a"
        );
        assert_eq!(
            report
                .terminal
                .as_ref()
                .map(|run| (run.id.as_str(), run.summary.completed)),
            (disputed > 0).then_some(("run-a", 3)),
            "{name}",
        );
        assert_eq!(pages.len(), page_offsets.len(), "{name}");
        for (request, offset) in pages.iter().zip(page_offsets) {
            assert_eq!(
                **request,
                format!("GET /prefix/rest/localsync/jobs/job-a/runs/run-a/results?offset={offset}&limit=1 HTTP/1.1"),
                "{name}",
            );
        }
        match boundary {
            Same => {
                assert_eq!(report.outcome, LocalSyncRunOutcome::Completed);
                assert_eq!(report.completion(), OperationCompletion::Completed);
                let summary = report.selected_summary.as_ref().unwrap();
                assert_eq!(
                    (summary.completed, summary.failed, summary.skipped),
                    (3, 0, 0)
                );
                assert!(report.observation_error.is_none());
            }
            _ => {
                assert!(report.selected_summary.is_none());
                if disputed == 0 {
                    assert_eq!(report.outcome, LocalSyncRunOutcome::Unconfirmed);
                    assert_eq!(report.completion(), OperationCompletion::Unconfirmed);
                } else {
                    assert_eq!(report.outcome, LocalSyncRunOutcome::PartiallyCompleted);
                    assert_eq!(report.completion(), OperationCompletion::PartiallyCompleted);
                }
                boundary.check_error(report.observation_error.as_ref().unwrap());
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn receipt_trace_summary_keeps_confirmed_cancel_and_only_the_first_verified_action(
) -> TestResult {
    use verysync_sidecar::{
        operation::OperationDispatch, operation::OperationNextStep,
        operation::OperationObservation, operation::OperationReply, OperationCompletion,
    };
    let generation = || run_generation("the-original-generation");
    let cancelled = || {
        Reply::json(json!({
            "id":"run-a","jobId":"job-a","started":"2026-01-02T03:04:05Z",
            "finished":"2026-01-02T03:05:00Z","count":2,
            "summary":{"completed":1,"failed":0,"skipped":1},"cancelled":true
        }))
    };
    let mut replies = connection();
    replies.extend([
        identity(),
        plan("preview-a", "2090-01-01T00:00:00Z"),
        generation(),
        run("run-a", 0, 0, false),
        generation(),
        cancelled(),
        generation(),
        Reply::json(json!([run_action(0, None)])),
        generation(),
        cancelled(),
        generation(),
        Reply::json(json!([run_action(1, None)])),
        run_generation("another-generation"),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .local_sync()
        .execute_preview(
            &LocalSyncJobId::parse("job-a")?,
            &LocalSyncPreviewId::parse("preview-a")?,
            &LocalSyncSelection::all(),
            LocalSyncWorkflowOptions::new(
                2,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(8)).unwrap(),
                ),
            )
            .page_size(verysync_sidecar::PageSize::new(1).unwrap()),
        )
        .await?;
    let summary = report.operation_summary();
    assert_eq!(summary.dispatch, OperationDispatch::Dispatched);
    assert_eq!(
        summary.reply,
        OperationReply::HttpComplete { status: Some(200) }
    );
    assert_eq!(summary.completion, OperationCompletion::PartiallyCompleted);
    assert_eq!(summary.observation, OperationObservation::OriginalOperation);
    assert_eq!(
        summary.next_step,
        OperationNextStep::ReviewBeforeNewOperation
    );
    assert_eq!(summary.effect.outcome, LocalSyncRunOutcome::Cancelled);
    assert_eq!(summary.effect.verified_completed, 1);
    assert_eq!(summary.effect.observed_rows, 1);
    assert!(summary.effect.terminal_verified);
    assert!(summary.observation_error.is_some());
    assert_eq!(report.results[0].action_id, 0);
    assert!(report.selected_summary.is_none());
    println!("Confirmed cancellation with page two unverified: {summary:?}");
    println!("{report}");
    println!("{}", summary.next_step);
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 15);
    assert_eq!(
        requests
            .iter()
            .filter(|line| line.starts_with("POST "))
            .count(),
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|line| line.contains("/results?"))
            .count(),
        2
    );
    Ok(())
}

#[tokio::test]
async fn receipt_trace_save_failure_keeps_the_original_run_and_its_verified_terminal() -> TestResult
{
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let generation = || run_generation("original-generation");
    let mut replies = connection();
    replies.extend([
        identity(),
        plan("preview-a", "2090-01-01T00:00:00Z"),
        generation(),
        run("run-a", 0, 0, false),
        generation(),
        run_cancelled(),
        generation(),
        run_cancelled(),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let saved = Arc::new(AtomicUsize::new(0));
    let count = saved.clone();
    let observed = Arc::new(std::sync::Mutex::new(String::new()));
    let run_id = observed.clone();
    let options = OperationOptions::new(
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
    )
    .save_local_sync_receipt(move |receipt| {
        *run_id.lock().unwrap() = receipt.run().as_str().to_owned();
        count.fetch_add(1, Ordering::SeqCst);
        async { "synthetic refusal".parse::<u8>().map(drop) }
    });
    let report = client
        .local_sync()
        .execute_preview(
            &LocalSyncJobId::parse("job-a")?,
            &LocalSyncPreviewId::parse("preview-a")?,
            &LocalSyncSelection::all(),
            LocalSyncWorkflowOptions::new(2, options),
        )
        .await?;
    assert_eq!(saved.load(Ordering::SeqCst), 1);
    assert_eq!(*observed.lock().unwrap(), "run-a");
    assert!(
        std::error::Error::source(report.persistence_error.as_ref().unwrap())
            .unwrap()
            .is::<std::num::ParseIntError>()
    );
    assert!(report.receipt.is_some() && report.terminal.is_some());
    assert!(report.initial.as_ref().is_some_and(Result::is_ok));
    assert_eq!(report.outcome, LocalSyncRunOutcome::Cancelled);
    assert!(report.observation_error.is_none());
    assert!(matches!(
        report.persistence_error,
        Some(Error::CallbackFailed { .. })
    ));
    assert!(report.operation_summary().persistence_error.is_some());
    assert!(report
        .to_string()
        .contains("could not save the original run receipt"));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 10);
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.starts_with("POST "))
            .count(),
        1
    );
    println!("Local Sync receipt persistence failure: {report}");
    Ok(())
}

#[tokio::test]
async fn zero_page_cancellation_requires_a_verified_terminal() -> TestResult {
    use std::error::Error as _;
    use verysync_sidecar::{
        operation::OperationDispatch, operation::OperationNextStep,
        operation::OperationObservation, operation::OperationReply, OperationCompletion,
    };
    use ObservationBoundary::*;

    const STATUS: &str = "GET /prefix/rest/system/status HTTP/1.1";
    const RUN: &str = "GET /prefix/rest/localsync/jobs/job-a/run HTTP/1.1";
    const POST: &str = "POST /prefix/rest/localsync/jobs/job-a/run HTTP/1.1";
    let original = || run_generation("original-generation");
    for (case, status, read, cause) in [
        (
            "C1 same generation",
            original(),
            Some(run_cancelled()),
            None,
        ),
        (
            "C2 changed generation",
            run_generation("replacement-generation"),
            None,
            Some(ChangedGeneration),
        ),
        (
            "C3 HTTP 503",
            original(),
            Some(Reply::status(503)),
            Some(ReadFailed),
        ),
        (
            "C3 deadline",
            original(),
            Some(Reply {
                delay: Duration::from_secs(3),
                ..run_cancelled()
            }),
            Some(Deadline),
        ),
        (
            "C3 missing generation",
            identity(),
            None,
            Some(MissingGeneration),
        ),
        (
            "C3 different run",
            original(),
            Some(run_terminal("run-b", 0, 0, 0, 2)),
            Some(ChangedRun),
        ),
        (
            "C3 different snapshot",
            original(),
            Some(run_terminal("run-a", 0, 0, 0, 2)),
            Some(ChangedSnapshot),
        ),
    ] {
        let mut replies = connection();
        replies.extend([
            identity(),
            plan("preview-a", "2090-01-01T00:00:00Z"),
            original(),
            run("run-a", 0, 0, false),
            original(),
            run_cancelled(),
            status,
        ]);
        let mut expected = vec![
            "GET /prefix/rest/system/version HTTP/1.1",
            STATUS,
            STATUS,
            "GET /prefix/rest/localsync/jobs/job-a/preview HTTP/1.1",
            STATUS,
            POST,
            STATUS,
            RUN,
            STATUS,
        ];
        if let Some(read) = read {
            replies.push(read);
            expected.push(RUN);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let timeout = if cause == Some(Deadline) { 2 } else { 8 };
        let report = client
            .local_sync()
            .execute_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                &LocalSyncSelection::all(),
                LocalSyncWorkflowOptions::new(
                    2,
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(timeout))
                            .unwrap(),
                    ),
                ),
            )
            .await?;
        let seen = server.finish().await?;
        let requests: Vec<_> = seen
            .iter()
            .map(|entry| entry.lines().next().unwrap())
            .collect();
        let debug = format!("{report:?}");
        let display = report.to_string();
        println!(
            "zero_page_cancel {case}: run_posts={} result_gets={} other_writes={} terminal={} outcome={:?} completion={:?} original={:?} write={:?} selected_summary={:?} observation={:?} cause={:?} display={display} debug={debug}",
            requests.iter().filter(|&&request| request == POST).count(),
            requests.iter().filter(|request| request.contains("/results?")).count(),
            requests.iter().filter(|&&request| request != POST && !request.starts_with("GET ")).count(),
            report.terminal.is_some(), report.outcome, report.completion(), report.initial, report.write,
            report.selected_summary, report.observation_error,
            report.observation_error.as_ref().and_then(|error| error.source()),
        );
        for (index, request) in requests.iter().enumerate() {
            println!("zero_page_cancel {case} request {} {request}", index + 1);
        }
        assert_eq!(requests, expected, "{case}");
        assert!(report.write.dispatched && report.write.response_complete);
        assert_eq!(report.write.status, Some(200));
        let original_reply = report.initial.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(original_reply.id.as_str(), "run-a");
        assert!(report.receipt.is_some());
        assert!(report.results.is_empty());
        let summary = report.operation_summary();
        assert_eq!(summary.dispatch, OperationDispatch::Dispatched);
        assert_eq!(
            summary.reply,
            OperationReply::HttpComplete { status: Some(200) }
        );
        assert_eq!(summary.completion, report.completion());
        assert_eq!(summary.effect.verified_completed, 0);
        assert_eq!(summary.effect.observed_rows, 0);
        assert_eq!(summary.effect.terminal_verified, cause.is_none());
        if let Some(cause) = cause {
            assert_eq!(summary.observation, OperationObservation::Unverified);
            assert_eq!(summary.next_step, OperationNextStep::ObserveOriginal);
            assert!(std::ptr::eq(
                summary.observation_error.unwrap(),
                report.observation_error.as_ref().unwrap()
            ));
            cause.check_error(report.observation_error.as_ref().unwrap());
            assert!(report.terminal.is_none() && report.selected_summary.is_none());
            assert_eq!(report.outcome, LocalSyncRunOutcome::Unconfirmed);
            assert_eq!(report.completion(), OperationCompletion::Unconfirmed);
        } else {
            assert_eq!(summary.observation, OperationObservation::OriginalOperation);
            assert_eq!(
                summary.next_step,
                OperationNextStep::ReviewBeforeNewOperation
            );
            let terminal = report.terminal.as_ref().unwrap();
            assert_eq!(terminal.id, original_reply.id);
            assert_eq!(terminal.cancelled, Some(true));
            assert_eq!(report.selected_summary.as_ref().unwrap().skipped, 2);
            assert_eq!(report.outcome, LocalSyncRunOutcome::Cancelled);
            assert_eq!(report.completion(), OperationCompletion::GoalNotMet);
            assert!(report.observation_error.is_none());
        }
    }
    Ok(())
}

#[tokio::test]
async fn new_receipt_is_reopened_by_a_separate_process_with_zero_writes() -> TestResult {
    use verysync_sidecar::sync::LocalSyncActionRange;
    let single = || run_terminal("run-a", 1, 1, 0, 1);
    let observed_replies = || {
        [
            identity(),
            single(),
            identity(),
            Reply::json(json!([run_action(1, None)])),
            identity(),
            single(),
        ]
    };
    let mut original_replies = connection();
    original_replies.extend([
        identity(),
        plan("preview-a", "2090-01-01T00:00:00Z"),
        identity(),
        run("run-a", 0, 0, false),
    ]);
    original_replies.extend(observed_replies());
    let original = ScriptedServer::start(original_replies).await?;
    let client = Client::connect(original.options()?).await?;
    let report = client
        .local_sync()
        .execute_preview(
            &LocalSyncJobId::parse("job-a")?,
            &LocalSyncPreviewId::parse("preview-a")?,
            &LocalSyncSelection::including(vec![LocalSyncActionRange::single(1)])?,
            LocalSyncWorkflowOptions::new(
                2,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            ),
        )
        .await?;
    assert_eq!(report.outcome, LocalSyncRunOutcome::Completed);
    let bytes = report.receipt.ok_or("run receipt was absent")?.encode()?;
    let requests = original.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("POST ")).count(),
        1
    );
    let root = tempfile::tempdir()?;
    for (kind, receipt) in [("new", bytes.as_slice()), ("legacy", RC14_SUBSET_RECEIPT)] {
        let path = root.path().join("local-sync-run-receipt.json");
        std::fs::write(&path, receipt)?;

        let mut replies = connection();
        replies.extend(connection());
        replies.extend(observed_replies());
        let reader = ScriptedServer::start(replies).await?;
        let test_binary = std::env::current_exe()?;
        let address = reader.base.clone();
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(test_binary)
                .args([
                    "--ignored",
                    "--exact",
                    "private_receipt_observer_child",
                    "--nocapture",
                ])
                .env("VERYSYNC_LOCAL_SYNC_CHILD_RECEIPT", path)
                .env("VERYSYNC_LOCAL_SYNC_CHILD_LOOPBACK", address)
                .output()
        })
        .await??;
        assert!(
            output.status.success(),
            "private receipt observer exited {:?}",
            output.status.code()
        );
        let stdout = std::str::from_utf8(&output.stdout)?;
        let child = stdout
            .lines()
            .find_map(|line| line.split_once("exact action; pid="))
            .ok_or("private child proof absent")?;
        assert_ne!(child.1.parse::<u32>()?, std::process::id());
        let reads = reader.finish().await?;
        assert!(reads.iter().all(|r| r.starts_with("GET ")));
        assert_eq!(
            reads
                .iter()
                .filter(|r| r.contains("/runs/run-a/results?"))
                .count(),
            1
        );
        println!("workflow {kind} consumer child PID {} reopened same receipt, one exact results GET and zero writes", child.1);
    }
    root.close()?;
    Ok(())
}

struct PanicOnDrop<T: std::borrow::Borrow<std::sync::atomic::AtomicUsize>>(T);

impl<T: std::borrow::Borrow<std::sync::atomic::AtomicUsize>> Drop for PanicOnDrop<T> {
    fn drop(&mut self) {
        self.0
            .borrow()
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        panic!("synthetic callback destructor");
    }
}

#[test]
fn borrowed_and_shared_checkpoint_callbacks_drop_once() -> TestResult {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use verysync_sidecar::operation::CheckpointSink;
    let count = AtomicUsize::new(0);
    let guard = PanicOnDrop(&count);
    let sink = CheckpointSink::new(move |_| {
        let _keep = &guard;
        std::future::ready(Ok::<_, std::io::Error>(()))
    });
    drop(sink);
    assert_eq!(count.load(Ordering::SeqCst), 1);

    let count = Arc::new(AtomicUsize::new(0));
    let guard = PanicOnDrop(count.clone());
    let options = OperationOptions::new(verysync_sidecar::NonZeroTimeout::from_secs(4)?)
        .save_upgrade_checkpoints(move |_| {
            let _keep = &guard;
            std::future::ready(Ok::<_, std::io::Error>(()))
        });
    let last = options.clone();
    drop(options);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    drop(last);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn persistence_unwind_or_custom_error_preserves_the_acknowledged_run() -> TestResult {
    use super::error_contracts::SaveFailure;
    use std::error::Error as _;
    use verysync_sidecar::operation::CallbackKind;
    for unwind in [false, true] {
        let generation = || run_generation("original-generation");
        let mut replies = connection();
        replies.extend([
            identity(),
            plan("preview-a", "2090-01-01T00:00:00Z"),
            generation(),
            run("run-a", 0, 0, false),
            generation(),
            run_cancelled(),
            generation(),
            run_cancelled(),
        ]);
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let guard = PanicOnDrop(drops.clone());
        let options = OperationOptions::new(verysync_sidecar::NonZeroTimeout::from_secs(4)?)
            .save_local_sync_receipt(move |_| {
                let _keep = &guard;
                async move {
                    if unwind {
                        panic!("synthetic persistence panic");
                    }
                    Err(SaveFailure)
                }
            });
        let report = client
            .local_sync()
            .execute_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                &LocalSyncSelection::all(),
                LocalSyncWorkflowOptions::new(2, options),
            )
            .await?;
        assert_eq!(report.receipt.unwrap().run().as_str(), "run-a");
        assert_eq!(report.outcome, LocalSyncRunOutcome::Cancelled);
        let error = report.persistence_error.unwrap();
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(error.is_callback_panic(), unwind);
        assert!(!error.is_transient_read_error());
        if unwind {
            assert!(matches!(
                error,
                Error::CallbackPanicked {
                    kind: CallbackKind::LocalSyncReceipt,
                    ..
                }
            ));
        } else {
            assert!(matches!(
                error,
                Error::CallbackFailed {
                    kind: CallbackKind::LocalSyncReceipt,
                    ..
                }
            ));
            assert!(error
                .source()
                .unwrap()
                .downcast_ref::<SaveFailure>()
                .is_some());
        }
        let requests = server.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            1
        );
    }
    Ok(())
}
