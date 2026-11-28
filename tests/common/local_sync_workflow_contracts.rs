use super::*;
use serde_json::json;
use verysync_sidecar::{
    LocalSyncJobId, LocalSyncPreviewId, LocalSyncRunOutcome, LocalSyncSelection,
    LocalSyncWorkflowOptions, OperationOptions,
};

fn identity() -> Reply {
    Reply::json(json!({"myID":ID}))
}

fn connection() -> Vec<Reply> {
    vec![
        Reply::json(json!({"version":"v2.33.2","os":"linux","arch":"amd64"})),
        identity(),
    ]
}

#[tokio::test]
async fn local_sync_registration_never_adopts_old_id_or_same_label_with_other_endpoints(
) -> TestResult {
    use verysync_sidecar::{
        CreateLocalSyncJob, LocalSyncMode, LocalSyncRegistrationOutcome as Outcome, PathStyle,
        StorageEndpoint, TargetPath,
    };
    let input = CreateLocalSyncJob::new(
        "synthetic repeated name",
        StorageEndpoint::local(TargetPath::remote(PathStyle::Unix, "/fixture/from")?)?,
        StorageEndpoint::local(TargetPath::remote(PathStyle::Unix, "/fixture/to")?)?,
        LocalSyncMode::MirrorAToB,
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
            Reply::json(json!({"version":"v2.33.2","os":"linux","arch":"amd64"})),
            generation(),
            generation(),
            generation(),
            Reply::json(json!([old])),
            generation(),
            Reply {
                status: 0,
                ..Reply::json(json!({}))
            },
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
            .create_local_sync_job_and_verify(&input, OperationOptions::new(Duration::from_secs(3)))
            .await?;
        assert_eq!(report.outcome, want, "{name}: {report:?}");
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
            "lost response" => Reply {
                status: 0,
                ..Reply::json(json!({}))
            },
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
                ]);
            }
            replies.extend([identity(), run("run-a", 2 - failed, failed, true)]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .execute_local_sync_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                &LocalSyncSelection::all(),
                LocalSyncWorkflowOptions::new(2, OperationOptions::new(Duration::from_secs(4)))
                    .page_size(1),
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
            .execute_local_sync_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                &LocalSyncSelection::all(),
                LocalSyncWorkflowOptions::new(max, OperationOptions::new(Duration::from_secs(3))),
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
        LocalSyncOperationControl, LocalSyncOperationId, LocalSyncRunControlOutcome, LocalSyncRunId,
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
    let version = || Reply::json(json!({"version":"v2.33.2","os":"linux","arch":"amd64"}));
    for (case, outcome) in [
        ("normal", LocalSyncRunControlOutcome::Observed),
        ("lost reply", LocalSyncRunControlOutcome::Observed),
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
            replies.push(if case == "lost reply" {
                Reply {
                    status: 0,
                    ..Reply::json(json!({}))
                }
            } else {
                Reply::json(json!({}))
            });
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
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .control_local_sync_run_and_verify(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncOperationId::parse(own)?,
                &LocalSyncRunId::parse("run-a")?,
                LocalSyncOperationControl::Stop,
                OperationOptions::new(Duration::from_secs(4)),
            )
            .await?;
        assert_eq!(report.outcome, outcome, "{case}: {report:?}");
        assert_eq!(
            report.write.dispatched,
            !matches!(case, "wrong before" | "already")
        );
        if case == "lost reply" {
            assert!(matches!(
                &report.original,
                Err(Error::MutationOutcomeUnknown { .. })
            ));
        }
        if matches!(case, "normal" | "lost reply" | "already") {
            assert_eq!(
                report.observed_run.as_ref().and_then(|run| run.cancelled),
                Some(true)
            );
        }
        let requests = server.finish().await?;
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

fn s301_terminal(id: &str, count: u64, completed: u64, failed: u64, skipped: u64) -> Reply {
    Reply::json(json!({
        "id":id,"jobId":"job-a","started":"2026-01-02T03:04:05Z",
        "finished":"2026-01-02T03:05:00Z","count":count,
        "summary":{"completed":completed,"failed":failed,"skipped":skipped},
        "cancelled":false
    }))
}

fn s301_action(id: u64, error: Option<&str>) -> serde_json::Value {
    json!({"actionId":id,"path":format!("fixture-{id}"),"kind":"copy","bytes":7,"error":error})
}

#[tokio::test]
async fn s301_selected_action_identity_and_native_summary_must_agree() -> TestResult {
    use verysync_sidecar::LocalSyncActionRange;
    use LocalSyncRunOutcome as Outcome;
    let include = LocalSyncSelection::including(vec![LocalSyncActionRange::single(1)])?;
    let exclude = LocalSyncSelection::all_except(vec![LocalSyncActionRange::single(0)])?;
    let all = LocalSyncSelection::all();
    let single = || s301_terminal("run-a", 1, 1, 0, 1);
    let double = || s301_terminal("run-a", 2, 2, 0, 0);
    for (name, selection, terminal, pages, expected, verified) in [
        (
            "right include",
            &include,
            single(),
            vec![Some(s301_action(1, None))],
            Outcome::Completed,
            vec![1],
        ),
        (
            "wrong equal-count member",
            &include,
            single(),
            vec![Some(s301_action(0, None))],
            Outcome::Unconfirmed,
            vec![],
        ),
        (
            "error contradicts summary",
            &include,
            single(),
            vec![Some(s301_action(1, Some("private-synthetic-error")))],
            Outcome::Unconfirmed,
            vec![1],
        ),
        (
            "right exclude",
            &exclude,
            single(),
            vec![Some(s301_action(1, None))],
            Outcome::Completed,
            vec![1],
        ),
        (
            "right all",
            &all,
            double(),
            vec![Some(s301_action(1, None)), Some(s301_action(0, None))],
            Outcome::Completed,
            vec![1, 0],
        ),
        (
            "mixed action results",
            &all,
            s301_terminal("run-a", 2, 1, 1, 0),
            vec![
                Some(s301_action(0, None)),
                Some(s301_action(1, Some("private-synthetic-error"))),
            ],
            Outcome::PartiallyCompleted,
            vec![0, 1],
        ),
        (
            "same row twice",
            &all,
            double(),
            vec![Some(s301_action(0, None)), Some(s301_action(0, None))],
            Outcome::PartiallyCompleted,
            vec![0],
        ),
        (
            "missing second row",
            &all,
            double(),
            vec![Some(s301_action(0, None)), None],
            Outcome::PartiallyCompleted,
            vec![0],
        ),
        (
            "out of preview",
            &all,
            double(),
            vec![Some(s301_action(0, None)), Some(s301_action(2, None))],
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
        let complete_read = pages.iter().all(Option::is_some);
        for page in pages {
            replies.extend([
                identity(),
                Reply::json(json!(page.into_iter().collect::<Vec<_>>())),
            ]);
        }
        if complete_read {
            let final_state = if std::ptr::eq(selection, &all) {
                if name == "mixed action results" {
                    s301_terminal("run-a", 2, 1, 1, 0)
                } else {
                    double()
                }
            } else {
                single()
            };
            replies.extend([identity(), final_state]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .execute_local_sync_preview(
                &LocalSyncJobId::parse("job-a")?,
                &LocalSyncPreviewId::parse("preview-a")?,
                selection,
                LocalSyncWorkflowOptions::new(2, OperationOptions::new(Duration::from_secs(4)))
                    .page_size(1),
            )
            .await?;
        let actual = report
            .results
            .iter()
            .map(|r| r.action_id)
            .collect::<Vec<_>>();
        println!(
            "s301 {name}: outcome={:?} actual={actual:?} detail={:?} user_output={report}",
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
        println!("s301 {name}: one Run POST with requested selection, {reads} results GET");
    }
    Ok(())
}

// Captured by calling encode() on the original RC14 public workflow.
const RC14_SUBSET_RECEIPT: &[u8] = br#"{"schema":1,"device":"AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA","version_sha256":[5,244,74,187,105,144,210,109,88,61,127,183,2,28,207,81,1,225,62,45,129,212,23,140,41,216,83,34,229,141,129,191],"job":"job-a","preview":"preview-a","run":"run-a","started":"2026-01-02T03:04:05Z","selection_count":1,"preview_count":2}"#;

#[tokio::test]
async fn s301_rc14_receipt_is_read_only_and_reports_unknown_selection() -> TestResult {
    use verysync_sidecar::LocalSyncRunReceipt;
    let old = LocalSyncRunReceipt::decode(RC14_SUBSET_RECEIPT)?;
    assert_eq!(old.encode()?, RC14_SUBSET_RECEIPT);
    let old: LocalSyncRunReceipt = serde_json::from_slice(RC14_SUBSET_RECEIPT)?;
    let single = || s301_terminal("run-a", 1, 1, 0, 1);
    let mut replies = connection();
    replies.extend(connection());
    replies.extend([
        identity(),
        single(),
        identity(),
        Reply::json(json!([s301_action(1, None)])),
        identity(),
        single(),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .observe_local_sync_execution(
            &old,
            LocalSyncWorkflowOptions::new(2, OperationOptions::new(Duration::from_secs(4))),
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
    println!("s301 original RC14 schema-1 round trip, retained 1 row, original selection unknown, POST=0, {report}");
    Ok(())
}

#[test]
fn s301_receipt_accepts_exact_range_bound_and_rejects_bad_or_oversize_proof() -> TestResult {
    use verysync_sidecar::LocalSyncRunReceipt;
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
    println!("s301 valid 10000-range receipt encoded in {} bytes, range/version and encoded-size controls refused", bytes.len());
    Ok(())
}
