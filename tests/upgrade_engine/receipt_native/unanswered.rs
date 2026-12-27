#[tokio::test]
async fn native_business_install_reports_previous_after_unanswered_upload() -> TestResult {
    verify_non_target_after_unanswered_upload(DiskControl::Previous).await
}

#[tokio::test]
async fn native_business_install_preserves_unknown_when_program_file_is_unavailable() -> TestResult
{
    verify_non_target_after_unanswered_upload(DiskControl::Unavailable).await
}

#[tokio::test]
async fn native_business_install_never_adopts_a_third_program_after_an_unanswered_upload(
) -> TestResult {
    verify_non_target_after_unanswered_upload(DiskControl::Other).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiskControl {
    Previous,
    Unavailable,
    Other,
}

async fn verify_non_target_after_unanswered_upload(disk_control: DiskControl) -> TestResult {
    let case = match disk_control {
        DiskControl::Previous => "s30-install-previous",
        DiskControl::Unavailable => "s30-install-missing",
        DiskControl::Other => "s30-install-other",
    };
    let tracing = disk_control != DiskControl::Other
        && (std::env::var_os("VERYSYNC_S29_PHASE_DIR").is_some()
            || std::env::var_os("VERYSYNC_S30_TRACE").is_some());
    if tracing {
        await_process_observer().await?;
    }
    let root = tempfile::Builder::new().prefix("u30d").tempdir()?;
    let sample = root.path().join("retained.txt");
    std::fs::write(
        &sample,
        b"owned synthetic file retained in all upgrade branches",
    )?;
    let sample_digest = hash(&sample)?;
    let (mut core, settings, program) = owned_old(root.path(), true).await?;
    let old = hash(&program)?;
    let target = baseline_asset()?;
    let archive =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive missing")?);
    let identity = core.client().instance().device_id.clone();
    let parsed = crate::setting_dat::read(settings.state_directory())?;
    let key = ApiKey::new(crate::setting_dat::credential(&parsed)?)?;
    let fixture_control = Client::connect(
        ConnectOptions::new(settings.management_endpoint().clone(), key.clone())
            .version_policy(VersionPolicy::AllowUnverified)
            .expected_device_id(identity.clone()),
    )
    .await?;
    let fixture_exit = FixtureExit::open(core.process_id())?;
    assert!(!fixture_exit.exited()?);
    let native_port = settings
        .management_endpoint()
        .http_url()
        .and_then(|url| url.port())
        .ok_or("private native port missing")?;
    let native = SocketAddr::from((Ipv4Addr::LOCALHOST, native_port));
    let listener = crate::http_wire::bind().await?;
    let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
    let (requests, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let armed = Arc::new(AtomicBool::new(false));
    let apply_faults = Arc::clone(&armed);
    let position = program.clone();
    let restored = program.with_file_name("owned-old-preserved");
    let displaced = restored.clone();
    let versions = Arc::new(AtomicUsize::new(0));
    let claimed = Arc::new(AtomicBool::new(false));
    let fixture_exit = Arc::new(fixture_exit);
    let mut witness = Server::streaming(listener, move |mut conn| {
        let apply_faults = apply_faults.clone();
        let requests = requests.clone();
        let versions = versions.clone();
        let claimed = claimed.clone();
        let fixture_control = fixture_control.clone();
        let fixture_exit = fixture_exit.clone();
        let position = position.clone();
        let displaced = displaced.clone();
        async move {
            let head = bounded_request_head(&mut conn).await?;
            if head.starts_with("POST /rest/system/upgrade/upload ")
                && claimed.swap(true, Ordering::SeqCst)
            {
                return Err("duplicate upgrade upload".into());
            }
            if apply_faults.load(Ordering::SeqCst) {
                let mut route = head.split_whitespace();
                let method = route.next().ok_or("missing private method")?;
                let path = route.next().ok_or("missing private route")?;
                requests.send((method.to_owned(), path.to_owned()))?;
                if handle_business_admission(&mut conn, native, &head, case, &versions).await? {
                    return Ok(());
                }
            }
            if !head.starts_with("POST /rest/system/upgrade/upload ") {
                assert!(head.starts_with("GET "));
                forward_native_management(conn, native, head, false, case).await?;
                return Ok(());
            }
            let length = fixed_upload_length(&head)?;
            let received =
                tokio::io::copy(&mut (&mut conn).take(length), &mut tokio::io::sink()).await?;
            assert_eq!(received, length);
            assert!(received > 0);
            // Model an unanswered request which did not reach the engine; stop
            // the fixture separately so the SDK can observe a settled program.
            // This independent fixture client has its own mutation lock.
            fixture_control.admin().request_shutdown().await?;
            tokio::time::timeout(Duration::from_secs(8), async {
                while !fixture_exit.exited()? {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
            })
            .await??;
            if disk_control != DiskControl::Previous {
                std::fs::rename(&position, &displaced)?;
            }
            if disk_control == DiskControl::Other {
                std::fs::write(
                    &position,
                    b"synthetic third program content; never executed",
                )?;
            }
            receipt_event(
                case,
                "controlled-no-upstream-upload",
                serde_json::json!({
                    "sdk_uploads":1,"forwarded_uploads":0,"fixture_shutdowns":1,
                    "original_pid_observed_exited_without_a_subprocess":true,
                    "input_bytes_consumed":received,
                    "program_temporarily_unavailable":disk_control == DiskControl::Unavailable,
                    "stable_third_file_written_by_fixture":disk_control == DiskControl::Other
                }),
            )?;
            crate::test_net::shutdown_best_effort(conn.shutdown().await)?;
            Ok(())
        }
    });
    core.reconnect_management(
        ConnectOptions::new(endpoint, key)
            .version_policy(VersionPolicy::AllowUnverified)
            .expected_device_id(identity),
    )
    .await?;
    begin_business_upgrade(case, tracing).await?;
    armed.store(true, Ordering::SeqCst);
    let run = core.install_kernel_upgrade(
        verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(),
        &target,
        OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap()),
    );
    let report = tokio::select! {
        result = run => result?,
        end = witness.stopped() => { end?; return Err("controlled witness stopped early".into()); }
    };
    end_business_upgrade(case, &report.installation.receipt, tracing).await?;
    assert!(matches!(
        report.installation.result,
        Err(Error::MutationOutcomeUnknown { .. })
    ));
    assert_eq!(
        report.installation.receipt.outcome(),
        UpgradeOutcome::Unknown
    );
    assert_eq!(report.admission_attempts, 2);
    assert!(matches!(
        report.first_admission_failure,
        Some(Error::Timeout { .. })
    ));
    assert_eq!(
        report.installation.receipt.dispatch(),
        UpgradeDispatch::Http {
            status: None,
            complete: false
        }
    );
    let disk = report
        .disk
        .as_ref()
        .ok_or("expected SDK disk observation")?;
    let summary = report.operation_summary();
    assert_eq!(summary.dispatch, OperationDispatch::Dispatched);
    assert_eq!(summary.reply, OperationReply::Unobserved);
    assert_eq!(summary.effect.program, Some(disk.comparison));
    assert_eq!(summary.effect.readiness, None);
    assert!(summary.effect.original_exit_observed);
    assert!(matches!(
        summary.original_error,
        Some(Error::MutationOutcomeUnknown { .. })
    ));
    if disk_control == DiskControl::Previous {
        assert_eq!(summary.completion, OperationCompletion::GoalNotMet);
        assert_eq!(
            summary.next_step,
            OperationNextStep::ReviewBeforeNewOperation
        );
    } else {
        assert_eq!(summary.completion, OperationCompletion::Unconfirmed);
        assert_eq!(summary.next_step, OperationNextStep::ReadCurrentState);
    }
    println!("Upload reply lost, program comparison: {summary:?}");
    println!("Next step: {}", summary.next_step);
    assert_eq!(
        disk.operation_id,
        report.installation.receipt.operation_id()
    );
    match disk_control {
        DiskControl::Previous => {
            assert_eq!(
                report.outcome,
                KernelInstallationOutcome::PreviousProgramRemains
            );
            assert_eq!(disk.comparison, UpgradeProgramMatch::Previous);
            assert_eq!(disk.current_sha256, Some(old));
        }
        DiskControl::Unavailable => {
            assert_eq!(report.outcome, KernelInstallationOutcome::Unconfirmed);
            assert_eq!(
                disk.comparison,
                UpgradeProgramMatch::Unconfirmed(UpgradeProgramUncertainty::FileUnverified)
            );
            assert!(disk.current_sha256.is_none());
            std::fs::rename(restored, &program)?;
        }
        DiskControl::Other => {
            assert_eq!(report.outcome, KernelInstallationOutcome::Unconfirmed);
            assert_eq!(disk.comparison, UpgradeProgramMatch::Other);
            let third = hash(&program)?;
            assert_ne!(third, old);
            assert_ne!(third, hash(&pinned_program()?)?);
            assert_eq!(disk.current_sha256, Some(third));
            assert!(report
                .to_string()
                .contains("matches neither the previous nor the selected version"));
            std::fs::remove_file(&program)?;
            std::fs::rename(restored, &program)?;
        }
    }
    let routes: Vec<_> = std::iter::from_fn(|| observed.try_recv().ok()).collect();
    verify_business_admission_routes(&routes);
    assert_eq!(hash(&program)?, old);
    assert_eq!(hash(&sample)?, sample_digest);
    receipt_event(
        case,
        "verified-within-original-call",
        serde_json::json!({
            "operation_id":report.installation.receipt.operation_id(), "disk_operation_id":disk.operation_id,
            "routes":routes, "admission_attempts":report.admission_attempts, "first_admission_timed_out":true,
            "previous_sha256":hex(old), "target_sha256":report.installation.receipt.target_program_sha256().map(hex),
            "observed_disk_sha256":disk.current_sha256.map(hex), "comparison":format!("{:?}",disk.comparison),
            "sdk_result":report.outcome.to_string(), "original_reply_unknown":true,
            "original_dispatch":report.installation.receipt.dispatch(), "forwarded_uploads":0,
            "fixture_shutdowns":1,"payload_preserved":true,"sample_sha256":hex(sample_digest)
        }),
    )?;
    let ended = report.original_exit.as_ref().ok_or("missing owned exit")?;
    assert!(ended.tree_stopped && ended.state_released && !ended.forced);
    assert!(exact_program_pids(&program).await?.is_empty());
    witness.finish().await?;
    drop(core);
    root.close()?;
    receipt_event(
        case,
        "result-and-cleanup",
        serde_json::json!({
            "original_unknown":true, "later_comparison":format!("{:?}", disk.comparison),
            "final_report":report.to_string(), "native_exit_code":ended.code,
            "owned_program_pids":0, "removed":true
        }),
    )
}
