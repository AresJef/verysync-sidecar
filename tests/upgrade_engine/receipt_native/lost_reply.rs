#[tokio::test]
async fn native_business_install_reports_verified_target_after_lost_reply() -> TestResult {
    await_process_observer().await?;
    let root = tempfile::Builder::new().prefix("u30h").tempdir()?;
    let (mut core, settings, program) = owned_old(root.path(), true).await?;
    let native = settings
        .management_endpoint()
        .http_url()
        .and_then(|value| value.port())
        .map(|p| SocketAddr::from((Ipv4Addr::LOCALHOST, p)))
        .ok_or("private native port missing")?;
    let old = hash(&program)?;
    let target = hash(&pinned_program()?)?;
    let asset = baseline_asset()?;
    let archive =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive missing")?);
    let identity = core.client().instance().device_id.clone();
    let sample = root.path().join("s30-retained.txt");
    std::fs::write(
        &sample,
        b"s30 synthetic content retained across installation",
    )?;
    let before = hash(&sample)?;
    let parsed = crate::setting_dat::read(settings.state_directory())?;
    let key = ApiKey::new(crate::setting_dat::credential(&parsed)?)?;

    let listener = crate::http_wire::bind().await?;
    let proxy = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
    let armed = Arc::new(AtomicBool::new(false));
    let apply_faults = Arc::clone(&armed);
    let (requests, mut witnessed) = tokio::sync::mpsc::unbounded_channel();
    let versions = Arc::new(AtomicUsize::new(0));
    let claimed = Arc::new(AtomicBool::new(false));
    let mut server = Server::streaming(listener, move |mut stream| {
        let apply_faults = apply_faults.clone();
        let requests = requests.clone();
        let versions = versions.clone();
        let claimed = claimed.clone();
        async move {
            let head = bounded_request_head(&mut stream).await?;
            let line = head.lines().next().ok_or("missing private request")?;
            let mut fields = line.split_whitespace();
            let routed = (
                fields.next().ok_or("missing method")?,
                fields.next().ok_or("missing path")?,
            );
            let upload = routed == ("POST", "/rest/system/upgrade/upload");
            if upload && claimed.swap(true, Ordering::SeqCst) {
                return Err("duplicate upgrade upload".into());
            }
            if apply_faults.load(Ordering::SeqCst) {
                requests.send((routed.0.to_owned(), routed.1.to_owned()))?;
                if handle_business_admission(
                    &mut stream,
                    native,
                    &head,
                    "s30-install-drop",
                    &versions,
                )
                .await?
                {
                    return Ok(());
                }
            }
            forward_native_management(stream, native, head, upload, "s30-install-drop").await?;
            Ok(())
        }
    });
    core.reconnect_management(
        ConnectOptions::new(proxy, key)
            .version_policy(VersionPolicy::AllowUnverified)
            .expected_device_id(identity.clone())
            .request_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(35)).unwrap()),
    )
    .await?;
    let tracing = std::env::var_os("VERYSYNC_S29_PHASE_DIR").is_some()
        || std::env::var_os("VERYSYNC_S30_TRACE").is_some();
    begin_business_upgrade("s30-install-drop", tracing).await?;
    armed.store(true, Ordering::SeqCst);
    let job = core.install_kernel_upgrade(
        verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(),
        &asset,
        OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(45)).unwrap()),
    );
    let report = tokio::select! {
        result = job => result?,
        end = server.stopped() => { end?; return Err("native witness stopped before the report".into()); }
    };
    end_business_upgrade("s30-install-drop", &report.installation.receipt, tracing).await?;
    let summary = report.operation_summary();
    assert_eq!(summary.dispatch, OperationDispatch::Dispatched);
    assert_eq!(summary.reply, OperationReply::Unobserved);
    assert_eq!(summary.completion, OperationCompletion::Completed);
    assert_eq!(summary.observation, OperationObservation::CurrentState);
    assert_eq!(summary.effect.program, Some(UpgradeProgramMatch::Target));
    assert!(summary.effect.original_exit_observed);
    assert_eq!(summary.effect.readiness, None);
    assert_eq!(summary.next_step, OperationNextStep::Done);
    assert!(matches!(
        summary.original_error,
        Some(Error::MutationOutcomeUnknown { .. })
    ));
    println!("Upload reply lost, program verified: {summary:?}");
    println!("Next step: {}", summary.next_step);
    let actual: Vec<_> = std::iter::from_fn(|| witnessed.try_recv().ok()).collect();
    verify_business_admission_routes(&actual);
    assert_eq!(report.outcome, KernelInstallationOutcome::Installed);
    assert_eq!(report.admission_attempts, 2);
    assert!(matches!(
        report.first_admission_failure,
        Some(Error::Timeout { .. })
    ));
    assert_eq!(
        report.installation.receipt.outcome(),
        UpgradeOutcome::Unknown
    );
    assert_eq!(
        report.installation.receipt.dispatch(),
        UpgradeDispatch::Http {
            status: None,
            complete: false
        }
    );
    assert!(matches!(
        report.installation.result,
        Err(Error::MutationOutcomeUnknown { .. })
    ));
    assert_eq!(
        report.installation.receipt.previous_program_sha256(),
        Some(old)
    );
    assert_eq!(
        report.installation.receipt.target_program_sha256(),
        Some(target)
    );
    let disk = report.disk.ok_or("missing observed disk effect")?;
    assert_eq!(disk.comparison, UpgradeProgramMatch::Target);
    assert_eq!(disk.current_sha256, Some(target));
    assert_eq!(
        disk.operation_id,
        report.installation.receipt.operation_id()
    );
    let reopened = UpgradeReceipt::decode(&report.installation.receipt.encode()?)?;
    let current = verysync_sidecar::managed::observe_current_upgrade_program(
        &settings,
        &reopened,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
    )
    .await?;
    assert_eq!(current.comparison, UpgradeProgramMatch::Target);
    assert_eq!(current.current_sha256, Some(target));
    assert_eq!(current.original_outcome, UpgradeOutcome::Unknown);
    assert_eq!(current.operation_id, disk.operation_id);
    assert!(core
        .observe_upgrade_program(&reopened, verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
        .await?
        .current_sha256
        .is_none());
    println!(
        "Reopened receipt observes the current program only: {:?}",
        current.comparison
    );
    assert_eq!(hash(&program)?, target);
    assert_eq!(hash(&sample)?, before);
    let exit = report
        .original_exit
        .ok_or("missing original process exit")?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced);
    assert!(exact_program_pids(&program).await?.is_empty());
    receipt_event(
        "s30-install-drop",
        "verified-within-original-call",
        serde_json::json!({
            "routes": actual, "native_exit":exit.code,"target_sha256":hex(target),
            "previous_sha256":hex(old), "payload_preserved":true,
            "original_reply_unknown":true, "sdk_result":report.outcome.to_string(),
            "admission_attempts":report.admission_attempts, "first_admission_timed_out":true,
            "original_dispatch":report.installation.receipt.dispatch(), "comparison":format!("{:?}",disk.comparison),
            "observed_disk_sha256":disk.current_sha256.map(hex), "disk_operation_id":disk.operation_id,
            "forwarded_uploads":1, "fixture_shutdowns":0, "sample_sha256":hex(before),
            "operation_id":report.installation.receipt.operation_id()
        }),
    )?;
    server.finish().await?;
    drop(core);
    root.close()?;
    receipt_event(
        "s30-install-drop",
        "cleanup",
        serde_json::json!({
            "removed":true,"owned_program_pids":0
        }),
    )
}
