#[tokio::test]
async fn native_same_attempt_observes_replacement_after_upload_reply_loss() -> TestResult {
    await_process_observer().await?;
    let root = tempfile::Builder::new().prefix("u2h").tempdir()?;
    let (mut core, settings, program) = owned_old(root.path(), true).await?;
    let real_endpoint = settings
        .management_endpoint()
        .http_url()
        .ok_or("TCP endpoint missing")?;
    let native: SocketAddr = format!(
        "127.0.0.1:{}",
        real_endpoint.port().ok_or("private port missing")?
    )
    .parse()?;
    let old = hash(&program)?;
    let target = hash(&pinned_program()?)?;
    let asset = baseline_asset()?;
    let archive =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive missing")?);
    let identity = core.client().instance().device_id.clone();
    std::fs::write(
        program.with_file_name("retained-s29.txt"),
        b"s29 synthetic replacement sample",
    )?;
    let parsed = crate::setting_dat::read(settings.state_directory())?;
    let key = ApiKey::new(crate::setting_dat::credential(&parsed)?)?;
    let listener = crate::http_wire::bind().await?;
    let proxy = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    let mut server = Server::streaming(listener, move |stream| {
        let counted = counted.clone();
        async move {
            forwards_until_native_upload_reply(stream, native, counted.clone()).await?;
            Ok(())
        }
    });
    core.reconnect_management(
        ConnectOptions::new(proxy, key)
            .version_policy(VersionPolicy::AllowUnverified)
            .expected_device_id(identity.clone())
            .request_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap()),
    )
    .await?;
    receipt_event(
        "upload-drop",
        "before-dispatch",
        serde_json::json!({"old_sha256":hex(old), "target_sha256":hex(target), "owned_device":identity}),
    )?;
    let pending = core.upload_kernel_upgrade(
        verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(),
        &asset,
        verysync_sidecar::OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap()),
    );
    let attempt = tokio::select! {
        result = pending => result?,
        end = server.stopped() => { end?; return Err("private witness stopped before caller returned".into()); }
    };
    let error = attempt
        .result
        .expect_err("caller unexpectedly received the native acknowledgement");
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert_eq!(
        attempt.receipt.dispatch(),
        UpgradeDispatch::Http {
            status: None,
            complete: false
        }
    );
    assert_eq!(attempt.receipt.previous_program_sha256(), Some(old));
    assert_eq!(attempt.receipt.target_program_sha256(), Some(target));
    original_receipt("upload-drop", &attempt.receipt, &error)?;
    let exit = tokio::time::timeout(Duration::from_secs(20), core.wait_for_exit()).await??;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced);
    receipt_event(
        "upload-drop",
        "original-native-exit",
        serde_json::json!({"code":exit.code,"tree_stopped":exit.tree_stopped,"state_released":exit.state_released}),
    )?;
    assert!(exact_program_pids(&program).await?.is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    verify_comparison(
        "upload-drop",
        &core,
        &attempt.receipt,
        &program,
        UpgradeProgramMatch::Target,
        target,
        &requests,
    )
    .await?;
    drop(core);
    let mut updated = ManagedInstance::start(ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
            .expected_sha256(target),
        verysync_sidecar::LocalAbsolutePath::parse(settings.state_directory()).unwrap(),
        crate::test_net::managed_bind_target(settings.state_directory(), settings.management_endpoint())?,
    )?)
    .await?;
    assert_eq!(updated.program_info().version, "v2.33.2");
    assert_eq!(updated.client().instance().device_id, identity);
    let equal = updated
        .run_cli_upgrade(
            KernelUpgradeCommand::Provider,
            Some(&asset),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
        )
        .await?;
    assert!(matches!(
        equal.result,
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(equal.receipt.dispatch(), UpgradeDispatch::Preparing);
    assert_eq!(equal.receipt.outcome(), UpgradeOutcome::NotSubmitted);
    receipt_event(
        "upload-drop",
        "identical-target-control",
        serde_json::json!({"rejected_before_dispatch":true}),
    )?;
    let exit = updated
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    assert!(exact_program_pids(&program).await?.is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    server.finish().await?;
    root.close()?;
    receipt_event(
        "upload-drop",
        "cleanup",
        serde_json::json!({"removed":true,"owned_program_pids":0}),
    )
}
