#[tokio::test]
async fn native_same_attempt_observes_previous_after_partial_cli_archive() -> TestResult {
    await_process_observer().await?;
    let root = tempfile::Builder::new().prefix("u2c").tempdir()?;
    let (mut core, settings, program) = owned_old(root.path(), false).await?;
    let identity = core.client().instance().device_id.clone();
    let old = hash(&program)?;
    let fixed = pinned_program()?;
    let target = hash(&fixed)?;
    let asset = baseline_asset()?;
    std::fs::write(
        program.with_file_name("retained-s29.txt"),
        b"s29 synthetic old sample",
    )?;
    let premature = core
        .run_cli_upgrade(KernelUpgradeCommand::Provider, None, verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap())
        .await?;
    assert_eq!(premature.receipt.outcome(), UpgradeOutcome::NotSubmitted);
    assert_eq!(premature.receipt.dispatch(), UpgradeDispatch::Preparing);
    assert!(matches!(
        premature.result,
        Err(Error::ManagedFailure { .. })
    ));
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));

    let file =
        std::fs::read(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive missing")?)?;
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&file)),
        asset.archive_sha256()
    );
    let archive = asset.archive_filename().to_owned();
    let listener = crate::http_wire::bind().await?;
    let url = url::Url::parse(&format!("http://{}/{}", listener.local_addr()?, archive))?;
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    let file = Arc::new(file);
    let server = Server::streaming(listener, move |mut stream| {
        let (file, archive, counted) = (file.clone(), archive.clone(), counted.clone());
        async move {
            assert!(bounded_request_head(&mut stream)
                .await?
                .starts_with(&format!("GET /{archive} ")));
            assert_eq!(counted.fetch_add(1, Ordering::SeqCst), 0);
            receipt_event(
                "cli-partial",
                "archive-get",
                serde_json::json!({"partial_bytes":65536}),
            )?;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        file.len()
                    )
                    .as_bytes(),
                )
                .await?;
            stream.write_all(&file[..65536]).await?;
            let mut byte = [0];
            match stream.read(&mut byte).await {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) => {}
                other => {
                    return Err(format!(
                        "expected the original partial archive stream to close: {other:?}"
                    )
                    .into())
                }
            }
            receipt_event(
                "cli-partial",
                "archive-closed",
                serde_json::json!({"complete": false}),
            )?;
            Ok(())
        }
    });
    receipt_event(
        "cli-partial",
        "before-dispatch",
        serde_json::json!({"old_sha256":hex(old), "target_sha256":hex(target), "owned_device":identity}),
    )?;
    let attempt = core
        .run_cli_upgrade(
            KernelUpgradeCommand::FromUrl(verysync_sidecar::admin::HttpUrl::parse(url.as_str())?),
            Some(&asset),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap(),
        )
        .await?;
    let error = attempt
        .result
        .expect_err("partial archive unexpectedly produced CLI completion");
    assert!(
        matches!(error, Error::MutationOutcomeUnknown { .. }),
        "expected a contained modifying CLI timeout: error={error:?}, receipt={:?}",
        attempt.receipt
    );
    assert_eq!(attempt.receipt.dispatch(), UpgradeDispatch::CliStarted);
    assert_eq!(attempt.receipt.previous_program_sha256(), Some(old));
    assert_eq!(attempt.receipt.target_program_sha256(), Some(target));
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    original_receipt("cli-partial", &attempt.receipt, &error)?;
    verify_comparison(
        "cli-partial",
        &core,
        &attempt.receipt,
        &program,
        UpgradeProgramMatch::Previous,
        old,
        &requests,
    )
    .await?;
    assert!(exact_program_pids(&program).await?.is_empty());

    let locked = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(core.state_directory().join(".verysync-sidecar-lease"))?;
    std::fs::File::try_lock(&locked)?;
    let busy = core
        .observe_upgrade_program(&attempt.receipt, verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap())
        .await?;
    assert_eq!(
        busy.comparison,
        UpgradeProgramMatch::Unconfirmed(UpgradeProgramUncertainty::WriterNotFinished)
    );
    std::fs::File::unlock(&locked)?;
    drop(locked);
    receipt_event(
        "cli-partial",
        "busy-writer-control",
        serde_json::json!({"rejected":true}),
    )?;
    // Deliberate negative changes are confined to this fixture after the
    // original case. The original receipt is reused without any upgrade call.
    drop(std::fs::File::open(&program)?);
    let saved = program.with_file_name("original-s29-program");
    std::fs::rename(&program, &saved)?;
    for (present, expected) in [
        (
            false,
            UpgradeProgramMatch::Unconfirmed(UpgradeProgramUncertainty::FileUnverified),
        ),
        (true, UpgradeProgramMatch::Other),
    ] {
        if present {
            std::fs::write(&program, b"synthetic third program content")?;
        }
        let observed = core
            .observe_upgrade_program(&attempt.receipt, verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
            .await?;
        assert_eq!(observed.comparison, expected);
        receipt_event(
            "cli-partial",
            "unconfirmed-control",
            serde_json::json!({
                "present":present, "comparison":format!("{:?}", observed.comparison), "operation_id":observed.operation_id
            }),
        )?;
    }
    std::fs::remove_file(&program)?;
    std::fs::rename(saved, &program)?;
    core.restart(
        None,
        verysync_sidecar::OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap()),
    )
    .await?
    .transition
    .expect("restart must reach authenticated readiness");
    assert_eq!(core.client().instance().device_id, identity);
    let changed = core
        .observe_upgrade_program(&attempt.receipt, verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap())
        .await?;
    assert_eq!(
        changed.comparison,
        UpgradeProgramMatch::Unconfirmed(UpgradeProgramUncertainty::OwnerChanged)
    );
    receipt_event(
        "cli-partial",
        "changed-owner-control",
        serde_json::json!({"rejected":true}),
    )?;
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    assert!(exact_program_pids(&program).await?.is_empty());
    assert_eq!(hash(&program)?, old);
    assert_eq!(
        std::fs::canonicalize(core.state_directory())?,
        std::fs::canonicalize(settings.state_directory())?
    );
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(server.finish().await?, 1);
    root.close()?;
    receipt_event(
        "cli-partial",
        "cleanup",
        serde_json::json!({"removed":true,"owned_program_pids":0}),
    )
}
