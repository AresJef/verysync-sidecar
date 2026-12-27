#[tokio::test]
#[ignore = "requires the isolated provider-blocked receipt job"]
async fn stopped_cli_blocked_check_preserves_actual_nonzero_exit_with_no_installation() -> TestResult
{
    let root = tempfile::Builder::new().prefix("u1c").tempdir()?;
    let (mut core, settings, program) = owned_old(root.path(), false).await?;
    let digest = hash(&program)?;
    let original = core.client().instance().device_id.clone();
    let ended = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(ended.tree_stopped && ended.state_released && !ended.forced && ended.code == Some(0));
    let before = hash(&settings.state_directory().join("setting.dat"))?;
    let attempt = core
        .run_cli_upgrade(KernelUpgradeCommand::Check, None, verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap())
        .await?;
    let exit = attempt.result?;
    assert_eq!(exit.code, Some(1));
    assert!(!exit.release_unavailable);
    assert_eq!(attempt.receipt.outcome(), UpgradeOutcome::QueryFailed);
    assert_eq!(
        attempt.receipt.dispatch(),
        UpgradeDispatch::CliExited {
            code: Some(1),
            tree_stopped: true
        }
    );
    assert_eq!(attempt.receipt.previous_program_sha256(), Some(digest));
    assert_eq!(hash(&program)?, digest);
    assert_eq!(
        hash(&settings.state_directory().join("setting.dat"))?,
        before
    );
    let refused = core
        .run_cli_upgrade(KernelUpgradeCommand::Provider, None, verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap())
        .await?;
    assert_eq!(refused.receipt.outcome(), UpgradeOutcome::NotSubmitted);
    assert!(matches!(refused.result, Err(Error::ManagedFailure { .. })));
    receipt_event(
        "blocked-cli-check",
        "receipt",
        serde_json::json!({
            "check":attempt.receipt, "provider_after_check":refused.receipt,
            "check_empty_selection": String::from_utf8_lossy(exit.diagnostic.body_bytes()).contains("no version to select"),
            "program_and_configuration_unchanged":true, "no_retry_after_lost_backup_eligibility":true
        }),
    )?;
    core.restart(
        None,
        verysync_sidecar::OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap()),
    )
    .await?
    .transition
    .expect("restart must reach authenticated readiness");
    assert_eq!(core.client().instance().device_id, original);
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    assert!(exact_program_pids(&program).await?.is_empty());
    root.close()?;
    receipt_event(
        "blocked-cli-check",
        "cleanup",
        serde_json::json!({"removed":true,"owned_program_pids":0}),
    )
}
