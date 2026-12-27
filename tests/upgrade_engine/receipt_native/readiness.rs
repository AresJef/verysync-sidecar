#[tokio::test]
async fn native_business_upgrade_and_ready_reuses_owned_data_and_same_device() -> TestResult {
    let root = tempfile::Builder::new().prefix("u30r").tempdir()?;
    let (mut core, _, program) = owned_old(root.path(), true).await?;
    let previous = core.control_generation();
    let device = core.client().instance().device_id.clone();
    let target = baseline_asset()?;
    let archive =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive missing")?);
    let path = root.path().join("retained");
    std::fs::create_dir(&path)?;
    let sample = path.join("synthetic.bin");
    std::fs::write(&sample, b"owned upgrade data on disk")?;
    let saved = hash(&sample)?;
    let id = FolderId::parse("s30-upgrade-retained")?;
    core.client()
        .folders()
        .create(&CreateFolderOptions::new(
            id.clone(),
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&path).unwrap()),
        ))
        .await?;
    let before = core.client().folders().get(&id).await?;
    let prep_file = root.path().join("prepared-storage-1.json");
    let path_for_storage = prep_file.clone();
    let options = OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(45)).unwrap()).save_upgrade_checkpoints(
        move |checkpoint| {
            let output = path_for_storage.clone();
            async move {
                match checkpoint.stage {
                    UpgradeCheckpointStage::BeforeUpload => {
                        let bytes = checkpoint.receipt.encode().map_err(io::Error::other)?;
                        tokio::fs::write(output, bytes).await
                    }
                    UpgradeCheckpointStage::RequestFinished => Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "synthetic final receipt storage refusal",
                    )),
                    _ => Err(io::Error::other("unexpected test checkpoint stage")),
                }
            }
        },
    );
    let report = core
        .upgrade_kernel_and_wait_ready(verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(), &target, options.clone())
        .await?;
    assert_eq!(report.outcome, KernelReadinessOutcome::Ready, "{report:?}");
    assert!(report.sdk_start_attempted);
    assert_eq!(
        report.installation.outcome,
        KernelInstallationOutcome::Installed
    );
    assert!(matches!(
        report.installation.persistence_error,
        Some(Error::CallbackFailed { .. })
    ));
    let durable = UpgradeReceipt::decode(&std::fs::read(&prep_file)?)?;
    assert_eq!(
        durable.operation_id(),
        report.installation.installation.receipt.operation_id()
    );
    assert_eq!(durable.dispatch(), UpgradeDispatch::Preparing);
    assert_eq!(
        report.installation.installation.receipt.outcome(),
        UpgradeOutcome::Acknowledged
    );
    let transition = report
        .transition
        .ok_or("missing authenticated transition")?;
    assert!(transition.previous_exit.tree_stopped && transition.previous_exit.state_released);
    assert_eq!(transition.current_program.sha256, hash(&pinned_program()?)?);
    assert_eq!(hash(&program)?, transition.current_program.sha256);
    assert_ne!(core.control_generation(), previous);
    assert_eq!(core.client().instance().device_id, device);
    assert_eq!(
        core.client().version().await?.version,
        target.version().as_str()
    );
    let after = core.client().folders().get(&id).await?;
    assert_eq!(after.id, before.id);
    assert_eq!(after.path, before.path);
    assert_eq!(hash(&sample)?, saved);
    let ready = core.control_generation();
    let zero = core
        .upgrade_kernel_and_wait_ready(
            verysync_sidecar::LocalAbsolutePath::parse(root.path().join("unneeded-archive.zip")).unwrap(),
            &target,
            OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(45)).unwrap()),
        )
        .await?;
    assert_eq!(zero.outcome, KernelReadinessOutcome::AlreadyReady);
    assert_eq!(
        zero.installation.installation.receipt.dispatch(),
        UpgradeDispatch::Preparing
    );
    assert!(!zero.sdk_start_attempted);
    assert_eq!(core.control_generation(), ready);
    let ended = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(ended.tree_stopped && ended.state_released && !ended.forced);
    assert!(exact_program_pids(&program).await?.is_empty());
    drop(core);
    root.close()?;
    receipt_event(
        "s30-ready",
        "result-and-cleanup",
        serde_json::json!({
            "disk_target":true, "authenticated_target_generation":true, "original_device":true,
            "folder_and_bytes_retained":true, "already_ready_without_upload_or_restart":true,
            "original_native_exit":transition.previous_exit.code, "sdk_start_attempted":true,
        "final_storage_failure_separate_from_installed_and_ready":true,
            "owned_program_pids":0, "removed":true
        }),
    )
}

#[tokio::test]
async fn native_business_upgrade_preserves_verified_disk_when_readiness_admission_fails(
) -> TestResult {
    const PRIVATE_CONFLICT: &[u8] = b"fixture_only: do not replace unknown application settings\n";
    let root = tempfile::Builder::new().prefix("u30g").tempdir()?;
    let (mut core, settings, executable) =
        owned_old_with_app_settings(root.path(), true, true).await?;
    let state = settings.state_directory();
    let prepared = state.join("appconf.yaml");
    assert!(std::fs::read(&prepared)?.starts_with(b"verysync:"));
    let retained = root.path().join("retained.txt");
    std::fs::write(&retained, b"synthetic bytes preserved on startup refusal")?;
    let before = hash(&retained)?;
    let controlled_path = prepared.clone();
    let opts =
        OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(45)).unwrap()).save_upgrade_checkpoints(move |stage| {
            let controlled_path = controlled_path.clone();
            async move {
                if stage.stage == UpgradeCheckpointStage::RequestFinished {
                    tokio::fs::write(controlled_path, PRIVATE_CONFLICT).await?;
                }
                Ok::<_,std::io::Error>(())
            }
        });
    let target = baseline_asset()?;
    let archive =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive missing")?);
    let report = core
        .upgrade_kernel_and_wait_ready(verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(), &target, opts)
        .await?;
    assert_eq!(
        report.outcome,
        KernelReadinessOutcome::InstalledReadinessUnconfirmed,
        "{report:?}"
    );
    assert_eq!(
        report.installation.outcome,
        KernelInstallationOutcome::Installed
    );
    assert_eq!(
        report.installation.installation.receipt.outcome(),
        UpgradeOutcome::Acknowledged
    );
    assert!(report.sdk_start_attempted && report.transition.is_none());
    assert!(
        matches!(&report.readiness_error, Some(Error::ManagedFailure { reason, .. }) if reason.contains("app settings are not a known library-generated file"))
    );
    let verified_digest = hash(&pinned_program()?)?;
    assert_eq!(
        report
            .installation
            .disk
            .as_ref()
            .and_then(|d| d.current_sha256),
        Some(verified_digest)
    );
    assert_eq!(hash(&executable)?, verified_digest);
    assert_eq!(hash(&retained)?, before);
    assert_eq!(std::fs::read(prepared)?, PRIVATE_CONFLICT);
    let ended = report
        .installation
        .original_exit
        .as_ref()
        .ok_or("no original exit")?;
    assert!(ended.tree_stopped && ended.state_released && !ended.forced);
    assert!(exact_program_pids(&executable).await?.is_empty());
    let receipt = serde_json::json!({
        "verified_target_sha256":hex(verified_digest),
        "original_ended":ended.code,"ready":false,"sdk_entered_startup":true,
        "readiness_error":report.readiness_error.as_ref().map(ToString::to_string),
        "report":report.to_string(),"files_and_application_settings_preserved":true,
        "owned_program_pids":0,"removed":true
    });
    drop(core);
    root.close()?;
    receipt_event(
        "s30-start-refusal",
        "disk-verified-before-startup-refusal",
        receipt,
    )
}
