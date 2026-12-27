#[tokio::test]
async fn native_business_install_timed_out_checkpoint_cannot_replace_the_final_receipt(
) -> TestResult {
    let root = tempfile::Builder::new().prefix("u30s").tempdir()?;
    let (mut core, settings, program) = owned_old(root.path(), true).await?;
    let previous = core.control_generation();
    let digest = hash(&program)?;
    let identity = core.client().instance().device_id.clone();
    let asset = baseline_asset()?;
    let archive =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive missing")?);
    let parsed = crate::setting_dat::read(settings.state_directory())?;
    let key = ApiKey::new(crate::setting_dat::credential(&parsed)?)?;
    let port = settings
        .management_endpoint()
        .http_url()
        .and_then(|url| url.port())
        .ok_or("private port missing")?;
    let native = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let proxy = crate::http_wire::bind().await?;
    let endpoint = ManagementEndpoint::http(&format!("http://{}/", proxy.local_addr()?))?;
    let uploads = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&uploads);
    let mut relay = Server::streaming(proxy, move |mut stream| {
        let seen = seen.clone();
        async move {
            let head = bounded_request_head(&mut stream).await?;
            let upgrade = head.starts_with("POST /rest/system/upgrade/upload ");
            if upgrade {
                seen.fetch_add(1, Ordering::SeqCst);
                return Err("upload reached the witness after a failed write checkpoint".into());
            }
            forward_native_management(stream, native, head, false, "s30-storage").await?;
            Ok(())
        }
    });
    core.reconnect_management(
        ConnectOptions::new(endpoint, key)
            .version_policy(VersionPolicy::AllowUnverified)
            .expected_device_id(identity),
    )
    .await?;

    let prepared = root.path().join("before-upload.json");
    let finished = root.path().join("request-finished.json");
    let (release_late_save, wait_for_release) = std::sync::mpsc::channel();
    let held = Arc::new(Mutex::new(Some(wait_for_release)));
    let (late_saved, confirmed_late) = tokio::sync::oneshot::channel();
    let acknowledged = Arc::new(Mutex::new(Some(late_saved)));
    let began_storage = Arc::new(AtomicBool::new(false));
    let options = OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap()).save_upgrade_checkpoints({
        let prepared = prepared.clone();
        let finished = finished.clone();
        let began_storage = Arc::clone(&began_storage);
        move |checkpoint| {
            let prepared = prepared.clone();
            let finished = finished.clone();
            let held = Arc::clone(&held);
            let acknowledged = Arc::clone(&acknowledged);
            let began_storage = Arc::clone(&began_storage);
            async move {
                let bytes = checkpoint.receipt.encode().map_err(io::Error::other)?;
                match checkpoint.stage {
                    UpgradeCheckpointStage::BeforeUpload => {
                        assert!(!began_storage.swap(true, Ordering::SeqCst));
                        let receiver =
                            held.lock().unwrap().take().ok_or_else(|| {
                                io::Error::other("duplicate pre-upload checkpoint")
                            })?;
                        tokio::task::spawn_blocking(move || {
                            receiver
                                .recv_timeout(Duration::from_secs(45))
                                .map_err(io::Error::other)?;
                            std::fs::write(prepared, bytes)?;
                            let sender = acknowledged
                                .lock()
                                .unwrap()
                                .take()
                                .ok_or_else(|| io::Error::other("duplicate late write"))?;
                            let _ = sender.send(());
                            Ok::<(), io::Error>(())
                        })
                        .await
                        .map_err(io::Error::other)?
                    }
                    UpgradeCheckpointStage::RequestFinished => {
                        tokio::fs::write(finished, bytes).await
                    }
                    _ => Err(io::Error::other("unexpected test checkpoint stage")),
                }
            }
        }
    });
    let result = core.install_kernel_upgrade(verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(), &asset, options);
    let report = tokio::select! {
        result = result => result?,
        end = relay.stopped() => { end?; return Err("private relay finished early".into()); }
    };
    assert_eq!(report.outcome, KernelInstallationOutcome::NotInstalled);
    assert!(began_storage.load(Ordering::SeqCst), "{report:?}");
    assert!(matches!(
        report.installation.result,
        Err(Error::Timeout { operation: "save the private upgrade checkpoint", .. })
    ));
    assert_eq!(
        report.installation.receipt.outcome(),
        UpgradeOutcome::NotSubmitted
    );
    assert_eq!(
        report.installation.receipt.dispatch(),
        UpgradeDispatch::Preparing
    );
    assert!(report.persistence_error.is_none(), "{report:?}");
    assert!(!prepared.exists());
    let original_final_bytes = std::fs::read(&finished)?;
    release_late_save.send(())?;
    tokio::time::timeout(Duration::from_secs(4), confirmed_late).await??;
    assert_eq!(std::fs::read(&finished)?, original_final_bytes);
    assert_ne!(std::fs::read(&prepared)?, original_final_bytes);
    let child = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "upgrade_receipt_native::reopen_private_upgrade_receipt_child",
            "--ignored",
            "--nocapture",
        ])
        .env("VERYSYNC_S30_FINAL_TEST_RECEIPT", &finished)
        .env("VERYSYNC_S30_BEFORE_TEST_RECEIPT", &prepared)
        .output()?;
    assert!(child.status.success());
    assert!(
        std::str::from_utf8(&child.stdout)?.contains("s30-second-process-private-receipts-read")
    );
    assert_eq!(uploads.load(Ordering::SeqCst), 0);
    assert_eq!(core.control_generation(), previous);
    assert_eq!(hash(&program)?, digest);
    let ended = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(ended.tree_stopped && ended.state_released && !ended.forced);
    assert!(exact_program_pids(&program).await?.is_empty());
    relay.finish().await?;
    drop(core);
    root.close()?;
    receipt_event(
        "s30-storage",
        "result-and-cleanup",
        serde_json::json!({
            "upload_requests":0, "prewrite_timed_out":true, "late_write_completed":true,
            "final_receipt_unchanged":true, "second_process_reopened_both_slots":true,
            "owned_program_pids":0, "removed":true
        }),
    )
}

#[test]
#[ignore = "subprocess of the private checkpoint timing fixture"]
fn reopen_private_upgrade_receipt_child() -> TestResult {
    let final_path =
        std::env::var_os("VERYSYNC_S30_FINAL_TEST_RECEIPT").ok_or("missing final fixture")?;
    let before_path =
        std::env::var_os("VERYSYNC_S30_BEFORE_TEST_RECEIPT").ok_or("missing before fixture")?;
    let final_bytes = std::fs::read(final_path)?;
    let final_receipt = UpgradeReceipt::decode(&final_bytes)?;
    let before = UpgradeReceipt::decode(&std::fs::read(before_path)?)?;
    assert_eq!(final_receipt.operation_id(), before.operation_id());
    assert_eq!(final_receipt.dispatch(), UpgradeDispatch::Preparing);
    assert_eq!(final_receipt.outcome(), UpgradeOutcome::NotSubmitted);
    assert_eq!(final_receipt.encode()?, final_bytes);
    let mut malformed: serde_json::Value = serde_json::from_slice(&final_bytes)?;
    malformed["schema_version"] = 77.into();
    assert!(UpgradeReceipt::decode(&serde_json::to_vec(&malformed)?).is_err());
    println!("s30-second-process-private-receipts-read");
    Ok(())
}
