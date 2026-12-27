#[tokio::test]
async fn native_business_install_exercises_preflight_response_and_live_writer_boundaries(
) -> TestResult {
    const COMPLETE_401: usize = 1;
    const COMPLETE_403: usize = 2;
    const INCOMPLETE_403: usize = 3;
    const ADMISSION_TIMEOUT: usize = 4;
    let root = tempfile::Builder::new().prefix("u30f").tempdir()?;
    let (mut core, settings, executable) = owned_old(root.path(), true).await?;
    let old = hash(&executable)?;
    let native = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        settings
            .management_endpoint()
            .http_url()
            .and_then(|url| url.port())
            .ok_or("missing private fixture port")?,
    ));
    let parsed = crate::setting_dat::read(settings.state_directory())?;
    let key = ApiKey::new(crate::setting_dat::credential(&parsed)?)?;
    let listener = crate::http_wire::bind().await?;
    let proxy = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
    let intercepted_uploads = Arc::new(AtomicUsize::new(0));
    let uploads = intercepted_uploads.clone();
    let held_versions = Arc::new(AtomicUsize::new(0));
    let counted_versions = held_versions.clone();
    let behavior = Arc::new(AtomicUsize::new(0));
    let selected = behavior.clone();
    let service = Server::streaming(listener, move |mut socket| {
        let selected = selected.clone();
        let counted_versions = counted_versions.clone();
        let uploads = uploads.clone();
        async move {
            let head = bounded_request_head(&mut socket).await?;
            let mode = selected.load(Ordering::SeqCst);
            if head.starts_with("GET /rest/system/version ") && mode == ADMISSION_TIMEOUT {
                counted_versions.fetch_add(1, Ordering::SeqCst);
                // Hold the first admission read until the controller closes its timeout.
                let _ = socket.read_u8().await;
                return Ok(());
            }
            if !head.starts_with("POST /rest/system/upgrade/upload ") {
                forward_native_management(socket, native, head, false, "s30-boundaries").await?;
                return Ok(());
            }
            assert!(matches!(mode, COMPLETE_401 | COMPLETE_403 | INCOMPLETE_403));
            uploads.fetch_add(1, Ordering::SeqCst);
            let bytes = fixed_upload_length(&head)?;
            assert_eq!(
                tokio::io::copy(&mut (&mut socket).take(bytes), &mut tokio::io::sink()).await?,
                bytes
            );
            let reply = match mode {
                COMPLETE_401 => {
                    b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"
                        .as_slice()
                }
                COMPLETE_403 => {
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"
                        .as_slice()
                }
                INCOMPLETE_403 => {
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 12\r\n\r\n{"
                        .as_slice()
                }
                _ => unreachable!(),
            };
            socket.write_all(reply).await?;
            crate::test_net::shutdown_best_effort(socket.shutdown().await)?;
            Ok(())
        }
    });
    let identity = core.client().instance().device_id.clone();
    core.reconnect_management(
        ConnectOptions::new(proxy, key)
            .version_policy(VersionPolicy::AllowUnverified)
            .expected_device_id(identity),
    )
    .await?;
    let verified: TestResult = async {
        let target = baseline_asset()?;
        let wrong_target = verysync_sidecar::releases::official_programs()?.into_iter()
            .find(|asset| asset.target().os() != target.target().os())
            .ok_or("nonmatching official profile missing")?;
        let archive = PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive missing")?);
        let bad_file = root.path().join("not-the-pinned-archive.zip");
        std::fs::write(&bad_file, b"deliberately incorrect synthetic ZIP")?;
        for (name, input, selection) in [
            ("wrong-platform", &archive, &wrong_target),
            ("wrong-archive", &bad_file, &target),
        ] {
            let report = core.install_kernel_upgrade(verysync_sidecar::LocalAbsolutePath::parse(input).unwrap(), selection, OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap())).await?;
            assert_eq!(report.installation.receipt.dispatch(), UpgradeDispatch::Preparing);
            assert_eq!(report.installation.receipt.outcome(), UpgradeOutcome::NotSubmitted);
            assert_eq!(report.outcome, KernelInstallationOutcome::NotInstalled);
            assert_eq!(report.admission_attempts, 0);
            assert_eq!(intercepted_uploads.load(Ordering::SeqCst), 0);
            assert_eq!(hash(&executable)?, old);
            receipt_event(name, "before-upload-boundary",
                serde_json::json!({"upload_requests":0,"display":report.to_string(),"old_hash_retained":true}))?;
        }
        behavior.store(ADMISSION_TIMEOUT, Ordering::SeqCst);
        let timeout = core.install_kernel_upgrade(
            verysync_sidecar::LocalAbsolutePath::parse(&archive).unwrap(), &target,
            // The fixed archive and executable must be hashed before this fault
            // can reach the admission read, including on slower ARM64 workers.
            OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(45)).unwrap()).without_read_retry(),
        ).await?;
        assert_eq!(timeout.installation.receipt.dispatch(), UpgradeDispatch::Preparing);
        assert_eq!(timeout.admission_attempts, 1);
        assert_eq!(held_versions.load(Ordering::SeqCst), 1);
        assert!(matches!(timeout.installation.result, Err(Error::Timeout { .. })));
        assert_eq!(intercepted_uploads.load(Ordering::SeqCst), 0);
        receipt_event("s30-preflight-timeout", "before-upload-boundary",
            serde_json::json!({"upload_requests":0,"version_admission_reads":1,"display":timeout.to_string()}))?;

        let mut expected_count = 0;
        for (mode, status, complete) in [
            (COMPLETE_401, 401, true),
            (COMPLETE_403, 403, true),
            (INCOMPLETE_403, 403, false),
        ] {
            behavior.store(mode, Ordering::SeqCst);
            let start = tokio::time::Instant::now();
            let total = Duration::from_secs(45);
            let report = core.install_kernel_upgrade(verysync_sidecar::LocalAbsolutePath::parse(&archive).unwrap(), &target, OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(total).unwrap())).await?;
            let elapsed = start.elapsed();
            expected_count += 1;
            assert_eq!(intercepted_uploads.load(Ordering::SeqCst), expected_count);
            assert_eq!(report.installation.receipt.dispatch(), UpgradeDispatch::Http {status: Some(status), complete});
            assert_eq!(report.installation.receipt.outcome(), if complete { UpgradeOutcome::Rejected } else { UpgradeOutcome::Unknown });
            match (status, complete) {
                (401, true) => assert!(matches!(report.installation.result, Err(Error::Authentication { status: 401, .. }))),
                (403, true) => assert!(matches!(report.installation.result, Err(Error::AccessDenied { .. }))),
                (403, false) => {
                    assert!(matches!(report.installation.result, Err(Error::MutationOutcomeUnknown { .. })));
                    assert!(matches!(report.verification_error, Some(Error::Timeout { .. })));
                    assert_eq!(report.outcome, KernelInstallationOutcome::Unconfirmed);
                    assert!(elapsed >= total - Duration::from_millis(50));
                    assert!(elapsed < total + Duration::from_secs(3));
                }
                _ => unreachable!(),
            }
            assert!(report.original_exit.is_none() && report.disk.is_none());
            assert_eq!(hash(&executable)?, old);
            assert!(!exact_program_pids(&executable).await?.is_empty());
            receipt_event("s30-install-boundaries", "same-caller-response-and-end",
                serde_json::json!({"fixture_response":true,"status":status,"complete":complete,
                    "cumulative_upload_requests":expected_count,"forwarded_upstream_uploads":0,
                    "original_core_alive":true,"old_hash_retained":true,
                    "elapsed_ms":elapsed.as_millis(),"deadline_ms":total.as_millis(),"display":report.to_string()}))?;
        }
        Ok(())
    }.await;
    behavior.store(0, Ordering::SeqCst);
    let stopped = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(stopped.tree_stopped && stopped.state_released && !stopped.forced);
    assert!(exact_program_pids(&executable).await?.is_empty());
    service.finish().await?;
    drop(core);
    root.close()?;
    receipt_event(
        "s30-install-boundaries",
        "cleanup",
        serde_json::json!({"owned_program_pids":0,"normal":true,"removed":true}),
    )?;
    verified
}
