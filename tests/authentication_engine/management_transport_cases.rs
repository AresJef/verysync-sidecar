//! Actual TLS and explicit proxy behavior against a separate official core.
use super::*;
#[cfg(unix)]
use verysync_sidecar::admin::GuiSocketPermissions;
use verysync_sidecar::{admin::GuiListenAddress, admin::GuiListenerPatch};
#[path = "../common/management_service.rs"]
mod management_service;

#[cfg(feature = "tls")]
#[tokio::test]
async fn trusted_management_tls_and_explicit_proxies_preserve_authentication_and_real_data(
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-management-tls-")
        .tempdir()?
        .keep();
    let defaults = options(&root.join("core"))?;
    let listener = crate::test_net::bind_loopback_excluding_default()?;
    let address = listener.local_addr()?;
    drop(listener);
    let mut core = ManagedInstance::start(
        ManagedOptions::new(
            defaults.program().clone(),
            verysync_sidecar::LocalAbsolutePath::parse(defaults.state_directory()).unwrap(),
            verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
                endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(
                    ManagementEndpoint::http(&format!("http://{address}/"))?,
                )
                .unwrap(),
                local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
            },
        )?
        .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap()),
    )
    .await?;
    let identity = core.client().instance().device_id.clone();
    let key = core
        .client()
        .admin()
        .gui_authentication()
        .await?
        .api_key()?;
    let credentials =
        GuiCredentials::new("synthetic-management-gui", "synthetic-private-gui-password")?;
    core.client()
        .admin()
        .set_local_gui_credentials(
            &credentials,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    let mut peer =
        management_service::ManagementService::start(&root.join("peer"), address.port())?;
    let endpoint = peer.endpoint(true)?;
    let options =
        || ConnectOptions::new(endpoint.clone(), key.clone()).expected_device_id(identity.clone());
    let assert_certificate_rejected = |result: Result<Client>| {
        assert!(matches!(
            &result,
            Err(error @ Error::TlsCertificateRejected { source, .. })
                if error.stage() == verysync_sidecar::operation::ErrorStage::Verify
                    && matches!(source.as_ref(), Error::Transport { .. })
        ));
    };
    assert_certificate_rejected(Client::connect(options()).await);
    let trust = ManagementTransport::default().trusted_certificates_pem(&peer.pem()?)?;
    assert_certificate_rejected(
        Client::connect(
            ConnectOptions::new(peer.endpoint(false)?, key.clone()).transport(trust.clone()),
        )
        .await,
    );
    assert!(!peer
        .observations()?
        .iter()
        .any(|v| v["operation"] == "http_forward"));
    let secure = Client::connect(options().transport(trust.clone())).await?;
    assert_eq!(secure.system_status().await?.device_id, identity);
    let data = root.join("synthetic-files");
    std::fs::create_dir(&data)?;
    let sentinel = data.join("retained.txt");
    std::fs::write(&sentinel, b"TLS management retains exact synthetic bytes")?;
    let folder = FolderId::parse("synthetic-tls-management")?;
    let created = secure
        .folders()
        .create(
            &CreateFolderOptions::new(
                folder.clone(),
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(data).unwrap()),
            )
            .paused(true),
        )
        .await?;
    assert_eq!(created.id, folder);
    assert!(created.paused);
    assert!(core.client().folders().get(&folder).await?.paused);
    for (encrypted_target, encrypted_proxy) in [(false, false), (true, false), (true, true)] {
        let target = if encrypted_target {
            endpoint.clone()
        } else {
            core.client().endpoint().clone()
        };
        let transport = if encrypted_proxy {
            ManagementTransport::default().trusted_certificate_der(&peer.der()?)?
        } else {
            trust.clone()
        }
        .proxy(peer.proxy(encrypted_proxy)?);
        let before = peer
            .observations()?
            .iter()
            .filter(|v| v["operation"] == "proxy_auth" && v["matched"] == true)
            .count();
        let client = Client::connect(
            ConnectOptions::new(target, key.clone())
                .expected_device_id(identity.clone())
                .transport(transport),
        )
        .await?;
        assert_eq!(client.system_status().await?.device_id, identity);
        let reconnected = client.admin().reconnect_with_api_key(key.clone()).await?;
        assert!(reconnected.folders().get(&folder).await?.paused);
        let after = peer
            .observations()?
            .iter()
            .filter(|v| v["operation"] == "proxy_auth" && v["matched"] == true)
            .count();
        assert!(
            after > before,
            "explicit proxy did not observe management traffic"
        );
    }
    let before = peer
        .observations()?
        .iter()
        .filter(|v| v["operation"] == "http_forward")
        .count();
    let rejected = ManagementTransport::default().proxy(
        peer.proxy(false)?
            .basic_auth("isolated-proxy-user", "wrong-private-proxy-password")?,
    );
    assert!(Client::connect(
        ConnectOptions::new(core.client().endpoint().clone(), key.clone()).transport(rejected)
    )
    .await
    .is_err());
    let after = peer
        .observations()?
        .iter()
        .filter(|v| v["operation"] == "http_forward")
        .count();
    assert_eq!(
        before, after,
        "failed proxy authentication forwarded or fell back"
    );
    let redirected = Client::connect(
        ConnectOptions::new(peer.redirect_endpoint()?, key.clone()).transport(trust.clone()),
    )
    .await;
    assert!(redirected.is_err());
    assert!(peer
        .observations()?
        .iter()
        .any(|v| v["operation"] == "redirect"));
    let session = GuiSession::login(
        GuiLoginOptions::new(endpoint, credentials)
            .expected_device_id(identity.clone())
            .transport(trust.proxy(peer.proxy(true)?)),
    )
    .await?;
    assert_eq!(session.system_status().await?.device_id, identity);
    assert!(session.logout().await?.session_rejected);
    assert!(
        secure
            .folders()
            .remove_keep_files(&folder)
            .await?
            .configuration_absent
    );
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"TLS management retains exact synthetic bytes"
    );
    let observations = peer.observations()?;
    assert!(observations
        .iter()
        .any(|v| v["operation"] == "proxy_auth" && v["matched"] == false));
    assert!(observations.iter().any(|v| v["role"] == "https_proxy"
        && v["operation"] == "connect_complete"
        && v["bytes"].as_u64().is_some_and(|n| n > 0)));
    for v in observations
        .iter()
        .filter(|v| v["operation"] == "http_forward")
    {
        assert_eq!(v["forwarded_proxy_authorization"], false);
        assert_eq!(v["target_authorization"], false);
        if v["role"] == "origin" {
            assert_eq!(v["received_proxy_authorization"], false);
        }
    }
    peer.stop()?;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    println!("native_management_tls_effects=24 tls_frontend=controlled_reverse_proxy real_core_backend=true system_trust_unchanged=true helper_platform={}", peer.python_platform);
    Ok(())
}

async fn connect_listener(options: ConnectOptions) -> TestResult<Client> {
    Ok(tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match Client::connect(options.clone()).await {
                Ok(client) => return Ok::<_, Error>(client),
                Err(Error::Transport { .. } | Error::Timeout { .. }) => {
                    tokio::time::sleep(Duration::from_millis(25)).await
                }
                Err(error) => return Err(error),
            }
        }
    })
    .await??)
}

async fn exact_owned_listener_snapshot() -> TestResult<serde_json::Value> {
    let python = crate::test_scripts::explicit_python()
        .ok_or("explicit private listener observer Python required")?;
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(python)
            .arg(crate::test_scripts::directory().join("verify-owned-processes.py"))
            .arg("list-owned-listeners")
            .output()
    })
    .await??;
    if !output.status.success() || output.stdout.len() > 8192 {
        return Err("bounded exact owned-listener observation failed".into());
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let rows = value["tcp_listeners"]
        .as_array()
        .ok_or("exact owned-listener array absent")?;
    if rows.iter().any(|row| {
        row["pid"].as_u64().is_none()
            || row["address"].as_str().is_none()
            || row["port"].as_u64().is_none_or(|port| port > 65535)
    }) {
        return Err("exact owned-listener observation has invalid rows".into());
    }
    Ok(value)
}

#[tokio::test]
async fn native_listener_tls_address_and_disable_limit_preserve_explicit_owner_control(
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-listener-")
        .tempdir()?
        .keep();
    let base = options(&root.join("core"))?;
    let listener = crate::test_net::bind_loopback_excluding_default()?;
    let initial = listener.local_addr()?;
    drop(listener);
    let selected = ManagedOptions::new(
        base.program().clone(),
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(ManagementEndpoint::http(
                &format!("http://{initial}/"),
            )?)
            .unwrap(),
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )?;
    let mut core = ManagedInstance::start(selected.clone()).await?;
    let id = core.client().instance().device_id.clone();
    let key = core
        .client()
        .admin()
        .gui_authentication()
        .await?
        .api_key()?;
    let before = core
        .client()
        .admin()
        .configuration()
        .await?
        .native_document()["gui"]
        .clone();
    let sentinel = root.join("sentinel.bin");
    std::fs::write(&sentinel, b"native listener changes retain caller data")?;
    let mut certificates =
        management_service::ManagementService::start(&root.join("peer"), initial.port())?;
    let ca = certificates.pem()?;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    std::fs::write(
        core.state_directory().join("https-cert.pem"),
        std::fs::read(root.join("peer/server.pem"))?,
    )?;
    std::fs::write(
        core.state_directory().join("https-key.pem"),
        std::fs::read(root.join("peer/server.key"))?,
    )?;
    certificates.stop()?;
    crate::lifecycle::restart(&mut core).await?;
    let listener = crate::test_net::bind_loopback_excluding_default()?;
    let changed = listener.local_addr()?;
    drop(listener);
    let tls_patch = GuiListenerPatch::default()
        .address(GuiListenAddress::tcp(&changed.to_string())?)
        .use_tls(true);
    let update = match core
        .client()
        .admin()
        .execute_gui_listener_change(
            core.client()
                .admin()
                .prepare_gui_listener_change(&tls_patch)?,
            None,
        )
        .await
        .result
    {
        Ok(receipt) => {
            assert_eq!(
                receipt.previous_configuration.address.tcp_authority(),
                Some(initial.to_string().as_str())
            );
            Some(receipt)
        }
        Err(error @ Error::MutationOutcomeUnknown { .. }) => {
            eprintln!("native_gui_listener_tls_request={error}");
            None
        }
        Err(error) => return Err(error.into()),
    };
    println!("native_gui_listener_stage=tls_reconnect");
    let tls_options = ConnectOptions::new(
        ManagementEndpoint::http(&format!("https://localhost:{}/", changed.port()))?,
        key.clone(),
    )
    .expected_device_id(id.clone())
    .transport(ManagementTransport::default().trusted_certificates_pem(&ca)?);
    let tls =
        connect_listener(tls_options.clone().request_timeout(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
        ))
        .await?;
    let readback = tls.admin().gui_listener().await?;
    assert_eq!(
        readback.address.tcp_authority(),
        Some(changed.to_string().as_str())
    );
    assert!(readback.use_tls);
    if let Some(receipt) = update {
        assert!(receipt.requested_fields_match(&readback));
    }
    assert_eq!(tls.system_status().await?.device_id, id);
    println!("native_gui_listener_stage=http_restore");
    let initial_guard = std::net::TcpListener::bind(initial)?;
    drop(initial_guard);
    let mut omit_reply = if std::env::var_os("VERYSYNC_TEST_GUI_RESTORE_LOST_REPLY").as_deref()
        == Some(std::ffi::OsStr::new("isolated-native-case"))
    {
        Some(
            management_service::ManagementService::start_with_lost_gui_reply(
                &root.join("lost-reply-peer"),
                changed.port(),
                &ca,
            )?,
        )
    } else {
        None
    };
    let restore_options = if let Some(peer) = &omit_reply {
        let options = ConnectOptions::new(peer.endpoint(true)?, key.clone())
            .expected_device_id(id.clone())
            .transport(ManagementTransport::default().trusted_certificates_pem(&peer.pem()?)?);
        connect_listener(options.clone().request_timeout(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
        ))
        .await?;
        options
    } else {
        tls_options
    };
    let request_client =
        Client::connect(restore_options.request_timeout(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await?;
    let restore_patch = GuiListenerPatch::default()
        .address(GuiListenAddress::tcp(&initial.to_string())?)
        .use_tls(false);
    let restore = match request_client
        .admin()
        .execute_gui_listener_change(
            request_client
                .admin()
                .prepare_gui_listener_change(&restore_patch)?,
            None,
        )
        .await
        .result
    {
        Ok(receipt) => Some(receipt),
        Err(error @ Error::MutationOutcomeUnknown { .. }) => {
            // The previous listener can close before sending its reply. Resolve
            // this single attempt through the selected endpoint and exact state.
            eprintln!("native_gui_listener_restore_request={error}");
            None
        }
        Err(error) => return Err(error.into()),
    };
    if let Some(peer) = &mut omit_reply {
        assert!(
            restore.is_none(),
            "the test origin must omit the native reply"
        );
        let observations = peer.observations()?;
        let omitted: Vec<_> = observations
            .iter()
            .filter(|record| record["operation"] == "gui_listener_reply_omitted")
            .collect();
        let patches = observations
            .iter()
            .filter(|record| record["method"] == "PATCH")
            .count();
        assert_eq!(omitted.len(), 1);
        assert_eq!(patches, 1, "the native operation must not be replayed");
        peer.stop()?;
        println!("native_gui_listener_single_reply_omitted=true");
    }
    let http = connect_listener(
        ConnectOptions::new(core.client().endpoint().clone(), key.clone())
            .expected_device_id(id.clone())
            .request_timeout(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
            ),
    )
    .await?;
    let readback = http.admin().gui_listener().await?;
    assert_eq!(
        readback.address.tcp_authority(),
        Some(initial.to_string().as_str())
    );
    assert!(!readback.use_tls);
    assert_eq!(http.system_status().await?.device_id, id);
    if let Some(receipt) = &restore {
        assert!(receipt.requested_fields_match(&readback));
    }
    assert!(
        http.admin().configuration().await?.native_document()["gui"] == before,
        "listener update changed unrelated GUI configuration"
    );
    println!(
        "native_gui_listener_restore_verified acknowledgement_received={} exact_readback_and_identity=true",
        restore.is_some()
    );
    println!("native_gui_listener_stage=disable_management");
    let managed_root = u64::from(core.process_id());
    let before_disable = exact_owned_listener_snapshot().await?;
    // ManagedInstance owns the monitor and its worker tree. The worker, not
    // necessarily the monitor PID, owns the native GUI listening socket. This
    // sequential case starts from an empty exact-image inventory.
    let owned_tree_listening = |snapshot: &serde_json::Value| -> TestResult<bool> {
        let pids = snapshot["pids"]
            .as_array()
            .ok_or("exact owned-image inventory absent")?;
        if !pids.iter().any(|pid| pid.as_u64() == Some(managed_root)) {
            return Err("managed monitor missing from exact owned-image inventory".into());
        }
        let rows = snapshot["tcp_listeners"]
            .as_array()
            .ok_or("exact owned-listener array absent")?;
        Ok(rows.iter().any(|row| {
            pids.contains(&row["pid"]) && row["port"].as_u64() == Some(u64::from(initial.port()))
        }))
    };
    assert!(
        owned_tree_listening(&before_disable)?,
        "owned listener must be observed before the request"
    );
    let disabled = http
        .admin()
        .execute_gui_listener_change(
            http.admin()
                .prepare_gui_listener_change(&GuiListenerPatch::default().enabled(false))?,
            None,
        )
        .await
        .result;
    if let Err(error) = &disabled {
        let (uncertain, cause) = match error {
            verysync_sidecar::Error::MutationOutcomeUnknown { source, .. } => {
                (true, source.as_ref())
            }
            other => (false, other),
        };
        let category = match cause {
            verysync_sidecar::Error::Transport { source, .. } => serde_json::json!({
                "kind":"transport", "transport_kind":format!("{:?}",source.transport_kind()),"status":cause.http_status()}),
            verysync_sidecar::Error::Http { response, .. }
            | verysync_sidecar::Error::Api { response, .. }
            | verysync_sidecar::Error::InvalidResponse {
                response: Some(response),
                ..
            } => serde_json::json!({
                "kind":"native-response", "status":response.status(), "body_bytes":response.body_bytes().len()}),
            _ => serde_json::json!({"kind":"other"}),
        };
        println!(
            "native GUI disable failure classification: {}",
            serde_json::json!({
            "uncertain":uncertain,"cause":category,"original_error_retained":true,
            "retry_or_reconnect_performed":false})
        );
    }
    let disabled = disabled?;
    assert!(disabled.previous_configuration.enabled);
    // The fixed core does not guarantee live disable. Observe its actual state
    // without binding, connecting, retrying the PATCH or stopping it implicitly.
    let observation_started = tokio::time::Instant::now();
    let mut passive_samples = 0;
    let mut samples_with_owned_listener = 0;
    println!("native_gui_listener_stage=observe_stored_disable_limit_without_endpoint_probe");
    while observation_started.elapsed() < Duration::from_secs(8) {
        let snapshot = exact_owned_listener_snapshot().await?;
        passive_samples += 1;
        samples_with_owned_listener += usize::from(owned_tree_listening(&snapshot)?);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(passive_samples > 0);
    let persisted = crate::setting_dat::read(core.state_directory())?;
    assert_eq!(persisted["4"]["1"].as_bool(), Some(false));
    let owner_exit_ready = {
        use std::{future::Future, task::Poll};
        let mut wait = Box::pin(core.wait_for_exit());
        std::future::poll_fn(|context| {
            Poll::Ready(matches!(wait.as_mut().poll(context), Poll::Ready(_)))
        })
        .await
    };
    assert!(
        !owner_exit_ready,
        "a stored disable must not be treated as process exit"
    );
    println!(
        "native_gui_stored_disable_contract: {}",
        serde_json::json!({
            "acknowledged_single_request":true, "persisted_gui_enabled":false,
            "runtime_hot_disable_supported":false, "passive_observation_seconds":8,
            "passive_samples":passive_samples,
            "samples_with_exact_owned_tree_listener":samples_with_owned_listener,
            "no_address_reservation_or_endpoint_probe_after_request":true,
            "owner_exit_report_ready":owner_exit_ready,
            "raw_pids_addresses_and_paths_omitted":true
        })
    );
    println!("native_gui_listener_stage=explicit_force_cleanup");
    // Explicit forced cleanup is the caller's separate choice, never a listener
    // write fallback. It must still stop and release the exact owned process tree.
    let forced = core
        .force_stop(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap())
        .await?;
    assert!(forced.forced && forced.tree_stopped && forced.state_released);
    core = ManagedInstance::start(selected).await?;
    assert!(core.client().admin().gui_listener().await?.enabled);
    assert_eq!(core.client().instance().device_id, id);
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"native listener changes retain caller data"
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    println!("native_gui_listener_effects=18 direct_native_tls=true stored_disable_verified=true runtime_hot_disable_supported=false passive_observation_without_address_reservation=true disable_is_not_process_exit=true explicit_force_cleanup_separate=true");
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn native_gui_socket_modes_are_observed_on_the_actual_owned_socket() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new()
        .prefix("vs-mode-")
        .tempdir()?
        .keep();
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let id = core.client().instance().device_id.clone();
    let key = core
        .client()
        .admin()
        .gui_authentication()
        .await?
        .api_key()?;
    let before = core.client().admin().gui_listener().await?;
    let original_gui = core
        .client()
        .admin()
        .configuration()
        .await?
        .native_document()["gui"]
        .clone();
    let path = core.state_directory().join("gui.sock");
    // Both names are known local paths in this owned fixture. Keep the native
    // configuration spelling intact; compare filesystem identity via Path APIs.
    let reported = std::path::Path::new(
        before
            .address
            .socket_path()
            .ok_or("native socket path missing")?
            .to_protocol()?,
    );
    assert_eq!(
        std::fs::canonicalize(reported)?,
        std::fs::canonicalize(&path)?
    );
    let mode = std::fs::metadata(&path)?.permissions().mode() & 0o7777;
    for permissions in [
        GuiSocketPermissions::Mode(0o600),
        GuiSocketPermissions::Mode(0o660),
        before.unix_socket_permissions,
    ] {
        let mut expected_gui = original_gui.clone();
        expected_gui["unixSocketPermissions"] = match &permissions {
            GuiSocketPermissions::Mode(value) => format!("{value:04o}").into(),
            GuiSocketPermissions::NativeDefault => "".into(),
            _ => return Err("unexpected requested native socket mode".into()),
        };
        let result = core
            .client()
            .admin()
            .execute_gui_listener_change(
                core.client().admin().prepare_gui_listener_change(
                    &GuiListenerPatch::default().unix_socket_permissions(permissions.clone()),
                )?,
                None,
            )
            .await
            .result;
        let update = match result {
            Ok(update) => Some(update),
            Err(Error::MutationOutcomeUnknown { source, .. })
                if matches!(*source, Error::Transport { .. } | Error::Timeout { .. }) =>
            {
                // Replacing this very socket can close the PATCH response. Keep
                // that outcome unknown; only explicit read-only reconciliation
                // below can establish the requested configuration and file mode.
                let cause = if matches!(*source, Error::Timeout { .. }) {
                    "timeout"
                } else {
                    "transport"
                };
                println!("native_gui_socket_write_ack=unknown cause={cause} write_retried=false");
                None
            }
            Err(error) => return Err(error.into()),
        };
        let client = connect_listener(
            ConnectOptions::new(core.client().endpoint().clone(), key.clone())
                .expected_device_id(id.clone())
                .request_timeout(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
                ),
        )
        .await?;
        let actual = client.admin().gui_listener().await?;
        assert_eq!(actual.unix_socket_permissions, permissions);
        if let Some(update) = update {
            assert!(update.requested_fields_match(&actual));
        }
        assert!(
            client.admin().configuration().await?.native_document()["gui"] == expected_gui,
            "socket mode write changed unrelated GUI configuration"
        );
        let expected = match actual.unix_socket_permissions {
            GuiSocketPermissions::Mode(v) => u32::from(v),
            GuiSocketPermissions::NativeDefault => mode,
            _ => return Err("unexpected native socket mode".into()),
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if std::fs::metadata(&path)?.permissions().mode() & 0o7777 == expected {
                    return Ok::<_, std::io::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await??;
    }
    assert_eq!(core.client().system_status().await?.device_id, id);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    println!("native_gui_socket_mode_effects=8");
    Ok(())
}

#[tokio::test]
async fn owned_https_adoption_restart_and_existing_connection_retain_identity_and_trust(
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-owned-tls-")
        .tempdir()?
        .keep();
    let base = options(&root.join("core"))?;
    let listener = crate::test_net::bind_loopback_excluding_default()?;
    let initial = listener.local_addr()?;
    drop(listener);
    let base = ManagedOptions::new(
        base.program().clone(),
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(ManagementEndpoint::http(
                &format!("http://{initial}/"),
            )?)
            .unwrap(),
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )?;
    let mut core = ManagedInstance::start(base.clone()).await?;
    let id = core.client().instance().device_id.clone();
    let key = core
        .client()
        .admin()
        .gui_authentication()
        .await?
        .api_key()?;
    let sentinel = root.join("sentinel.bin");
    std::fs::write(&sentinel, b"owned HTTPS transitions retain original data")?;
    let mut certificates =
        management_service::ManagementService::start(&root.join("peer"), initial.port())?;
    let trust = ManagementTransport::default().trusted_certificates_pem(&certificates.pem()?)?;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    std::fs::write(
        core.state_directory().join("https-cert.pem"),
        std::fs::read(root.join("peer/native-server.pem"))?,
    )?;
    std::fs::write(
        core.state_directory().join("https-key.pem"),
        std::fs::read(root.join("peer/server.key"))?,
    )?;
    certificates.stop()?;
    crate::lifecycle::restart(&mut core).await?;
    let first_tls = ManagementEndpoint::http(&format!("https://{initial}/"))?;
    let mut foreign = id.as_str().as_bytes().to_vec();
    foreign[0] = if foreign[0] == b'A' { b'B' } else { b'A' };
    let foreign = DeviceId::parse(std::str::from_utf8(&foreign)?)?;
    assert!(matches!(
        core.reconnect_management(
            ConnectOptions::new(core.client().endpoint().clone(), key.clone())
                .expected_device_id(foreign)
        )
        .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        core.reconnect_management(ConnectOptions::new(
            ManagementEndpoint::http("http://192.0.2.10:42391/")?,
            key.clone()
        ))
        .await,
        Err(Error::InvalidInput { .. })
    ));

    let wrong_key = ConnectOptions::new(
        core.client().endpoint().clone(),
        ApiKey::new("synthetic-wrong-owned-management-key")?,
    );
    assert!(core.reconnect_management(wrong_key).await.is_err());
    assert_eq!(core.client().system_status().await?.device_id, id);
    core.client()
        .admin()
        .execute_gui_listener_change(
            core.client()
                .admin()
                .prepare_gui_listener_change(&GuiListenerPatch::default().use_tls(true))?,
            None,
        )
        .await
        .result?;
    let adoption_pid = core.process_id();
    let options = ConnectOptions::new(first_tls.clone(), key.clone())
        .transport(trust.clone())
        .request_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap());
    // The caller selects the new endpoint explicitly after its single write.
    // This bounded readiness loop repeats only read-only reconnection attempts.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match core.reconnect_management(options.clone()).await {
                Ok(()) => return Ok::<_, Error>(()),
                Err(Error::Transport { .. } | Error::Timeout { .. }) => {
                    tokio::time::sleep(Duration::from_millis(25)).await
                }
                Err(e) => return Err(e),
            }
        }
    })
    .await??;
    assert_eq!(core.process_id(), adoption_pid);
    assert_eq!(core.client().endpoint(), &first_tls);
    assert!(core.client().admin().gui_listener().await?.use_tls);
    let before_pid = core.process_id();
    crate::lifecycle::restart(&mut core).await?;
    assert_ne!(core.process_id(), before_pid);
    assert_eq!(core.client().endpoint(), &first_tls);
    assert!(core.client().admin().gui_listener().await?.use_tls);
    assert_eq!(core.client().instance().device_id, id);
    let existing = ManagedOptions::new(
        base.program().clone(),
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(first_tls.clone()).unwrap(),
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )?
    .management_transport(trust.clone());
    assert_eq!(existing.connect_existing().await?.instance().device_id, id);
    assert!(
        matches!(
            base.connect_existing().await,
            Err(Error::InvalidInput { .. })
        ),
        "plaintext selection accepted persisted native TLS policy"
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    let mut secure = ManagedInstance::start(existing).await?;
    assert_eq!(secure.client().instance().device_id, id);
    assert!(secure.client().admin().gui_listener().await?.use_tls);
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"owned HTTPS transitions retain original data"
    );
    let exit = crate::lifecycle::shutdown(&mut secure).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    assert!(matches!(
        secure
            .reconnect_management(ConnectOptions::new(first_tls, key))
            .await,
        Err(Error::ManagedFailure { .. })
    ));
    println!("native_owned_https_effects=20 normal_tls_start_stop_restart_and_existing=true");
    Ok(())
}
