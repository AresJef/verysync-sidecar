//! Actual management credential changes and explicit owned-client recovery.
#[path = "authentication_engine/explicit_tunnel_probe_cases.rs"]
mod explicit_tunnel_probe_cases;
#[path = "common/ldap_service.rs"]
mod ldap_service;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[cfg(feature = "tls")]
#[path = "authentication_engine/management_transport_cases.rs"]
mod management_transport_cases;
#[path = "common/preferences.rs"]
pub mod preferences;
#[path = "common/private_peer_process.rs"]
pub mod private_peer_process;
#[path = "common/private_redial.rs"]
mod private_redial;
#[path = "common/setting_dat.rs"]
pub mod setting_dat;
#[path = "common/net.rs"]
pub mod test_net;
use managed_fixture::{options, TestResult};
use std::time::Duration;
use verysync_sidecar::{
    admin::GuiAuthMode, admin::GuiCredentials, admin::GuiLoginOptions, admin::GuiPreferencesPatch,
    admin::GuiSession, admin::LdapPatch, admin::LdapTransport, admin::OfficialAccountCredentials,
    admin::OfficialAccountState, devices::CreateDeviceOptions, devices::DevicePatch,
    folders::CreateFolderOptions, folders::FolderPatch, folders::FolderScanPatch,
    folders::FolderScope, folders::FolderState, folders::SelectiveAction, folders::ShareKey,
    local_api::LocalApiClient, local_api::LocalApiConnectOptions, local_api::LocalApiExitAction,
    local_api::LocalApiHistoryFilter, raw::RawMethod, raw::RawRequest, raw::RequestEffect,
    sync::EventFilter, sync::EventKind, sync::EventStreamPolicy, sync::ListPage, *,
};

#[tokio::test]
async fn native_local_api_explicit_startup_and_no_gui_key_reads_preserve_owned_state() -> TestResult
{
    let root = tempfile::Builder::new()
        .prefix("vs-localapi-")
        .tempdir()?
        .keep();
    let state = root.join("state");
    let sentinel = root.join("sentinel.bin");
    std::fs::write(
        &sentinel,
        b"caller bytes survive explicit native Local-API startup",
    )?;
    let listener = crate::test_net::bind_loopback_excluding_default()?;
    let address = listener.local_addr()?;
    drop(listener);
    let endpoint = ManagementEndpoint::http(&format!("http://{address}/"))?;
    let program = options(&state)?.program().clone();
    let selected = |local_api| -> verysync_sidecar::Result<ManagedOptions> {
        Ok(ManagedOptions::new(
            program.clone(),
            verysync_sidecar::LocalAbsolutePath::parse(&state).unwrap(),
            verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
                endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(endpoint.clone())
                    .unwrap(),
                local_api,
            },
        )?
        .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap()))
    };
    let mut disabled = ManagedInstance::start(selected(
        verysync_sidecar::managed::HttpLocalApiPolicy::Disable,
    )?)
    .await?;
    let identity = disabled.client().instance().device_id.clone();
    let denied = LocalApiClient::connect(LocalApiConnectOptions::new(endpoint.clone())?)
        .await
        .unwrap_err();
    assert!(matches!(denied, Error::Http { response, .. } if response.status() == 404));
    let exit = disabled
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(!exit.forced && exit.tree_stopped && exit.state_released);
    drop(disabled);
    let mut enabled = ManagedInstance::start(selected(
        verysync_sidecar::managed::HttpLocalApiPolicy::Enable,
    )?)
    .await?;
    let local = LocalApiClient::connect(
        LocalApiConnectOptions::new(endpoint)?.expected_device_id(identity.clone()),
    )
    .await?;
    assert_eq!(local.version().await?.version, BASELINE_ENGINE_VERSION);
    assert_eq!(local.system_status().await?.device_id, identity);
    let folders = local
        .raw_request(RawRequest::new(
            RawMethod::Get,
            ["config", "folders"],
            RequestEffect::ReadOnly,
        )?)
        .await?;
    assert_eq!(folders.status(), 200);
    assert!(serde_json::from_slice::<serde_json::Value>(folders.body_bytes())?.is_array());
    let folder_path = root.join("samples");
    std::fs::create_dir(&folder_path)?;
    std::fs::write(
        folder_path.join("before.txt"),
        b"native Local-API scan sample",
    )?;
    let folder_id = FolderId::parse("localapi-scan")?;
    let style = enabled
        .client()
        .folders()
        .create(
            &CreateFolderOptions::new(
                folder_id.clone(),
                TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(&folder_path).unwrap(),
                ),
            )
            .label("isolated-localapi"),
        )
        .await?
        .path
        .style();
    let raw = local
        .raw_request(RawRequest::new(
            RawMethod::Get,
            ["config", "folders"],
            RequestEffect::ReadOnly,
        )?)
        .await?;
    let value: serde_json::Value = serde_json::from_slice(raw.body_bytes())?;
    let first = value
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(serde_json::Value::as_object)
        .ok_or("missing native Local-API folder")?;
    println!(
        "native Local-API folder keys={:?}",
        first.keys().collect::<Vec<_>>()
    );
    let projected = local.folder(&folder_id).await?;
    assert_eq!(projected.id, folder_id);
    assert!(local
        .devices()
        .await?
        .iter()
        .any(|device| device.device_id == identity));
    assert!(projected.rescan_interval_seconds.is_some());
    assert!(projected.scan_progress_interval_seconds.is_some());
    assert!(projected.selective_enabled.is_some());
    let history = local
        .folder_history(
            ListPage::new(1, 100)?,
            &LocalApiHistoryFilter::new(None, Some(folder_id.clone()), None, None, None)?,
        )
        .await?;
    assert!(history.total >= 0);
    let hardware_data = match local.hardware().await {
        Ok(snapshot) => {
            assert!(snapshot.cpu.total_threads > 0);
            true
        }
        Err(Error::Api { response, .. }) => {
            use verysync_sidecar::operation::PayloadState;

            assert_eq!(response.status(), 200);
            assert_eq!(response.original_len(), Some(response.observed_len()));
            let retained = response.body_bytes().len() as u64;
            assert!(retained > 0 && retained <= 4 * 1024);
            let value: serde_json::Value = if response.is_truncated() {
                assert_eq!(response.state(), PayloadState::Truncated);
                assert!(!response.is_body_complete());
                assert!(response.observed_len() > retained);
                // A diagnostic prefix cannot identify every failed section.
                let snapshot = local
                    .raw_request(RawRequest::new(
                        RawMethod::Get,
                        ["hardware"],
                        RequestEffect::ReadOnly,
                    )?)
                    .await?;
                assert_eq!(snapshot.status(), 200);
                serde_json::from_slice(snapshot.body_bytes())?
            } else {
                assert!(response.is_body_complete());
                assert_eq!(response.observed_len(), retained);
                serde_json::from_slice(response.body_bytes())?
            };
            let sections: Vec<_> = ["cpu", "memory", "network"]
                .into_iter()
                .filter(|name| {
                    value
                        .get(*name)
                        .and_then(|v| v.get("error"))
                        .is_some_and(|v| !v.is_null())
                })
                .collect();
            assert!(!sections.is_empty());
            println!(
                "native Local-API hardware_error_sections={sections:?} status={} truncated={} retained={retained} observed={}",
                response.status(),
                response.is_truncated(),
                response.observed_len()
            );
            false
        }
        Err(error) => return Err(error.into()),
    };
    for error in [
        local.generate_share().await.unwrap_err(),
        local
            .validate_share_key(&ShareKey::new("synthetic-invalid-local-api-key")?)
            .await
            .unwrap_err(),
        local.folder_summaries().await.unwrap_err(),
        local.connections().await.unwrap_err(),
        local.folder_statistics().await.unwrap_err(),
        local
            .folder_download_progress(&folder_id)
            .await
            .unwrap_err(),
        local.folder_completions(&folder_id).await.unwrap_err(),
    ] {
        assert!(matches!(error, Error::LicenseRequired { code: 3001, .. }));
    }
    let full = enabled.client().folders().get(&folder_id).await?;
    let template = enabled.client().admin().folder_defaults().await?;
    let new_options = CreateFolderOptions::new(
        FolderId::parse("localapi-not-created")?,
        TargetPath::local(
            verysync_sidecar::LocalAbsolutePath::parse(root.join("not-created")).unwrap(),
        ),
    )
    .paused(true);
    for error in [
        local.folder_configuration(&folder_id).await.unwrap_err(),
        local
            .create_folder(&template, &new_options)
            .await
            .unwrap_err(),
        local
            .update_folder(&folder_id, &FolderPatch::default().label("not-applied"))
            .await
            .unwrap_err(),
        local
            .replace_folder_configuration(
                &verysync_sidecar::folders::FolderReplacement::from_snapshot(&full)?,
            )
            .await
            .unwrap_err(),
        local
            .replace_folder_configurations(&verysync_sidecar::folders::FolderReplacements::new(
                vec![verysync_sidecar::folders::FolderReplacement::from_snapshot(
                    &full,
                )?],
            )?)
            .await
            .unwrap_err(),
        local
            .remove_folder_keep_files(&folder_id)
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(error, Error::LicenseRequired { code: 3001, .. }));
    }
    assert!(!root.join("not-created").exists());
    for error in [
        local
            .subscribe_index_events(EventStreamPolicy::default(), None)
            .await
            .unwrap_err(),
        local
            .subscribe_filtered_index_events(
                EventFilter::from_set([EventKind::Unknown("LocalIndexUpdated".to_owned())])?,
                EventStreamPolicy::default(),
                None,
            )
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(error, Error::LicenseRequired { code: 3001, .. }));
    }
    assert_eq!(
        enabled.client().folders().get(&folder_id).await?.label,
        full.label
    );
    println!("native Local-API typed_configuration_proxy_license3001=true unchanged_existing_configuration=true new_folder_not_created=true no_license_activation=true");
    println!("native Local-API common history_snapshot=true history_total={} history_rows={:?} hardware_typed_data={} shared_controls_license3001=true no_activation=true",history.total,history.records.as_ref().map(Vec::len),hardware_data);
    assert!(projected.path.local_path().is_none());
    assert!(!projected.extra.contains_key("label"));
    assert!(matches!(
        local.browse_folder(&folder_id, &FolderScope::Root).await,
        Err(Error::LicenseRequired { code: 3001, .. })
    ));
    assert!(matches!(
        local.folder_need(&folder_id, ListPage::new(1, 25)?).await,
        Err(Error::LicenseRequired { code: 3001, .. })
    ));
    assert!(matches!(
        local
            .request_selection(&folder_id, &FolderScope::Root, SelectiveAction::Select)
            .await,
        Err(Error::LicenseRequired { code: 3001, .. })
    ));
    let scheduling = enabled
        .client()
        .sync()
        .update_scan_configuration(
            &folder_id,
            &FolderScanPatch::default()
                .watcher(false)
                .rescan_interval_seconds(0),
        )
        .await?;
    assert!(scheduling.requested_fields_match);
    // Start a fresh generation with automatic watching/rescanning disabled;
    // persisted flags alone do not prove the previous watcher has stopped.
    enabled
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("restart must reach authenticated readiness");
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let status = enabled.client().folders().status(&folder_id).await?;
            if status.state == Some(FolderState::Idle) && status.local_files == Some(1) {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    let subdirectory = folder_path.join("nested");
    std::fs::create_dir(&subdirectory)?;
    let payload = b"new sample indexed through explicit Local-API scan";
    std::fs::write(subdirectory.join("after.txt"), payload)?;
    let relative = TargetPath::remote(style, "nested/after.txt")?;
    let before_scan = enabled
        .client()
        .sync()
        .index_file_info(&folder_id, &relative)
        .await;
    match before_scan {
        Ok(info) => assert!(
            info.local.name.is_empty(),
            "new sample was already indexed before explicit scan"
        ),
        Err(Error::Http { response, .. }) if response.status() == 404 => {}
        Err(error) => return Err(error.into()),
    }
    let scan = local
        .request_scan(
            &folder_id,
            &FolderScope::Subpath(verysync_sidecar::RelativeSubpath::parse(
                "nested/after.txt",
            )?),
        )
        .await?;
    assert_eq!(scan.response.status(), 200);
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let info = enabled
                .client()
                .sync()
                .index_file_info(&folder_id, &relative)
                .await?;
            if info.local.name.ends_with("after.txt") && info.local.size == payload.len() as u64 {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    local.request_scan(&folder_id, &FolderScope::Root).await?;
    assert_eq!(std::fs::read(subdirectory.join("after.txt"))?, payload);
    let temporary = folder_path.join(".verysync");
    std::fs::create_dir_all(temporary.join("owned.sess"))?;
    std::fs::write(temporary.join("owned.tmp"), b"owned temporary")?;
    std::fs::write(
        temporary.join("owned.sess").join("nested.bin"),
        b"owned session",
    )?;
    std::fs::write(temporary.join("keep.dat"), b"preserved ordinary bytes")?;
    local.request_folder_temporary_cleanup(&folder_id).await?;
    assert!(!temporary.join("owned.tmp").exists());
    assert!(!temporary.join("owned.sess").exists());
    assert_eq!(
        std::fs::read(temporary.join("keep.dat"))?,
        b"preserved ordinary bytes"
    );
    let restarted = local.request_restart().await?;
    assert_eq!(restarted.action, LocalApiExitAction::Restart);
    let exit = tokio::time::timeout(Duration::from_secs(15), enabled.wait_for_exit()).await??;
    assert_eq!(exit.code, Some(3));
    assert!(!exit.forced && exit.tree_stopped && exit.state_released);
    enabled
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("restart must reach authenticated readiness");
    assert_eq!(local.system_status().await?.device_id, identity);
    let persisted = local.folder(&folder_id).await?;
    assert_eq!(persisted.id, projected.id);
    assert!(
        persisted.extra.get("readWriteSecret") == projected.extra.get("readWriteSecret"),
        "private share material changed across restart"
    );
    assert_eq!(enabled.client().system_status().await?.device_id, identity);
    assert!(enabled
        .client()
        .admin()
        .license_status()
        .await?
        .licenses()
        .is_none());
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"caller bytes survive explicit native Local-API startup"
    );
    let stopped = local.request_shutdown().await?;
    assert_eq!(stopped.action, LocalApiExitAction::Shutdown);
    let exit = tokio::time::timeout(Duration::from_secs(15), enabled.wait_for_exit()).await??;
    assert_eq!(exit.code, Some(0));
    assert!(!exit.forced && exit.tree_stopped && exit.state_released);
    println!("native Local-API disabled404 enabled200 no_gui_key=true folder_projection=true license3001_distinct=true index_stream_license3001=true subpath_and_root_scan_ack=true actual_new_file_indexed=true temporary_file_and_directory_removed=true ordinary_bytes_preserved=true actual_restart_code3=true actual_shutdown_code0=true identity_preserved=true restart_preserved=true sentinel_preserved=true commercial_entitlement_not_granted=true normal_tree_exit=true");
    std::fs::remove_dir_all(&root)?;
    Ok(())
}

#[tokio::test]
async fn native_tunnel_permissions_negative_probe_and_restart_preserve_owned_data() -> TestResult {
    fn loopback(v: &serde_json::Value) -> Option<String> {
        match v {
            serde_json::Value::String(s) => s
                .strip_prefix("tcp://")
                .and_then(|v| v.parse::<std::net::SocketAddr>().ok())
                .filter(|a| {
                    a.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && a.port() != 0
                })
                .map(|_| s.clone()),
            serde_json::Value::Array(v) => v.iter().find_map(loopback),
            serde_json::Value::Object(v) => v.values().find_map(loopback),
            _ => None,
        }
    }
    async fn address(c: &Client) -> TestResult<String> {
        Ok(tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(a) = c
                    .system_status()
                    .await?
                    .extra
                    .get("connectionServiceStatus")
                    .and_then(loopback)
                {
                    return Ok::<_, Error>(a);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await??)
    }
    async fn connected(a: &Client, peer_a: &DeviceId, b: &Client, peer_b: &DeviceId) -> TestResult {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let (first, second) =
                    tokio::join!(a.network().connections(), b.network().connections());
                if first?.connections.get(peer_a).is_some_and(|p| p.connected)
                    && second?.connections.get(peer_b).is_some_and(|p| p.connected)
                {
                    return Ok::<_, Error>(());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await??;
        Ok(())
    }
    let root = tempfile::Builder::new()
        .prefix("vs-tunnel-")
        .tempdir()?
        .keep();
    let sentinel = root.join("sentinel.bin");
    std::fs::write(&sentinel, b"remote configuration keeps caller bytes")?;
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let b_default = options(&root.join("b"))?;
    let listener = crate::test_net::bind_loopback_excluding_default()?;
    let b_addr = listener.local_addr()?;
    drop(listener);
    let b_options = ManagedOptions::new(
        b_default.program().clone(),
        verysync_sidecar::LocalAbsolutePath::parse(b_default.state_directory()).unwrap(),
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(ManagementEndpoint::http(
                &format!("http://{b_addr}/"),
            )?)
            .unwrap(),
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )?
    .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap());
    let mut b = ManagedInstance::start(b_options).await?;
    // One explicit active dialer avoids competing private connection epochs.
    // Both authorization assertions require actual peer connections first.
    private_redial::configure(a.client()).await?;
    private_redial::configure(b.client()).await?;
    let aid = a.client().instance().device_id.clone();
    let bid = b.client().instance().device_id.clone();
    let ba = address(b.client()).await?;
    let template = a
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::DeviceDefaults(
                &DevicePatch::default()
                    .allow_tunnel(false)
                    .remote_gui_port(verysync_sidecar::NonZeroPort::new(b_addr.port()).unwrap()),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;

    let Some(verysync_sidecar::admin::PreferenceReadback::DeviceDefaults(template_settings)) =
        &template.current
    else {
        panic!("missing DeviceDefaults readback");
    };
    crate::preferences::assert_completed(&template);
    assert_eq!(template_settings.allow_tunnel, Some(false));
    assert_eq!(template_settings.remote_gui_port, Some(b_addr.port()));
    for (client, peer, addr) in [
        (a.client(), &bid, ba),
        (b.client(), &aid, "dynamic".to_owned()),
    ] {
        let patch = DevicePatch::default().addresses(vec![addr]).paused(true);
        let patch = if *peer == bid {
            patch
        } else {
            patch
                .allow_tunnel(false)
                .remote_gui_port(verysync_sidecar::NonZeroPort::new(b_addr.port()).unwrap())
        };
        assert!(
            client
                .devices()
                .create(&CreateDeviceOptions::new(peer.clone()).settings(patch))
                .await?
                .requested_fields_match
        );
    }
    crate::private_redial::resume_pair(&b, &a).await?;
    let defaults = a.client().devices().defaults().await?;
    let original = a.client().devices().get(&bid).await?;
    assert_eq!(original.allow_tunnel, Some(false));
    assert_eq!(original.remote_gui_port, Some(b_addr.port()));
    connected(a.client(), &bid, b.client(), &aid).await?;
    let denied = a.client().network().probe_device_tunnel(&bid).await?;
    assert_eq!(denied.device_id(), &bid);
    assert!(!denied.tunnel_available());
    assert_eq!(denied.native_error(), Some("no authorization"));
    for (client, peer) in [(a.client(), &bid), (b.client(), &aid)] {
        assert!(
            client
                .devices()
                .update(peer, &DevicePatch::default().allow_tunnel(true))
                .await?
                .requested_fields_match
        );
    }
    let changed = a.client().devices().get(&bid).await?;
    assert_eq!(changed.remote_gui_port, Some(b_addr.port()));
    assert_eq!(changed.addresses, original.addresses);
    assert_eq!(changed.compression, original.compression);
    assert!(
        changed.extra == original.extra,
        "unrelated device settings changed"
    );
    let probe = a.client().network().probe_device_tunnel(&bid).await?;
    assert_eq!(probe.device_id(), &bid);
    if probe.tunnel_available() {
        assert!(probe.native_error().is_none_or(str::is_empty));
    } else {
        assert!(probe.native_error().is_some_and(|v| !v.is_empty()));
    }
    println!(
        "native granted tunnel_available={} licensed_session_not_attempted=true",
        probe.tunnel_available()
    );
    assert!(a
        .client()
        .admin()
        .license_status()
        .await?
        .licenses()
        .is_none());
    assert!(
        serde_json::to_value(a.client().devices().defaults().await?)?
            == serde_json::to_value(defaults)?,
        "device defaults changed"
    );
    crate::lifecycle::restart(&mut a).await?;
    let persisted = a.client().devices().get(&bid).await?;
    assert_eq!(persisted.allow_tunnel, Some(true));
    assert_eq!(persisted.remote_gui_port, Some(b_addr.port()));
    assert_eq!(a.client().system_status().await?.device_id, aid);
    assert_eq!(b.client().system_status().await?.device_id, bid);
    for (client, peer) in [(a.client(), &bid), (b.client(), &aid)] {
        assert!(
            client
                .devices()
                .update(peer, &DevicePatch::default().allow_tunnel(false))
                .await?
                .requested_fields_match
        );
    }
    connected(a.client(), &bid, b.client(), &aid).await?;
    let revoked = a.client().network().probe_device_tunnel(&bid).await?;
    assert!(!revoked.tunnel_available());
    assert_eq!(revoked.native_error(), Some("no authorization"));
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"remote configuration keeps caller bytes"
    );
    // Probe observations are not a paid native gateway session. Do not open a
    // gateway with these unlicensed synthetic instances or infer entitlement.
    for core in [&mut b, &mut a] {
        let exit = core
            .shutdown(verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ))
            .await
            .and_then(crate::lifecycle::confirmed_exit)?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    }
    println!("native_remote_tunnel_effects=20 licensed_gateway_session_pending=true");
    Ok(())
}

#[tokio::test]
async fn native_empty_license_metadata_and_uncertain_fetch_preserve_the_owned_instance(
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-license-metadata-")
        .tempdir()?
        .keep();
    let sentinel = root.join("sentinel.bin");
    std::fs::write(&sentinel, b"license requests retain local data")?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let pid = core.process_id();
    let before = core.client().admin().configuration().await?;
    let licenses = core.client().admin().license_status().await?;
    assert!(licenses.licenses().is_none() && licenses.extra().is_empty());
    assert_eq!(
        core.client()
            .admin()
            .official_account_status()
            .await?
            .state(),
        OfficialAccountState::LoggedOut
    );
    // On the unlicensed/unlogged fixed baseline, a single explicit fetch has
    // no complete management response. Preserve that actual uncertainty rather
    // than reporting successful refresh or guessing an account prerequisite.
    let failure = core
        .client()
        .admin()
        .fetch_licenses()
        .await
        .err()
        .ok_or("native uncertain fetch expected")?;
    assert!(
        matches!(failure, Error::MutationOutcomeUnknown { source, .. } if matches!(*source, Error::Transport { .. }))
    );
    let after = core.client().admin().license_status().await?;
    assert!(after.licenses().is_none() && after.extra().is_empty());
    assert_eq!(
        core.client()
            .admin()
            .official_account_status()
            .await?
            .state(),
        OfficialAccountState::LoggedOut
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert_eq!(core.process_id(), pid);
    let unchanged = core.client().admin().configuration().await?;
    assert!(
        unchanged.native_document() == before.native_document(),
        "license request changed configuration"
    );
    crate::lifecycle::restart(&mut core).await?;
    let persisted = core.client().admin().license_status().await?;
    assert!(persisted.licenses().is_none() && persisted.extra().is_empty());
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"license requests retain local data"
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    println!("native_license_metadata_effects=10 trial_not_invoked=true licensed_positive_effects_pending=true");
    Ok(())
}

#[tokio::test]
async fn official_account_empty_logout_and_upstream_failure_preserve_gui_and_identity() -> TestResult
{
    let root = tempfile::Builder::new()
        .prefix("vs-official-account-")
        .tempdir()?
        .keep();
    let sentinel = root.join("sentinel.bin");
    std::fs::write(&sentinel, b"official account calls retain caller data")?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let pid = core.process_id();
    let before = core.client().admin().configuration().await?;
    let state = core.client().admin().official_account_status().await?;
    assert_eq!(state.state(), OfficialAccountState::LoggedOut);
    assert_eq!(state.user_id(), None);
    assert!(state.extra().is_empty());
    let logout = core.client().admin().logout_official_account().await?;
    assert!(logout.expected_state_matches);
    assert_eq!(logout.status.state(), OfficialAccountState::LoggedOut);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(logout.acknowledgement.body_bytes())?,
        serde_json::json!({})
    );
    // The isolation wrapper refuses external forwarding. This establishes a
    // native upstream service failure, not rejection of an incorrect password
    // by the real account service and not a successful authenticated session.
    let credentials = OfficialAccountCredentials::new(
        "synthetic-account@example.invalid",
        "synthetic-never-real-password",
    )?;
    let error = core
        .client()
        .admin()
        .login_official_account(&credentials)
        .await
        .err()
        .ok_or("native upstream rejection expected")?;
    assert!(!format!("{error:?} {credentials:?}").contains("synthetic-never-real-password"));
    let Error::OfficialAccountRejected { code, response, .. } = error else {
        return Err("native official account rejection category differs".into());
    };
    assert_eq!(code, 5000);
    assert_eq!(response.status(), 200);
    assert!(response.is_body_complete());
    let envelope: serde_json::Value = serde_json::from_slice(response.body_bytes())?;
    assert_eq!(envelope["error"]["code"], 5000);
    assert!(envelope["error"]["message"].is_string());
    assert_eq!(
        core.client()
            .admin()
            .official_account_status()
            .await?
            .state(),
        OfficialAccountState::LoggedOut
    );
    assert_eq!(core.process_id(), pid);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let after = core.client().admin().configuration().await?;
    for section in [
        "gui",
        "ldap",
        "folders",
        "devices",
        "defaults",
        "options",
        "relayServer",
    ] {
        assert!(
            before.native_document()[section] == after.native_document()[section],
            "official account call changed unrelated configuration"
        );
    }
    crate::lifecycle::restart(&mut core).await?;
    assert_eq!(
        core.client()
            .admin()
            .official_account_status()
            .await?
            .state(),
        OfficialAccountState::LoggedOut
    );
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"official account calls retain caller data"
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    println!("native_official_account_effects=12 successful_cloud_login_and_authenticated_logout_pending=true");
    Ok(())
}

#[tokio::test]
async fn gui_preferences_reload_preserve_credentials_and_control_actual_metrics_and_frame_headers(
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-gui-preferences-")
        .tempdir()?
        .keep();
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let pid = core.process_id();
    let before = core.client().admin().configuration().await?;
    let before_auth = core.client().admin().gui_authentication().await?;
    let original_key = before_auth.api_key()?;
    let endpoint = core.client().endpoint().clone();
    let builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(3));
    #[cfg(unix)]
    let builder = match endpoint.socket_path() {
        Some(path) => builder.unix_socket(path),
        None => builder,
    };
    let http = builder.build()?;
    let base = endpoint
        .http_url()
        .cloned()
        .unwrap_or(url::Url::parse("http://localhost/")?);
    let metrics_before = http
        .get(base.join("metrics")?)
        .send()
        .await?
        .status()
        .as_u16();
    assert!(matches!(metrics_before, 401 | 403));
    let frame_before = http
        .get(base.clone())
        .send()
        .await?
        .headers()
        .get("x-frame-options")
        .is_some();
    assert!(frame_before);
    let enabled = core
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Gui(
                &GuiPreferencesPatch::default().metrics_without_auth(true),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(enabled.original, Ok(Some(_))));
    crate::preferences::assert_completed(&enabled);
    assert!(
        enabled
            .completion()
            .eq(&verysync_sidecar::OperationCompletion::Completed)
            && (match &enabled.current {
                Some(verysync_sidecar::admin::PreferenceReadback::Gui(value)) => value,
                _ => panic!("missing Gui readback"),
            })
            .metrics_without_auth
    );
    let mut metrics = http.get(base.join("metrics")?).send().await?;
    assert_eq!(metrics.status().as_u16(), 200);
    let mut bytes = Vec::new();
    while let Some(chunk) = metrics.chunk().await? {
        assert!(
            bytes.len() + chunk.len() <= 1024 * 1024,
            "native metrics exceeded private observation bound"
        );
        bytes.extend_from_slice(&chunk);
    }
    let text = std::str::from_utf8(&bytes)?;
    assert!(
        text.lines().any(|l| l.starts_with("# HELP "))
            && text.lines().any(|l| l.starts_with("# TYPE "))
    );
    let changed = core
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Gui(
                &GuiPreferencesPatch::default()
                    .metrics_without_auth(false)
                    .theme("dark")
                    .debugging(false)
                    .allow_frame_loading(true)
                    .send_basic_auth_prompt(true)
                    .session_cookie_duration_seconds(600)
                    .session_cookie_path("/"),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(changed.original, Ok(Some(_))));
    crate::preferences::assert_completed(&changed);
    assert_eq!(core.process_id(), pid);
    assert!(!http
        .get(base)
        .send()
        .await?
        .headers()
        .contains_key("x-frame-options"));
    assert!(matches!(
        http.get(
            endpoint
                .http_url()
                .cloned()
                .unwrap_or(url::Url::parse("http://localhost/")?)
                .join("metrics")?
        )
        .send()
        .await?
        .status()
        .as_u16(),
        401 | 403
    ));
    let fresh = Client::connect(
        ConnectOptions::new(endpoint, original_key).expected_device_id(identity.clone()),
    )
    .await?;
    assert_eq!(fresh.system_status().await?.device_id, identity);
    let after = core.client().admin().configuration().await?;
    for section in [
        "folders",
        "devices",
        "options",
        "defaults",
        "ldap",
        "relayServer",
    ] {
        assert!(
            before.native_document()[section] == after.native_document()[section],
            "unrelated configuration section changed"
        );
    }
    for field in [
        "user", "password", "apiKey", "authMode", "address", "enabled", "useTLS",
    ] {
        assert!(
            before.native_document()["gui"][field] == after.native_document()["gui"][field],
            "GUI connection or credential changed"
        );
    }
    crate::lifecycle::restart(&mut core).await?;
    let persisted = core.client().admin().gui_preferences().await?;
    assert!(
        persisted.theme() == "dark"
            && persisted.insecure_allow_frame_loading
            && !persisted.metrics_without_auth
    );
    assert_eq!(persisted.session_cookie_duration_seconds, 600);
    assert!(persisted.session_cookie_path() == "/");
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    println!("native_gui_preferences_effects=15");
    Ok(())
}

#[tokio::test]
async fn native_ldap_search_filter_requires_a_matching_directory_entry() -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-ldap-search-")
        .tempdir()?
        .keep();
    let mut peer = ldap_service::LdapService::start(&root)?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let login = GuiLoginOptions::new(core.client().endpoint().clone(), peer.credentials.clone())
        .expected_device_id(identity.clone())
        .request_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap());
    crate::preferences::assert_completed(
        &core
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Ldap(
                    &LdapPatch::default()
                        .address(
                            verysync_sidecar::admin::HostPort::parse(&peer.address.clone())
                                .unwrap(),
                        )
                        .bind_dn("uid=%s,dc=example,dc=test")
                        .transport(LdapTransport::Plain)
                        .insecure_skip_verify(false)
                        .search_base_dn("dc=example,dc=test")
                        .search_filter("(uid=%s)"),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    core.set_gui_auth_mode(
        &GuiAuthMode::Ldap,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    let session = GuiSession::login(login.clone()).await?;
    assert_eq!(session.system_status().await?.device_id, identity);
    assert!(session.logout().await?.session_rejected);
    for patch in [
        LdapPatch::default().search_filter("(uid=missing-entry)"),
        LdapPatch::default()
            .search_filter("(uid=%s)")
            .search_base_dn("dc=missing,dc=test"),
    ] {
        core.set_gui_auth_mode(
            &GuiAuthMode::Static,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
        crate::preferences::assert_completed(
            &core
                .client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Ldap(&patch),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        core.set_gui_auth_mode(
            &GuiAuthMode::Ldap,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
        assert_login_denied(
            GuiSession::login(login.clone())
                .await
                .map_err(verysync_sidecar::Error::from),
        );
        assert_eq!(core.client().system_status().await?.device_id, identity);
    }
    let observations = peer.observations()?;
    assert!(observations
        .iter()
        .any(|r| r["operation"] == "searchRequest" && r["entries"] == 1 && r["result_code"] == 0));
    assert!(observations
        .iter()
        .any(|r| r["operation"] == "searchRequest"
            && r["filter_matches"] == false
            && r["entries"] == 0));
    assert!(observations
        .iter()
        .any(|r| r["operation"] == "searchRequest"
            && r["base_matches"] == false
            && r["entries"] == 0));
    peer.stop()?;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    println!(
        "native_ldap_search_effects=9 helper_platform={}",
        peer.python_platform
    );
    Ok(())
}

#[tokio::test]
async fn native_ldap_tls_requires_explicit_self_signed_certificate_policy() -> TestResult {
    ldap_encrypted_authentication("tls", LdapTransport::Tls).await
}

#[tokio::test]
async fn native_ldap_starttls_upgrades_before_sending_bind_credentials() -> TestResult {
    ldap_encrypted_authentication("starttls", LdapTransport::StartTls).await
}

fn assert_login_denied(result: Result<GuiSession>) {
    assert!(
        matches!(&result,Err(Error::AccessDenied { response, .. }) if response.status()==403)
            || matches!(&result, Err(Error::Authentication { status: 401, .. }))
    );
}

async fn ldap_encrypted_authentication(
    transport_name: &str,
    transport: LdapTransport,
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-ldap-encrypted-")
        .tempdir()?
        .keep();
    let mut peer = ldap_service::LdapService::start_transport(&root, transport_name)?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let login = GuiLoginOptions::new(core.client().endpoint().clone(), peer.credentials.clone())
        .expected_device_id(identity.clone())
        .request_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap());
    crate::preferences::assert_completed(
        &core
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Ldap(
                    &LdapPatch::default()
                        .address(
                            verysync_sidecar::admin::HostPort::parse(&peer.address.clone())
                                .unwrap(),
                        )
                        .bind_dn("uid=%s,dc=example,dc=test")
                        .transport(transport)
                        .insecure_skip_verify(false)
                        .clear_search_base_dn()
                        .clear_search_filter(),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    core.set_gui_auth_mode(
        &GuiAuthMode::Ldap,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    assert_login_denied(
        GuiSession::login(login.clone())
            .await
            .map_err(verysync_sidecar::Error::from),
    );
    let strict = peer.observations()?;
    assert!(strict
        .iter()
        .any(|r| r["operation"] == "tlsHandshakeRejected"));
    assert!(!strict.iter().any(|r| r["operation"] == "bindRequest"));
    core.set_gui_auth_mode(
        &GuiAuthMode::Static,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    crate::preferences::assert_completed(
        &core
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Ldap(
                    &LdapPatch::default().insecure_skip_verify(true),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    core.set_gui_auth_mode(
        &GuiAuthMode::Ldap,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    let session = GuiSession::login(login).await?;
    assert_eq!(session.system_status().await?.device_id, identity);
    assert_login_denied(
        GuiSession::login(
            GuiLoginOptions::new(
                core.client().endpoint().clone(),
                GuiCredentials::new("ldap-test-user", "deliberately-wrong-password")?,
            )
            .expected_device_id(identity.clone())
            .request_timeout(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
            ),
        )
        .await
        .map_err(verysync_sidecar::Error::from),
    );
    let observed = peer.observations()?;
    assert!(observed
        .iter()
        .any(|r| r["operation"] == "tlsHandshake" && r["encrypted"] == true));
    assert!(observed.iter().any(|r| r["operation"] == "bindRequest"
        && r["result_code"] == 0
        && r["encrypted"] == true));
    assert!(observed.iter().any(|r| r["operation"] == "bindRequest"
        && r["result_code"] == 49
        && r["encrypted"] == true));
    assert!(!observed
        .iter()
        .any(|r| r["operation"] == "bindRequest" && r["encrypted"] == false));
    if transport_name == "starttls" {
        assert!(observed
            .iter()
            .any(|r| r["operation"] == "startTls" && r["result_code"] == 0));
    }
    assert!(session.logout().await?.session_rejected);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    peer.stop()?;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    println!(
        "native_ldap_encrypted_effects=12 transport={transport_name} helper_platform={}",
        peer.python_platform
    );
    Ok(())
}

#[tokio::test]
async fn native_ldap_bind_and_authentication_failure_preserve_api_management() -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-ldap-")
        .tempdir()?
        .keep();
    let mut peer = ldap_service::LdapService::start(&root)?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let endpoint = core.client().endpoint().clone();
    let configured = core
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Ldap(
                &LdapPatch::default()
                    .address(
                        verysync_sidecar::admin::HostPort::parse(&peer.address.clone()).unwrap(),
                    )
                    .bind_dn("uid=%s,dc=example,dc=test")
                    .transport(LdapTransport::Plain)
                    .insecure_skip_verify(false)
                    .clear_search_base_dn()
                    .clear_search_filter(),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;

    let Some(verysync_sidecar::admin::PreferenceReadback::Ldap(configured_settings)) =
        &configured.current
    else {
        panic!("missing Ldap readback");
    };
    crate::preferences::assert_completed(&configured);
    assert_eq!(configured_settings.transport, LdapTransport::Plain);
    assert!(!configured_settings.insecure_skip_verify);
    let mode = core
        .set_gui_auth_mode(
            &GuiAuthMode::Ldap,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    assert!(mode.requested_mode_matches);
    let login = GuiLoginOptions::new(endpoint.clone(), peer.credentials.clone())
        .expected_device_id(identity.clone())
        .request_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap());
    let session = GuiSession::login(login).await?;
    assert_eq!(session.system_status().await?.device_id, identity);
    for credentials in [
        GuiCredentials::new("ldap-test-user", "deliberately-wrong-password")?,
        peer.unknown_user()?,
    ] {
        let denied = GuiSession::login(
            GuiLoginOptions::new(endpoint.clone(), credentials)
                .expected_device_id(identity.clone())
                .request_timeout(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
        )
        .await
        .map_err(verysync_sidecar::Error::from);
        assert!(
            matches!(&denied,Err(Error::AccessDenied { response, .. }) if response.status()==403)
                || matches!(&denied, Err(Error::Authentication { status: 401, .. }))
        );
    }
    let observations = peer.observations()?;
    assert!(observations.iter().any(|r| r["dn_matches"] == true
        && r["password_matches"] == true
        && r["result_code"] == 0));
    assert!(observations.iter().any(|r| r["dn_matches"] == true
        && r["password_matches"] == false
        && r["result_code"] == 49));
    assert!(observations
        .iter()
        .any(|r| r["dn_matches"] == false && r["result_code"] == 49));
    peer.stop()?;
    assert_eq!(session.system_status().await?.device_id, identity);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert!(session.logout().await?.session_rejected);
    let mode = core
        .set_gui_auth_mode(
            &GuiAuthMode::Static,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    assert!(mode.requested_mode_matches);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    println!(
        "native_ldap_effects=12 helper_platform={}",
        peer.python_platform
    );
    Ok(())
}

#[tokio::test]
async fn gui_password_sessions_logout_and_api_key_management_are_independent() -> TestResult {
    use verysync_sidecar::{
        admin::GuiLogoutOutcome, operation::OperationDiagnostics, OperationOptions,
    };
    let root = tempfile::Builder::new().prefix("vs-gui-auth-").tempdir()?;
    let mut core = ManagedInstance::start(options(&root.path().join("core"))?).await?;
    let endpoint = core.client().endpoint().clone();
    let identity = core.client().instance().device_id.clone();
    let mut entropy = [0u8; 24];
    getrandom::fill(&mut entropy)?;
    let password: String = entropy.iter().map(|b| format!("{b:02x}")).collect();
    let credentials = GuiCredentials::new("synthetic-gui-user", password.clone())?;
    let trace = OperationDiagnostics::new();
    let changed = core
        .client()
        .admin()
        .change_gui_credentials(
            &credentials,
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            )
            .with_diagnostics(trace.clone()),
        )
        .await?;
    let diagnostic = String::from_utf8(trace.snapshot().encode()?)?;
    assert!(!diagnostic.contains(&password) && !diagnostic.contains("synthetic-gui-user"));
    println!(
        "section31 native GUI evidence dispatch={} response_status={:?} response_complete={} configuration_match={:?} reconnect_reads={} trace={diagnostic}",
        changed.write.dispatched, changed.write.status, changed.write.response_complete,
        changed.configuration_matches, changed.reconnect_attempts,
    );
    assert_eq!(
        changed.completion(),
        OperationCompletion::Completed,
        "{changed:?}"
    );
    assert!(changed.write.dispatched && changed.write.response_complete);
    assert!(changed
        .configuration
        .as_ref()
        .is_some_and(|configuration| configuration.password_is_set()
            && configuration.mode == GuiAuthMode::Static));
    assert!((1..=2).contains(&changed.reconnect_attempts));
    println!(
        "native_gui_credential_reauthentication attempts={} initial_failure={} decision={:?}",
        changed.reconnect_attempts,
        changed.first_reconnect_error.is_some(),
        changed.retry_decision
    );
    let session = changed
        .login
        .ok_or("independent verified GUI login missing")??;
    let configured = core.client().admin().configuration().await?;
    assert!(configured.native_document()["gui"]["password"]
        .as_str()
        .is_some_and(|s| s.starts_with("$2") && s != password));
    let login =
        GuiLoginOptions::new(endpoint.clone(), credentials).expected_device_id(identity.clone());
    let second = GuiSession::login(login).await?;
    assert_eq!(session.system_status().await?.device_id, identity);
    assert_eq!(session.version().await?.version, "v2.33.2");
    let obtained = session.gui_authentication().await?.api_key()?;
    assert_eq!(
        Client::connect(
            ConnectOptions::new(endpoint.clone(), obtained).expected_device_id(identity.clone())
        )
        .await?
        .instance()
        .device_id,
        identity
    );
    let wrong = GuiSession::login(
        GuiLoginOptions::new(
            endpoint,
            GuiCredentials::new("synthetic-gui-user", "wrong-private-test-password")?,
        )
        .expected_device_id(identity.clone()),
    )
    .await
    .map_err(verysync_sidecar::Error::from);
    assert!(
        matches!(&wrong,Err(Error::AccessDenied { response, .. }) if response.status()==403)
            || matches!(&wrong, Err(Error::Authentication { status: 401, .. }))
    );
    let stale = session.clone();
    let bounded = || {
        OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
    };
    let checked = session.logout_and_verify(bounded()).await?;
    assert_eq!(checked.outcome, GuiLogoutOutcome::CookieRejected);
    assert!(checked.write.dispatched && checked.write.response_complete);
    let no_repeat = stale.logout_and_verify(bounded()).await?;
    assert_eq!(no_repeat.outcome, GuiLogoutOutcome::AlreadyRejected);
    assert!(!no_repeat.write.dispatched);
    let denied = stale.system_status().await;
    assert!(
        matches!(&denied,Err(Error::AccessDenied { response, .. }) if response.status()==403)
            || matches!(&denied, Err(Error::Authentication { status: 401, .. }))
    );
    assert_eq!(second.system_status().await?.device_id, identity);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert!(second.logout().await?.session_rejected);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    root.close()?;
    println!("native_gui_authentication_effects=14; credential update and separate fresh session verified; verified workflow refused original cookie; fresh read before repeated goal prevented a second logout; other session and API key remained usable; fixture removed");
    Ok(())
}

#[tokio::test]
async fn key_rotation_reauthenticates_owner_retains_files_and_rejects_old_key() -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-auth-")
        .tempdir()?
        .keep();
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let mut other = ManagedInstance::start(options(&root.join("other"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let other_identity = other.client().instance().device_id.clone();
    let other_gui = other
        .client()
        .admin()
        .configuration()
        .await?
        .native_document()["gui"]
        .clone();
    let gui_before = core
        .client()
        .admin()
        .configuration()
        .await?
        .native_document()["gui"]
        .clone();
    let pid = core.process_id();
    let old_client = core.client().clone();
    let old_key = core
        .client()
        .admin()
        .gui_authentication()
        .await?
        .api_key()?;
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|_| "fixture entropy unavailable")?;
    let new_key = verysync_sidecar::admin::ReplacementApiKey::parse(
        &random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    )?;
    let data = root.join("synthetic-data");
    std::fs::create_dir(&data)?;
    let sentinel = data.join("retained.txt");
    std::fs::write(&sentinel, b"credential change retains synthetic bytes")?;
    let folder = FolderId::parse("synthetic-authentication")?;
    core.client()
        .folders()
        .create(
            &CreateFolderOptions::new(
                folder.clone(),
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(data).unwrap()),
            )
            .paused(true),
        )
        .await?;
    let rotated = core
        .rotate_api_key(
            new_key.clone(),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    assert!(rotated.requested_key_matches && rotated.previous_key_rejected);
    assert_eq!(rotated.client.system_status().await?.device_id, identity);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert_eq!(core.process_id(), pid);
    let mut gui_after = core
        .client()
        .admin()
        .configuration()
        .await?
        .native_document()["gui"]
        .clone();
    gui_after["apiKey"] = gui_before["apiKey"].clone();
    assert!(gui_after == gui_before, "unrelated GUI settings changed");
    let denied = old_client
        .admin()
        .reconnect_with_api_key(old_key.clone())
        .await;
    assert!(
        matches!(&denied, Err(Error::AccessDenied { response, .. }) if response.status() == 403)
            || matches!(&denied, Err(Error::Authentication { status: 401, .. }))
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    crate::lifecycle::restart(&mut core).await?;
    assert_eq!(core.client().instance().device_id, identity);
    assert!(core.client().folders().get(&folder).await?.paused);
    assert!(core
        .client()
        .admin()
        .reconnect_with_api_key(new_key.clone().into())
        .await
        .is_ok());
    let denied = old_client.admin().reconnect_with_api_key(old_key).await;
    assert!(
        matches!(&denied, Err(Error::AccessDenied { response, .. }) if response.status() == 403)
            || matches!(&denied, Err(Error::Authentication { status: 401, .. }))
    );
    assert_eq!(
        other.client().system_status().await?.device_id,
        other_identity
    );
    assert!(
        other
            .client()
            .admin()
            .configuration()
            .await?
            .native_document()["gui"]
            == other_gui,
        "other instance GUI settings changed"
    );
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"credential change retains synthetic bytes"
    );
    // A separately borrowed client can rotate; the owner explicitly adopts the
    // supplied new key before using its own subsequent lifecycle operations.
    let borrowed = core.client().clone();
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|_| "fixture entropy unavailable")?;
    let next_key = verysync_sidecar::admin::ReplacementApiKey::parse(
        &random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    )?;
    let rotation = borrowed
        .admin()
        .rotate_management_api_key(
            next_key.clone(),
            verysync_sidecar::NonZeroTimeout::from_secs(10)?,
        )
        .await?;
    assert!(rotation.requested_key_matches && rotation.previous_key_rejected);
    core.reconnect_with_api_key(next_key.into()).await?;
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert!(
        core.client()
            .folders()
            .remove_keep_files(&folder)
            .await?
            .configuration_absent
    );
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"credential change retains synthetic bytes"
    );
    for owned in [&mut core, &mut other] {
        let exit = crate::lifecycle::shutdown(owned).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    }
    println!("management_key_rotation_effects=20");
    Ok(())
}

#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
