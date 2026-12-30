//! Actual private listener, connection, transport and discovery observations.
#[path = "../examples/acceptance_pair/observe.rs"]
mod acceptance_pair;
#[path = "network/discovery_fixture.rs"]
mod discovery_fixture;
#[path = "network/local_announcement_cases.rs"]
mod local_announcement_cases;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "network/network_limit_effects.rs"]
mod network_limit_effects;
#[path = "common/preferences.rs"]
pub mod preferences;
#[path = "common/private_redial.rs"]
mod private_redial;
use private_redial::resume_pair;
#[path = "common/resource_fixture.rs"]
mod resource_fixture;
#[path = "common/sync_diagnostics.rs"]
mod sync_diagnostics;
#[path = "common/net.rs"]
pub mod test_net;
#[path = "network/tracker_observation_cases.rs"]
mod tracker_observation_cases;
use managed_fixture::{options, TestResult};
use serde_json::json;
use std::time::Duration;
use verysync_sidecar::{
    devices::CreateDeviceOptions, devices::DevicePatch, network::DeviceTransport,
    network::NetworkPatch, network::PeerConnectionType, Client, DeviceId, Error, ManagedInstance,
};

fn pair_resource(relative: &std::path::Path) -> TestResult<verysync_sidecar::RelativeSubpath> {
    let mut parts = relative
        .components()
        .map(|part| {
            part.as_os_str()
                .to_str()
                .ok_or("non-UTF-8 resource component")
        })
        .collect::<Result<Vec<_>, _>>()?;
    parts.extend(["pair-data", "synthetic.bin"]);
    Ok(verysync_sidecar::RelativeSubpath::parse(&parts.join("/"))?)
}

#[test]
fn actual_pair_resource_uses_logical_separators_and_rejects_invalid_components() -> TestResult {
    use std::path::Path;
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceVolumeId, PathStyle, RelativeSubpath,
    };

    let volume = ResourceVolumeId::parse("private")?;
    for (base, expected) in [
        (Path::new("").to_owned(), "pair-data/synthetic.bin"),
        (
            Path::new("owned").join("目录"),
            "owned/目录/pair-data/synthetic.bin",
        ),
    ] {
        let resource = pair_resource(&base)?;
        assert_eq!(resource.as_str(), expected);
        ResourcePath::relative(volume.clone(), PathStyle::Windows, &resource)?;
    }
    assert!(pair_resource(Path::new("owned/../outside")).is_err());
    let backslash = RelativeSubpath::parse(r"pair-data\synthetic.bin")?;
    assert!(matches!(
        ResourcePath::relative(volume, PathStyle::Windows, &backslash),
        Err(Error::InvalidInput { .. })
    ));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            pair_resource(Path::new(r"a\b"))?.as_str(),
            r"a\b/pair-data/synthetic.bin"
        );
        assert!(pair_resource(Path::new(std::ffi::OsStr::from_bytes(b"\xff"))).is_err());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let invalid = std::ffi::OsString::from_wide(&[0xd800]);
        assert!(pair_resource(Path::new(&invalid)).is_err());
    }
    Ok(())
}

async fn pair_node(
    core: &ManagedInstance,
    private_receipt: &std::path::Path,
) -> TestResult<(serde_json::Value, std::path::PathBuf)> {
    let program = core.program_info();
    let configuration = core.client().admin().configuration().await?;
    let key = configuration
        .native_document()
        .pointer("/gui/apiKey")
        .and_then(serde_json::Value::as_str)
        .ok_or("dedicated node key missing")?;
    let data = json!({
        "schema": 1,
        "api_key": key,
        "device_id": core.client().instance().device_id.as_str(),
        "program_version": program.version,
        "program_sha256": std::env::var("VERYSYNC_TEST_BINARY_SHA256")?,
    });
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    serde_json::to_writer(options.open(private_receipt)?, &data)?;
    let volumes = core.client().files().resource_volumes().await?;
    let (profile, base, relative) = resource_fixture::owned_base(core, &volumes)?;
    let folder = profile.join("pair-data");
    std::fs::create_dir(&folder)?;
    let endpoint = core.client().endpoint();
    let management = if let Some(path) = endpoint.socket_path() {
        json!({"kind":"unix_socket", "path":path})
    } else {
        let port = endpoint
            .http_url()
            .and_then(|url| url.port())
            .ok_or("test port missing")?;
        json!({"kind":"loopback", "port":port})
    };
    Ok((
        json!({
            "receipt": private_receipt, "management": management,
            "volume": base.volume().as_str(),
            "resource": pair_resource(&relative)?.as_str(),
            "path_style": if cfg!(windows) { "windows" } else { "unix" },
        }),
        folder,
    ))
}

async fn configure_pair(a: &ManagedInstance, b: &ManagedInstance) -> TestResult {
    private_redial::configure(a.client()).await?;
    private_redial::configure(b.client()).await
}

async fn pair_stage<T>(
    stage: &'static str,
    cores: &[(&ManagedInstance, &verysync_sidecar::FolderId, &DeviceId)],
    observation: impl std::future::Future<Output = TestResult<T>>,
) -> TestResult<T> {
    let result = observation.await;
    if result.is_err() {
        sync_diagnostics::report(stage, cores).await;
    }
    result
}

async fn wait_for_pair_file(path: &std::path::Path, expected: &[u8]) -> TestResult<()> {
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if path.try_exists()? && std::fs::read(path)? == expected {
                return Ok::<_, std::io::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn acceptance_pair_observes_real_files_and_disconnect_recovery() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{folders::JoinFolderOptions, TargetPath};

    let root = tempfile::Builder::new().prefix("vsp-").tempdir()?.keep();
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    let a_id = a.client().instance().device_id.clone();
    let b_id = b.client().instance().device_id.clone();
    let result = async {
        configure_pair(&a, &b).await?;
        let (a_plan, source) = pair_node(&a, &root.join("a-receipt.json")).await?;
        let (b_plan, target) = pair_node(&b, &root.join("b-receipt.json")).await?;
        let target_file = target.join("synthetic.bin");
        assert!(!target_file.try_exists()?);
        let original: Vec<u8> = (0..262_181_u32).map(|i| (i ^ (i >> 7)) as u8).collect();
        let source_file = source.join("synthetic.bin");
        std::fs::write(&source_file, &original)?;
        for (client, other, peer) in [(a.client(), b.client(), &b_id), (b.client(), a.client(), &a_id)] {
            let address = listener(other, None).await?;
            assert!(client.devices().create(
                &CreateDeviceOptions::new(peer.clone()).settings(
                    DevicePatch::default().addresses(vec![address])
                        .allowed_transports(vec![DeviceTransport::Tcp]).paused(true),
                ),
            ).await?.requested_fields_match);
        }
        let keys = a.client().folders().generate_share().await?;
        let rw = a.client().folders().validate_share_key(&keys.read_write_key).await?;
        let ro = b.client().folders().validate_share_key(&keys.read_only_key).await?;
        let af = a.client().folders().join(&JoinFolderOptions::new(rw, TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(source).unwrap())).paused(true)).await?;
        let bf = b.client().folders().join(&JoinFolderOptions::new(ro, TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(target).unwrap())).paused(true)).await?;
        a.client().folders().share_with(&af.configuration.id, &b_id).await?;
        b.client().folders().share_with(&bf.configuration.id, &a_id).await?;
        let cores = [(&a, &af.configuration.id, &b_id), (&b, &bf.configuration.id, &a_id)];
        resume_pair(&a, &b).await?;
        for (node, folder, _) in cores {
            node.client().folders().set_paused(folder, false).await?;
        }
        a.client().folders().request_scan(&af.configuration.id).await?;
        pair_stage("initial-connect-a", &cores, connection(a.client(), &b_id, true)).await?;
        pair_stage("initial-connect-b", &cores, connection(b.client(), &a_id, true)).await?;
        pair_stage("initial-pair-file", &cores, wait_for_pair_file(&target_file, &original)).await?;

        let plan_path = root.join("observe.json");
        let mut plan = json!({"sender":a_plan,"receiver":b_plan,"transport":"tcp",
            "expected_bytes":original.len(),"expected_sha256":format!("{:x}", Sha256::digest(&original))});
        let write_plan = |value: &serde_json::Value| -> TestResult {
            std::fs::write(&plan_path, serde_json::to_vec(value)?)?;
            Ok(())
        };
        write_plan(&plan)?;
        let first = acceptance_pair::run(&plan_path).await?;
        assert_eq!(first.bytes, original.len() as u64);
        assert_eq!(first.sender.device_id, a_id.as_str());
        assert_eq!(first.receiver.device_id, b_id.as_str());
        plan["transport"] = json!("relay");
        write_plan(&plan)?;
        assert_eq!(
            acceptance_pair::run(&plan_path).await.err().ok_or("wrong transport accepted")?.to_string(),
            "One test node reported a different connection method. Check the selected peer and transport.",
        );
        plan["transport"] = json!("tcp");
        plan["expected_sha256"] = json!("0".repeat(64));
        write_plan(&plan)?;
        assert_eq!(
            acceptance_pair::run(&plan_path).await.err().ok_or("wrong hash accepted")?.to_string(),
            "The retrieved sample differs from the expected size or SHA-256. Compare it with the selected source before repeating the observation.",
        );
        plan["expected_sha256"] = json!(first.file_sha256);
        write_plan(&plan)?;
        a.client().devices().set_paused(&b_id, true).await?;
        b.client().devices().set_paused(&a_id, true).await?;
        pair_stage("disconnect-a", &cores, connection(a.client(), &b_id, false)).await?;
        pair_stage("disconnect-b", &cores, connection(b.client(), &a_id, false)).await?;
        assert!(acceptance_pair::run(&plan_path).await.is_err());

        let next: Vec<_> = original.iter().map(|v| v ^ 0x5a).collect();
        std::fs::write(&source_file, &next)?;
        a.client().folders().request_scan(&af.configuration.id).await?;
        assert_eq!(std::fs::read(&target_file)?, original);
        resume_pair(&a, &b).await?;
        pair_stage("reconnect-a", &cores, connection(a.client(), &b_id, true)).await?;
        pair_stage("reconnect-b", &cores, connection(b.client(), &a_id, true)).await?;
        pair_stage("recovered-pair-file", &cores, wait_for_pair_file(&target_file, &next)).await?;
        plan["expected_sha256"] = json!(format!("{:x}", Sha256::digest(&next)));
        write_plan(&plan)?;
        let recovered = acceptance_pair::run(&plan_path).await?;
        assert_ne!(recovered.file_sha256, first.file_sha256);
        assert_eq!(recovered.bytes, first.bytes);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    }
    .await;
    let a_exit = a
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit);
    let b_exit = b
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit);
    for exit in [a_exit?, b_exit?] {
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    }
    result?;
    std::fs::remove_dir_all(root)?;
    println!("Acceptance pair effects: two real TCP peers, 262181 bytes before and after recovery, wrong route/hash/disconnect rejected, exact normal cleanup");
    Ok(())
}

async fn listener(client: &Client, expected: Option<&str>) -> TestResult<String> {
    Ok(tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            for status in client.network().listener_status().await?.into_values() {
                if status.error.is_some() {
                    continue;
                }
                for address in status.lan_addresses {
                    let valid = address
                        .strip_prefix("tcp://")
                        .and_then(|v| v.parse::<std::net::SocketAddr>().ok())
                        .is_some_and(|v| {
                            v.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                                && v.port() > 0
                                && v.port() != 18886
                        });
                    if valid && expected.is_none_or(|v| v == address) {
                        return Ok::<_, Error>(address);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??)
}
async fn connection(
    client: &Client,
    id: &DeviceId,
    connected: bool,
) -> TestResult<verysync_sidecar::network::ConnectionSnapshot> {
    Ok(tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let snapshot = client.network().connections().await?;
            if snapshot.connections.get(id).is_some_and(|v| v.connected) == connected {
                return Ok::<_, Error>(snapshot);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??)
}

#[tokio::test]
async fn actual_network_settings_listen_transition_tcp_selection_and_wrong_address_effect(
) -> TestResult {
    let root = tempfile::Builder::new().prefix("vsn-").tempdir()?.keep();
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    let a_id = a.client().instance().device_id.clone();
    let b_id = b.client().instance().device_id.clone();
    let original = a.client().network().network_configuration().await?;
    assert!(!original.global_announce_enabled && !original.local_announce_enabled);
    assert!(a.client().network().discovery_cache().await?.is_empty());
    let port = crate::test_net::bind_loopback_excluding_default()?;
    let selected = port.local_addr()?;
    drop(port);
    let selected = format!("tcp://{selected}");
    let updated = a
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Network(
                &NetworkPatch::default()
                    .listen_addresses(vec![selected.clone()])
                    .global_discovery(false)
                    .local_discovery(false),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    crate::preferences::assert_completed(&updated);
    assert_eq!(
        (match &updated.current {
            Some(verysync_sidecar::admin::PreferenceReadback::Network(value)) => value,
            _ => panic!("missing Network readback"),
        })
        .extra,
        original.extra
    );
    assert_eq!(listener(a.client(), Some(&selected)).await?, selected);
    let b_address = listener(b.client(), None).await?;
    configure_pair(&a, &b).await?;
    for (client, id, address) in [
        (a.client(), &b_id, b_address.clone()),
        (b.client(), &a_id, selected.clone()),
    ] {
        let created = client
            .devices()
            .create(
                &CreateDeviceOptions::new(id.clone()).settings(
                    DevicePatch::default()
                        .addresses(vec![address])
                        .allowed_transports(vec![DeviceTransport::Tcp])
                        .paused(true),
                ),
            )
            .await?;
        assert!(created.requested_fields_match);
        assert_eq!(
            created.configuration.allowed_transports,
            Some(vec![DeviceTransport::Tcp])
        );
    }
    resume_pair(&a, &b).await?;
    let a_snapshot = connection(a.client(), &b_id, true).await?;
    let b_snapshot = connection(b.client(), &a_id, true).await?;
    for (snapshot, id) in [(&a_snapshot, &b_id), (&b_snapshot, &a_id)] {
        let peer = &snapshot.connections[id];
        assert!(matches!(
            peer.connection_type,
            Some(PeerConnectionType::TcpClient | PeerConnectionType::TcpServer)
        ));
        assert!(peer.in_bytes_total.is_some() && peer.out_bytes_total.is_some());
    }
    assert!(matches!(
        a.client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Network(&NetworkPatch::default()),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        a.client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Network(
                    &NetworkPatch::default().listen_addresses(vec!["bad\naddress".into()])
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        a.client()
            .devices()
            .update(
                &b_id,
                &DevicePatch::default()
                    .allowed_transports(vec![DeviceTransport::Unknown("private-unknown".into())])
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    a.client().devices().set_paused(&b_id, true).await?;
    b.client().devices().set_paused(&a_id, true).await?;
    connection(a.client(), &b_id, false).await?;
    connection(b.client(), &a_id, false).await?;
    let wrong = crate::test_net::bind_loopback_excluding_default_async().await?;
    let address = wrong.local_addr()?;
    assert!(
        a.client()
            .devices()
            .update(
                &b_id,
                &DevicePatch::default().addresses(vec![format!("tcp://{address}")])
            )
            .await?
            .requested_fields_match
    );
    let rejected = tokio::spawn(async move {
        let (socket, _) = wrong.accept().await?;
        drop(socket);
        Ok::<_, std::io::Error>(())
    });
    a.client().devices().set_paused(&b_id, false).await?;
    tokio::time::timeout(Duration::from_secs(15), rejected).await???;
    connection(a.client(), &b_id, false).await?;
    assert!(
        a.client()
            .devices()
            .update(&b_id, &DevicePatch::default().addresses(vec![b_address]))
            .await?
            .requested_fields_match
    );
    b.client().devices().set_paused(&a_id, false).await?;
    connection(a.client(), &b_id, true).await?;
    connection(b.client(), &a_id, true).await?;
    assert_eq!(
        a.client()
            .network()
            .network_configuration()
            .await?
            .listen_addresses,
        [selected]
    );
    // Explicitly quiesce this test's peer traffic before lifecycle teardown.
    // The networking assertions above retain the actual live/recovery checks.
    a.client().devices().set_paused(&b_id, true).await?;
    b.client().devices().set_paused(&a_id, true).await?;
    connection(a.client(), &b_id, false).await?;
    connection(b.client(), &a_id, false).await?;
    for instance in [&mut b, &mut a] {
        let exit = crate::lifecycle::shutdown(instance).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!(
        "public network control evidence: {}",
        json!({"actual_disabled_discovery_settings":true,"actual_empty_discovery_cache":true,"explicit_network_patch_readback":true,"unrelated_options_preserved":true,"exact_selected_listener_observed":true,"actual_tcp_selector_readback":true,"both_actual_private_peers_connected":true,"actual_tcp_connection_types":true,"actual_byte_counters_present":true,"invalid_and_unknown_inputs_rejected":true,"wrong_target_reached_owned_rejector":true,"wrong_address_not_peer_success":true,"restored_peer_address_reconnected":true,"management_identity_and_listener_retained":true,"both_actual_normal_tree_exits":true})
    );
    Ok(())
}

#[tokio::test]
async fn actual_builtin_discovery_client_uses_isolated_service_and_populates_cache() -> TestResult {
    let root = tempfile::Builder::new().prefix("vsnd-").tempdir()?.keep();
    let a_state = root.join("a");
    let b_state = root.join("b");
    let mut a = ManagedInstance::start(options(&a_state)?).await?;
    let mut b = ManagedInstance::start(options(&b_state)?).await?;
    let a_id = a.client().instance().device_id.clone();
    let b_id = b.client().instance().device_id.clone();
    let b_address = listener(b.client(), None).await?;
    let server = discovery_fixture::DiscoveryFixture::start(
        b_state,
        a_state,
        b_id.as_str().to_owned(),
        b_address.clone(),
    )
    .await?;
    server.enable_private_routing()?;
    let updated = a
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Network(
                &NetworkPatch::default()
                    .global_discovery(true)
                    .local_discovery(false),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    crate::preferences::assert_completed(&updated);
    configure_pair(&a, &b).await?;
    // The receiver has no fixed dialing address; the sender must use discovery.
    b.client()
        .devices()
        .create(
            &CreateDeviceOptions::new(a_id.clone()).settings(
                DevicePatch::default()
                    .addresses(Vec::new())
                    .allowed_transports(vec![DeviceTransport::Tcp])
                    .paused(true),
            ),
        )
        .await?;
    a.client()
        .devices()
        .create(
            &CreateDeviceOptions::new(b_id.clone()).settings(
                DevicePatch::default()
                    .addresses(vec!["dynamic".into()])
                    .allowed_transports(vec![DeviceTransport::Tcp])
                    .paused(true),
            ),
        )
        .await?;
    resume_pair(&a, &b).await?;
    eprintln!("private discovery stage: observe actual dynamically located peer");
    if let Err(error) = connection(a.client(), &b_id, true).await {
        let observed = server.close().await?;
        eprintln!("private discovery failure observations: {observed}");
        return Err(error);
    }
    connection(b.client(), &a_id, true).await?;
    let cache = a.client().network().discovery_cache().await?;
    assert!(cache
        .values()
        .any(|record| record.addresses.contains(&b_address)));
    crate::preferences::assert_completed(
        &a.client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Network(
                    &NetworkPatch::default().global_discovery(false),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    a.client().devices().set_paused(&b_id, true).await?;
    b.client().devices().set_paused(&a_id, true).await?;
    connection(a.client(), &b_id, false).await?;
    connection(b.client(), &a_id, false).await?;
    let observed = server.close().await?;
    eprintln!("private discovery fixture observations: {observed}");
    assert!(observed["lookups"].as_u64().is_some_and(|v| v > 0));
    assert_eq!(observed["unexpected_requests"], 0);
    assert_eq!(observed["pin_parameter_not_transmitted"], true);
    for instance in [&mut b, &mut a] {
        let exit = crate::lifecycle::shutdown(instance).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!(
        "public private discovery evidence: {}",
        json!({"explicit_loopback_https_server":true,"builtin_discovery_requests_routed_only_to_owned_fixture":true,"actual_target_identity_lookup":true,"actual_dynamic_peer_connected":true,"actual_receiver_connected":true,"actual_cache_contains_selected_private_address":true,"no_fixed_sender_peer_address":true,"local_discovery_stayed_disabled":true,"private_server_stopped_and_joined":true,"both_actual_normal_tree_exits":true})
    );
    Ok(())
}

#[tokio::test]
async fn actual_private_udp_only_peers_and_disabled_tracker_nat_observations() -> TestResult {
    use verysync_sidecar::{
        admin::PreferenceChange, admin::PreferenceReadback, admin::PreferenceRuntime,
        network::TransportPatch, OperationOptions,
    };
    let root = tempfile::Builder::new().prefix("vsnu-").tempdir()?.keep();
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    let a_id = a.client().instance().device_id.clone();
    let b_id = b.client().instance().device_id.clone();
    let mut addresses = Vec::new();
    for instance in [&mut a, &mut b] {
        let original = instance
            .client()
            .network()
            .transport_configuration()
            .await?;
        assert!(
            !original.tracker_enabled
                && !original.udp_enabled
                && !original.nat_enabled
                && !original.relays_enabled
        );
        let status = instance.client().network().transport_status().await?;
        assert_eq!(status.tracker.connection_state, "disabled");
        assert_eq!(status.nat_type, "unknown");
        let reservation = crate::test_net::bind_udp_loopback()?;
        let port = reservation.local_addr()?.port();
        drop(reservation);
        crate::preferences::assert_completed(
            &instance
                .client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Network(
                        &NetworkPatch::default()
                            .listen_addresses(Vec::new())
                            .global_discovery(false)
                            .local_discovery(false),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        let before = instance
            .client()
            .network()
            .transport_configuration()
            .await?;
        let patch = TransportPatch::default()
            .tracker(false)
            .udp(true)
            .udp_port(verysync_sidecar::NonZeroPort::new(port).unwrap())
            .nat_mapping(false)
            .relay_client(false)
            .tcp_punching(false)
            .stun_servers(Vec::new())
            .relay_addresses(Vec::new())
            .nat_lease_minutes(120)
            .nat_renewal_minutes(60)
            .nat_timeout_seconds(7);
        let updated = instance
            .client()
            .admin()
            .change_preferences(
                PreferenceChange::Transport(&patch),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
                ),
            )
            .await?;
        crate::preferences::assert_completed(&updated);
        assert!(matches!(updated.original, Ok(Some(_))));
        assert!(updated.write.dispatched && updated.write.response_complete);
        assert!(matches!(
            updated.runtime,
            Some(Ok(PreferenceRuntime::Transport {
                status: Ok(_),
                connections: Ok(_)
            }))
        ));
        let Some(PreferenceReadback::Transport(configuration)) = updated.current else {
            return Err("transport policy readback absent".into());
        };
        assert_eq!(configuration.extra, before.extra);
        instance
            .restart(
                None,
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
                ),
            )
            .await?
            .transition
            .expect("restart must reach authenticated readiness");
        let persisted = instance
            .client()
            .network()
            .transport_configuration()
            .await?;
        assert!(
            persisted.udp_enabled
                && !persisted.tracker_enabled
                && !persisted.nat_enabled
                && !persisted.relays_enabled
                && !persisted.tcp_punch_enabled
        );
        assert_eq!(persisted.udp_port, port);
        assert!(instance
            .client()
            .network()
            .network_configuration()
            .await?
            .listen_addresses
            .is_empty());
        addresses.push(format!("udp://127.0.0.1:{port}"));
    }
    configure_pair(&a, &b).await?;
    b.client()
        .devices()
        .create(
            &CreateDeviceOptions::new(a_id.clone()).settings(
                DevicePatch::default()
                    .addresses(vec![addresses[0].clone()])
                    .allowed_transports(vec![DeviceTransport::Udp])
                    .paused(true),
            ),
        )
        .await?;
    a.client()
        .devices()
        .create(
            &CreateDeviceOptions::new(b_id.clone()).settings(
                DevicePatch::default()
                    .addresses(vec![addresses[1].clone()])
                    .allowed_transports(vec![DeviceTransport::Udp])
                    .paused(true),
            ),
        )
        .await?;
    resume_pair(&a, &b).await?;
    let connected = connection(a.client(), &b_id, true).await?;
    let receiver = connection(b.client(), &a_id, true).await?;
    for snapshot in [&connected, &receiver] {
        for peer in snapshot.connections.values().filter(|v| v.connected) {
            assert!(matches!(
                peer.connection_type,
                Some(PeerConnectionType::QuicClient | PeerConnectionType::QuicServer)
            ));
        }
    }
    a.client().devices().set_paused(&b_id, true).await?;
    b.client().devices().set_paused(&a_id, true).await?;
    connection(a.client(), &b_id, false).await?;
    connection(b.client(), &a_id, false).await?;
    let socket = crate::test_net::bind_udp_loopback()?;
    socket.set_nonblocking(true)?;
    let rejector = tokio::net::UdpSocket::from_std(socket)?;
    let rejected = rejector.local_addr()?;
    assert!(
        a.client()
            .devices()
            .update(
                &b_id,
                &DevicePatch::default().addresses(vec![format!("udp://{rejected}")])
            )
            .await?
            .requested_fields_match
    );
    a.client().devices().set_paused(&b_id, false).await?;
    let mut packet = [0u8; 4096];
    let (received, sender) =
        tokio::time::timeout(Duration::from_secs(20), rejector.recv_from(&mut packet)).await??;
    assert!(received > 0 && sender.ip().is_loopback());
    assert!(!a
        .client()
        .network()
        .connections()
        .await?
        .connections
        .get(&b_id)
        .is_some_and(|v| v.connected));
    assert!(
        a.client()
            .devices()
            .update(
                &b_id,
                &DevicePatch::default().addresses(vec![addresses[1].clone()])
            )
            .await?
            .requested_fields_match
    );
    b.client().devices().set_paused(&a_id, false).await?;
    connection(a.client(), &b_id, true).await?;
    connection(b.client(), &a_id, true).await?;
    a.client().devices().set_paused(&b_id, true).await?;
    b.client().devices().set_paused(&a_id, true).await?;
    connection(a.client(), &b_id, false).await?;
    connection(b.client(), &a_id, false).await?;
    drop(rejector);
    for instance in [&mut b, &mut a] {
        let exit = crate::lifecycle::shutdown(instance).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!(
        "public private UDP evidence: {}",
        json!({"actual_disabled_tracker_state":true,"actual_unknown_nat_retained":true,"explicit_udp_configuration_readback":true,"unrelated_options_preserved":true,"same_identity_udp_settings_persist_after_restart":true,"tcp_listeners_disabled":true,"udp_only_device_selectors":true,"actual_quic_connection_types":true,"wrong_private_address_received_udp_packet":true,"wrong_address_did_not_connect_peer":true,"restored_udp_address_reconnected":true,"actual_both_private_peers_connected":true,"unrelated_network_features_stay_disabled":true,"actual_both_normal_tree_exits":true})
    );
    Ok(())
}

async fn relay_ready(
    client: &Client,
    expected: std::net::SocketAddr,
) -> TestResult<verysync_sidecar::network::RelayServerStatus> {
    let mut last = None;
    let result=tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let status = client.network().relay_server_status().await?;
            let parsed=status.relay_url.as_deref().and_then(|value|url::Url::parse(value).ok());
            let selected=parsed.as_ref().is_some_and(|url|url.scheme()=="relay"
                &&url.host_str().and_then(|host|host.parse::<std::net::IpAddr>().ok())==Some(expected.ip())
                &&url.port()==Some(expected.port())&&url.username().is_empty()&&url.password().is_none()&&url.fragment().is_none());
            last=Some(json!({"enabled":status.enabled,"url_present":status.relay_url.is_some(),"url_parses":parsed.is_some(),"selected_owned_listener":selected}));
            if status.enabled && selected {
                return Ok::<_, Error>(status);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    if result.is_err() {
        eprintln!(
            "private relay preparation diagnostic: {}",
            json!({"last":last})
        );
    }
    Ok(result??)
}
async fn wait_for_relay_traffic(client: &Client, previous_bytes: u64) -> TestResult<u64> {
    let bytes = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let status = client.network().relay_server_status().await?;
            if let (Some(sessions), Some(bytes)) =
                (status.num_active_sessions, status.bytes_proxied)
            {
                if sessions > 0 && bytes > previous_bytes {
                    return Ok::<_, Error>(bytes);
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    Ok(bytes)
}

#[tokio::test]
async fn actual_owned_private_relay_session_with_tcp_and_udp_disabled() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        admin::PreferenceChange, admin::PreferenceRuntime, folders::JoinFolderOptions,
        network::RelayProbeResult, network::RelayServerPatch, network::TransportPatch,
        OperationOptions, TargetPath,
    };
    let root = tempfile::Builder::new().prefix("vsnr-").tempdir()?.keep();
    let mut relay = ManagedInstance::start(options(&root.join("relay"))?).await?;
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    let a_id = a.client().instance().device_id.clone();
    let b_id = b.client().instance().device_id.clone();
    assert!(
        !relay
            .client()
            .network()
            .relay_server_configuration()
            .await?
            .enabled
    );
    let initial = relay.client().network().relay_server_status().await?;
    assert!(!initial.enabled && initial.bytes_proxied.is_none() && initial.relay_url.is_none());
    assert!(relay
        .client()
        .network()
        .relay_rate_samples()
        .await?
        .is_empty());
    let first = crate::test_net::bind_loopback_excluding_default()?;
    let second = crate::test_net::bind_loopback_excluding_default()?;
    let listen = first.local_addr()?;
    let status = second.local_addr()?;
    drop(first);
    drop(second);
    let patch = RelayServerPatch::default()
        .enabled(true)
        .listen(listen.to_string())
        .status_address(status.to_string())
        .public(false)
        .pool_addresses("")
        .nat_mapping(false)
        .authentication(false)
        .token("")
        .provided_by("verysync-sidecar-private-acceptance")
        .network_timeout_seconds(11)
        .ping_interval_seconds(3)
        .message_timeout_seconds(7);
    let enabled = relay
        .client()
        .admin()
        .change_preferences(
            PreferenceChange::RelayServer(&patch),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap(),
            ),
        )
        .await?;
    crate::preferences::assert_completed(&enabled);
    assert!(matches!(enabled.original, Ok(Some(_))));
    assert!(enabled.write.dispatched && enabled.write.response_complete);
    assert!(matches!(
        enabled.runtime,
        Some(Ok(PreferenceRuntime::RelayServer(_)))
    ));
    let runtime = relay_ready(relay.client(), listen).await?;
    let effective = runtime
        .options
        .as_ref()
        .ok_or("running relay options missing")?;
    assert_eq!(effective.network_timeout_seconds, Some(11));
    assert_eq!(effective.ping_interval_seconds, Some(3));
    assert_eq!(effective.message_timeout_seconds, Some(7));
    let relay_url = runtime.relay_url.ok_or("actual relay URL missing")?;
    let probe = relay
        .client()
        .network()
        .probe_relay(&verysync_sidecar::network::RelayUrl::parse(&relay_url)?)
        .await?;
    assert_eq!(probe.result, RelayProbeResult::Success);
    assert!(probe.error.as_ref().is_none_or(String::is_empty));
    let relay_probe_url = relay_url.clone();
    let parsed = url::Url::parse(&relay_url)?;
    assert_eq!(parsed.host_str(), Some("127.0.0.1"));
    assert_eq!(parsed.port(), Some(listen.port()));
    assert!(!relay
        .client()
        .network()
        .relay_rate_samples()
        .await?
        .is_empty());
    for instance in [&mut a, &mut b] {
        crate::preferences::assert_completed(
            &instance
                .client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Network(
                        &NetworkPatch::default()
                            .listen_addresses(Vec::new())
                            .global_discovery(false)
                            .local_discovery(false),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        crate::preferences::assert_completed(
            &instance
                .client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Transport(
                        &TransportPatch::default()
                            .tracker(false)
                            .udp(false)
                            .nat_mapping(false)
                            .tcp_punching(false)
                            .stun_servers(Vec::new())
                            .relay_client(true)
                            .relay_addresses(vec![verysync_sidecar::network::RelayUrl::parse(
                                &relay_url.clone(),
                            )?]),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        instance
            .restart(
                None,
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
                ),
            )
            .await?
            .transition
            .expect("restart must reach authenticated readiness");
    }
    configure_pair(&a, &b).await?;
    b.client()
        .devices()
        .create(
            &CreateDeviceOptions::new(a_id.clone()).settings(
                DevicePatch::default()
                    .addresses(vec![relay_url.clone()])
                    .allowed_transports(vec![DeviceTransport::Relay])
                    .paused(true),
            ),
        )
        .await?;
    a.client()
        .devices()
        .create(
            &CreateDeviceOptions::new(b_id.clone()).settings(
                DevicePatch::default()
                    .addresses(vec![relay_url])
                    .allowed_transports(vec![DeviceTransport::Relay])
                    .paused(true),
            ),
        )
        .await?;
    resume_pair(&a, &b).await?;
    let connected = connection(a.client(), &b_id, true).await?;
    let receiver = connection(b.client(), &a_id, true).await?;
    for snapshot in [&connected, &receiver] {
        for peer in snapshot.connections.values().filter(|v| v.connected) {
            assert!(matches!(
                peer.connection_type,
                Some(PeerConnectionType::RelayClient | PeerConnectionType::RelayServer)
            ));
        }
    }
    let baseline = wait_for_relay_traffic(relay.client(), 0).await?;
    let (a_plan, source) = pair_node(&a, &root.join("a-receipt.json")).await?;
    let (b_plan, target) = pair_node(&b, &root.join("b-receipt.json")).await?;
    let source_file = source.join("synthetic.bin");
    let target_file = target.join("synthetic.bin");
    assert!(!target_file.try_exists()?);
    let original: Vec<_> = (0..262_181_u32).map(|i| (i ^ (i >> 7)) as u8).collect();
    std::fs::write(&source_file, &original)?;
    // Give the first synthetic file a distinct timestamp before the engine
    // indexes it. An equal-length rewrite with the same timestamp can leave
    // the native file index unchanged, which does not exercise relay recovery.
    let original_time = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(3))
        .ok_or("invalid system time for the first private relay file")?;
    std::fs::File::options()
        .write(true)
        .open(&source_file)?
        .set_times(std::fs::FileTimes::new().set_modified(original_time))?;
    let first_modified = std::fs::metadata(&source_file)?
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();

    let keys = a.client().folders().generate_share().await?;
    let rw = a
        .client()
        .folders()
        .validate_share_key(&keys.read_write_key)
        .await?;
    let ro = b
        .client()
        .folders()
        .validate_share_key(&keys.read_only_key)
        .await?;
    let af = a
        .client()
        .folders()
        .join(&JoinFolderOptions::new(
            rw,
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(source).unwrap()),
        ))
        .await?;
    let bf = b
        .client()
        .folders()
        .join(&JoinFolderOptions::new(
            ro,
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(target).unwrap()),
        ))
        .await?;
    a.client()
        .folders()
        .share_with(&af.configuration.id, &b_id)
        .await?;
    b.client()
        .folders()
        .share_with(&bf.configuration.id, &a_id)
        .await?;
    wait_for_pair_file(&target_file, &original)
        .await
        .map_err(|error| format!("the first private relay file did not arrive: {error}"))?;

    let plan_path = root.join("observe-relayed-file.json");
    let mut plan = json!({"sender":a_plan,"receiver":b_plan,"transport":"relay",
        "expected_bytes":original.len(),"expected_sha256":format!("{:x}", Sha256::digest(&original))});
    std::fs::write(&plan_path, serde_json::to_vec(&plan)?)?;
    let first = acceptance_pair::run(&plan_path).await?;
    assert_eq!(first.bytes, original.len() as u64);
    let first_traffic = wait_for_relay_traffic(relay.client(), baseline).await?;

    a.client().devices().set_paused(&b_id, true).await?;
    b.client().devices().set_paused(&a_id, true).await?;
    connection(a.client(), &b_id, false).await?;
    connection(b.client(), &a_id, false).await?;
    assert!(acceptance_pair::run(&plan_path).await.is_err());

    let next: Vec<_> = original.iter().map(|v| v ^ 0x5a).collect();
    std::fs::write(&source_file, &next)?;
    let updated_modified = std::fs::metadata(&source_file)?
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    assert!(
        updated_modified.saturating_sub(first_modified) >= 3,
        "the private relay input must have separate whole-second versions"
    );
    println!(
        "private relay recovery input: {}",
        json!({
            "original_mtime_seconds": first_modified,
            "updated_mtime_seconds": updated_modified,
            "updated_bytes": next.len(),
            "updated_sha256": format!("{:x}", Sha256::digest(std::fs::read(&source_file)?)),
        })
    );
    a.client()
        .folders()
        .request_scan(&af.configuration.id)
        .await?;
    assert_eq!(std::fs::read(&target_file)?, original);
    a.client().devices().set_paused(&b_id, false).await?;
    b.client().devices().set_paused(&a_id, false).await?;
    wait_for_pair_file(&target_file, &next)
        .await
        .map_err(|error| format!("the updated private relay file did not arrive: {error}"))?;

    plan["expected_sha256"] = json!(format!("{:x}", Sha256::digest(&next)));
    std::fs::write(&plan_path, serde_json::to_vec(&plan)?)?;
    let recovered = acceptance_pair::run(&plan_path).await?;
    assert_ne!(first.file_sha256, recovered.file_sha256);
    assert_eq!(first.bytes, recovered.bytes);
    let recovery_traffic = wait_for_relay_traffic(relay.client(), first_traffic).await?;

    a.client().devices().set_paused(&b_id, true).await?;
    b.client().devices().set_paused(&a_id, true).await?;
    connection(a.client(), &b_id, false).await?;
    connection(b.client(), &a_id, false).await?;
    for instance in [&mut b, &mut a] {
        let exit = crate::lifecycle::shutdown(instance).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    }
    crate::preferences::assert_completed(
        &relay
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::RelayServer(
                    &RelayServerPatch::default().enabled(false),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if !relay
                .client()
                .network()
                .relay_server_status()
                .await?
                .enabled
            {
                break Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    assert!(tokio::net::TcpStream::connect(listen).await.is_err());
    let failed = relay
        .client()
        .network()
        .probe_relay(&verysync_sidecar::network::RelayUrl::parse(
            &relay_probe_url,
        )?)
        .await?;
    assert_eq!(failed.result, RelayProbeResult::Failed);
    assert!(failed.error.as_ref().is_some_and(|s| !s.is_empty()));
    let exit = crate::lifecycle::shutdown(&mut relay).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!(
        "public private relay file evidence: {}",
        json!({
            "first_file_bytes":first.bytes,
            "first_file_sha256":first.file_sha256,
            "typed_relay_preferences_and_runtime_readback":true,"first_authenticated_relay_types":[first.sender.peer_connection_type,first.receiver.peer_connection_type],
            "recovered_file_bytes":recovered.bytes,
            "recovered_file_sha256":recovered.file_sha256,
            "original_sender_mtime_seconds":first_modified,
            "updated_sender_mtime_seconds":updated_modified,
            "recovered_authenticated_relay_types":[recovered.sender.peer_connection_type,recovered.receiver.peer_connection_type],
            "relay_proxied_bytes_before_first":baseline,
            "relay_proxied_bytes_after_first":first_traffic,
            "relay_proxied_bytes_after_recovery":recovery_traffic,
            "receiver_retained_original_while_paused":true,
            "all_three_normal_owned_tree_exits":true
        })
    );
    println!(
        "public private relay evidence: {}",
        json!({"actual_disabled_runtime_and_missing_counters":true,"actual_empty_disabled_rate_samples":true,"explicit_private_listener_and_status":true,"actual_selected_private_relay_url":true,"actual_positive_relay_probe":true,"actual_closed_relay_negative_probe":true,"actual_runtime_timeout_units_seconds":true,"actual_relay_connection_types":true,"actual_running_rate_samples":true,"tcp_udp_tracker_discovery_nat_disabled":true,"relay_only_device_selectors":true,"actual_both_peers_connected":true,"actual_relay_session_and_proxied_bytes":true,"actual_server_disabled":true,"actual_owned_relay_listener_closed":true,"actual_three_normal_tree_exits":true})
    );
    Ok(())
}

#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
