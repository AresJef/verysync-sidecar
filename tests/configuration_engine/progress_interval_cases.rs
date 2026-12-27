//! Native progress reporting is observed during real incomplete transfers.
use super::managed_fixture::{options, TestResult};
use std::{collections::BTreeMap, time::Duration};
use verysync_sidecar::{
    admin::GeneralOptionsPatch, devices::CreateDeviceOptions, devices::DeviceCompression,
    devices::DevicePatch, folders::BandwidthPatch, folders::FolderState,
    folders::JoinFolderOptions, network::DeviceTransport, network::NetworkPatch, sync::EventKind,
    sync::EventStreamItem, sync::EventStreamPolicy, sync::FileDownloadProgress, *,
};

async fn received_bytes(client: &Client, peer: &DeviceId) -> TestResult<u64> {
    client
        .network()
        .connections()
        .await?
        .connections
        .get(peer)
        .filter(|p| p.connected)
        .and_then(|p| p.in_bytes_total)
        .ok_or_else(|| "actual connected peer byte counter missing".into())
}

#[tokio::test]
async fn native_progress_interval_enables_disables_and_restores_actual_transfer_events(
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-progress-interval-")
        .tempdir()?
        .keep();
    let sentinel = root.join("caller-sentinel");
    std::fs::write(&sentinel, b"progress setting preserves caller bytes")?;
    let source = root.join("source");
    let received = root.join("received");
    std::fs::create_dir(&source)?;
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    let aid = a.client().instance().device_id.clone();
    let bid = b.client().instance().device_id.clone();
    for core in [&a, &b] {
        let transport = core.client().network().transport_configuration().await?;
        assert!(
            !transport.tracker_enabled
                && !transport.nat_enabled
                && !transport.udp_enabled
                && !transport.relays_enabled
        );
        crate::preferences::assert_completed(
            &core
                .client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::General(
                        &GeneralOptionsPatch::default()
                            .overwrite_remote_device_names_on_connect(false)
                            .disable_system_sleep_on_sync(false),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        crate::preferences::assert_completed(
            &core
                .client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Network(
                        &NetworkPatch::default().reconnection_interval_seconds(5),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
    }
    let address = super::configuration_policy_listener(&b).await?;
    for (client, peer, addresses) in [
        (a.client(), &bid, vec![format!("tcp://{address}")]),
        (b.client(), &aid, vec!["dynamic".to_owned()]),
    ] {
        client
            .devices()
            .create(
                &CreateDeviceOptions::new(peer.clone()).settings(
                    DevicePatch::default()
                        .paused(true)
                        .name("controlled progress peer")
                        .addresses(addresses)
                        .compression(DeviceCompression::Never)
                        .allowed_transports(vec![DeviceTransport::Tcp]),
                ),
            )
            .await?;
    }
    crate::preferences::assert_completed(
        &b.client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Bandwidth(
                    &BandwidthPatch::default()
                        .max_receive_kib_per_second(
                            verysync_sidecar::RateLimitKibPerSecond::Limited(
                                std::num::NonZeroU32::new(256).unwrap(),
                            ),
                        )
                        .limit_in_lan(true),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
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
        .join(
            &JoinFolderOptions::new(
                rw,
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap()),
            )
            .paused(true),
        )
        .await?;
    let bf = b
        .client()
        .folders()
        .join(
            &JoinFolderOptions::new(
                ro,
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&received).unwrap()),
            )
            .paused(true),
        )
        .await?;
    a.client()
        .folders()
        .share_with(&af.configuration.id, &bid)
        .await?;
    b.client()
        .folders()
        .share_with(&bf.configuration.id, &aid)
        .await?;
    crate::private_redial::resume_pair(&b, &a).await?;
    a.client()
        .folders()
        .set_paused(&af.configuration.id, false)
        .await?;
    let protected = ["key.pem", "cert.pem"];
    let a_keys = protected
        .iter()
        .map(|p| std::fs::read(a.state_directory().join(p)))
        .collect::<std::io::Result<Vec<_>>>()?;
    let b_keys = protected
        .iter()
        .map(|p| std::fs::read(b.state_directory().join(p)))
        .collect::<std::io::Result<Vec<_>>>()?;
    let before_a = a.client().admin().configuration().await?;
    let before_b = b.client().admin().configuration().await?;
    let mut payloads = Vec::new();
    let mut receipts = Vec::new();
    for (phase, selected) in [1_i64, -1, 1].into_iter().enumerate() {
        assert!(
            b.client()
                .folders()
                .set_paused(&bf.configuration.id, true)
                .await?
                .requested_fields_match
        );
        crate::preferences::assert_completed(
            &b.client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::General(
                        &GeneralOptionsPatch::default().progress_update_interval_seconds(selected),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        crate::lifecycle::restart(&mut b).await?;
        assert_eq!(b.client().instance().device_id, bid);
        assert_eq!(
            b.client()
                .admin()
                .general_options()
                .await?
                .progress_update_interval_seconds,
            selected
        );
        let address = super::configuration_policy_listener(&b).await?;
        a.client()
            .devices()
            .update(
                &bid,
                &DevicePatch::default().addresses(vec![format!("tcp://{address}")]),
            )
            .await?;
        super::name_policy_connection_pair(&a, &b, true).await?;
        let name = format!("progress-二-{phase}.bin");
        // Distinct deterministic nonrepeating bytes avoid cross-file block reuse.
        let mut state = 0xd1342543de82ef95_u64 ^ (phase as u64 + 1);
        let bytes: Vec<u8> = (0..8 * 1024 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        std::fs::write(source.join(&name), &bytes)?;
        a.client()
            .folders()
            .request_scan(&af.configuration.id)
            .await?;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let status = a.client().folders().status(&af.configuration.id).await?;
                if status.local_files == Some(phase as u64 + 1)
                    && status.state == Some(FolderState::Idle)
                {
                    return Ok::<_, Error>(());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await??;
        let mut events = b
            .client()
            .sync()
            .subscribe_events(
                verysync_sidecar::sync::ManagementEventSource::default(),
                EventStreamPolicy::default()
                    .poll_interval(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(20)).unwrap(),
                    )?
                    .queue_capacity(128)?
                    .reconnect_attempts(0)?,
            )
            .await?;
        let mut last_id = events.cursor().last_id();
        assert!(!received.join(&name).try_exists()?);
        b.client()
            .folders()
            .set_paused(&bf.configuration.id, false)
            .await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        let mut active = None;
        let mut initial_bytes = 0;
        let mut active_reads = 0;
        let mut progress_events = Vec::new();
        let mut kinds = BTreeMap::<String, usize>::new();
        let final_bytes = loop {
            if tokio::time::Instant::now() >= deadline {
                return Err("actual incomplete progress observation deadline expired".into());
            }
            tokio::select! {
                item = events.next() => {
                    let event = match item.ok_or("native event stream ended")?? {
                        EventStreamItem::Event(event) => event,
                        _ => return Err("native progress event continuity lost".into()),
                    };
                    assert!(event.cursor.last_id() > last_id);
                    last_id = event.cursor.last_id();
                    if let EventKind::Unknown(kind) = &event.kind {
                        *kinds.entry(kind.clone()).or_default() += 1;
                        if kind == "DownloadProgress" {
                            if let Some(progress) = event.data().get(bf.configuration.id.as_str())
                                .and_then(|p| p.get(&name)) {
                                if active.is_some() {
                                    assert!(progress.is_object(), "matching native progress omitted fields");
                                    let native: FileDownloadProgress = serde_json::from_value(progress.clone())?;
                                    assert!(native.total_blocks > 0 && native.bytes_total > 0);
                                    progress_events.push(serde_json::json!({"event_id":last_id,
                                        "time":event.time,"fields":progress}));
                                }
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    let status = b.client().folders().status(&bf.configuration.id).await?;
                    let incomplete = status.state == Some(FolderState::Syncing) && status.need_bytes.is_some_and(|n| n > 0);
                    if active.is_none() {
                        if incomplete {
                            initial_bytes = received_bytes(b.client(), &aid).await?;
                            active = Some(tokio::time::Instant::now());
                        }
                    } else {
                        assert!(incomplete, "transfer completed before the full active progress window");
                        active_reads += 1;
                        let actual_bytes = received_bytes(b.client(), &aid).await?;
                        if active.is_some_and(|s| s.elapsed() >= Duration::from_secs(6)) { break actual_bytes; }
                    }
                }
            }
        };
        events.close().await?;
        assert!(active_reads >= 3 && final_bytes.saturating_sub(initial_bytes) >= 128 * 1024);
        println!(
            "native progress interval observation: {}",
            serde_json::json!({
            "selected":selected,"active_reads":active_reads,"actual_inbound_bytes_delta":final_bytes-initial_bytes,
            "observed_unknown_event_kinds":kinds,"matching_progress_events":progress_events,
            "actual_incomplete_active_window_seconds":6,"gap_free_stream":true})
        );
        if selected > 0 {
            assert!(
                progress_events.len() >= 3,
                "enabled native progress events missing"
            );
        } else {
            assert!(
                progress_events.is_empty(),
                "disabled native progress still emitted matching events"
            );
        }
        tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                if std::fs::read(received.join(&name)).is_ok_and(|actual| actual == bytes) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await?;
        receipts.push(
            serde_json::json!({"selected":selected,"matching_events":progress_events.len(),
            "actual_inbound_bytes_delta":final_bytes-initial_bytes,"active_reads":active_reads}),
        );
        payloads.push((name, bytes));
    }
    b.client()
        .folders()
        .set_paused(&bf.configuration.id, true)
        .await?;
    assert_eq!(a.client().system_status().await?.device_id, aid);
    assert_eq!(b.client().system_status().await?.device_id, bid);
    let after_b = b.client().admin().configuration().await?;
    for key in ["gui", "folders", "devices", "defaults", "ldap"] {
        assert!(before_b.native_document()[key] == after_b.native_document()[key]);
    }
    let mut original_options = before_b.native_document()["options"].clone();
    let mut final_options = after_b.native_document()["options"].clone();
    for value in [&mut original_options, &mut final_options] {
        value
            .as_object_mut()
            .ok_or("native options object missing")?
            .remove("progressUpdateIntervalS");
    }
    assert!(
        original_options == final_options,
        "unrelated receiver options changed"
    );
    let after_a = a.client().admin().configuration().await?;
    for key in ["gui", "folders", "defaults", "ldap", "options"] {
        assert!(before_a.native_document()[key] == after_a.native_document()[key]);
    }
    let mut original_devices = before_a.native_document()["devices"].clone();
    let mut final_devices = after_a.native_document()["devices"].clone();
    for value in [&mut original_devices, &mut final_devices] {
        for device in value.as_array_mut().ok_or("native device array missing")? {
            if device["deviceID"] == bid.as_str() {
                device
                    .as_object_mut()
                    .ok_or("native device object missing")?
                    .remove("addresses");
            }
        }
    }
    assert!(
        original_devices == final_devices,
        "unrelated sender peer settings changed"
    );
    for (name, bytes) in &payloads {
        assert_eq!(&std::fs::read(source.join(name))?, bytes);
        assert_eq!(&std::fs::read(received.join(name))?, bytes);
    }
    for (core, original) in [(&a, &a_keys), (&b, &b_keys)] {
        for (name, bytes) in protected.iter().zip(original) {
            assert_eq!(&std::fs::read(core.state_directory().join(name))?, bytes);
        }
    }
    assert_eq!(
        std::fs::read(sentinel)?,
        b"progress setting preserves caller bytes"
    );
    for core in [&mut b, &mut a] {
        let exit = crate::lifecycle::shutdown(core).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    }
    println!(
        "native progress interval effects: {}",
        serde_json::json!({
        "phases":receipts,"actual_three_distinct_8_mib_payloads_retained":true,
        "actual_original_identities_keys_unrelated_configuration_and_sentinel_retained":true,
        "both_final_normal_owned_tree_and_state_exits":true,"precise_reporting_latency_claimed":false})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}
