//! Concurrency is derived from one continuous native event sequence, not two reads.
#[path = "../common/wait.rs"]
pub(super) mod wait;
use super::managed_fixture::{options, TestResult};
use std::path::PathBuf;
use std::time::Duration;
use verysync_sidecar::{
    admin::ConfigurationSnapshot, admin::GeneralOptionsPatch, devices::CreateDeviceOptions,
    devices::DeviceAdvancedPatch, devices::DeviceCompression, devices::DevicePatch,
    folders::BandwidthPatch, folders::FolderScanPatch, folders::FolderState,
    folders::JoinFolderOptions, network::DeviceTransport, network::NetworkPatch, sync::EventKind,
    sync::EventStreamItem, sync::EventStreamPolicy, *,
};

struct Pair {
    source: PathBuf,
    received: PathBuf,
    a: FolderId,
    b: FolderId,
    sender: ManagedInstance,
    sender_identity: DeviceId,
    before_sender: ConfigurationSnapshot,
}

async fn resume_after_observing_startup_scan(client: &Client, folder: &FolderId) -> TestResult {
    let mut events = client
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            EventStreamPolicy::default()
                .poll_interval(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(20)).unwrap(),
                )?
                .reconnect_attempts(0)?,
        )
        .await?;
    assert!(
        client
            .folders()
            .set_paused(folder, false)
            .await?
            .requested_fields_match
    );
    let ready = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let item = events.next().await.ok_or("startup scan stream ended")??;
            let EventStreamItem::Event(event) = item else {
                return Err("startup scan history lost continuity".into());
            };
            if event.kind == EventKind::StateChanged
                && event.data()["folder"] == folder.as_str()
                && event.data()["from"] == "scanning"
                && event.data()["to"] == "idle"
            {
                return TestResult::Ok(());
            }
        }
    })
    .await;
    events.close().await?;
    ready??;
    assert_eq!(
        client.folders().status(folder).await?.state,
        Some(FolderState::Idle)
    );
    Ok(())
}

#[tokio::test]
async fn native_folder_concurrency_has_ordered_single_and_double_sync_effects() -> TestResult {
    let started = std::time::Instant::now();
    let record_phase = |stage: &str, slot: Option<usize>| {
        eprintln!(
            "native folder concurrency phase: {}",
            serde_json::json!({
            "stage":stage,"slot":slot,"elapsed_ms":started.elapsed().as_millis()})
        );
    };
    let root = tempfile::Builder::new().prefix("vsfc-").tempdir()?.keep();
    let sentinel = root.join("caller-sentinel");
    std::fs::write(&sentinel, b"folder-concurrency caller bytes")?;
    record_phase("receiver-start", None);
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    record_phase("receiver-ready", None);
    let bid = b.client().instance().device_id.clone();
    crate::preferences::assert_completed(
        &b.client()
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
    crate::preferences::assert_completed(
        &b.client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::General(
                    &GeneralOptionsPatch::default().disable_system_sleep_on_sync(false),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    let address = super::configuration_policy_listener(&b).await?;
    let mut pending = Vec::new();
    for index in 0..2 {
        // Distinct peers keep one sender's protocol/index queue from deciding
        // when the other folder becomes eligible at the receiver.
        record_phase("sender-start", Some(index));
        let a = ManagedInstance::start(options(&root.join(format!("sender-{index}")))?).await?;
        record_phase("sender-ready", Some(index));
        let aid = a.client().instance().device_id.clone();
        assert_ne!(aid, bid);
        crate::preferences::assert_completed(
            &a.client()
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
        crate::preferences::assert_completed(
            &a.client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::General(
                        &GeneralOptionsPatch::default().disable_system_sleep_on_sync(false),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        for (client, peer, addresses) in [
            (a.client(), &bid, vec![format!("tcp://{address}")]),
            (b.client(), &aid, vec!["dynamic".into()]),
        ] {
            client
                .devices()
                .create(
                    &CreateDeviceOptions::new(peer.clone()).settings(
                        DevicePatch::default()
                            .paused(true)
                            .addresses(addresses)
                            .compression(DeviceCompression::Never)
                            .allowed_transports(vec![DeviceTransport::Tcp])
                            .advanced_configuration(
                                DeviceAdvancedPatch::default().num_connections(1),
                            ),
                    ),
                )
                .await?;
        }
        crate::preferences::assert_completed(
            &a.client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Bandwidth(
                        &BandwidthPatch::default()
                            .max_send_kib_per_second(
                                verysync_sidecar::RateLimitKibPerSecond::Limited(
                                    std::num::NonZeroU32::new(1024).unwrap(),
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
        let source = root.join(format!("source-{index}"));
        let received = root.join(format!("received-{index}"));
        std::fs::create_dir(&source)?;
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
                    TargetPath::local(
                        verysync_sidecar::LocalAbsolutePath::parse(&received).unwrap(),
                    ),
                )
                .paused(true),
            )
            .await?;
        for (client, folder) in [
            (a.client(), &af.configuration.id),
            (b.client(), &bf.configuration.id),
        ] {
            assert!(
                client
                    .sync()
                    .update_scan_configuration(
                        folder,
                        &FolderScanPatch::default()
                            .watcher(false)
                            .rescan_interval_seconds(0)
                            .disable_initial_scan(false),
                    )
                    .await?
                    .requested_fields_match
            );
        }
        a.client()
            .folders()
            .share_with(&af.configuration.id, &bid)
            .await?;
        b.client()
            .folders()
            .share_with(&bf.configuration.id, &aid)
            .await?;
        pending.push((
            a,
            aid,
            source,
            received,
            af.configuration.id,
            bf.configuration.id,
        ));
    }
    for (sender, ..) in &pending {
        crate::private_redial::resume_pair(&b, sender).await?;
    }
    let mut pairs = Vec::new();
    for (a, aid, source, received, sender_folder, receiver_folder) in pending {
        a.client()
            .folders()
            .set_paused(&sender_folder, false)
            .await?;
        let before_sender = a.client().admin().configuration().await?;
        pairs.push(Pair {
            source,
            received,
            a: sender_folder,
            b: receiver_folder,
            sender: a,
            sender_identity: aid,
            before_sender,
        });
    }
    assert_ne!(pairs[0].sender_identity, pairs[1].sender_identity);
    let before_b = b.client().admin().configuration().await?;
    let mut all_samples = Vec::new();
    for (phase, limit) in [1, 2].into_iter().enumerate() {
        record_phase("phase-configure", Some(phase));
        for pair in &pairs {
            assert!(
                b.client()
                    .folders()
                    .set_paused(&pair.b, true)
                    .await?
                    .requested_fields_match
            );
        }
        crate::preferences::assert_completed(
            &b.client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::General(
                        &GeneralOptionsPatch::default().max_folder_concurrency(limit),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        crate::lifecycle::restart(&mut b).await?;
        record_phase("phase-receiver-restarted", Some(phase));
        let address = super::configuration_policy_listener(&b).await?;
        for (index, pair) in pairs.iter_mut().enumerate() {
            pair.sender
                .client()
                .devices()
                .update(
                    &bid,
                    &DevicePatch::default().addresses(vec![format!("tcp://{address}")]),
                )
                .await?;
            pair.sender
                .restart(
                    None,
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
                    ),
                )
                .await?
                .transition
                .expect("restart must reach authenticated readiness");
            record_phase("phase-sender-restarted", Some(index));
            super::name_policy_connection_pair(&pair.sender, &b, true).await?;
            record_phase("phase-sender-connected", Some(index));
        }
        let connected = b.client().network().connections().await?;
        for pair in &pairs {
            assert!(connected
                .connections
                .get(&pair.sender_identity)
                .is_some_and(|p| p.connected));
        }
        assert_eq!(
            b.client()
                .admin()
                .general_options()
                .await?
                .max_folder_concurrency,
            limit
        );
        // Finish both initial scans with the previous data before publishing
        // any new work. Otherwise the second folder can be in the scan queue
        // during the first transfer and never overlap the native sync queue.
        for pair in &pairs {
            assert!(b.client().folders().get(&pair.b).await?.paused);
            let baseline = b.client().folders().status(&pair.b).await?.state;
            assert!(
                matches!(&baseline, Some(FolderState::Paused))
                    || matches!(&baseline, Some(FolderState::Unknown(value)) if value.is_empty()),
                "paused folder must preserve its exact inactive native snapshot"
            );
            resume_after_observing_startup_scan(b.client(), &pair.b).await?;
        }
        let mut pending = Vec::new();
        for (index, pair) in pairs.iter().enumerate() {
            assert!(
                b.client().folders().status(&pair.b).await?.state == Some(FolderState::Idle),
                "both receiver startup scans must finish before publishing new source work"
            );
            let name = format!("concurrency-二-{phase}-{index}.bin");
            let bytes: Vec<u8> = (0..8 * 1024 * 1024)
                .map(|i| ((i * 73 + i / 251 + (phase * 2 + index) * 41) % 251) as u8)
                .collect();
            assert!(!pair.received.join(&name).try_exists()?);
            std::fs::write(pair.source.join(&name), &bytes)?;
            pending.push((name, bytes));
        }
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
        let mut states = ["idle".to_owned(), "idle".to_owned()];
        let mut seen = [false; 2];
        let mut max_syncing = 0;
        let mut serial_waiting_seen = false;
        let mut state_events = 0;
        let mut history = Vec::new();
        let mut history_truncated = false;
        let observation_started = std::time::Instant::now();
        let [first, second] = pairs.as_slice() else {
            return Err("the concurrency fixture requires exactly two independent senders".into());
        };
        for (pair, (name, _)) in pairs.iter().zip(&pending) {
            assert!(
                !pair.received.join(name).try_exists()?,
                "work completed before the explicit source indexes were published"
            );
        }
        tokio::try_join!(
            first.sender.client().folders().request_scan(&first.a),
            second.sender.client().folders().request_scan(&second.a),
        )?;
        let mut source_index_observations = Vec::new();
        for (index, pair) in pairs.iter().enumerate() {
            let expected = u64::try_from(phase + 1)?;
            let indexed = wait::wait_until(
                tokio::time::Instant::now() + Duration::from_secs(10),
                Duration::from_millis(25),
                "source index incomplete",
                async || {
                    let status = pair.sender.client().folders().status(&pair.a).await?;
                    TestResult::Ok((status.local_files == Some(expected)).then_some(status))
                },
            )
            .await?;
            source_index_observations.push(serde_json::json!({
                "folder_index":index,"expected_local_files":phase+1,
                "actual_local_files":indexed.local_files,
                "actual_local_bytes":indexed.local_bytes,
                "actual_idle":indexed.state==Some(FolderState::Idle)
            }));
        }
        tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                tokio::select! {
                    item = events.next() => {
                        let event = match item.ok_or("native state stream ended")?? {
                            EventStreamItem::Event(event) => event,
                            _ => return Err("native state event continuity lost".into()),
                        };
                        assert!(event.cursor.last_id() > last_id);
                        last_id = event.cursor.last_id();
                        if event.kind != EventKind::StateChanged { continue; }
                        let Some(index) = pairs.iter().position(|p| event.data()["folder"] == p.b.as_str()) else { continue; };
                        let from = event.data()["from"].as_str().ok_or("native state from missing")?;
                        let to = event.data()["to"].as_str().ok_or("native state to missing")?;
                        if seen[index] { assert_eq!(from, states[index]); }
                        else { assert_ne!(from, "syncing", "active work predates the observed history"); }
                        seen[index] = true;
                        states[index] = to.to_owned();
                        assert_ne!(to, "error", "owned folder entered native error state");
                        state_events += 1;
                        if history.len() < 128 {
                            let label = |s: &str| match s {
                                "idle" | "starting" | "scanning" | "scan-waiting" | "syncing"
                                | "sync-waiting" | "sync-preparing" | "cleaning" | "clean-waiting"
                                | "paused" | "error" => s.to_owned(),
                                _ => "<unrecognized>".to_owned(),
                            };
                            history.push(serde_json::json!({
                                "event_id":event.cursor.last_id(),"folder_index":index,
                                "from":label(from),"to":label(to),
                                "delivered_ns":observation_started.elapsed().as_nanos()
                            }));
                        } else {
                            history_truncated = true;
                        }
                        let syncing = states.iter().filter(|s| s.as_str() == "syncing").count();
                        max_syncing = max_syncing.max(syncing);
                        serial_waiting_seen |= syncing == 1 && states.iter().any(|s| s == "sync-waiting");
                        assert!(syncing <= limit as usize, "ordered native state history exceeded selected folder concurrency");
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        if states.iter().all(|s| s == "idle")
                            && pairs.iter().zip(&pending).all(|(p,(name,_))| p.received.join(name).is_file()) {
                            break;
                        }
                    }
                }
            }
            TestResult::Ok(())
        }).await??;
        events.close().await?;
        eprintln!(
            "native folder concurrency preparation diagnostic: {}",
            serde_json::json!({
                "selected":limit,"source_index_observations":source_index_observations,
                "startup_scans_confirmed_before_source_publication":true,"history":history,
                "history_truncated":history_truncated,
                "delivery_clock_is_not_native_event_time":true,
                "diagnostic_only_original_effect_assertions_unchanged":true
            })
        );
        assert!(seen.into_iter().all(|x| x));
        assert_eq!(
            max_syncing, limit as usize,
            "both selected concurrency effects must actually occur"
        );
        if limit == 1 {
            assert!(
                serial_waiting_seen,
                "pending second folder must actually wait while first syncs"
            );
        }
        for (pair, (name, bytes)) in pairs.iter().zip(pending) {
            assert_eq!(std::fs::read(pair.received.join(&name))?, bytes);
            all_samples.push((pair.source.join(&name), pair.received.join(name), bytes));
        }
        println!(
            "native folder concurrency evidence: {}",
            serde_json::json!({
                "selected":limit,"actual_max_syncing_in_ordered_event_history":max_syncing,
                "native_state_events":state_events,"actual_serial_sync_waiting_observed":serial_waiting_seen,
                "actual_gap_free_source_bound_event_history":true,"actual_both_new_payloads_received":true,
                "actual_normal_restart_retained_policy":true,"sequential_status_reads_used_as_overlap_proof":false,
                "actual_two_independent_authenticated_source_peers":true
            })
        );
    }
    for pair in &pairs {
        b.client().folders().set_paused(&pair.b, true).await?;
    }
    for (index, (core, before, identity)) in pairs
        .iter()
        .map(|p| (&p.sender, &p.before_sender, &p.sender_identity))
        .chain(std::iter::once((&b, &before_b, &bid)))
        .enumerate()
    {
        record_phase("final-identity-read", Some(index));
        assert_eq!(&core.client().system_status().await?.device_id, identity);
        record_phase("final-configuration-read", Some(index));
        let after = core.client().admin().configuration().await?;
        for key in ["gui", "folders", "defaults", "ldap"] {
            assert!(before.native_document()[key] == after.native_document()[key]);
        }
    }
    for (source, received, bytes) in &all_samples {
        assert_eq!(&std::fs::read(source)?, bytes);
        assert_eq!(&std::fs::read(received)?, bytes);
    }
    assert_eq!(std::fs::read(sentinel)?, b"folder-concurrency caller bytes");
    record_phase("receiver-normal-shutdown", None);
    let exit = crate::lifecycle::shutdown(&mut b).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    for (index, core) in pairs.iter_mut().map(|pair| &mut pair.sender).enumerate() {
        record_phase("sender-normal-shutdown", Some(index));
        let exit = crate::lifecycle::shutdown(core).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!("native folder concurrency cleanup evidence: actual_four_source_receiver_payloads_retained=true actual_unrelated_sections_identities_and_sentinel_retained=true actual_all_three_normal_owned_tree_and_state_exit=true actual_two_independent_authenticated_source_peers=true dial_or_incoming_request_limits_claimed=false throughput_improvement_claimed=false");
    Ok(())
}
