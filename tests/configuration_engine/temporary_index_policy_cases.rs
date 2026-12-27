//! The selected threshold changes actual temporary-block advertisement.
use super::managed_fixture::{options, TestResult};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};
use verysync_sidecar::{
    admin::GeneralOptionsPatch, devices::CreateDeviceOptions, devices::DeviceAdvancedPatch,
    devices::DeviceCompression, devices::DevicePatch, folders::BandwidthPatch,
    folders::BlockPullOrder, folders::FolderAdvancedPatch, folders::FolderState,
    folders::JoinFolderOptions, network::DeviceTransport, network::NetworkPatch, raw::RawMethod,
    raw::RawRequest, raw::RequestEffect, sync::EventKind, sync::EventStreamItem,
    sync::EventStreamPolicy, sync::IndexFileInfo, *,
};

fn advertised_block_count(
    data: &serde_json::Value,
    device: &str,
    folder: &str,
    file: &str,
    total_blocks: u64,
) -> TestResult<Option<u64>> {
    if data["device"] != device || data["folder"] != folder {
        return Ok(None);
    }
    let state = data["state"]
        .as_object()
        .ok_or("matching remote progress event omitted its native state map")?;
    state
        .get(file)
        .map(|value| {
            let count = value
                .as_u64()
                .ok_or("native remote advertised block count is not unsigned")?;
            if count > total_blocks {
                return Err("native advertised block count exceeds indexed file blocks".into());
            }
            Ok(count)
        })
        .transpose()
}

#[test]
fn remote_advertisement_observation_preserves_scope_and_missing_native_state() -> TestResult {
    let event = serde_json::json!({"device":"peer", "folder":"folder", "state":{"file":3}});
    assert_eq!(
        advertised_block_count(&event, "peer", "folder", "file", 64)?,
        Some(3)
    );
    assert_eq!(
        advertised_block_count(&event, "other", "folder", "file", 64)?,
        None
    );
    assert_eq!(
        advertised_block_count(&event, "peer", "other", "file", 64)?,
        None
    );
    assert_eq!(
        advertised_block_count(&event, "peer", "folder", "other", 64)?,
        None
    );
    for count in [0, 64] {
        let event = serde_json::json!({"device":"peer", "folder":"folder", "state":{"file":count}});
        assert_eq!(
            advertised_block_count(&event, "peer", "folder", "file", 64)?,
            Some(count)
        );
    }
    for value in [
        serde_json::Value::Null,
        serde_json::json!(-1),
        serde_json::json!(65),
    ] {
        let bad = serde_json::json!({"device":"peer", "folder":"folder", "state":{"file":value}});
        assert!(advertised_block_count(&bad, "peer", "folder", "file", 64).is_err());
    }
    assert!(advertised_block_count(
        &serde_json::json!({"device":"peer", "folder":"folder"}),
        "peer",
        "folder",
        "file",
        64
    )
    .is_err());
    Ok(())
}

fn complete_block_matches(
    path: &Path,
    bytes: &[u8],
    preferred_block: &mut Option<usize>,
) -> TestResult<bool> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    const BLOCK_SIZE: usize = 128 * 1024;
    let block_count = bytes.len() / BLOCK_SIZE;
    if block_count > 64 {
        return Err("owned native block oracle exceeded its fixed workload bound".into());
    }
    let preferred = preferred_block.filter(|index| *index < block_count);
    let indices = preferred
        .into_iter()
        .chain((0..block_count).filter(|index| Some(*index) != preferred));
    let mut block = vec![0; BLOCK_SIZE];
    for index in indices {
        let offset = index * BLOCK_SIZE;
        file.seek(SeekFrom::Start(offset as u64))?;
        match file.read_exact(&mut block) {
            Ok(()) if block == bytes[offset..offset + BLOCK_SIZE] => {
                *preferred_block = Some(index);
                return Ok(true);
            }
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

fn actual_partial_block_present(
    directory: &Path,
    bytes: &[u8],
    preferred_block: &mut Option<usize>,
) -> TestResult<bool> {
    // The fixed native SyncTempName hashes the input name and places the file
    // below .verysync. Discover only bounded regular files in this owned
    // directory; a retention-compatible .vs.<name>.tmp is not its live path.
    for (index, entry) in std::fs::read_dir(directory.join(".verysync"))?.enumerate() {
        if index >= 64 {
            return Err("owned native temporary directory exceeded observation bound".into());
        }
        let entry = entry?;
        if entry.file_type()?.is_file()
            && entry.path().extension() == Some(std::ffi::OsStr::new("tmp"))
            && complete_block_matches(&entry.path(), bytes, preferred_block)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[test]
fn partial_block_oracle_accepts_complete_out_of_order_bytes_and_rejects_holes() -> TestResult {
    let root = tempfile::tempdir()?;
    let temporary = root.path().join(".verysync");
    std::fs::create_dir(&temporary)?;
    let block_size = 128 * 1024;
    let mut expected = vec![0x41; block_size];
    expected.extend(vec![0x72; block_size]);
    let path = temporary.join("synthetic.tmp");
    let mut preferred = None;
    let mut partial = vec![0; block_size];
    partial.extend(vec![0x72; block_size / 2]);
    std::fs::write(&path, &partial)?;
    assert!(!actual_partial_block_present(
        root.path(),
        &expected,
        &mut preferred
    )?);
    partial.extend(vec![0x72; block_size / 2]);
    std::fs::write(&path, &partial)?;
    assert!(actual_partial_block_present(
        root.path(),
        &expected,
        &mut preferred
    )?);
    assert_eq!(preferred, Some(1));
    partial[block_size] ^= 1;
    std::fs::write(&path, &partial)?;
    assert!(!actual_partial_block_present(
        root.path(),
        &expected,
        &mut preferred
    )?);
    Ok(())
}

#[tokio::test]
async fn native_temporary_index_threshold_controls_partial_block_advertisement() -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vstempindex-")
        .tempdir()?
        .keep();
    let sentinel = root.join("caller-sentinel");
    std::fs::write(&sentinel, b"temporary index caller bytes")?;
    let source = root.join("source");
    let received = root.join("received");
    std::fs::create_dir(&source)?;
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    let aid = a.client().instance().device_id.clone();
    let bid = b.client().instance().device_id.clone();
    for core in [&a, &b] {
        crate::preferences::assert_completed(
            &core
                .client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::General(
                        &GeneralOptionsPatch::default()
                            .overwrite_remote_device_names_on_connect(false)
                            .disable_system_sleep_on_sync(false)
                            .progress_update_interval_seconds(1),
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
        (b.client(), &aid, vec!["dynamic".into()]),
    ] {
        client
            .devices()
            .create(
                &CreateDeviceOptions::new(peer.clone()).settings(
                    DevicePatch::default()
                        .paused(true)
                        .name("temporary-index controlled peer")
                        .addresses(addresses)
                        .compression(DeviceCompression::Never)
                        .allowed_transports(vec![DeviceTransport::Tcp])
                        .advanced_configuration(DeviceAdvancedPatch::default().num_connections(1)),
                ),
            )
            .await?;
    }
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
    assert!(
        b.client()
            .folders()
            .update_advanced_configuration(
                &bf.configuration.id,
                &FolderAdvancedPatch::default().block_pull_order(BlockPullOrder::InOrder),
            )
            .await?
            .requested_fields_match
    );
    a.client()
        .folders()
        .share_with(&af.configuration.id, &bid)
        .await?;
    b.client()
        .folders()
        .share_with(&bf.configuration.id, &aid)
        .await?;
    a.client()
        .folders()
        .set_paused(&af.configuration.id, false)
        .await?;
    b.client()
        .folders()
        .set_paused(&bf.configuration.id, false)
        .await?;
    crate::private_redial::resume_pair(&b, &a).await?;
    // Establish actual authentication and data readiness at ordinary speed.
    std::fs::write(
        source.join("readiness.bin"),
        b"real temporary-index readiness",
    )?;
    a.client()
        .folders()
        .request_scan(&af.configuration.id)
        .await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        while !std::fs::read(received.join("readiness.bin"))
            .is_ok_and(|v| v == b"real temporary-index readiness")
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;
    super::name_policy_connection_pair(&a, &b, true).await?;
    crate::preferences::assert_completed(
        &a.client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Bandwidth(
                    &BandwidthPatch::default()
                        .max_send_kib_per_second(verysync_sidecar::RateLimitKibPerSecond::Limited(
                            std::num::NonZeroU32::new(256).unwrap(),
                        ))
                        .limit_in_lan(true),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    let before_a = a.client().admin().configuration().await?;
    let before_b = b.client().admin().configuration().await?;
    let protected = ["key.pem", "cert.pem"];
    let credentials_a = protected
        .iter()
        .map(|p| std::fs::read(a.state_directory().join(p)))
        .collect::<std::io::Result<Vec<_>>>()?;
    let credentials_b = protected
        .iter()
        .map(|p| std::fs::read(b.state_directory().join(p)))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut samples = Vec::new();
    // This source stays on the same process across all receiver restarts.
    // Its actual BEP-received progress event is independent of /rest/db/file's
    // zero-offset availability check. Only an event actually received by this
    // other core proves advertisement of arbitrary out-of-order blocks; local
    // receiver progress alone is never a substitute.
    let mut remote_events = a
        .client()
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::default(),
            EventStreamPolicy::default().reconnect_attempts(0)?,
        )
        .await?;
    for (phase, selected) in [1_i64, 512, 1].into_iter().enumerate() {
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
                        &GeneralOptionsPatch::default().temp_index_min_blocks(selected),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
        crate::lifecycle::restart(&mut b).await?;
        assert_eq!(
            b.client()
                .admin()
                .general_options()
                .await?
                .temp_index_min_blocks,
            Some(selected)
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
        let name = format!("index-threshold-{phase}-二.bin");
        let mut random = 0x5278_91b3_u32.wrapping_add(phase as u32);
        let bytes: Vec<u8> = (0..8 * 1024 * 1024)
            .map(|_| {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                random as u8
            })
            .collect();
        std::fs::write(source.join(&name), &bytes)?;
        a.client()
            .folders()
            .request_scan(&af.configuration.id)
            .await?;
        let indexed = a
            .client()
            .sync()
            .index_file_info(
                &af.configuration.id,
                &TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&name).unwrap()),
            )
            .await?;
        assert!(indexed.global.num_blocks > 1 && indexed.global.num_blocks < 512);
        let receiver_folder = b.client().folders().get(&bf.configuration.id).await?;
        println!(
            "native temporary index phase configuration: {}",
            serde_json::json!({"phase":phase,"selected":selected,
                "blocks":indexed.global.num_blocks,
                "copiers":receiver_folder.extra.get("copiers"),
                "ants_puller":receiver_folder.extra.get("antsPullerEnabled"),
                "session_puller":receiver_folder.extra.get("pullerSessionEnabled"),
                "block_pull_order":receiver_folder.extra.get("blockPullOrder")})
        );
        assert!(!received.join(&name).try_exists()?);
        b.client()
            .folders()
            .set_paused(&bf.configuration.id, false)
            .await?;
        let mut partial_observations = 0;
        let mut partial_started = None;
        let mut partial_span = Duration::ZERO;
        let mut advertised = false;
        let mut block_zero_advertised = false;
        let mut explicit_null_availability_seen = false;
        let observation_started = Instant::now();
        let mut syncing_observations = 0;
        let mut incomplete_observations = 0;
        let mut first_partial_ms = None;
        let mut verified_partial_block = None;
        let mut receiver_progress_comparison = None;
        let mut remote_advertised_blocks_max = None;
        let mut remote_positive_without_zero_availability = 0;
        let mut remote_progress_events = 0;
        let mut remote_event_gaps = 0;
        let mut remote_positive_observations = 0;
        let mut remote_positive_started = None;
        let mut remote_positive_span = Duration::ZERO;
        let observed = tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                let state = b.client().folders().status(&bf.configuration.id).await?.state;
                syncing_observations += usize::from(state == Some(FolderState::Syncing));
                incomplete_observations += usize::from(!received.join(&name).try_exists()?);
                if state == Some(FolderState::Syncing)
                    && !received.join(&name).try_exists()?
                    && actual_partial_block_present(&received, &bytes, &mut verified_partial_block)?
                {
                    let raw = a
                        .client()
                        .raw_request(
                            RawRequest::new(
                                RawMethod::Get,
                                ["rest", "db", "file"],
                                RequestEffect::ReadOnly,
                            )?
                            .query("folder", af.configuration.id.as_str())?
                            .query("file", &name)?,
                        )
                        .await?;
                    assert_eq!(raw.status(), 200);
                    let document: serde_json::Value = serde_json::from_slice(raw.body_bytes())?;
                    let native_availability = document
                        .get("availability")
                        .ok_or("native availability field absent")?;
                    if !native_availability.is_null() && !native_availability.is_array() {
                        return Err("native availability field malformed".into());
                    }
                    explicit_null_availability_seen |= native_availability.is_null();
                    // Preserve the distinction between an explicit native null
                    // slice and a missing field; never infer absence from a
                    // missing response member or an HTTP error.
                    let info: IndexFileInfo = serde_json::from_value(document)?;
                    // The complete final file must still be absent after the
                    // source's authenticated observation, not just before it.
                    if !received.join(&name).try_exists()? {
                        partial_observations += 1;
                        first_partial_ms
                            .get_or_insert_with(|| observation_started.elapsed().as_millis());
                        let start = partial_started.get_or_insert_with(Instant::now);
                        partial_span = start.elapsed();
                        let active = info
                            .availability
                            .unwrap_or_default()
                            .iter()
                            .any(|v| v.device_id == bid && v.from_temporary);
                        block_zero_advertised |= active;
                        // The queue has one consumer. Drain only items already
                        // buffered at this qualified incomplete-file snapshot.
                        for _ in 0..remote_events.buffered_items() {
                            match remote_events.next().await.ok_or("source event task ended")?? {
                                EventStreamItem::Event(event)
                                    if matches!(&event.kind, EventKind::Unknown(kind) if kind == "RemoteDownloadProgress") =>
                                {
                                    if let Some(count) = advertised_block_count(
                                        event.data(), bid.as_str(), af.configuration.id.as_str(),
                                        &name, indexed.global.num_blocks,
                                    )? {
                                        remote_progress_events += 1;
                                        remote_advertised_blocks_max = Some(remote_advertised_blocks_max
                                            .map_or(count, |previous: u64| previous.max(count)));
                                        advertised |= count > 0;
                                        if count > 0 && count < indexed.global.num_blocks {
                                            remote_positive_observations += 1;
                                            remote_positive_span = remote_positive_started
                                                .get_or_insert_with(Instant::now)
                                                .elapsed();
                                        }
                                        if count > 0 && count < indexed.global.num_blocks && !active {
                                            remote_positive_without_zero_availability += 1;
                                        }
                                    }
                                }
                                EventStreamItem::Gap(_) => remote_event_gaps += 1,
                                _ => (),
                            }
                        }
                        if receiver_progress_comparison.is_none()
                            && partial_span >= Duration::from_secs(3)
                        {
                            // Compare the receiver's independent native progress
                            // once without substituting it for the independently
                            // received advertisement or inferring missing zero.
                            let comparison = match b
                                .client()
                                .sync().folder_download_progress(&bf.configuration.id)
                                .await
                            {
                                Ok(progress) => serde_json::json!({
                                    "kind":"snapshot", "reported_files":progress.files.len(),
                                    "selected_file":progress.files.get(&name).map(|file|serde_json::json!({
                                        "total_blocks":file.total_blocks,"pulled_blocks":file.pulled_blocks,
                                        "pulling_blocks":file.pulling_blocks,"bytes_done":file.bytes_done,
                                        "bytes_total":file.bytes_total}))}),
                                Err(Error::Http { response, .. }) | Err(Error::Api { response, .. }) =>
                                    serde_json::json!({"kind":"native-error","status":response.status()}),
                                Err(_) => serde_json::json!({"kind":"other-error"}),
                            };
                            println!("native temporary receiver progress comparison: {}",
                                serde_json::json!({"phase":phase,"selected":selected,
                                    "partial_span_ms":partial_span.as_millis(),
                                    "source_advertised_in_snapshot":active,
                                    "receiver_progress":comparison,
                                    "diagnostic_only":true,"low_high_low_threshold_assertion_retained":true,
                                    "remote_received_events_decide_advertisement":true}));
                            receiver_progress_comparison = Some(comparison);
                        }
                        if selected == 512 {
                            assert!(
                                !active,
                                "above-file-block-count threshold advertised temporary data"
                            );
                        }
                    }
                }
                if received.join(&name).is_file() && state == Some(FolderState::Idle) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            TestResult::Ok(())
        })
        .await;
        println!(
            "native temporary index observation window: {}",
            serde_json::json!({"phase":phase,"selected":selected,
                "elapsed_ms":observation_started.elapsed().as_millis(),
                "syncing_observations":syncing_observations,
                "incomplete_observations":incomplete_observations,
                "first_partial_ms":first_partial_ms,
                "verified_partial_block_index":verified_partial_block,
                "receiver_progress_comparison":receiver_progress_comparison,
                "observed_advertisement":advertised,
                "observed_block_zero_availability":block_zero_advertised,
                "remote_received_event_block_count_max":remote_advertised_blocks_max,
                "remote_received_positive_events_without_block_zero_availability":remote_positive_without_zero_availability,
                "remote_received_progress_events":remote_progress_events,
                "remote_event_gaps":remote_event_gaps,
                "remote_positive_observations":remote_positive_observations,
                "remote_positive_span_ms":remote_positive_span.as_millis(),
                "partial_observations":partial_observations,
                "partial_span_ms":partial_span.as_millis(),
                "deadline_elapsed":observed.is_err()})
        );
        observed??;
        assert!(partial_observations >= 3 && partial_span >= Duration::from_secs(3),
            "actual incomplete complete-block transfer coverage too short: observations={partial_observations}, span={partial_span:?}");
        assert_eq!(
            remote_event_gaps, 0,
            "native remote advertisement event continuity is required"
        );
        if selected == 1 {
            assert!(remote_positive_observations >= 3 && remote_positive_span >= Duration::from_secs(3),
                "actual received partial-block advertisement coverage too short: observations={remote_positive_observations}, span={remote_positive_span:?}");
        }
        assert_eq!(
            advertised,
            selected == 1,
            "temporary advertisement must follow selected threshold"
        );
        assert_eq!(std::fs::read(received.join(&name))?, bytes);
        println!(
            "native temporary index threshold evidence: {}",
            serde_json::json!({
                "selected":selected,"actual_file_blocks":indexed.global.num_blocks,
                "actual_incomplete_complete_block_bytes_verified":true,"actual_partial_observations":partial_observations,
                "actual_partial_span_ms":partial_span.as_millis(),"actual_peer_temporary_availability_observed":advertised,
                "actual_remote_advertisement_observations":remote_positive_observations,
                "actual_remote_advertisement_span_ms":remote_positive_span.as_millis(),
                "actual_remote_event_continuity":true,
                "block_zero_availability_observed":block_zero_advertised,
            "explicit_native_null_availability_observed":explicit_null_availability_seen,
                "actual_normal_restart_retained_policy":true,"actual_new_file_bytes_received":true,
                "throughput_or_memory_cap_claimed":false
            })
        );
        samples.push((name, bytes));
    }
    remote_events.close().await?;
    for (name, bytes) in &samples {
        assert_eq!(&std::fs::read(source.join(name))?, bytes);
        assert_eq!(&std::fs::read(received.join(name))?, bytes);
    }
    for (core, before, identity, credentials) in [
        (&a, &before_a, &aid, &credentials_a),
        (&b, &before_b, &bid, &credentials_b),
    ] {
        assert_eq!(&core.client().system_status().await?.device_id, identity);
        let after = core.client().admin().configuration().await?;
        for section in ["gui", "folders", "defaults", "ldap"] {
            assert!(before.native_document()[section] == after.native_document()[section]);
        }
        for (name, expected) in protected.iter().zip(credentials) {
            assert!(
                std::fs::read(core.state_directory().join(name))? == *expected,
                "native credentials changed"
            );
        }
    }
    assert_eq!(std::fs::read(sentinel)?, b"temporary index caller bytes");
    for core in [&mut a, &mut b] {
        let exit = crate::lifecycle::shutdown(core).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!("native temporary index threshold cleanup evidence: actual_three_source_receiver_payloads_and_sentinel_retained=true actual_identities_keys_certificates_and_unrelated_sections_retained=true actual_both_normal_owned_tree_and_state_exit=true");
    Ok(())
}
