//! Separate LAN inclusion control; the existing S4 protocol is unchanged.
use super::*;
use std::time::Instant;
use verysync_sidecar::{
    devices::DeviceCompression, folders::BandwidthPatch, folders::JoinFolderOptions,
    network::DeviceTransport,
};

async fn finished(client: &verysync_sidecar::Client, folder: &FolderId, count: u64) -> TestResult {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let status = client.folders().status(folder).await?;
            if status.local_files == Some(count) && status.need_bytes == Some(0) {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    Ok(())
}

async fn sample(
    client: &verysync_sidecar::Client,
    sender: &verysync_sidecar::Client,
    setup: Instant,
    case: u64,
    baseline: Option<(u64, Option<&str>)>,
) -> TestResult<(u64, Option<String>)> {
    let result = incoming_observation(client, &sender.instance().device_id).await;
    let current = result
        .as_ref()
        .ok()
        .map(|(bytes, epoch)| (*bytes, epoch.as_deref()));
    let same_epoch = match (baseline, current) {
        (None, Some(_)) => true,
        (Some((_, first)), Some((_, last))) => same_valid_epoch(first, last),
        _ => false,
    };
    if !same_epoch {
        let elapsed_ms = setup.elapsed().as_millis();
        let describe = |sample: Option<(u64, Option<&str>)>| {
            sample.map(|(bytes, epoch)| {
                let time = epoch.and_then(|value| value.parse::<jiff::Timestamp>().ok());
                json!({"bytes":bytes,"epoch":time.map(|value| value.to_string()),"epoch_present":epoch.is_some()})
            })
        };
        eprintln!(
            "LAN case={case} elapsed_ms={elapsed_ms} first={} last={} events={}",
            json!(describe(baseline)),
            json!(describe(current)),
            crate::peer_events::summary(client, sender).await
        );
    }
    let observation = result?;
    assert!(
        same_epoch,
        "LAN connection epoch missing, invalid or changed"
    );
    Ok(observation)
}

#[tokio::test]
async fn actual_lan_bandwidth_toggle_changes_enforcement_and_preserves_bytes() -> TestResult {
    let setup = Instant::now();
    let root = tempfile::Builder::new()
        .prefix("vss-lan-rate-")
        .tempdir()?
        .keep();
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    for core in [&a, &b] {
        private_redial::configure(core.client()).await?;
    }
    let a_id = a.client().instance().device_id.clone();
    let b_id = b.client().instance().device_id.clone();
    let _a_address = private_tcp(a.client()).await?;
    let b_address = private_tcp(b.client()).await?;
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
    let source = root.join("source");
    let receiver = root.join("receiver");
    std::fs::create_dir(&source)?;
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
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&receiver).unwrap()),
            )
            .paused(true),
        )
        .await?;
    // With discovery disabled, the dynamic listener can finish setup before the first dial.
    // VerySync v2.33.2 defaults num_connections to 3. Pin one because ConnectionStats()
    // takes the minimum startedAt even while a secondary connection is unstarted.
    for (client, folder, peer, address) in [
        (
            b.client(),
            &bf.configuration.id,
            &a_id,
            "dynamic".to_owned(),
        ),
        (a.client(), &af.configuration.id, &b_id, b_address),
    ] {
        let created = client
            .devices()
            .create(
                &CreateDeviceOptions::new(peer.clone()).settings(
                    DevicePatch::default()
                        .advanced_configuration(DeviceAdvancedPatch::default().num_connections(1))
                        .addresses(vec![address])
                        .allowed_transports(vec![DeviceTransport::Tcp])
                        .compression(DeviceCompression::Never),
                ),
            )
            .await?;
        assert!(created.requested_fields_match && !created.configuration.paused);
        assert_eq!(
            created
                .configuration
                .advanced_configuration()?
                .num_connections,
            Some(1)
        );
        client.folders().share_with(folder, peer).await?;
        assert!(
            client
                .folders()
                .set_paused(folder, false)
                .await?
                .requested_fields_match
        );
    }
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if b.client()
                .network()
                .connections()
                .await?
                .connections
                .get(&a_id)
                .is_some_and(|p| {
                    p.connected
                        && p.is_local == Some(true)
                        && p.started_at
                            .as_deref()
                            .is_some_and(|t| !t.starts_with("0001-"))
                })
            {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    clear_bandwidth(&a, &b).await?;
    let configured = b
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Bandwidth(
                &BandwidthPatch::default()
                    .max_receive_kib_per_second(verysync_sidecar::RateLimitKibPerSecond::Limited(
                        std::num::NonZeroU32::new(64).unwrap(),
                    ))
                    .limit_in_lan(false),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    crate::preferences::assert_completed(&configured);
    let folder = &bf.configuration.id;
    let mut payloads = Vec::new();
    let mut observations = Vec::new();
    for case in 0..2u64 {
        if case == 1 {
            crate::preferences::assert_completed(
                &b.client()
                    .admin()
                    .change_preferences(
                        verysync_sidecar::admin::PreferenceChange::Bandwidth(
                            &BandwidthPatch::default().limit_in_lan(true),
                        ),
                        verysync_sidecar::OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(
                                30,
                            ))
                            .unwrap(),
                        ),
                    )
                    .await?,
            );
        }
        let config = b.client().network().bandwidth_configuration().await?;
        assert_eq!(config.max_receive_kib_per_second, 64);
        assert_eq!(config.limit_in_lan, case == 1);
        let mut state = 0x726174656c616eu64 ^ (case + 1);
        let content: Vec<u8> = (0..4_194_304)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let name = format!("lan-{case}.bin");
        let started = Instant::now();
        let (mut before, mut first_epoch) =
            sample(b.client(), a.client(), setup, case, None).await?;
        std::fs::write(source.join(&name), &content)?;
        a.client()
            .folders()
            .request_scan(&af.configuration.id)
            .await?;
        let elapsed;
        if case == 0 {
            finished(b.client(), folder, 1).await?;
            elapsed = started.elapsed();
            assert!(
                elapsed <= Duration::from_secs(15),
                "LAN exemption completion exceeded its complete functional window"
            );
        } else {
            tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    if b.client()
                        .folders()
                        .status(folder)
                        .await?
                        .need_bytes
                        .is_some_and(|n| n > 0)
                    {
                        return Ok::<_, Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await??;
            let window = Instant::now();
            (before, first_epoch) = sample(b.client(), a.client(), setup, case, None).await?;
            tokio::time::sleep(Duration::from_secs(3)).await;
            let (after, _) = sample(
                b.client(),
                a.client(),
                setup,
                case,
                Some((before, first_epoch.as_deref())),
            )
            .await?;
            elapsed = window.elapsed();
            let delta = after
                .checked_sub(before)
                .ok_or("LAN limited byte counter decreased")?;
            let upper = 1_048_576.0 + 65_536.0 * elapsed.as_secs_f64();
            assert!((2.95..=6.0).contains(&elapsed.as_secs_f64()));
            assert!(delta > 0 && (delta as f64) <= upper);
            assert!(b
                .client()
                .folders()
                .status(folder)
                .await?
                .need_bytes
                .is_some_and(|n| n > 0));
            observations.push(json!({"lan_included":true,"before":before,"after":after,"delta":delta,"elapsed_ns":elapsed.as_nanos(),"upper_bytes":upper,"same_connection_epoch":true,"nonempty_need":true}));
            // Keep the numeric limit unchanged; only exempt this local connection.
            crate::preferences::assert_completed(
                &b.client()
                    .admin()
                    .change_preferences(
                        verysync_sidecar::admin::PreferenceChange::Bandwidth(
                            &BandwidthPatch::default().limit_in_lan(false),
                        ),
                        verysync_sidecar::OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(
                                30,
                            ))
                            .unwrap(),
                        ),
                    )
                    .await?,
            );
            assert_eq!(
                b.client()
                    .network()
                    .bandwidth_configuration()
                    .await?
                    .max_receive_kib_per_second,
                64
            );
            finished(b.client(), folder, 2).await?;
        }
        if case == 0 {
            let (after, _) = sample(
                b.client(),
                a.client(),
                setup,
                case,
                Some((before, first_epoch.as_deref())),
            )
            .await?;
            let outer_elapsed = started.elapsed();
            let delta = after
                .checked_sub(before)
                .ok_or("LAN exempt byte counter decreased")?;
            let upper = 1_048_576.0 + 65_536.0 * outer_elapsed.as_secs_f64();
            assert!(outer_elapsed <= Duration::from_secs(15) && (delta as f64) > upper);
            observations.push(json!({"lan_included":false,"before":before,"after":after,"delta":delta,"elapsed_ns":outer_elapsed.as_nanos(),"identical_limit_upper_bytes":upper,"same_connection_epoch":true,"complete_payload_bytes":content.len()}));
        }
        assert_eq!(std::fs::read(receiver.join(&name))?, content);
        payloads.push((name, content));
    }
    for (name, content) in &payloads {
        assert_eq!(std::fs::read(source.join(name))?, *content);
    }
    for (client, peer) in [(a.client(), &b_id), (b.client(), &a_id)] {
        client.devices().set_paused(peer, true).await?;
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if !a
                .client()
                .network()
                .connections()
                .await?
                .connections
                .get(&b_id)
                .is_some_and(|p| p.connected)
                && !b
                    .client()
                    .network()
                    .connections()
                    .await?
                    .connections
                    .get(&a_id)
                    .is_some_and(|p| p.connected)
            {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    for core in [&mut b, &mut a] {
        let exit = crate::lifecycle::shutdown(core).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!(
        "public LAN bandwidth inclusion evidence: {}",
        json!({"protocol":"VS033-LAN-inclusion-v1","actual_engine_local_connection":true,"fixed_receive_kib_per_second":64,"observations":observations,"two_distinct_4_mib_payloads_preserved":true,"only_lan_flag_changed_between_effects":true,"both_normal_tree_and_state_exits":true})
    );
    Ok(())
}
