//! Saturated native request admission; unrelated heap and RSS are not measured.
#[path = "../common/admission_probe.rs"]
mod admission_probe;
use super::folder_concurrency_cases::wait;
use super::managed_fixture::{options, TestResult};
use sha2::Digest;
use std::{path::PathBuf, time::Duration};
use verysync_sidecar::{
    admin::ConfigurationSnapshot, admin::GeneralOptionsPatch, devices::CreateDeviceOptions,
    devices::DeviceAdvancedPatch, devices::DeviceCompression, devices::DevicePatch,
    folders::BandwidthPatch, folders::FolderState, folders::JoinFolderOptions,
    network::DeviceTransport, *,
};
struct Receiver {
    core: ManagedInstance,
    folder: FolderId,
    path: PathBuf,
    id: DeviceId,
    credentials: Vec<Vec<u8>>,
    before: ConfigurationSnapshot,
}
fn credentials(core: &ManagedInstance) -> TestResult<Vec<Vec<u8>>> {
    Ok(["key.pem", "cert.pem"]
        .iter()
        .map(|n| std::fs::read(core.state_directory().join(n)))
        .collect::<std::io::Result<_>>()?)
}
async fn prepare(core: &ManagedInstance) -> TestResult {
    let transport = core.client().network().transport_configuration().await?;
    assert!(
        !transport.tracker_enabled
            && !transport.relays_enabled
            && !transport.nat_enabled
            && !transport.udp_enabled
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
    Ok(())
}
async fn same_sections(core: &ManagedInstance, before: &ConfigurationSnapshot) -> TestResult {
    let after = core.client().admin().configuration().await?;
    for section in ["folders", "devices", "gui", "defaults", "ldap"] {
        assert!(
            before.native_document()[section] == after.native_document()[section],
            "unrelated native section changed: {section}"
        );
    }
    let mut old = before.native_document()["options"].clone();
    let mut current = after.native_document()["options"].clone();
    for field in [
        "maxConcurrentIncomingRequestKiB",
        "maxSendKbps",
        "limitBandwidthInLan",
    ] {
        old.as_object_mut()
            .ok_or("options object required")?
            .remove(field);
        current
            .as_object_mut()
            .ok_or("options object required")?
            .remove(field);
    }
    assert!(old == current, "unrelated native options changed");
    Ok(())
}
async fn wait_for_complete_receiver_files(
    receivers: &[Receiver],
    name: &str,
    bytes: &[u8],
) -> TestResult {
    loop {
        let mut all_complete = true;
        for receiver in receivers {
            let status = receiver
                .core
                .client()
                .folders()
                .status(&receiver.folder)
                .await?;
            all_complete &= status.state == Some(FolderState::Idle) && status.need_bytes == Some(0);
        }
        if all_complete {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    use std::io::Read;
    let mut data = Vec::with_capacity(bytes.len() + 1);
    for receiver in receivers {
        data.clear();
        std::fs::File::open(receiver.path.join(name))?
            .take(bytes.len() as u64 + 1)
            .read_to_end(&mut data)?;
        if data != bytes {
            return Err("completed receiver payload differs".into());
        }
    }
    Ok(())
}

async fn verify_held(receivers: &[Receiver], name: &str) -> TestResult {
    for receiver in receivers {
        let status = receiver
            .core
            .client()
            .folders()
            .status(&receiver.folder)
            .await?;
        if status.state != Some(FolderState::Syncing) || receiver.path.join(name).try_exists()? {
            return Err("receiver did not remain syncing with an unfinished payload".into());
        }
    }
    Ok(())
}

struct Admission<'a> {
    receivers: &'a [Receiver],
    name: &'a str,
    selected: i64,
}

impl Admission<'_> {
    async fn observe(
        &self,
        stage: &str,
        limits: serde_json::Value,
        work: impl std::future::Future<Output = TestResult>,
    ) -> TestResult {
        let start = tokio::time::Instant::now();
        let result = work.await;
        println!(
            "native incoming admission stage: {}",
            serde_json::json!({
                "selected":self.selected, "stage":stage, "elapsed_ms":start.elapsed().as_millis(),
                "limits_seconds":limits, "success":result.is_ok()
            })
        );
        if let Err(error) = &result {
            diagnose_failure(
                self.receivers,
                self.name,
                self.selected,
                stage,
                error.is::<tokio::time::error::Elapsed>(),
            )
            .await;
        }
        result
    }
}

#[tokio::test]
async fn native_incoming_request_cap_bounds_saturated_admission_and_preserves_files() -> TestResult
{
    let root = tempfile::Builder::new()
        .prefix("vs-incoming-")
        .tempdir()?
        .keep();
    let evidence = root.join("private-support");
    std::fs::create_dir(&evidence)?;
    let sentinel = root.join("caller-sentinel");
    std::fs::write(&sentinel, b"controlled buffer caller bytes")?;
    let source = root.join("source");
    std::fs::create_dir(&source)?;
    println!("native incoming admission setup stage: start-sender");
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    prepare(&a).await?;
    let aid = a.client().instance().device_id.clone();
    let akeys = credentials(&a)?;
    let keys = a.client().folders().generate_share().await?;
    let rw = a
        .client()
        .folders()
        .validate_share_key(&keys.read_write_key)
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
    let mut pending = Vec::new();
    for index in 0..3 {
        println!("native incoming admission setup stage: start-receiver-{index}");
        let core = ManagedInstance::start(options(&root.join(format!("b-{index}")))?).await?;
        prepare(&core).await?;
        let id = core.client().instance().device_id.clone();
        assert_ne!(id, aid);
        assert!(pending.iter().all(|(_, _, _, peer)| peer != &id));
        let address = super::configuration_policy_listener(&core).await?;
        for (client, peer, addresses) in [
            (a.client(), &id, vec![format!("tcp://{address}")]),
            (core.client(), &aid, vec!["dynamic".into()]),
        ] {
            client
                .devices()
                .create(
                    &CreateDeviceOptions::new(peer.clone()).settings(
                        DevicePatch::default()
                            .paused(true)
                            .name("controlled cap peer")
                            .addresses(addresses)
                            .compression(DeviceCompression::Never)
                            .allowed_transports(vec![DeviceTransport::Tcp])
                            .advanced_configuration(
                                DeviceAdvancedPatch::default()
                                    .num_connections(1)
                                    .max_request_kib(131072),
                            ),
                    ),
                )
                .await?;
            let config = client.admin().configuration().await?;
            let row = config.native_document()["devices"]
                .as_array()
                .ok_or("native device array required")?
                .iter()
                .find(|r| r["deviceID"] == peer.as_str())
                .ok_or("actual configured peer required")?;
            assert_eq!(row["maxRequestKiB"], 131072);
            assert_eq!(row["numConnections"], 1);
        }
        let ro = core
            .client()
            .folders()
            .validate_share_key(&keys.read_only_key)
            .await?;
        let path = root.join(format!("received-{index}"));
        let folder = core
            .client()
            .folders()
            .join(
                &JoinFolderOptions::new(
                    ro,
                    TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&path).unwrap()),
                )
                .paused(true),
            )
            .await?
            .configuration
            .id;
        a.client()
            .folders()
            .share_with(&af.configuration.id, &id)
            .await?;
        core.client().folders().share_with(&folder, &aid).await?;
        pending.push((core, folder, path, id));
    }
    let mut receivers = Vec::new();
    for (core, folder, path, id) in pending {
        crate::private_redial::resume_pair(&core, &a).await?;
        let before = core.client().admin().configuration().await?;
        let credentials = credentials(&core)?;
        receivers.push(Receiver {
            core,
            folder,
            path,
            id,
            credentials,
            before,
        });
    }
    a.client()
        .folders()
        .set_paused(&af.configuration.id, false)
        .await?;
    let before = a.client().admin().configuration().await?;
    let mut payloads = Vec::new();
    let mut source_pids = Vec::new();
    let mut all_hashes = std::collections::BTreeSet::new();
    for (phase, selected) in [32768_i64, 65536].into_iter().enumerate() {
        let patch = GeneralOptionsPatch::default().max_concurrent_incoming_request_kib(selected);
        if phase == 1 {
            let mut snapshot = a.client().admin().configuration().await?;
            snapshot.set_general_options(&patch)?;
            assert!(
                a.client()
                    .admin()
                    .replace_configuration(&snapshot)
                    .await?
                    .requested_fields_match
            );
        } else {
            crate::preferences::assert_completed(
                &a.client()
                    .admin()
                    .change_preferences(
                        verysync_sidecar::admin::PreferenceChange::General(&patch),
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
        println!(
            "native incoming admission phase setup stage: {}",
            serde_json::json!({"selected": selected, "stage": "restart-sender"})
        );
        crate::lifecycle::restart(&mut a).await?;
        assert_eq!(a.client().instance().device_id, aid);
        assert_eq!(
            a.client()
                .admin()
                .general_options()
                .await?
                .max_concurrent_incoming_request_kib,
            selected
        );
        assert!(!source_pids.contains(&a.process_id()));
        source_pids.push(a.process_id());
        println!(
            "native incoming admission phase setup stage: {}",
            serde_json::json!({"selected": selected, "stage": "connect-all-peers"})
        );
        for receiver in &receivers {
            super::name_policy_connection_pair(&a, &receiver.core, true).await?;
            assert!(
                receiver
                    .core
                    .client()
                    .folders()
                    .get(&receiver.folder)
                    .await?
                    .paused
            );
        }
        crate::preferences::assert_completed(
            &a.client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Bandwidth(
                        &BandwidthPatch::default()
                            .max_send_kib_per_second(
                                verysync_sidecar::RateLimitKibPerSecond::Limited(
                                    std::num::NonZeroU32::new(512).unwrap(),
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
        let name = format!("admission-cap-{phase}-二 %.bin");
        let mut bytes = vec![0u8; 96 * 1024 * 1024];
        let mut state =
            0x9e3779b97f4a7c15u64 ^ ((phase as u64 + 1).wrapping_mul(0xd1b54a32d192ed03));
        assert_ne!(state, 0);
        for chunk in bytes.as_chunks_mut::<8>().0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        let mut current = std::collections::BTreeSet::new();
        for chunk in bytes.as_chunks::<131072>().0 {
            let digest: [u8; 32] = sha2::Sha256::digest(chunk).into();
            assert!(
                !all_hashes.contains(&digest),
                "later phase must not reuse a prior block"
            );
            assert!(
                current.insert(digest),
                "native block must be unique within phase"
            );
        }
        assert_eq!(current.len(), 768);
        all_hashes.extend(current);
        std::fs::write(source.join(&name), &bytes)?;
        println!(
            "native incoming admission phase setup stage: {}",
            serde_json::json!({"selected": selected, "stage": "scan-and-index-new-file"})
        );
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
        assert_eq!(indexed.global.size, 96 * 1024 * 1024);
        assert_eq!(indexed.global.num_blocks, 768);
        println!(
            "native incoming admission geometry: {}",
            serde_json::json!({"selected":selected,"native_file_bytes":indexed.global.size,"native_num_blocks":indexed.global.num_blocks,"actual_three_distinct_authenticated_receiver_identities":true})
        );
        let admission = Admission {
            receivers: &receivers,
            name: &name,
            selected,
        };
        admission
            .observe("resume_and_index", serde_json::json!({"stage":30}), async {
                tokio::time::timeout(Duration::from_secs(30), async {
                    for receiver in &receivers {
                        if receiver.path.join(&name).try_exists()?
                            || !receiver
                                .core
                                .client()
                                .folders()
                                .set_paused(&receiver.folder, false)
                                .await?
                                .requested_fields_match
                        {
                            return TestResult::Err(
                                "fresh paused receiver did not resume as requested".into(),
                            );
                        }
                    }
                    loop {
                        let mut all_syncing = true;
                        for receiver in &receivers {
                            all_syncing &= receiver
                                .core
                                .client()
                                .folders()
                                .status(&receiver.folder)
                                .await?
                                .state
                                == Some(FolderState::Syncing);
                        }
                        if all_syncing {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    for receiver in &receivers {
                        let status = receiver
                            .core
                            .client()
                            .folders()
                            .status(&receiver.folder)
                            .await?;
                        let indexed = receiver
                            .core
                            .client()
                            .sync()
                            .index_file_info(
                                &receiver.folder,
                                &TargetPath::local(
                                    verysync_sidecar::LocalAbsolutePath::parse(&name).unwrap(),
                                ),
                            )
                            .await?;
                        if status.global_files != Some(phase as u64 + 1)
                            || status.local_files != Some(phase as u64)
                            || indexed.global.size != 96 * 1024 * 1024
                            || indexed.global.num_blocks != 768
                        {
                            return Err("receiver file counts or new index geometry differ".into());
                        }
                    }
                    Ok(())
                })
                .await?
            })
            .await?;
        for index in 0..2 {
            let stage = format!("hold_and_snapshot[{index}]");
            let limits = serde_json::json!({"request":10,"inspect":10});
            admission.observe(&stage, limits, async {
                let patch = BandwidthPatch::default().max_send_kib_per_second(verysync_sidecar::RateLimitKibPerSecond::Limited(std::num::NonZeroU32::new(1).unwrap())).limit_in_lan(true);
                let report = a.client().admin().change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Bandwidth(&patch),
                    verysync_sidecar::OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap()),
                ).await?;
                let completion = report.completion();
                report.original?;
                if let Some(error) = report.observation_error {
                    return Err(error.into());
                }
                if report.current.is_none() || completion != verysync_sidecar::OperationCompletion::Completed {
                    return Err("sender throttle did not match".into());
                }
                let inspected = wait::wait_until(
                    tokio::time::Instant::now() + Duration::from_secs(20),
                    Duration::from_millis(100),
                    "admission did not saturate",
                    async || {
                        verify_held(&receivers, &name).await?;
                        let profile = a.client().admin().collect_core_support_bundle().await.inspect_err(|_| {
                            eprintln!("admission support bundle request failed at snapshot {index}");
                        })?;
                        // The temporary path also cleans up on cancellation of this probe.
                        let archive = tempfile::NamedTempFile::new_in(&evidence)?.into_temp_path();
                        std::fs::write(&archive, profile.body_bytes())?;
                        let result = admission_probe::inspect_admission(
                            crate::test_scripts::explicit_python().ok_or("explicit fixture Python missing")?,
                            &root, &archive, selected,
                        ).await;
                        archive.close()?;
                        result
                    },
                ).await?;
                verify_held(&receivers, &name).await?;
                println!("native incoming admission snapshot: {}", serde_json::json!({"selected": selected, "index": index, "native": inspected, "three_receivers_syncing_before_and_after": true}));
                if index == 1 { verify_held(&receivers, &name).await?; }
                Ok(())
            }).await?;
        }
        admission
            .observe("release_limit", serde_json::json!({"request":10}), async {
                let report = a
                    .client()
                    .admin()
                    .change_preferences(
                        verysync_sidecar::admin::PreferenceChange::Bandwidth(
                            &BandwidthPatch::default()
                                .max_send_kib_per_second(
                                    verysync_sidecar::RateLimitKibPerSecond::Unlimited,
                                )
                                .limit_in_lan(true),
                        ),
                        verysync_sidecar::OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(
                                30,
                            ))
                            .unwrap(),
                        ),
                    )
                    .await?;
                let completion = report.completion();
                report.original?;
                if let Some(error) = report.observation_error {
                    return Err(error.into());
                }
                if report.current.is_none()
                    || completion != verysync_sidecar::OperationCompletion::Completed
                {
                    return Err("sender limit was not released".into());
                }
                Ok(())
            })
            .await?;
        admission
            .observe(
                "restart_sender",
                serde_json::json!({"restart":60,"request":10}),
                async {
                    crate::lifecycle::restart_within(&mut a, Duration::from_secs(60)).await?;
                    if a.client().instance().device_id != aid
                        || source_pids.contains(&a.process_id())
                        || a.client()
                            .network()
                            .bandwidth_configuration()
                            .await?
                            .max_send_kib_per_second
                            != 0
                        || a.client()
                            .admin()
                            .general_options()
                            .await?
                            .max_concurrent_incoming_request_kib
                            != selected
                    {
                        return Err(
                            "sender restart identity, generation or saved limits differ".into()
                        );
                    }
                    source_pids.push(a.process_id());
                    Ok(())
                },
            )
            .await?;
        admission
            .observe(
                "reconnect_three_peers",
                serde_json::json!({"per_peer":20}),
                async {
                    tokio::try_join!(
                        super::name_policy_connection_pair(&a, &receivers[0].core, true),
                        super::name_policy_connection_pair(&a, &receivers[1].core, true),
                        super::name_policy_connection_pair(&a, &receivers[2].core, true)
                    )?;
                    Ok(())
                },
            )
            .await?;
        admission
            .observe(
                "transfer_and_verify_288mib",
                serde_json::json!({"stage":60}),
                async {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
                    tokio::time::timeout_at(
                        deadline,
                        wait_for_complete_receiver_files(&receivers, &name, &bytes),
                    )
                    .await??;
                    if tokio::time::Instant::now() > deadline {
                        return Err(
                            "receiver byte comparison exceeded the transfer deadline".into()
                        );
                    }
                    Ok(())
                },
            )
            .await?;
        for receiver in &receivers {
            assert!(
                receiver
                    .core
                    .client()
                    .folders()
                    .set_paused(&receiver.folder, true)
                    .await?
                    .requested_fields_match
            );
        }
        payloads.push((name, bytes));
        println!(
            "native incoming admission completed phase: {}",
            serde_json::json!({"selected":selected,"source_and_all_three_receivers_actual_bytes":true,"saturated_admitted_request_cap_observed":true})
        );
    }
    same_sections(&a, &before).await?;
    assert_eq!(a.client().system_status().await?.device_id, aid);
    assert_eq!(credentials(&a)?, akeys);
    for receiver in &receivers {
        same_sections(&receiver.core, &receiver.before).await?;
        let after = receiver.core.client().admin().configuration().await?;
        assert!(
            receiver.before.native_document()["options"] == after.native_document()["options"],
            "receiver options changed"
        );
        assert_eq!(
            receiver.core.client().system_status().await?.device_id,
            receiver.id
        );
        assert_eq!(credentials(&receiver.core)?, receiver.credentials);
    }
    for (name, bytes) in payloads {
        assert_eq!(std::fs::read(source.join(&name))?, bytes);
        for receiver in &receivers {
            assert_eq!(std::fs::read(receiver.path.join(&name))?, bytes);
        }
    }
    assert_eq!(std::fs::read(sentinel)?, b"controlled buffer caller bytes");
    let [r0, r1, r2] = receivers.as_mut_slice() else {
        return Err("exactly three owned receivers required".into());
    };
    println!("native incoming admission cleanup stage: four independent normal-stop requests");
    let started = tokio::time::Instant::now();
    let budget = Duration::from_secs(30);
    let exits = tokio::join!(
        a.shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(budget).unwrap()
        )),
        r0.core.shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(budget).unwrap()
        )),
        r1.core.shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(budget).unwrap()
        )),
        r2.core.shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(budget).unwrap()
        )),
    );
    let mut first_error = None;
    for (actor, result) in [
        ("sender", exits.0),
        ("receiver-0", exits.1),
        ("receiver-1", exits.2),
        ("receiver-2", exits.3),
    ] {
        let receipt: TestResult = match result.and_then(crate::lifecycle::confirmed_exit) {
            Ok(exit) => {
                println!(
                    "native incoming admission normal-stop receipt: {}",
                    serde_json::json!({"actor":actor,"deadline_seconds":budget.as_secs(),"code":exit.code,"forced":exit.forced,"tree_stopped":exit.tree_stopped,"state_released":exit.state_released})
                );
                if exit.code == Some(0) && !exit.forced && exit.tree_stopped && exit.state_released
                {
                    Ok(())
                } else {
                    Err(format!("invalid normal exit for {actor}").into())
                }
            }
            Err(error) => {
                println!(
                    "native incoming admission normal-stop failure: {}",
                    serde_json::json!({"actor":actor,"deadline_seconds":budget.as_secs(),"timeout":matches!(error, Error::Timeout { .. })})
                );
                Err(error.into())
            }
        };
        if let Err(error) = receipt {
            first_error.get_or_insert(error);
        }
    }
    println!(
        "native incoming admission normal-stop caller flow: {}",
        serde_json::json!({
            "elapsed_ms":started.elapsed().as_millis(),"deadline_seconds":budget.as_secs(),
            "all_four_actual_normal_exits_observed":first_error.is_none()
        })
    );
    if let Some(error) = first_error {
        return Err(error);
    }
    std::fs::remove_dir_all(root)?;
    println!("native incoming admission cleanup: actual_two_96MiB_source_and_three_receiver_payloads=true all_four_native_identities_keys_certificates=true unrelated_configuration_sentinel=true all_four_normal_code0_nonforced_tree_and_state_exit=true four_actual_saturated_admission_snapshots=true raw_private_support_archives_removed=true");
    Ok(())
}

async fn diagnose_failure(
    receivers: &[Receiver],
    name: &str,
    selected: i64,
    stage: &str,
    outer_timeout: bool,
) {
    let mut states = Vec::new();
    for receiver in receivers {
        let observation = match tokio::time::timeout(
            Duration::from_secs(2),
            receiver.core.client().folders().status(&receiver.folder),
        )
        .await
        {
            Ok(Ok(status)) => {
                serde_json::json!({"state":status.state,"global_files":status.global_files,"global_bytes":status.global_bytes,"local_files":status.local_files,"local_bytes":status.local_bytes,"need_files":status.need_files,"need_bytes":status.need_bytes,"completed_file_present":receiver.path.join(name).is_file()})
            }
            Ok(Err(_)) => serde_json::json!({"query_failed":true}),
            Err(_) => serde_json::json!({"diagnostic_query_deadline":true}),
        };
        states.push(observation);
    }
    println!(
        "native incoming admission failure diagnosis: {}",
        serde_json::json!({"selected":selected,"stage":stage,"receivers":states,"outer_timeout":outer_timeout,"diagnosis_is_not_pass":true})
    );
}
