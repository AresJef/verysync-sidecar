//! Native signed selections and real transfer, without a memory-cap inference.
use super::managed_fixture::{options, TestResult};
use std::time::Duration;
use verysync_sidecar::{
    admin::GeneralOptionsPatch, devices::CreateDeviceOptions, devices::DevicePatch,
    folders::JoinFolderOptions, network::DeviceTransport, *,
};

fn report_transport(stage: &str, error: &Error) {
    if let Error::Transport {
        operation, source, ..
    } = error
    {
        eprintln!(
            "native signed incoming budget transport: stage={stage} operation={operation} kind={:?}",source.transport_kind()
        );
    }
}

#[tokio::test]
async fn native_signed_incoming_request_budgets_survive_restart_and_real_transfers() -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vsincoming-")
        .tempdir()?
        .keep();
    let sentinel = root.join("caller-sentinel");
    std::fs::write(&sentinel, b"signed request budget caller data")?;
    let mut a = ManagedInstance::start(options(&root.join("a"))?)
        .await
        .map_err(verysync_sidecar::Error::from)
        .inspect_err(|error| report_transport("start sender", error))?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?)
        .await
        .map_err(verysync_sidecar::Error::from)
        .inspect_err(|error| report_transport("start receiver", error))?;
    println!("native signed incoming budget stage: both owned instances ready");
    // Freeze names before connecting; native adoption must not mutate the
    // unrelated-device protection baseline during these budget checks.
    for core in [&a, &b] {
        crate::preferences::assert_completed(
            &core
                .client()
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::General(
                        &GeneralOptionsPatch::default()
                            .overwrite_remote_device_names_on_connect(false),
                    ),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?,
        );
    }
    let aid = a.client().instance().device_id.clone();
    let bid = b.client().instance().device_id.clone();
    let protected = ["key.pem", "cert.pem"];
    let original_a = protected
        .iter()
        .map(|n| std::fs::read(a.state_directory().join(n)))
        .collect::<std::io::Result<Vec<_>>>()?;
    let original_b = protected
        .iter()
        .map(|n| std::fs::read(b.state_directory().join(n)))
        .collect::<std::io::Result<Vec<_>>>()?;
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
                        .name("controlled incoming-budget peer")
                        .addresses(addresses)
                        .allowed_transports(vec![DeviceTransport::Tcp]),
                ),
            )
            .await?;
    }
    let source = root.join("source");
    let received = root.join("received");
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
    a.client()
        .folders()
        .set_paused(&af.configuration.id, false)
        .await?;
    b.client()
        .folders()
        .set_paused(&bf.configuration.id, false)
        .await?;
    crate::private_redial::resume_pair(&b, &a).await?;
    let before = a.client().admin().configuration().await?;
    println!("native signed incoming budget stage: peer and folder setup complete");
    let mut payloads = Vec::new();
    for (phase, selected) in [-1_i64, 0, 32768].into_iter().enumerate() {
        println!("native signed incoming budget stage: save and read value {selected}");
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
        assert_eq!(
            a.client()
                .admin()
                .general_options()
                .await?
                .max_concurrent_incoming_request_kib,
            selected
        );
        println!("native signed incoming budget stage: normally restart with {selected}");
        a.restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ),
        )
        .await
        .inspect_err(|error| report_transport("restart sender", error))?
        .transition
        .expect("authenticated restart");
        assert_eq!(
            a.client()
                .admin()
                .general_options()
                .await?
                .max_concurrent_incoming_request_kib,
            selected
        );
        println!("native signed incoming budget stage: reconnect and transfer with {selected}");
        super::name_policy_connection_pair(&a, &b, true).await?;
        let name = format!("signed-budget-{phase}-二 %.bin");
        let bytes: Vec<u8> = (0..32768).map(|i| ((i + phase) % 251) as u8).collect();
        std::fs::write(source.join(&name), &bytes)?;
        a.client()
            .folders()
            .request_scan(&af.configuration.id)
            .await?;
        tokio::time::timeout(Duration::from_secs(30), async {
            while !std::fs::read(received.join(&name)).is_ok_and(|x| x == bytes) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await?;
        payloads.push((name, bytes));
        println!(
            "native signed incoming budget evidence: {}",
            serde_json::json!({
                "selected":selected,"actual_signed_patch_or_complete_save_and_readback":true,
                "actual_normal_restart_retained_signed_selection":true,
                "actual_authenticated_owned_peer_and_new_file_transfer":true,
                "complete_snapshot_save_used":phase==1,"actual_transferred_bytes":32768,
                "concurrent_request_memory_cap_measured":false,"throughput_improvement_claimed":false
            })
        );
    }
    let after = a.client().admin().configuration().await?;
    for section in ["folders", "devices", "gui", "defaults", "ldap"] {
        assert!(
            before.native_document()[section] == after.native_document()[section],
            "unrelated native section changed: {section}"
        );
    }
    for (core, id, original) in [(&a, &aid, &original_a), (&b, &bid, &original_b)] {
        assert_eq!(&core.client().system_status().await?.device_id, id);
        for (file, bytes) in protected.iter().zip(original) {
            assert!(
                std::fs::read(core.state_directory().join(file))? == *bytes,
                "owned credential bytes changed"
            );
        }
    }
    for (name, bytes) in payloads {
        assert_eq!(std::fs::read(source.join(&name))?, bytes);
        assert_eq!(std::fs::read(received.join(name))?, bytes);
    }
    assert_eq!(
        std::fs::read(sentinel)?,
        b"signed request budget caller data"
    );
    for core in [&mut a, &mut b] {
        let exit = crate::lifecycle::shutdown(core).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!("native signed incoming budget cleanup evidence: actual_three_source_receiver_payloads_identity_keys_certificates_sentinel_retained=true actual_unrelated_configuration_retained=true actual_both_normal_owned_tree_and_state_exit=true no_limiter_memory_or_performance_inference=true");
    Ok(())
}
