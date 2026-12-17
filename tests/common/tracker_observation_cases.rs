//! Explicit official tracker registration and controlled disconnect observations.
use super::*;
use verysync_sidecar::network::TransportPatch;

#[tokio::test]
async fn native_tracker_registers_and_exposes_controlled_disconnect() -> TestResult {
    if std::env::var("VERYSYNC_TEST_TRACKER").as_deref() != Ok("explicit-official-network-test") {
        return Err("official tracker test requires explicit network opt-in".into());
    }
    let control = std::path::PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_TRACKER_CUT_FILE")
            .ok_or("owned tracker cut file required")?,
    );
    let ack = std::path::PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_TRACKER_CUT_ACK_FILE")
            .ok_or("owned tracker cut acknowledgement required")?,
    );
    let token = std::env::var("VERYSYNC_TEST_TRACKER_CUT_TOKEN")?;
    if !control.is_absolute()
        || control.try_exists()?
        || !ack.is_absolute()
        || ack == control
        || ack.try_exists()?
        || token.len() != 64
    {
        return Err("fresh owned tracker control and nonce required".into());
    }
    let root = tempfile::Builder::new()
        .prefix("vs-tracker-")
        .tempdir()?
        .keep();
    let sentinel = root.join("sentinel.bin");
    let bytes = b"independent caller sample survives tracker configuration";
    std::fs::write(&sentinel, bytes)?;
    let mut core = ManagedInstance::start(options(&root.join("state"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let original = core.client().network().transport_configuration().await?;
    assert!(
        !original.tracker_enabled
            && !original.nat_enabled
            && !original.udp_enabled
            && !original.relays_enabled
            && !original.tcp_punch_enabled
    );
    let network = core.client().network().network_configuration().await?;
    assert!(!network.global_announce_enabled && !network.local_announce_enabled);
    let disabled = core.client().network().transport_status().await?;
    assert_eq!(disabled.tracker.connection_state, "disabled");
    assert!(core.client().folders().list().await?.is_empty());
    let before = core.client().admin().configuration().await?;
    let state = core.state_directory().to_path_buf();
    let credentials = [
        std::fs::read(state.join("key.pem"))?,
        std::fs::read(state.join("cert.pem"))?,
    ];
    let changed = core
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Transport(
                &TransportPatch::default().tracker(true),
            ),
            verysync_sidecar::OperationOptions::new(std::time::Duration::from_secs(30)),
        )
        .await?;
    let Some(verysync_sidecar::admin::PreferenceReadback::Transport(changed_settings)) =
        &changed.current
    else {
        panic!("missing Transport readback");
    };
    assert!(
        changed
            .completion()
            .eq(&verysync_sidecar::OperationCompletion::Completed)
            && changed_settings.tracker_enabled
    );
    assert!(
        changed_settings.extra == original.extra,
        "unrelated transport fields changed"
    );
    let mut enabled_document = before.native_document().clone();
    enabled_document["options"]["trackerEnabled"] = serde_json::json!(true);
    assert!(
        core.client()
            .admin()
            .configuration()
            .await?
            .native_document()
            == &enabled_document,
        "unrelated enabled configuration changed"
    );
    core.restart(
        None,
        verysync_sidecar::OperationOptions::new(Duration::from_secs(30)),
    )
    .await?
    .transition
    .expect("restart must reach authenticated readiness");
    assert!(
        core.client().instance().device_id == identity,
        "owned identity changed"
    );
    assert!(
        core.client()
            .admin()
            .configuration()
            .await?
            .native_document()
            == &enabled_document,
        "unrelated enabled configuration changed"
    );
    let start = tokio::time::Instant::now();
    tokio::time::timeout_at(start + Duration::from_secs(30), async {
        loop {
            let status = core.client().network().transport_status().await?;
            let native_state = status
                .tracker
                .extra
                .get("state")
                .and_then(serde_json::Value::as_str);
            let error = status
                .tracker
                .extra
                .get("connectError")
                .and_then(serde_json::Value::as_str);
            if status.tracker.connection_state == "connected"
                && native_state == Some("state:synchronized")
                && error == Some("")
                && status
                    .tracker
                    .extra
                    .get("host")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            {
                break TestResult::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| "actual native registration was not observed")??;
    let registration_ms = start.elapsed().as_millis();
    let cut = tokio::time::Instant::now();
    let deadline = (cut + Duration::from_secs(15)).min(start + Duration::from_secs(45));
    std::fs::write(&control, token.as_bytes())?;
    tokio::time::timeout_at(deadline, async {
        use std::io::Read;
        loop {
            match std::fs::File::open(&ack) {
                Ok(file) => {
                    let mut received = Vec::new();
                    file.take(65).read_to_end(&mut received)?;
                    if received != token.as_bytes() {
                        return TestResult::Err("invalid tracker cut acknowledgement".into());
                    }
                    break Ok(());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await
    .map_err(|_| "no active tracker tunnel cut was acknowledged")??;
    let cut_ack_ms = cut.elapsed().as_millis();
    tokio::time::timeout_at(deadline, async {
        loop {
            let tracker = core.client().network().transport_status().await?.tracker;
            let error = tracker
                .extra
                .get("connectError")
                .and_then(serde_json::Value::as_str);
            if tracker.connection_state != "connected" && error.is_some_and(|s| !s.is_empty()) {
                break TestResult::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| "native error after acknowledged tracker cut was not observed")??;
    let failure_ms = cut.elapsed().as_millis();
    let changed = core
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Transport(
                &TransportPatch::default().tracker(false),
            ),
            verysync_sidecar::OperationOptions::new(std::time::Duration::from_secs(30)),
        )
        .await?;
    assert!(changed
        .completion()
        .eq(&verysync_sidecar::OperationCompletion::Completed));
    core.restart(
        None,
        verysync_sidecar::OperationOptions::new(Duration::from_secs(30)),
    )
    .await?
    .transition
    .expect("restart must reach authenticated readiness");
    assert!(
        core.client().instance().device_id == identity,
        "owned identity changed"
    );
    assert_eq!(
        core.client()
            .network()
            .transport_status()
            .await?
            .tracker
            .connection_state,
        "disabled"
    );
    let after = core.client().admin().configuration().await?;
    assert!(
        before.native_document() == after.native_document(),
        "original full configuration was not restored"
    );
    for (name, expected) in ["key.pem", "cert.pem"].into_iter().zip(credentials) {
        assert!(
            std::fs::read(state.join(name))? == expected,
            "owned credential bytes changed"
        );
    }
    assert_eq!(std::fs::read(&sentinel)?, bytes);
    assert!(core.client().folders().list().await?.is_empty());
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            Duration::from_secs(10),
        ))
        .await?
        .original?;
    assert!(exit.code == Some(0) && !exit.forced && exit.tree_stopped && exit.state_released);
    std::fs::remove_dir_all(root)?;
    println!(
        "native tracker registration and controlled disconnect: {}",
        serde_json::json!({
            "explicit_official_network_opt_in":true,"empty_independent_identity":true,
            "registration_ms":registration_ms,"cut_ack_ms":cut_ack_ms,"failure_ms":failure_ms,
            "registration_bound_seconds":30,"cut_and_failure_bound_seconds":15,"observation_bound_seconds":45,
            "actual_connected_and_native_synchronized":true,"actual_nonempty_error_after_cut":true,
            "raw_host_error_or_identity_logged":false,"all_other_network_features_disabled":true,
            "original_full_configuration_keys_certificate_identity_and_sentinel_preserved":true,
            "disabled_restored":true,"normal_code0_nonforced_tree_and_state_exit":true,
            "uncontrolled_provider_outage_claimed":false
        })
    );
    Ok(())
}
