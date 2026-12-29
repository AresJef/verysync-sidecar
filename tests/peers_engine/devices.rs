//! Actual private device controls and their independent connection/file effects.
#[path = "devices/device_removal_diagnostic.rs"]
mod device_removal_diagnostic;
use crate::managed_fixture;

use crate::private_redial;

use managed_fixture::{options, TestResult};
use serde_json::{json, Value};
use std::time::Duration;
use verysync_sidecar::{
    devices::CreateDeviceOptions, devices::DeviceCompression, devices::DevicePatch,
    folders::JoinFolderOptions, raw::RawMethod, raw::RawRequest, raw::RequestEffect, Client,
    DeviceId, Error, ManagedInstance, TargetPath,
};

async fn raw(
    client: &Client,
    method: RawMethod,
    parts: &[&str],
    body: Option<serde_json::Value>,
) -> TestResult<serde_json::Value> {
    let request = RawRequest::new(
        method,
        parts.iter().copied(),
        if method == RawMethod::Get {
            RequestEffect::ReadOnly
        } else {
            RequestEffect::MayModify
        },
    )?;
    let request = if let Some(body) = body {
        request.json_body(&body)?
    } else {
        request
    };
    let response = client.raw_request(request).await?;
    assert!((200..300).contains(&response.status()));
    Ok(if response.body_bytes().is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(response.body_bytes())?
    })
}

fn loopback_address(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => s
            .strip_prefix("tcp://")
            .and_then(|v| v.parse::<std::net::SocketAddr>().ok())
            .filter(|a| {
                a.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && a.port() != 0
            })
            .map(|_| s.clone()),
        serde_json::Value::Array(a) => a.iter().find_map(loopback_address),
        serde_json::Value::Object(o) => o.values().find_map(loopback_address),
        _ => None,
    }
}
async fn address(client: &Client) -> TestResult<String> {
    Ok(tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(address) = client
                .system_status()
                .await?
                .extra
                .get("connectionServiceStatus")
                .and_then(loopback_address)
            {
                return Ok::<_, Error>(address);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??)
}
async fn connected(
    client: &Client,
    id: &DeviceId,
    expected: bool,
) -> TestResult<serde_json::Value> {
    let observed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let snapshot = raw(
                client,
                RawMethod::Get,
                &["rest", "system", "connections"],
                None,
            )
            .await?;
            let peers = snapshot["connections"]
                .as_object()
                .ok_or("connection map missing")?;
            let actual = match peers.get(id.as_str()) {
                None => false,
                Some(peer) => peer["connected"]
                    .as_bool()
                    .ok_or("peer connection state missing")?,
            };
            if actual == expected {
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(snapshot);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    Ok(observed)
}

async fn removal_events(client: &Client, since: u64) -> TestResult<Vec<serde_json::Value>> {
    let response = client
        .raw_request(
            RawRequest::new(RawMethod::Get, ["rest", "events"], RequestEffect::ReadOnly)?
                // Match the event adapter's verified head-snapshot strategy:
                // requesting at the current head can break this fixed core.
                .query("since", "0")?
                .query("timeout", "0")?
                .query("limit", "256")?,
        )
        .await?;
    if response.status() != 200 {
        return Err("private removal event snapshot failed".into());
    }
    let events: Vec<serde_json::Value> = serde_json::from_slice(response.body_bytes())?;
    Ok(events
        .into_iter()
        .filter(|event| event["id"].as_u64().is_some_and(|id| id > since))
        .collect())
}

async fn removal_disconnect(
    client: &Client,
    peer: &DeviceId,
    since: u64,
    removal_started: std::time::SystemTime,
) -> TestResult<&'static str> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let snapshot = raw(
                client,
                RawMethod::Get,
                &["rest", "system", "connections"],
                None,
            )
            .await?;
            let peers = snapshot["connections"]
                .as_object()
                .ok_or("connection map missing")?;
            let connected = match peers.get(peer.as_str()) {
                None => false,
                Some(value) => value["connected"]
                    .as_bool()
                    .ok_or("peer connection state missing")?,
            };
            if !connected {
                return TestResult::Ok("remote_connection_snapshot");
            }
            let events = removal_events(client, since).await?;
            if device_removal_diagnostic::has_disconnect_event(
                &events,
                peer.as_str(),
                since,
                removal_started,
                std::time::SystemTime::now(),
            ) {
                return TestResult::Ok("remote_native_disconnect_event");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?
}

async fn removal_state_diagnostic(
    role: &'static str,
    client: &Client,
    peer: &DeviceId,
    before_started: Option<&str>,
    since: u64,
    removal_started: std::time::SystemTime,
) -> TestResult<serde_json::Value> {
    println!("synthetic removal diagnostic stage: {role} connections");
    let connections = raw(
        client,
        RawMethod::Get,
        &["rest", "system", "connections"],
        None,
    )
    .await?;
    let row = connections["connections"].get(peer.as_str());
    let connected = row.and_then(|value| value["connected"].as_bool());
    let started_changed = before_started
        .zip(row.and_then(|value| value["startedAt"].as_str()))
        .map(|(before, after)| before != after);
    println!(
        "synthetic removal diagnostic connection: {}",
        json!({"role":role,"row_present":row.is_some(),"connected":connected,"connection_start_changed":started_changed})
    );
    println!("synthetic removal diagnostic stage: {role} configuration");
    let configuration = raw(client, RawMethod::Get, &["rest", "config"], None).await?;
    let configured = configuration["devices"]
        .as_array()
        .ok_or("diagnostic device array missing")?
        .iter()
        .any(|value| value["deviceID"] == peer.as_str());
    let references = configuration["folders"]
        .as_array()
        .ok_or("diagnostic folder array missing")?
        .iter()
        .filter(|folder| {
            folder["devices"].as_array().is_some_and(|values| {
                values
                    .iter()
                    .any(|value| value["deviceID"] == peer.as_str())
            })
        })
        .count();
    println!(
        "synthetic removal diagnostic config: {}",
        json!({"role":role,"device_configured":configured,"folder_reference_count":references})
    );
    println!("synthetic removal diagnostic stage: {role} events");
    let events = removal_events(client, since).await?;
    let count = |kind| events.iter().filter(|event| event["type"] == kind).count();
    let timeline =
        device_removal_diagnostic::removal_timeline(&events, peer.as_str(), removal_started);
    Ok(
        json!({"role":role,"event_scope":"since_fixture_initialization","device_configured":configured,"folder_reference_count":references,"peer_row_present":row.is_some(),"connected":connected,"connection_start_changed":started_changed,"events_returned":events.len(),"device_connected_events":count("DeviceConnected"),"device_disconnected_events":count("DeviceDisconnected"),"device_rejected_events":count("DeviceRejected"),"event_tail_gap":events.first().and_then(|event|event["id"].as_u64()).map(|first|first>since.saturating_add(1)),"timeline_clock":"owned_runner_wall_clock","timeline":timeline}),
    )
}

#[tokio::test]
async fn actual_peer_defaults_creation_patch_conflicts_and_self_protection() -> TestResult {
    let root = tempfile::Builder::new().prefix("vsd-").tempdir()?.keep();
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    let own = a.client().instance().device_id.clone();
    let peer = b.client().instance().device_id.clone();
    let defaults = a.client().devices().defaults().await?;
    let before = serde_json::to_value(&defaults)?;
    assert_eq!(a.client().devices().list().await?.len(), 1);
    assert_eq!(a.client().devices().get(&own).await?.device_id, own);
    let patch = DevicePatch::default()
        .name("Synthetic peer")
        .addresses(vec![address(b.client()).await?])
        .compression(DeviceCompression::Never)
        .paused(true);
    let create = CreateDeviceOptions::new(peer.clone()).settings(patch);
    let cloned = a.client().clone();
    let (first, second) = tokio::join!(
        a.client().devices().create(&create),
        cloned.devices().create(&create)
    );
    assert!(matches!(
        (&first, &second),
        (Ok(_), Err(Error::DeviceAlreadyExists { .. }))
            | (Err(Error::DeviceAlreadyExists { .. }), Ok(_))
    ));
    let created = first.or(second)?;
    assert!(created.requested_fields_match && created.configuration.paused);
    assert_eq!(created.configuration.device_id, peer);
    assert_eq!(
        created.configuration.allowed_transports,
        defaults.allowed_transports
    );
    for (key, value) in &defaults.extra {
        if key != "deviceID" {
            assert_eq!(created.configuration.extra.get(key), Some(value));
        }
    }
    assert_eq!(b.client().devices().list().await?.len(), 1);
    for compression in [DeviceCompression::Always, DeviceCompression::Metadata] {
        let updated = a
            .client()
            .devices()
            .update(
                &peer,
                &DevicePatch::default()
                    .name("Changed synthetic peer")
                    .compression(compression.clone()),
            )
            .await?;
        assert!(updated.requested_fields_match);
        assert_eq!(updated.configuration.compression, compression);
        assert_eq!(
            updated.configuration.addresses,
            created.configuration.addresses
        );
        assert_eq!(updated.configuration.extra, created.configuration.extra);
    }
    // Keep this configuration case independent of an unapproved inbound peer.
    // The separate two-sided case below proves actual disconnect/reconnect.
    let changed_address = a
        .client()
        .devices()
        .update(
            &peer,
            &DevicePatch::default().addresses(vec!["dynamic".into()]),
        )
        .await?;
    assert!(changed_address.requested_fields_match);
    assert_eq!(changed_address.configuration.addresses, ["dynamic"]);
    assert!(
        !a.client()
            .devices()
            .set_paused(&peer, false)
            .await?
            .configuration
            .paused
    );
    assert!(
        a.client()
            .devices()
            .set_paused(&peer, true)
            .await?
            .configuration
            .paused
    );
    assert!(matches!(
        a.client()
            .devices()
            .create(&CreateDeviceOptions::new(own.clone()))
            .await,
        Err(Error::LocalDeviceProtected { .. })
    ));
    assert!(matches!(
        a.client().devices().set_paused(&own, true).await,
        Err(Error::LocalDeviceProtected { .. })
    ));
    assert!(matches!(
        a.client()
            .devices()
            .remove(
                &own,
                verysync_sidecar::devices::DeviceRemovalMode::Direct,
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await,
        Err(Error::LocalDeviceProtected { .. })
    ));
    assert!(matches!(
        a.client()
            .devices()
            .update(&peer, &DevicePatch::default())
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        a.client()
            .devices()
            .update(
                &peer,
                &DevicePatch::default()
                    .compression(DeviceCompression::Unknown("synthetic-future".into()))
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        a.client()
            .devices()
            .update(
                &peer,
                &DevicePatch::default().addresses(vec!["bad\naddress".into()])
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    let removed = a
        .client()
        .devices()
        .remove(
            &peer,
            verysync_sidecar::devices::DeviceRemovalMode::Direct,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(removed.configuration_absent && removed.remaining_folder_associations.is_empty());
    assert!(matches!(
        a.client().devices().get(&peer).await,
        Err(Error::DeviceNotFound { .. })
    ));
    assert!(matches!(
        a.client()
            .devices()
            .remove(
                &peer,
                verysync_sidecar::devices::DeviceRemovalMode::Direct,
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await,
        Err(Error::DeviceNotFound { .. })
    ));
    assert_eq!(
        serde_json::to_value(a.client().devices().defaults().await?)?,
        before
    );
    assert_eq!(a.client().devices().list().await?.len(), 1);
    for instance in [&mut b, &mut a] {
        let exit = crate::lifecycle::shutdown(instance).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!(
        "public device configuration evidence: {}",
        json!({"actual_self_and_device_index":true,"actual_defaults_retained":true,"real_remote_identity_created":true,"clone_duplicate_creation_rejected":true,"one_peer_registered":true,"unrelated_engine_defaults_preserved":true,"remote_instance_not_modified":true,"actual_name_and_all_known_compression_patches":true,"unspecified_addresses_and_fields_preserved":true,"pause_resume_configuration_readback":true,"local_identity_protected":true,"empty_unknown_and_control_inputs_rejected":true,"actual_removal_and_not_found":true,"creation_defaults_unchanged":true,"both_actual_normal_tree_exits":true})
    );
    Ok(())
}

#[tokio::test]
async fn actual_single_delete_preserves_files_and_allows_share_key_readmission() -> TestResult {
    device_control_effects(RemovalCase::Single).await
}

#[tokio::test]
async fn actual_explicit_disconnect_and_remove_preserves_files() -> TestResult {
    device_control_effects(RemovalCase::Explicit).await
}

#[tokio::test]
async fn actual_receipt_disconnect_and_remove_preserves_files() -> TestResult {
    device_control_effects(RemovalCase::Receipt).await
}

enum RemovalCase {
    Single,
    Explicit,
    Receipt,
}

async fn device_control_effects(case: RemovalCase) -> TestResult {
    use verysync_sidecar::{devices::DeviceWorkflowOutcome, OperationOptions};
    let explicit_disconnect = !matches!(case, RemovalCase::Single);
    let root = tempfile::Builder::new().prefix("vsdp-").tempdir()?.keep();
    let mut a = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut b = ManagedInstance::start(options(&root.join("b"))?).await?;
    // Explicit fixture scheduling, with every original observation deadline
    // and data assertion retained. This does not change SDK/native defaults.
    private_redial::configure(a.client()).await?;
    private_redial::configure(b.client()).await?;
    let a_id = a.client().instance().device_id.clone();
    let b_id = b.client().instance().device_id.clone();
    // Establish diagnostics before the original lifecycle sequence, so no
    // additional read is inserted between reconnect observation and DELETE.
    let a_events = removal_events(a.client(), 0).await?;
    let b_events = removal_events(b.client(), 0).await?;
    let a_since = a_events
        .last()
        .and_then(|event| event["id"].as_u64())
        .unwrap_or(0);
    let b_since = b_events
        .last()
        .and_then(|event| event["id"].as_u64())
        .unwrap_or(0);
    let a_path = root.join("source files");
    let b_path = root.join("received files");
    std::fs::create_dir(&a_path)?;
    let sample: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
    std::fs::write(a_path.join("sample.bin"), &sample)?;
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
                TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(a_path.clone()).unwrap(),
                ),
            )
            .paused(true),
        )
        .await?
        .configuration;
    let bf = b
        .client()
        .folders()
        .join(
            &JoinFolderOptions::new(
                ro,
                TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(b_path.clone()).unwrap(),
                ),
            )
            .paused(true),
        )
        .await?
        .configuration;
    println!("synthetic device effect stage: discover owned listeners");
    let a_addr = address(a.client()).await?;
    let b_addr = address(b.client()).await?;
    for (client, folder, peer, address) in [
        (a.client(), &af, &b_id, b_addr),
        (b.client(), &bf, &a_id, a_addr),
    ] {
        let create = CreateDeviceOptions::new(peer.clone())
            .settings(DevicePatch::default().addresses(vec![address]).paused(true));
        if matches!(case, RemovalCase::Receipt) {
            let admitted = client
                .devices()
                .create_and_verify(
                    &create,
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
                    ),
                )
                .await?;
            assert_eq!(
                admitted.outcome,
                DeviceWorkflowOutcome::CurrentMatches,
                "{admitted:?}"
            );
            assert!(admitted.write.dispatched && admitted.write.response_complete);
        } else {
            assert!(
                client
                    .devices()
                    .create(&create)
                    .await?
                    .requested_fields_match
            );
        }
        let mut associations = folder.extra["devices"]
            .as_array()
            .ok_or("missing folder device associations")?
            .clone();
        associations.push(json!({"deviceID":peer.as_str()}));
        // Independent fixture setup; not acceptance of typed folder-association controls.
        raw(
            client,
            RawMethod::Patch,
            &["rest", "config", "folders", folder.id.as_str()],
            Some(json!({"devices":associations})),
        )
        .await?;
    }
    a.client().folders().set_paused(&af.id, false).await?;
    b.client().folders().set_paused(&bf.id, false).await?;
    crate::private_redial::resume_pair(&b, &a).await?;
    println!("synthetic device effect stage: scan and establish both initial connections");
    a.client().folders().request_scan(&af.id).await?;
    connected(a.client(), &b_id, true).await?;
    connected(b.client(), &a_id, true).await?;
    println!("synthetic device effect stage: receive exact initial payload within original 40s");
    tokio::time::timeout(Duration::from_secs(40), async {
        while std::fs::read(b_path.join("sample.bin")).ok().as_deref() != Some(sample.as_slice()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?;
    println!("synthetic device effect stage: pause device and disconnect both sides");
    if matches!(case, RemovalCase::Receipt) {
        let budget = || {
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            )
        };
        let paused = a
            .client()
            .devices()
            .set_paused_and_verify(&b_id, true, Some(false), budget())
            .await?;
        assert_eq!(
            paused.outcome,
            DeviceWorkflowOutcome::CurrentMatches,
            "{paused:?}"
        );
        assert!(paused.write.dispatched);
        assert_eq!(paused.expected_connection_observed, Some(true));
        let matching = a
            .client()
            .devices()
            .set_paused_and_verify(&b_id, true, Some(false), budget())
            .await?;
        assert_eq!(matching.outcome, DeviceWorkflowOutcome::AlreadyMatched);
        assert!(!matching.write.dispatched);
        assert_eq!(matching.expected_connection_observed, Some(true));
    } else {
        assert!(
            a.client()
                .devices()
                .set_paused(&b_id, true)
                .await?
                .requested_fields_match
        );
    }
    connected(a.client(), &b_id, false).await?;
    connected(b.client(), &a_id, false).await?;
    println!("synthetic device effect stage: resume device and reconnect both sides");
    assert!(!a.client().folders().get(&af.id).await?.paused);
    if matches!(case, RemovalCase::Receipt) {
        let resumed = a
            .client()
            .devices()
            .set_paused_and_verify(
                &b_id,
                false,
                Some(true),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(
            resumed.outcome,
            DeviceWorkflowOutcome::CurrentMatches,
            "{resumed:?}"
        );
        assert_eq!(resumed.expected_connection_observed, Some(true));
        println!("Native peer workflow verified exact registration, one pause, already paused zero writes, and separate connected/disconnected readback");
    } else {
        assert!(
            a.client()
                .devices()
                .set_paused(&b_id, false)
                .await?
                .requested_fields_match
        );
    }
    let a_before = connected(a.client(), &b_id, true).await?;
    let b_before = connected(b.client(), &a_id, true).await?;
    println!("synthetic device effect stage: perform explicitly selected removal semantics");
    let removal_started = std::time::SystemTime::now();
    let removed = match case {
        RemovalCase::Single => {
            a.client()
                .devices()
                .remove(
                    &b_id,
                    verysync_sidecar::devices::DeviceRemovalMode::Direct,
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?
        }
        RemovalCase::Explicit => {
            a.client()
                .devices()
                .remove(
                    &b_id,
                    verysync_sidecar::devices::DeviceRemovalMode::DisconnectFirst {
                        timeout: Duration::from_secs(20),
                    },
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap(),
                    ),
                )
                .await?
        }
        RemovalCase::Receipt => {
            use verysync_sidecar::{
                operation::ControlOperationReceipt, operation::ControlSubmission,
            };
            let prepared = a.client().devices().prepare_removal(
                &b_id,
                verysync_sidecar::devices::DeviceRemovalMode::DisconnectFirst {
                    timeout: Duration::from_secs(20),
                },
            )?;
            let mut checkpoints = Vec::new();
            let finished = a
                .client()
                .devices()
                .execute_removal(
                    prepared,
                    Some(verysync_sidecar::operation::CheckpointSink::new(
                        |receipt| {
                            Box::pin({
                                checkpoints.push(receipt);
                                std::future::ready(Ok::<_, std::io::Error>(()))
                            })
                        },
                    )),
                )
                .await;
            assert_eq!(checkpoints.len(), 3);
            let saved = ControlOperationReceipt::decode(&checkpoints[2].encode()?)?;
            let progress = saved
                .device_removal_progress()
                .ok_or("removal stages absent")?;
            assert!(progress.disconnection_observed);
            assert!(matches!(
                progress.pause_request,
                Some(ControlSubmission::Acknowledged { .. })
            ));
            assert!(matches!(
                finished.receipt.submission(),
                ControlSubmission::Acknowledged { .. }
            ));
            println!(
                "verified native pause, observed disconnect and acknowledged DELETE in one receipt"
            );
            finished.result?
        }
    };
    assert!(removed.configuration_absent && removed.remaining_folder_associations.is_empty());
    let disconnect = if explicit_disconnect {
        Some(removal_disconnect(b.client(), &a_id, b_since, removal_started).await)
    } else {
        None
    };
    if !explicit_disconnect {
        // A single DELETE does not revoke the shared folder key. Prove actual
        // native readmission and delivery of NEW bytes, not just a stale row.
        let canary = b"new post-DELETE bytes transferred under the retained shared key";
        std::fs::write(a_path.join("post-removal-canary.txt"), canary)?;
        a.client().folders().request_scan(&af.id).await?;
        // Each connected observation owns its 20-second deadline.
        tokio::try_join!(
            connected(a.client(), &b_id, true),
            connected(b.client(), &a_id, true)
        )?;
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let folder = a.client().folders().get(&af.id).await?;
                let associated = folder
                    .extra
                    .get("devices")
                    .and_then(Value::as_array)
                    .is_some_and(|values| {
                        values
                            .iter()
                            .any(|value| value["deviceID"] == b_id.as_str())
                    });
                if a.client().devices().get(&b_id).await.is_ok()
                    && associated
                    && std::fs::read(b_path.join("post-removal-canary.txt"))
                        .is_ok_and(|bytes| bytes == canary)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
        assert_eq!(
            std::fs::read(a_path.join("post-removal-canary.txt"))?,
            canary
        );
        assert_eq!(
            std::fs::read(b_path.join("post-removal-canary.txt"))?,
            canary
        );
    }
    // Diagnose native lifecycle state without extending the original 20s
    // deadline, retrying removal, or exposing IDs/addresses. A reconnect cannot
    // erase the exact remote peer's native disconnect event after this DELETE.
    let source_diagnostic = async {
        match tokio::time::timeout(
            Duration::from_secs(3),
            removal_state_diagnostic(
                "source",
                a.client(),
                &b_id,
                a_before["connections"]
                    .get(b_id.as_str())
                    .and_then(|value| value["startedAt"].as_str()),
                a_since,
                removal_started,
            ),
        )
        .await
        {
            Ok(Ok(observed)) => println!("synthetic device removal diagnostic: {observed}"),
            Ok(Err(_)) => {
                println!("synthetic device removal diagnostic: role=source observation_error=true")
            }
            Err(_) => println!(
                "synthetic device removal diagnostic: role=source observation_timed_out=true"
            ),
        }
    };
    let receiver_diagnostic = async {
        match tokio::time::timeout(
            Duration::from_secs(3),
            removal_state_diagnostic(
                "receiver",
                b.client(),
                &a_id,
                b_before["connections"]
                    .get(a_id.as_str())
                    .and_then(|value| value["startedAt"].as_str()),
                b_since,
                removal_started,
            ),
        )
        .await
        {
            Ok(Ok(observed)) => println!("synthetic device removal diagnostic: {observed}"),
            Ok(Err(_)) => println!(
                "synthetic device removal diagnostic: role=receiver observation_error=true"
            ),
            Err(_) => println!(
                "synthetic device removal diagnostic: role=receiver observation_timed_out=true"
            ),
        }
    };
    tokio::join!(source_diagnostic, receiver_diagnostic);
    println!(
        "synthetic explicit removal disconnect condition passed={:?}",
        disconnect.as_ref().map(Result::is_ok)
    );
    println!(
        "synthetic removal disconnect evidence: {}",
        disconnect
            .as_ref()
            .map(|result| result.as_ref().copied().unwrap_or("not_observed"))
            .unwrap_or("not_required_for_single_delete")
    );
    let disconnect_observed = disconnect.as_ref().map(Result::is_ok);
    assert_eq!(std::fs::read(a_path.join("sample.bin"))?, sample);
    assert_eq!(std::fs::read(b_path.join("sample.bin"))?, sample);
    assert_eq!(a.client().folders().get(&af.id).await?.id, af.id);
    assert_eq!(b.client().folders().get(&bf.id).await?.id, bf.id);
    assert!(b.client().devices().get(&a_id).await.is_ok());
    for instance in [&mut b, &mut a] {
        let exit = crate::lifecycle::shutdown(instance).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    }
    std::fs::remove_dir_all(root)?;
    println!(
        "public device live effect evidence: {}",
        json!({"both_real_private_peers_connected":true,"actual_synthetic_file_transferred":true,"device_pause_disconnected_both_sides":true,"folder_pause_layer_unchanged":true,"device_resume_reconnected_both_sides":true,"device_removal_observed_absent":true,"actual_folder_association_detached":true,"removal_disconnected_remote":disconnect_observed,"shared_key_readmission_and_new_bytes_observed":(!explicit_disconnect).then_some(true),"source_bytes_preserved":true,"received_bytes_preserved":true,"folder_registrations_preserved":true,"remote_device_configuration_preserved":true,"both_actual_normal_tree_exits":true})
    );
    if let Some(result) = disconnect {
        result?;
    }
    Ok(())
}

#[path = "../common/setting_dat.rs"]
mod setting_dat;

#[test]
fn remote_zero_port_native_reply_and_connection_effect() -> TestResult {
    let root = tempfile::Builder::new().prefix("vz-").tempdir()?;
    let primary = options(&root.path().join("l"));
    let first = options(&root.path().join("a"));
    let replacement = options(&root.path().join("b"));
    run_pair(
        root,
        || Ok([primary?, first?, replacement?]),
        check_listener,
        stop_instance,
    )
}

async fn check_listener(
    [settings, first, replacement]: [verysync_sidecar::ManagedOptions; 3],
    _: &std::path::Path,
    primary: &mut Slot<ManagedInstance>,
    secondary: &mut Slot<ManagedInstance>,
) -> TestResult {
    use verysync_sidecar::network::{DeviceTransport, PeerConnectionType};
    let listener = primary.start(ManagedInstance::start(settings)).await?;
    let receiver = listener.client().instance().device_id.clone();
    let endpoint = address(listener.client()).await?;
    let config = setting_dat::read(listener.state_directory())?;
    let devices = config["3"].as_array().ok_or("listener devices missing")?;
    assert!(devices.len() == 1);
    let binary = devices[0]["1"]
        .as_slice()
        .ok_or("listener identity missing")?;
    assert!(binary.len() == 32);
    // Use a new identity for each write. The listener has no concrete dial address.
    for (settings, zero) in [(first, false), (replacement, true)] {
        let dialer = secondary.start(ManagedInstance::start(settings)).await?;
        let sender = dialer.client().instance().device_id.clone();
        private_redial::configure(dialer.client()).await?;
        for (client, peer, paused) in [
            (listener.client(), &sender, false),
            (dialer.client(), &receiver, true),
        ] {
            let network = client.network().network_configuration().await?;
            let transport = client.network().transport_configuration().await?;
            assert!(!network.global_announce_enabled && !network.local_announce_enabled);
            assert!(
                !transport.tracker_enabled
                    && !transport.udp_enabled
                    && !transport.nat_enabled
                    && !transport.relays_enabled
                    && !transport.tcp_punch_enabled
            );
            let patch = DevicePatch::default()
                .addresses(vec!["dynamic".into()])
                .allowed_transports(vec![DeviceTransport::Tcp])
                .paused(paused);
            assert!(
                client
                    .devices()
                    .create(&CreateDeviceOptions::new(peer.clone()).settings(patch))
                    .await?
                    .requested_fields_match
            );
            connected(client, peer, false).await?;
        }
        let destination = if zero { "tcp://127.0.0.1:0" } else { &endpoint };
        let request = RawRequest::new(
            RawMethod::Patch,
            ["rest", "config", "devices", receiver.as_str()],
            RequestEffect::MayModify,
        )?
        .json_body(&json!({"addresses":[destination],"paused":false}))?;
        let response = dialer.client().raw_request(request).await?;
        let preview = if response.body_bytes().is_empty() {
            "empty"
        } else {
            "[REDACTED]"
        };
        println!("zero={zero} status={} preview={preview}", response.status());
        let current = dialer.client().devices().get(&receiver).await?;
        assert!(current.addresses == [destination] && !current.paused);
        let disk = setting_dat::read(dialer.state_directory())?;
        assert!(!setting_dat::credential(&disk)?.is_empty());
        let entry = disk["3"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["1"].as_slice() == Some(binary)))
            .ok_or("missing persisted listener")?;
        let addresses = entry["3"].as_array().ok_or("missing persisted addresses")?;
        assert!(addresses.len() == 1 && addresses[0].as_str() == Some(destination));
        println!("selected address persisted for listener=true");
        assert_eq!(response.status(), 200);
        assert!(response.body_bytes().is_empty());
        if zero {
            // Observe both ends across the configured five-second redial interval.
            // A disconnected snapshot cannot establish an attempted dial.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
            let mut samples = 0;
            loop {
                for (client, peer) in [(dialer.client(), &receiver), (listener.client(), &sender)] {
                    let snapshot = client.network().connections().await?;
                    assert!(!snapshot.connections.get(peer).is_some_and(|c| c.connected));
                }
                samples += 1;
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(samples > 1);
            println!("zero port disconnected samples={samples} dial_attempt=unknown");
        } else {
            connected(dialer.client(), &receiver, true).await?;
            connected(listener.client(), &sender, true).await?;
            let snapshot = dialer.client().network().connections().await?;
            let connection = snapshot
                .connections
                .get(&receiver)
                .ok_or("missing direct connection")?;
            assert!(
                connection.connected
                    && matches!(
                        connection.connection_type,
                        Some(PeerConnectionType::TcpClient)
                    )
            );
            assert!(connection.address.as_deref() == endpoint.strip_prefix("tcp://"));
            println!("real port connected on selected TCP endpoint=true");
        }
        secondary.release(stop_instance).await?;
    }
    Ok(())
}

// A pending handoff or interrupted shutdown must never authorize deletion.
enum Slot<T> {
    Idle,
    Pending,
    Live(T),
}

impl<T> Slot<T> {
    async fn start<E>(
        &mut self,
        start: impl std::future::Future<Output = std::result::Result<T, E>>,
    ) -> std::result::Result<&T, E> {
        assert!(matches!(self, Self::Idle));
        *self = Self::Pending;
        *self = Self::Live(start.await?);
        let Self::Live(owner) = self else {
            unreachable!()
        };
        Ok(owner)
    }

    async fn release(&mut self, stop: impl AsyncFnOnce(T) -> TestResult) -> TestResult {
        match std::mem::replace(self, Self::Pending) {
            Self::Idle => (),
            Self::Pending => return Err("unconfirmed handoff".into()),
            Self::Live(owner) => stop(owner).await?,
        }
        *self = Self::Idle;
        Ok(())
    }
}

async fn stop_instance(mut owner: ManagedInstance) -> TestResult {
    let exit = crate::lifecycle::shutdown(&mut owner).await?;
    if !exit.tree_stopped || !exit.state_released || exit.forced || exit.code != Some(0) {
        return Err("normal tree exit and state release unconfirmed".into());
    }
    let lease = owner.state_directory().join(".verysync-sidecar-lease");
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lease)?
        .try_lock()?;
    Ok(())
}

fn run_pair<T, Settings>(
    mut root: tempfile::TempDir,
    prepare: impl FnOnce() -> TestResult<Settings>,
    work: impl AsyncFnOnce(Settings, &std::path::Path, &mut Slot<T>, &mut Slot<T>) -> TestResult,
    stop: impl AsyncFn(T) -> TestResult,
) -> TestResult {
    use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let settings = prepare()?;
    let mut primary = Slot::Idle;
    let mut secondary = Slot::Idle;
    root.disable_cleanup(true);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        runtime.block_on(work(settings, root.path(), &mut primary, &mut secondary))
    }));
    // Attempt both independently, even if the first shutdown fails or unwinds.
    let mut released = true;
    for slot in [&mut secondary, &mut primary] {
        let result = catch_unwind(AssertUnwindSafe(|| runtime.block_on(slot.release(&stop))));
        released &= matches!(result, Ok(Ok(())));
    }
    let cleanup = if !released {
        Err("handoff or release unconfirmed, retaining fixture")
    } else {
        root.close().map_err(|_| "fixture removal failed")
    };
    match (outcome, cleanup) {
        (Ok(result), Ok(())) => result,
        (Ok(Ok(())), Err(reason)) => Err(reason.into()),
        (Ok(Err(first)), Err(reason)) => Err(format!("{first}; cleanup error: {reason}").into()),
        (Err(payload), cleanup) => {
            if let Err(reason) = cleanup {
                eprintln!("cleanup error: {reason}");
            }
            resume_unwind(payload)
        }
    }
}

mod pair_cleanup {
    use super::*;

    #[test]
    fn preparation_error_removes_root() -> TestResult {
        let root = tempfile::tempdir()?;
        let path = root.path().to_owned();
        let result = run_pair(
            root,
            || Err("prepare".into()),
            async |(): (), _, _, _| unreachable!(),
            async |(): ()| unreachable!(),
        );
        assert!(result.is_err());
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[test]
    fn failed_secondary_handoff_retains_root_and_stops_primary() -> TestResult {
        let root = tempfile::tempdir()?;
        let path = root.path().to_owned();
        let stopped = std::cell::Cell::new(false);
        let result = run_pair(
            root,
            || Ok(()),
            async |(), _, primary, secondary| {
                primary.start(async { TestResult::Ok(()) }).await?;
                secondary
                    .start(async { TestResult::Err("startup".into()) })
                    .await?;
                Ok(())
            },
            async |()| {
                stopped.set(true);
                Ok(())
            },
        );
        let message = result.unwrap_err().to_string();
        assert!(message.starts_with("startup") && message.contains("unconfirmed"));
        assert!(stopped.get() && path.is_dir());
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn both_owners_are_stopped_on_error_and_unwind() -> TestResult {
        use std::panic::{catch_unwind, AssertUnwindSafe};
        struct First;
        for failed in [None, Some(1), Some(2)] {
            let confirmed = failed.is_none();
            for action in ["error", "panic", "success"] {
                let root = tempfile::tempdir()?;
                let path = root.path().to_owned();
                let stopped = std::cell::RefCell::new(Vec::new());
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    run_pair(
                        root,
                        || Ok(()),
                        async |(), _, primary, secondary| {
                            primary.start(async { TestResult::Ok(1) }).await?;
                            secondary.start(async { TestResult::Ok(2) }).await?;
                            match action {
                                "error" => Err(std::io::Error::other("first").into()),
                                "panic" => std::panic::panic_any(First),
                                _ => Ok(()),
                            }
                        },
                        async |id| {
                            stopped.borrow_mut().push(id);
                            if Some(id) == failed {
                                return Err("private sentinel".into());
                            }
                            Ok(())
                        },
                    )
                }));
                assert_eq!(stopped.into_inner(), [2, 1]);
                assert_eq!(path.try_exists()?, !confirmed);
                if !confirmed {
                    std::fs::remove_dir_all(path)?;
                }
                match action {
                    "panic" => assert!(outcome.unwrap_err().is::<First>()),
                    "success" if confirmed => outcome.unwrap()?,
                    "error" if confirmed => {
                        assert!(outcome.unwrap().unwrap_err().is::<std::io::Error>())
                    }
                    _ => {
                        let message = outcome.unwrap().unwrap_err().to_string();
                        assert!(message.contains("unconfirmed"));
                        assert!(!message.contains("private sentinel"));
                        assert_eq!(message.starts_with("first"), action == "error");
                    }
                }
            }
        }
        Ok(())
    }
}
