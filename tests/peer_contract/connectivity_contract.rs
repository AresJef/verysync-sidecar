//! Synthetic connectivity contracts.

use crate::mock_server;
use mock_server::*;
#[path = "connectivity_contract/incoming_request_budget_contracts.rs"]
mod incoming_request_budget_contracts;
#[path = "connectivity_contract/network_limits_contracts.rs"]
mod network_limits_contracts;

#[tokio::test]
async fn remote_tunnel_connection_preserves_prefix_and_requires_target_identity() -> TestResult {
    use verysync_sidecar::DeviceId;
    let target = DeviceId::parse(ID)?;
    for wrong_identity in [false, true] {
        let actual = if wrong_identity {
            ID.replacen('A', "B", 1)
        } else {
            ID.into()
        };
        let server = ScriptedServer::start(vec![
            linux_version(),
            Reply::json(serde_json::json!({"myID":actual})),
        ])
        .await?;
        let gateway = ManagementEndpoint::http(&server.base)?;
        let options = ConnectOptions::remote_tunnel(gateway, target.clone(), ApiKey::new(KEY)?)?;
        let result = Client::connect(options).await;
        if wrong_identity {
            assert!(matches!(result, Err(Error::IdentityMismatch { .. })));
        } else {
            assert_eq!(result?.instance().device_id, target);
        }
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with(&format!("GET /prefix/{ID}/rest/system/version ")));
        assert!(requests[1].starts_with(&format!("GET /prefix/{ID}/rest/system/status ")));
        assert!(requests.iter().all(|r| r
            .to_ascii_lowercase()
            .contains(&format!("x-api-key: {KEY}"))));
    }
    assert!(ConnectOptions::remote_tunnel(
        ManagementEndpoint::unix_socket(
            verysync_sidecar::LocalAbsolutePath::parse(std::env::temp_dir().join("synthetic.sock"))
                .unwrap()
        )?,
        target,
        ApiKey::new(KEY)?
    )
    .is_err());
    Ok(())
}

#[tokio::test]
async fn tunnel_probe_uses_canonical_route_and_keeps_negative_native_data_private() -> TestResult {
    use verysync_sidecar::DeviceId;
    let peer = DeviceId::parse(&ID.replacen('A', "B", 1))?;
    for shape in ["denied", "available", "missing", "wrong-peer"] {
        let mut body = serde_json::json!({"device":peer.as_str(),"tunnel":shape=="available","error":if shape=="available" {""} else {KEY},"futurePrivate":KEY});
        if shape == "missing" {
            body.as_object_mut().unwrap().remove("tunnel");
        }
        if shape == "available" {
            body.as_object_mut().unwrap().remove("error");
        }
        if shape == "wrong-peer" {
            body["device"] = ID.into();
        }
        let configured = serde_json::json!({"deviceID":peer.as_str(),"name":"peer","addresses":[],"compression":"metadata","paused":false});
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(serde_json::json!({"devices":[configured]})),
            Reply::json(body),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let result = client.network().probe_device_tunnel(&peer).await;
        if matches!(shape, "missing" | "wrong-peer") {
            assert!(matches!(result, Err(Error::MutationOutcomeUnknown { .. })));
        } else {
            let probe = result?;
            assert_eq!(probe.device_id(), &peer);
            assert_eq!(probe.tunnel_available(), shape == "available");
            assert_eq!(
                probe.native_error(),
                if shape == "available" {
                    None
                } else {
                    Some(KEY)
                }
            );
            assert_eq!(probe.extra()["futurePrivate"], KEY);
            assert!(!format!("{probe:?}").contains(KEY));
        }
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 5);
        assert!(
            requests[4].starts_with(&format!("GET /prefix/rest/tunnel/test/{}/ ", peer.as_str()))
        );
    }
    Ok(())
}

#[tokio::test]
async fn tunnel_probe_refuses_changed_local_identity_and_absent_or_self_peers() -> TestResult {
    use verysync_sidecar::DeviceId;
    let peer = DeviceId::parse(&ID.replacen('A', "B", 1))?;
    for changed in [false, true] {
        let mut replies = vec![
            linux_version(),
            identity(),
            Reply::json(serde_json::json!({"myID":if changed {peer.as_str()} else {ID}})),
        ];
        if !changed {
            replies.push(Reply::json(serde_json::json!({"devices":[]})));
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        assert!(client
            .network()
            .probe_device_tunnel(&DeviceId::parse(ID)?)
            .await
            .is_err());
        let failure = client
            .network()
            .probe_device_tunnel(&peer)
            .await
            .err()
            .ok_or("probe rejection expected")?;
        if changed {
            assert!(matches!(failure, Error::IdentityMismatch { .. }));
        } else {
            assert!(matches!(failure, Error::DeviceNotFound { .. }));
        }
        let requests = server.finish().await?;
        assert!(!requests.iter().any(|r| r.contains("/tunnel/")));
    }
    Ok(())
}

#[test]
fn tunnel_device_settings_are_explicit_and_missing_readback_stays_missing() -> TestResult {
    use verysync_sidecar::{devices::DeviceConfig, devices::DevicePatch};
    let patch = DevicePatch::default()
        .allow_tunnel(false)
        .remote_gui_port(verysync_sidecar::NonZeroPort::new(42391).unwrap());
    assert_eq!(
        serde_json::to_value(patch)?,
        serde_json::json!({"allowTunnel":false,"remoteGUIPort":42391})
    );
    assert!(matches!(
        verysync_sidecar::NonZeroPort::new(0),
        Err(Error::InvalidInput { .. })
    ));
    let device: DeviceConfig = serde_json::from_value(
        serde_json::json!({"deviceID":ID,"name":"peer","addresses":[],"compression":"metadata","paused":true}),
    )?;
    assert_eq!(device.allow_tunnel, None);
    assert_eq!(device.remote_gui_port, None);
    let body = serde_json::to_value(device)?;
    assert!(body.get("allowTunnel").is_none() && body.get("remoteGUIPort").is_none());
    Ok(())
}

#[tokio::test]
async fn transport_partial_settings_and_relay_unknown_write_are_separate_receipts() -> TestResult {
    use verysync_sidecar::{network::RelayServerPatch, network::TransportPatch};
    let options = serde_json::json!({"trackerEnabled":false,"udpEnabled":false,"udpPort":12345,"natEnabled":false,"relaysEnabled":false,"tcpPunchEnabled":false,"stunServers":[],"customRelayAddresses":[],"natLeaseMinutes":60,"natRenewalMinutes":30,"natTimeoutSeconds":10,"futureSecret":KEY});
    let server = ScriptedServer::start({let mut replies=vec![linux_version(),
identity(),
linux_version(),
identity(),
generation_status(),
Reply::json(options.clone()),
generation_status(),
Reply::json(serde_json::json!({}))]; replies.extend(preference_observation(Reply::json(serde_json::json!({"options":options})["options"].clone()),2,true));replies.extend([linux_version(),
identity(),
generation_status(),
Reply::json(serde_json::json!({"enabled":false,"listen":"","statusAddr":"","public":false,"poolAddrs":"","natEnabled":false,"authEnabled":false,"token":"","providedBy":"","sessionLimitBps":0,"globalLimitBps":0,"networkTimeout":0,"pingInterval":0,"messageTimeout":0})),
generation_status(),
Reply {
            status: 500,
            body: KEY.as_bytes().to_vec(),
            headers: String::new(),
            delay: Duration::ZERO,
        },
generation_status(),
Reply::json(serde_json::Value::Null)]);replies})
    .await?;
    let client = Client::connect(server.options()?).await?;
    let changed = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Transport(
                &TransportPatch::default().udp(true),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(changed.original, Ok(Some(_))));
    assert!(changed.observation_error.is_none());
    let Some(verysync_sidecar::admin::PreferenceReadback::Transport(changed_settings)) =
        &changed.current
    else {
        panic!("missing Transport readback");
    };
    assert!(
        !changed
            .completion()
            .eq(&verysync_sidecar::OperationCompletion::Completed)
            && !changed_settings.udp_enabled
    );
    assert_eq!(changed_settings.extra["futureSecret"], KEY);
    assert!(!format!("{changed:?}").contains(KEY));
    let failed = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::RelayServer(
                &RelayServerPatch::default().enabled(true),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(failed.current.is_none() && failed.observation_error.is_some());
    assert_eq!(
        failed.completion(),
        verysync_sidecar::OperationCompletion::Unconfirmed
    );
    let error = failed.original.unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?}").contains(KEY));
    assert!(matches!(
        verysync_sidecar::NonZeroPort::new(0),
        Err(Error::InvalidInput { .. })
    ));
    for patch in [
        TransportPatch::default(),
        TransportPatch::default().stun_servers(vec!["bad\naddress".into()]),
    ] {
        assert!(matches!(
            client
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Transport(&patch),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap()
                    )
                )
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    let requests = server.finish().await?;
    let patches: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect();
    assert_eq!(patches.len(), 2);
    assert!(patches[0].starts_with("PATCH /prefix/rest/config/options "));
    assert!(patches[1].starts_with("PATCH /prefix/rest/config/relayserver "));
    for (request, expected) in [
        (patches[0], serde_json::json!({"udpEnabled":true})),
        (patches[1], serde_json::json!({"enabled":true})),
    ] {
        let body: serde_json::Value =
            serde_json::from_str(request.split_once("\r\n\r\n").ok_or("body missing")?.1)?;
        assert_eq!(body, expected);
    }
    Ok(())
}

#[tokio::test]
async fn relay_changed_readback_is_unknown_and_probe_never_follows_changed_identity() -> TestResult
{
    use verysync_sidecar::network::RelayServerPatch;
    let different = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        generation_status(),
        Reply::json(serde_json::json!({"enabled":true,"listen":"","statusAddr":"","public":false,"poolAddrs":"","natEnabled":false,"authEnabled":false,"token":"","providedBy":"","sessionLimitBps":0,"globalLimitBps":0,"networkTimeout":0,"pingInterval":0,"messageTimeout":0})),
        generation_status(),
        Reply::json(serde_json::json!({})),
        generation_status(),
        Reply::json(serde_json::Value::Null),
        Reply::json(serde_json::json!({"myID":different})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::RelayServer(
                &RelayServerPatch::default().enabled(false),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(report.original, Ok(Some(_))));
    assert!(report.current.is_none());
    assert!(report.observation_error.is_some());
    assert_eq!(
        report.completion(),
        verysync_sidecar::OperationCompletion::Unconfirmed
    );
    assert!(matches!(
        client
            .network()
            .probe_relay(&verysync_sidecar::network::RelayUrl::parse(
                "relay://127.0.0.1:12345/"
            )?)
            .await,
        Err(Error::IdentityMismatch { .. })
    ));
    let requests = server.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
        1
    );
    assert!(!requests.iter().any(|r| r.contains("svc/test/relay")));
    Ok(())
}

#[tokio::test]
async fn explicit_relay_probe_preserves_unknown_result_and_redacts_sensitive_url() -> TestResult {
    use verysync_sidecar::network::RelayProbeResult;
    let address = format!("relay://127.0.0.1:12345/?token={KEY}&id=synthetic-id");
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"result":KEY,"error":KEY,"futureSecret":KEY})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    for invalid in [
        "https://example.invalid/",
        "relay://127.0.0.1:0/",
        "relay://user:password@127.0.0.1:12345/",
        "relay://127.0.0.1:12345/#fragment",
    ] {
        assert!(matches!(
            verysync_sidecar::network::RelayUrl::parse(invalid),
            Err(Error::InvalidInput { .. })
        ));
    }
    let probe = client
        .network()
        .probe_relay(&verysync_sidecar::network::RelayUrl::parse(&address)?)
        .await?;
    assert_eq!(probe.result, RelayProbeResult::Unknown(KEY.into()));
    assert_eq!(probe.error.as_deref(), Some(KEY));
    assert_eq!(probe.extra["futureSecret"], KEY);
    assert!(!format!("{probe:?}").contains(KEY));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 4);
    let target = requests[3].lines().next().ok_or("probe target missing")?;
    assert!(target.starts_with("GET /prefix/rest/svc/test/relay?relay="));
    assert!(target.contains("relay%3A%2F%2F127.0.0.1%3A12345%2F%3Ftoken%3D"));
    Ok(())
}

#[tokio::test]
async fn network_patch_preserves_partial_body_and_distinguishes_stale_readback() -> TestResult {
    use verysync_sidecar::network::NetworkPatch;
    let config = serde_json::json!({"options":{
        "listenAddresses":["tcp://127.0.0.1:12345"], "globalAnnounceServers":[],
        "globalAnnounceEnabled":false, "localAnnounceEnabled":false,
        "localAnnouncePort":21027,"localAnnounceMCAddr":"[ff12::8384]:21027",
        "reconnectionIntervalS":5,"futureSecret":KEY
    }});
    let server = ScriptedServer::start({let mut replies=vec![linux_version(),
identity(),
linux_version(),
identity(),
generation_status(),
Reply::json(serde_json::json!({"listenAddresses":[],"globalAnnounceServers":[],"globalAnnounceEnabled":false,"localAnnounceEnabled":false,"localAnnouncePort":21027,"localAnnounceMCAddr":"[ff12::8384]:21027","reconnectionIntervalS":5})),
generation_status(),
Reply::json(serde_json::json!({}))]; replies.extend(preference_observation(Reply::json(config["options"].clone()),2,true));replies})
    .await?;
    let client = Client::connect(server.options()?).await?;
    let result = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Network(
                &NetworkPatch::default().global_discovery(true),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(result.original, Ok(Some(_))));
    assert!(result.observation_error.is_none());
    let Some(verysync_sidecar::admin::PreferenceReadback::Network(result_settings)) =
        &result.current
    else {
        panic!("missing Network readback");
    };
    assert!(!result
        .completion()
        .eq(&verysync_sidecar::OperationCompletion::Completed));
    assert!(!result_settings.global_announce_enabled);
    assert_eq!(result_settings.extra["futureSecret"], KEY);
    assert!(!format!("{result:?}").contains(KEY));
    let requests = server.finish().await?;
    let patches: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect();
    assert_eq!(patches.len(), 1);
    assert!(patches[0].starts_with("PATCH /prefix/rest/config/options "));
    let body: serde_json::Value =
        serde_json::from_str(patches[0].split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    assert_eq!(body, serde_json::json!({"globalAnnounceEnabled":true}));
    Ok(())
}

#[tokio::test]
async fn network_patch_rechecks_identity_and_never_retries_unknown_outcomes() -> TestResult {
    use verysync_sidecar::network::NetworkPatch;
    let different = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    for failure in ["identity", "write", "readback"] {
        let mut replies = vec![
            linux_version(),
            identity(),
            Reply::json(serde_json::json!({"myID":if failure=="identity" {different}else{ID}})),
        ];
        replies.insert(2, version("v2.33.2"));
        if failure != "identity" {
            replies.extend([generation_status(),Reply::json(serde_json::json!({"listenAddresses":[],"globalAnnounceServers":[],"globalAnnounceEnabled":false,"localAnnounceEnabled":false,"localAnnouncePort":21027,"localAnnounceMCAddr":"[ff12::8384]:21027","reconnectionIntervalS":5})),generation_status()]);
            replies.push(Reply {
                status: if failure == "write" { 500 } else { 200 },
                body: KEY.as_bytes().to_vec(),
                headers: String::new(),
                delay: Duration::ZERO,
            });
            replies.extend([generation_status(), Reply::json(serde_json::Value::Null)]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Network(
                    &NetworkPatch::default().global_discovery(true),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?;

        assert!(report.current.is_none());
        if failure == "identity" {
            assert_eq!(
                report.completion(),
                verysync_sidecar::OperationCompletion::GoalNotMet
            );
            assert!(report.observation_error.is_none());
            assert!(matches!(
                report.original,
                Err(Error::IdentityMismatch { .. })
            ));
        } else {
            assert_eq!(
                report.completion(),
                verysync_sidecar::OperationCompletion::Unconfirmed
            );
            if failure == "write" {
                assert!(report.observation_error.is_some());
                assert!(matches!(
                    report.original,
                    Err(Error::MutationOutcomeUnknown { .. })
                ));
            } else {
                assert!(
                    matches!(report.original, Ok(Some(_))) && report.observation_error.is_some()
                );
            }
        }
        assert!(!format!("{report:?}").contains(KEY));
        let requests = server.finish().await?;
        assert_eq!(
            requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
            usize::from(failure != "identity")
        );
    }
    Ok(())
}
