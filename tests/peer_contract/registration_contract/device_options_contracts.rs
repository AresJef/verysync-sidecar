//! Device advanced selectors use the existing guarded mutation paths.
use super::*;
use verysync_sidecar::{
    devices::DeviceAdvancedPatch, devices::DevicePatch, devices::IntroductionSource, DeviceId,
};
fn defaults() -> serde_json::Value {
    serde_json::json!({"name":"","addresses":["dynamic"],"compression":"metadata","paused":true,"privateUnknown":KEY})
}

#[tokio::test]
async fn device_workflow_separates_configuration_from_live_connection() -> TestResult {
    use verysync_sidecar::{devices::DeviceWorkflowOutcome, OperationOptions};
    let remote = ID.replacen('A', "B", 1);
    let other = ID.replacen('A', "C", 1);
    let device = |target: &str, paused| {
        let mut settings = defaults();
        settings["deviceID"] = target.into();
        settings["paused"] = serde_json::Value::Bool(paused);
        Reply::json(serde_json::json!({"devices":[settings]}))
    };
    for (name, response, outcome, dispatch) in [
        (
            "already paused",
            200,
            DeviceWorkflowOutcome::AlreadyMatched,
            false,
        ),
        ("ack lost", 0, DeviceWorkflowOutcome::CurrentMatches, true),
        (
            "wrong readback ID",
            200,
            DeviceWorkflowOutcome::CurrentDiffers,
            true,
        ),
    ] {
        let mut replies = vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            device(&remote, !dispatch),
            identity(),
        ];
        if dispatch {
            replies.extend([
                Reply::status(response),
                linux_version(),
                identity(),
                device(
                    if name == "wrong readback ID" {
                        &other
                    } else {
                        &remote
                    },
                    true,
                ),
                identity(),
            ]);
        }
        if name != "wrong readback ID" {
            replies.extend([
                identity(),
                identity(),
                Reply::json(
                    serde_json::json!({"connections":{(remote.clone()):{"connected":false}}}),
                ),
                device(&remote, true),
                identity(),
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .devices()
            .set_paused_and_verify(
                &DeviceId::parse(&remote)?,
                true,
                Some(false),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(report.outcome, outcome, "{name}: {report:?}");
        assert_eq!(report.write.dispatched, dispatch);
        assert_eq!(
            report.expected_connection_observed,
            (name != "wrong readback ID").then_some(true)
        );
        if response == 0 {
            assert!(matches!(
                report.original,
                Some(Err(Error::MutationOutcomeUnknown { .. }))
            ));
        }
        let seen = server.finish().await?;
        let writes: Vec<_> = seen.iter().filter(|r| r.starts_with("PATCH ")).collect();
        assert_eq!(writes.len(), usize::from(dispatch));
        if let Some(write) = writes.first() {
            assert!(write.contains(&remote) && write.ends_with("{\"paused\":true}"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn advanced_device_defaults_preserve_absence_and_submit_only_selected_fields() -> TestResult {
    let mut actual = defaults();
    actual["introducer"] = true.into();
    actual["certName"] = KEY.into();
    actual["introducedBy"] = ID.into();
    let server = ScriptedServer::start({
        let mut replies = vec![
            linux_version(),
            identity(),
            Reply::json(defaults()),
            linux_version(),
            identity(),
            generation_status(),
            Reply::json(defaults()),
            generation_status(),
            Reply::json(serde_json::json!({})),
        ];
        replies.extend(preference_observation(Reply::json(actual), 0, true));
        replies
    })
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert_eq!(
        client
            .devices()
            .defaults()
            .await?
            .advanced_configuration()?
            .introducer,
        None
    );
    let patch = DevicePatch::default().advanced_configuration(
        DeviceAdvancedPatch::default()
            .introducer(true)
            .certificate_name(KEY)
            .introduced_by(Some(DeviceId::parse(ID)?)),
    );
    let receipt = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::DeviceDefaults(&patch),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(receipt.original, Ok(Some(_))));
    crate::preferences::assert_completed(&receipt);
    let observed = (match &receipt.current {
        Some(verysync_sidecar::admin::PreferenceReadback::DeviceDefaults(value)) => value,
        _ => panic!("missing DeviceDefaults readback"),
    })
    .advanced_configuration()?;
    assert_eq!(observed.introducer, Some(true));
    assert!(
        matches!(observed.introduced_by,Some(IntroductionSource::Device(ref id)) if id.as_str()==ID)
    );
    assert!(!format!("{patch:?} {observed:?} {receipt:?}").contains(KEY));
    let requests = server.finish().await?;
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect();
    assert_eq!(writes.len(), 1);
    let body: serde_json::Value =
        serde_json::from_str(writes[0].split_once("\r\n\r\n").ok_or("body absent")?.1)?;
    assert_eq!(
        body,
        serde_json::json!({"introducer":true,"certName":KEY,"introducedBy":ID})
    );
    Ok(())
}

#[tokio::test]
async fn advanced_device_partial_mismatch_remains_false_and_unknown_source_stays_private(
) -> TestResult {
    let remote = ID.replacen('A', "B", 1);
    let mut before = defaults();
    before["deviceID"] = remote.clone().into();
    let mut actual = before.clone();
    actual["numConnections"] = 2.into();
    actual["autoAcceptFolders"] = false.into();
    actual["introducedBy"] = KEY.into();
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"devices":[before]})),
        Reply::json(serde_json::json!({})),
        Reply::json(serde_json::json!({"devices":[actual]})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let receipt = client
        .devices()
        .update(
            &DeviceId::parse(&remote)?,
            &DevicePatch::default().advanced_configuration(
                DeviceAdvancedPatch::default()
                    .num_connections(2)
                    .auto_accept_folders(true),
            ),
        )
        .await?;
    assert!(!receipt.requested_fields_match);
    let advanced = receipt.configuration.advanced_configuration()?;
    assert!(matches!(advanced.introduced_by,Some(IntroductionSource::Unknown(ref v)) if v==KEY));
    assert!(!format!("{advanced:?}").contains(KEY));
    assert_eq!(
        server
            .finish()
            .await?
            .iter()
            .filter(|r| r.starts_with("PATCH "))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn invalid_advanced_device_inputs_fail_before_requests() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    for patch in [
        DeviceAdvancedPatch::default(),
        DeviceAdvancedPatch::default().num_connections(u32::MAX),
        DeviceAdvancedPatch::default().max_request_kib(u32::MAX),
        DeviceAdvancedPatch::default().certificate_name("invalid\nprivate"),
        DeviceAdvancedPatch::default().allowed_networks(vec!["".into()]),
    ] {
        assert!(DevicePatch::default()
            .advanced_configuration(patch)
            .validate()
            .is_err());
    }
    assert!(matches!(
        client
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::DeviceDefaults(&DevicePatch::default()),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn malformed_selected_device_readback_is_unknown_for_create_update_and_defaults() -> TestResult
{
    use verysync_sidecar::devices::CreateDeviceOptions;
    let peer = DeviceId::parse(&ID.replacen('A', "B", 1))?;
    let mut before = defaults();
    before["deviceID"] = peer.as_str().into();
    let mut invalid = before.clone();
    invalid["numConnections"] = "invalid native numeric type".into();
    for operation in ["create", "update", "defaults", "invalid defaults envelope"] {
        let mut replies = vec![linux_version(), identity(), identity()];
        match operation {
            "create" => replies.extend([
                Reply::json(serde_json::json!({"devices":[]})),
                Reply::json(defaults()),
            ]),
            "update" => replies.push(Reply::json(serde_json::json!({"devices":[before.clone()]}))),
            _ => {}
        }
        replies.push(Reply::json(serde_json::json!({})));
        replies.push(Reply::json(if operation == "invalid defaults envelope" {
            serde_json::Value::Null
        } else if operation == "defaults" {
            let mut d = defaults();
            d["numConnections"] = "invalid native numeric type".into();
            d
        } else {
            serde_json::json!({"devices":[invalid.clone()]})
        }));
        if operation.contains("defaults") {
            let observed = replies.pop().unwrap();
            replies.insert(2, linux_version());
            replies.splice(
                4..4,
                [
                    generation_status(),
                    Reply::json(defaults()),
                    generation_status(),
                ],
            );
            if operation == "defaults" {
                replies.extend(preference_observation(observed, 0, true));
            } else {
                replies.extend([generation_status(), observed]);
            }
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let patch = DevicePatch::default()
            .advanced_configuration(DeviceAdvancedPatch::default().num_connections(2));
        let error = match operation {
            "create" => client
                .devices()
                .create(&CreateDeviceOptions::new(peer.clone()).settings(patch))
                .await
                .map(|_| ())
                .unwrap_err()
                .into(),
            "update" => client
                .devices()
                .update(&peer, &patch)
                .await
                .map(|_| ())
                .unwrap_err()
                .into(),
            _ => {
                let report = client
                    .admin()
                    .change_preferences(
                        verysync_sidecar::admin::PreferenceChange::DeviceDefaults(&patch),
                        verysync_sidecar::OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(
                                30,
                            ))
                            .unwrap(),
                        ),
                    )
                    .await?;
                assert!(matches!(report.original, Ok(Some(_))));
                if operation == "defaults" {
                    assert!(report.observation_error.is_none());
                    assert_eq!(
                        report.completion(),
                        verysync_sidecar::OperationCompletion::GoalNotMet
                    );
                    assert_eq!(report.matching_fields, Some(0));
                    let Some(verysync_sidecar::admin::PreferenceReadback::DeviceDefaults(actual)) =
                        report.current
                    else {
                        panic!("missing device defaults")
                    };
                    assert!(actual.advanced_configuration().is_err());
                } else {
                    assert_eq!(
                        report.completion(),
                        verysync_sidecar::OperationCompletion::Unconfirmed
                    );
                    assert!(report.current.is_none() && report.observation_error.is_some());
                }
                None
            }
        };
        if !operation.contains("defaults") {
            assert!(matches!(error, Some(Error::MutationOutcomeUnknown { .. })));
        }
        let requests = server.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.starts_with("PATCH ") || r.starts_with("POST "))
                .count(),
            1
        );
    }
    Ok(())
}
