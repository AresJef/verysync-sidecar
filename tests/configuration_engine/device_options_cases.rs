//! Native additional peer defaults and independent existing-peer configuration.
use super::*;
use verysync_sidecar::devices::IntroductionSource;
use verysync_sidecar::folders::IgnoredFolder;

#[tokio::test]
async fn native_advanced_device_defaults_and_existing_peer_edits_retain_identity_and_data(
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-device-options-")
        .tempdir()?
        .keep();
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let mut first = ManagedInstance::start(options(&root.join("first"))?).await?;
    let mut second = ManagedInstance::start(options(&root.join("second"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let old = first.client().instance().device_id.clone();
    let new = second.client().instance().device_id.clone();
    let sentinel = root.join("sentinel.bin");
    std::fs::write(&sentinel, b"retained native device options")?;
    let existing = core
        .client()
        .devices()
        .create(
            &CreateDeviceOptions::new(old.clone()).settings(
                DevicePatch::default()
                    .paused(true)
                    .advanced_configuration(DeviceAdvancedPatch::default().introducer(true)),
            ),
        )
        .await?
        .configuration;
    let before = core.client().admin().configuration().await?;
    for selected in [true, false] {
        let response = core
            .client()
            .devices()
            .update(
                &old,
                &DevicePatch::default().advanced_configuration(
                    DeviceAdvancedPatch::default().self_classification(selected),
                ),
            )
            .await?;
        assert!(response.requested_fields_match);
        assert_eq!(
            response
                .configuration
                .advanced_configuration()?
                .self_classification,
            Some(selected)
        );
    }
    let default_source = core
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::DeviceDefaults(
                &DevicePatch::default().advanced_configuration(
                    DeviceAdvancedPatch::default().introduced_by(Some(old.clone())),
                ),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(default_source.original, Ok(Some(_))));
    assert!(default_source.observation_error.is_none());
    assert!(!default_source
        .completion()
        .eq(&verysync_sidecar::OperationCompletion::Completed));
    assert!(matches!(
        (match &default_source.current {
            Some(verysync_sidecar::admin::PreferenceReadback::DeviceDefaults(value)) => value,
            _ => panic!("missing DeviceDefaults readback"),
        })
        .advanced_configuration()?
        .introduced_by,
        Some(IntroductionSource::None)
    ));
    let ignored = IgnoredFolder {
        id: FolderId::parse("synthetic-ignored-default")?,
        label: "synthetic retained offer".into(),
        time: "2026-11-15T00:00:00Z".into(),
        extra: std::collections::BTreeMap::new(),
    };
    let advanced = DeviceAdvancedPatch::default()
        .self_classification(true)
        .certificate_name("synthetic-native-name")
        .introducer(true)
        .skip_introduction_removals(true)
        .allowed_networks(vec!["127.0.0.0/8".into(), "::1/128".into()])
        .auto_accept_folders(true)
        .max_request_kib(4096)
        .untrusted(false)
        .num_connections(3)
        .overwrite_remote_device_names_on_connect(false)
        .ignored_folders(vec![ignored]);
    let patch = DevicePatch::default()
        .paused(true)
        .advanced_configuration(advanced);
    let requested = serde_json::to_value(&patch)?;
    let defaults = core
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::DeviceDefaults(&patch),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;

    let Some(verysync_sidecar::admin::PreferenceReadback::DeviceDefaults(defaults_settings)) =
        &defaults.current
    else {
        panic!("missing DeviceDefaults readback");
    };
    if !defaults
        .completion()
        .eq(&verysync_sidecar::OperationCompletion::Completed)
    {
        let actual = serde_json::to_value(defaults_settings)?;
        for (key, value) in requested.as_object().ok_or("device patch absent")? {
            if key == "introducedBy" {
                println!(
                    "native_template_introduction_source_empty={}",
                    actual.get(key).and_then(serde_json::Value::as_str) == Some("")
                );
            }
            println!(
                "native_device_template_field_match key={key} matched={}",
                actual.get(key) == Some(value)
            );
        }
    }
    crate::preferences::assert_completed(&defaults);
    assert_eq!(
        defaults_settings.advanced_configuration()?.num_connections,
        Some(3)
    );
    assert!(
        core.client().devices().get(&old).await?.extra == existing.extra,
        "existing peer inherited future defaults"
    );
    let inherited = core
        .client()
        .devices()
        .create(&CreateDeviceOptions::new(new.clone()))
        .await?;
    assert!(inherited.requested_fields_match && inherited.configuration.paused);
    for (key, value) in requested.as_object().ok_or("device patch absent")? {
        if key != "paused" {
            assert!(
                inherited.configuration.extra.get(key) == Some(value),
                "device did not inherit selected field: {key}"
            );
        }
    }
    assert_eq!(
        core.client().folders().ignored_folders(&new).await?.len(),
        1
    );
    let introduction = core
        .client()
        .devices()
        .update(
            &new,
            &DevicePatch::default().advanced_configuration(
                DeviceAdvancedPatch::default().introduced_by(Some(old.clone())),
            ),
        )
        .await?;
    println!(
        "native_configured_introduction_source_matched={} source_empty={}",
        introduction.requested_fields_match,
        matches!(
            introduction
                .configuration
                .advanced_configuration()?
                .introduced_by,
            Some(IntroductionSource::None)
        )
    );
    assert!(introduction.requested_fields_match);
    assert!(
        matches!(introduction.configuration.advanced_configuration()?.introduced_by,
        Some(IntroductionSource::Device(ref id)) if id==&old)
    );
    crate::lifecycle::restart(&mut core).await?;
    assert!(
        matches!(core.client().devices().get(&new).await?.advanced_configuration()?.introduced_by,
        Some(IntroductionSource::Device(ref id)) if id==&old)
    );
    let changed = core
        .client()
        .devices()
        .update(
            &old,
            &DevicePatch::default().advanced_configuration(
                DeviceAdvancedPatch::default()
                    .num_connections(2)
                    .introduced_by(None)
                    .auto_accept_folders(false)
                    .introducer(false)
                    .untrusted(true),
            ),
        )
        .await?;
    assert!(changed.requested_fields_match);
    assert_eq!(
        changed.configuration.advanced_configuration()?.untrusted,
        Some(true)
    );
    assert!(matches!(
        changed
            .configuration
            .advanced_configuration()?
            .introduced_by,
        Some(IntroductionSource::None)
    ));
    assert_eq!(
        core.client()
            .devices()
            .get(&new)
            .await?
            .advanced_configuration()?
            .untrusted,
        Some(false)
    );
    let after = core.client().admin().configuration().await?;
    for section in ["folders", "gui", "ldap", "relayServer", "options"] {
        assert!(
            before.native_document()[section] == after.native_document()[section],
            "unrelated device-option section changed"
        );
    }
    let mut snapshot = after;
    snapshot.set_device_defaults(
        &DevicePatch::default()
            .advanced_configuration(DeviceAdvancedPatch::default().num_connections(4)),
    )?;
    assert!(
        core.client()
            .admin()
            .replace_configuration(&snapshot)
            .await?
            .requested_fields_match
    );
    let stopped = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(
        stopped.tree_stopped
            && stopped.state_released
            && !stopped.forced
            && stopped.code == Some(0)
    );
    crate::lifecycle::restart(&mut core).await?;
    assert_eq!(core.client().instance().device_id, identity);
    assert_eq!(
        core.client()
            .devices()
            .defaults()
            .await?
            .advanced_configuration()?
            .num_connections,
        Some(4)
    );
    assert_eq!(
        core.client()
            .devices()
            .get(&new)
            .await?
            .advanced_configuration()?
            .num_connections,
        Some(3)
    );
    assert_eq!(
        core.client()
            .devices()
            .get(&old)
            .await?
            .advanced_configuration()?
            .num_connections,
        Some(2)
    );
    for id in [&old, &new] {
        assert!(
            core.client()
                .devices()
                .remove(
                    id,
                    verysync_sidecar::devices::DeviceRemovalMode::Direct,
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap()
                    )
                )
                .await?
                .configuration_absent
        );
    }
    assert_eq!(std::fs::read(&sentinel)?, b"retained native device options");
    for owned in [&mut core, &mut first, &mut second] {
        let stopped = owned
            .shutdown(verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
            ))
            .await
            .and_then(crate::lifecycle::confirmed_exit)?;
        assert!(
            stopped.tree_stopped
                && stopped.state_released
                && !stopped.forced
                && stopped.code == Some(0)
        );
    }
    println!("native_advanced_device_effects=15 selected_template_fields={} introduction_auto_accept_encryption_runtime_not_claimed=true",requested.as_object().ok_or("device patch absent")?.len());
    Ok(())
}
