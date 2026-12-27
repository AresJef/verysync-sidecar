//! Synthetic preferences http contracts.

use crate::mock_server;
use mock_server::*;
#[path = "preferences_http_contract/general_integer_domain_contracts.rs"]
mod general_integer_domain_contracts;

#[tokio::test]
async fn system_preference_paths_keep_target_windows_syntax_and_explicit_native_defaults(
) -> TestResult {
    use verysync_sidecar::{
        admin::NativePathSelection, admin::SystemPreferencesPatch, PathStyle, TargetPath,
    };
    for clear in [false, true] {
        let audit = if clear {
            ""
        } else {
            r"D:\Audit With Space\events.json"
        };
        let cache = if clear { "" } else { r"C:\Native Cache" };
        let wire = serde_json::json!({"auditEnabled":false,"auditFile":audit,"thumnailEnabled":false,"thumnailCacheDir":cache,"userProxyEnabled":false,"userProxyAddress":"","futureSecret":KEY});
        let server = ScriptedServer::start({let mut replies=vec![Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
identity(),
Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
identity(),
generation_status(),
Reply::json(serde_json::json!({"auditEnabled":false,"auditFile":"C:/before","thumnailEnabled":false,"thumnailCacheDir":"","userProxyEnabled":false,"userProxyAddress":"before.invalid:1080"})),
generation_status(),
Reply::json(serde_json::json!({}))]; replies.extend(preference_observation(Reply::json(wire),0,true));replies})
        .await?;
        let client = Client::connect(server.options()?).await?;
        let selection = |path: &str| {
            if path.is_empty() {
                Ok::<_, verysync_sidecar::Error>(NativePathSelection::Default)
            } else {
                Ok(NativePathSelection::Path(TargetPath::remote(
                    PathStyle::Windows,
                    path,
                )?))
            }
        };
        let patch = SystemPreferencesPatch::default()
            .event_audit_file(selection(audit)?)
            .thumbnail_cache_directory(selection(cache)?);
        let update = client
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::System(&patch),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?;
        assert!(matches!(update.original, Ok(Some(_))));

        let Some(verysync_sidecar::admin::PreferenceReadback::System(update_settings)) =
            &update.current
        else {
            panic!("missing System readback");
        };
        crate::preferences::assert_completed(&update);
        match &update_settings.event_audit_file {
            NativePathSelection::Default => assert!(clear),
            NativePathSelection::Path(path) => {
                assert!(!clear);
                assert_eq!(path.style(), PathStyle::Windows);
                assert!(path.local_path().is_none());
                assert_eq!(path.to_protocol()?, audit);
            }
        }
        assert_eq!(update_settings.extra["futureSecret"], KEY);
        assert!(!format!("{update:?}").contains(KEY));
        let requests = server.finish().await?;
        let writes: Vec<_> = requests
            .iter()
            .filter(|r| r.starts_with("PATCH "))
            .collect();
        assert_eq!(writes.len(), 1);
        let body: serde_json::Value = serde_json::from_str(
            writes[0]
                .split_once("\r\n\r\n")
                .ok_or("system preference patch absent")?
                .1,
        )?;
        assert_eq!(
            body,
            serde_json::json!({"auditFile":audit,"thumnailCacheDir":cache})
        );
    }
    Ok(())
}

#[tokio::test]
async fn native_proxy_authorities_preserve_socks5_credentials_and_write_only_selected_fields(
) -> TestResult {
    use verysync_sidecar::admin::SystemPreferencesPatch;
    for authority in [
        "proxy.invalid:1080",
        "[::1]:1080",
        "private-user:p%40ss@proxy.invalid:1080",
        "",
    ] {
        let enabled = !authority.is_empty();
        let wire = serde_json::json!({"auditEnabled":false,"auditFile":"","thumnailEnabled":false,"thumnailCacheDir":"","userProxyEnabled":enabled,"userProxyAddress":authority,"futureSecret":KEY});
        let server = ScriptedServer::start({let mut replies=vec![linux_version(),
identity(),
linux_version(),
identity(),
generation_status(),
Reply::json(serde_json::json!({"auditEnabled":false,"auditFile":"C:/before","thumnailEnabled":false,"thumnailCacheDir":"","userProxyEnabled":false,"userProxyAddress":"before.invalid:1080"})),
generation_status(),
Reply::json(serde_json::json!({}))]; replies.extend(preference_observation(Reply::json(wire),0,true));replies})
        .await?;
        let client = Client::connect(server.options()?).await?;
        let patch = SystemPreferencesPatch::default().proxy_enabled(enabled);
        let patch = if enabled {
            patch.proxy_address(verysync_sidecar::admin::Socks5ProxyAuthority::parse(
                authority,
            )?)
        } else {
            patch.clear_proxy_address()
        };
        let result = client
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::System(&patch),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?;
        assert!(matches!(result.original, Ok(Some(_))));

        let Some(verysync_sidecar::admin::PreferenceReadback::System(result_settings)) =
            &result.current
        else {
            panic!("missing System readback");
        };
        crate::preferences::assert_completed(&result);
        assert_eq!(result_settings.proxy_address(), authority);
        assert_eq!(result_settings.extra["futureSecret"], KEY);
        for debug in [format!("{patch:?}"), format!("{result:?}")] {
            assert!(
                !debug.contains("private-user")
                    && !debug.contains("p%40ss")
                    && !debug.contains(KEY)
            );
        }
        let requests = server.finish().await?;
        let writes: Vec<_> = requests
            .iter()
            .filter(|v| v.starts_with("PATCH "))
            .collect();
        assert_eq!(writes.len(), 1);
        let body: serde_json::Value = serde_json::from_str(
            writes[0]
                .split_once("\r\n\r\n")
                .ok_or("native proxy body missing")?
                .1,
        )?;
        assert_eq!(
            body,
            serde_json::json!({"userProxyEnabled":enabled,"userProxyAddress":authority})
        );
    }
    Ok(())
}

#[tokio::test]
async fn system_preferences_reject_wrong_target_paths_and_invalid_proxy_before_requests(
) -> TestResult {
    use verysync_sidecar::{
        admin::NativePathSelection, admin::SystemPreferencesPatch, PathStyle, TargetPath,
    };
    let server = ScriptedServer::start(vec![
        Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
        identity(),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let wrong = SystemPreferencesPatch::default().event_audit_file(NativePathSelection::Path(
        TargetPath::remote(PathStyle::Unix, "/private/audit")?,
    ));
    assert!(matches!(
        client
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::System(&wrong),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    for address in [
        "file:///private/proxy",
        "http://proxy.invalid:1080",
        "socks5://proxy.invalid:1080",
        "proxy.invalid",
        "proxy.invalid:0",
        "user:private token@proxy.invalid:1080",
        "proxy.invalid:1080\n",
        "socks5://proxy.invalid:0",
        "http://proxy.invalid/path",
        "http://proxy.invalid/?private=token",
    ] {
        assert!(matches!(
            verysync_sidecar::admin::Socks5ProxyAuthority::parse(address),
            Err(Error::InvalidInput { .. })
        ));
    }
    {
        let patch = SystemPreferencesPatch::default();
        assert!(matches!(
            client
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::System(&patch),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap()
                    )
                )
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn gui_preferences_share_single_write_reload_reconciliation_without_copying_credentials(
) -> TestResult {
    use verysync_sidecar::admin::GuiPreferencesPatch;
    let version = linux_version;
    let gui = serde_json::json!({"enabled":true,"authMode":"static","user":KEY,"password":KEY,"apiKey":KEY,"metricsWithoutAuth":true,"theme":"private-theme","debugging":false,"insecureAdminAccess":false,"insecureSkipHostcheck":false,"insecureAllowFrameLoading":false,"sendBasicAuthPrompt":false,"sessionCookieDurationS":0,"sessionCookiePath":"/prefix","futureSecret":KEY});
    let server = ScriptedServer::start({let mut replies=vec![version(),
identity(),
version(),
identity(),
generation_status(),
Reply::json(serde_json::json!({"enabled":true,"authMode":"static","user":"","password":"","apiKey":KEY,"metricsWithoutAuth":false,"theme":"default","debugging":false,"insecureAdminAccess":false,"insecureSkipHostcheck":false,"insecureAllowFrameLoading":false,"sendBasicAuthPrompt":false,"sessionCookieDurationS":0,"sessionCookiePath":"/"})),
generation_status(),
Reply::json(serde_json::json!({})),
Reply::status(0),
version(),
identity()]; replies.extend(preference_observation(Reply::json(gui),0,true));replies})
    .await?;
    let client = Client::connect(server.options()?).await?;
    let patch = GuiPreferencesPatch::default()
        .metrics_without_auth(true)
        .theme("private-theme")
        .session_cookie_path("/prefix");
    assert!(!format!("{patch:?}").contains("private-theme"));
    let update = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Gui(&patch),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(update.original, Ok(Some(_))));
    crate::preferences::assert_completed(&update);
    let Some(verysync_sidecar::admin::PreferenceReadback::Gui(update_settings)) = &update.current
    else {
        panic!("missing Gui readback");
    };
    assert!(update_settings.theme() == "private-theme");
    assert!(
        !update_settings.extra.contains_key("apiKey")
            && !update_settings.extra.contains_key("password")
            && !update_settings.extra.contains_key("user")
    );
    assert!(!format!("{update:?}").contains(KEY));
    let requests = server.finish().await?;
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].starts_with("PATCH /prefix/rest/config/gui "));
    let body: serde_json::Value = serde_json::from_str(
        writes[0]
            .split_once("\r\n\r\n")
            .ok_or("GUI patch absent")?
            .1,
    )?;
    assert_eq!(
        body,
        serde_json::json!({"metricsWithoutAuth":true,"theme":"private-theme","sessionCookiePath":"/prefix"})
    );
    Ok(())
}

#[tokio::test]
async fn gui_preferences_invalid_text_empty_patch_and_deadline_never_write() -> TestResult {
    use verysync_sidecar::admin::GuiPreferencesPatch;
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        GuiPreferencesPatch::default()
            .theme("x".repeat(129))
            .validate(),
        Err(Error::LimitExceeded { limit: 128, .. })
    ));
    for patch in [
        GuiPreferencesPatch::default(),
        GuiPreferencesPatch::default().theme("private\nname"),
        GuiPreferencesPatch::default().session_cookie_path("relative"),
        GuiPreferencesPatch::default().session_cookie_path("/a; injected"),
        GuiPreferencesPatch::default().session_cookie_path("/a?query"),
    ] {
        assert!(matches!(
            client
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Gui(&patch),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap()
                    )
                )
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    assert!(matches!(
        verysync_sidecar::NonZeroTimeout::new(Duration::ZERO),
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn gui_preference_echoes_in_incompatible_version_are_redacted_after_the_single_write(
) -> TestResult {
    use verysync_sidecar::admin::GuiPreferencesPatch;
    let server = ScriptedServer::start(vec![linux_version(),
identity(),
linux_version(),
identity(),
generation_status(),
Reply::json(serde_json::json!({"enabled":true,"authMode":"static","user":"","password":"","apiKey":KEY,"metricsWithoutAuth":false,"theme":"default","debugging":false,"insecureAdminAccess":false,"insecureSkipHostcheck":false,"insecureAllowFrameLoading":false,"sendBasicAuthPrompt":false,"sessionCookieDurationS":0,"sessionCookiePath":"/"})),
generation_status(),
Reply::json(serde_json::json!({})),
Reply::json(
            serde_json::json!({"version":"v9.9.9-private-theme","os":"linux","arch":"amd64"}),
        )])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Gui(
                &GuiPreferencesPatch::default().theme("private-theme"),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(report.original, Ok(Some(_))));
    assert!(report.current.is_none());
    assert_eq!(
        report.completion(),
        verysync_sidecar::OperationCompletion::Unconfirmed
    );
    let error = report
        .observation_error
        .expect("invalid readback must retain the cause");
    assert!(!format!("{error:?}").contains("private-theme"));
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
async fn crash_preferences_keep_private_legacy_values_and_only_write_explicit_fields() -> TestResult
{
    use verysync_sidecar::admin::CrashReportingPatch;
    let endpoint = format!("https://collector.invalid/newcrash?token={KEY}");
    let options = serde_json::json!({"urAccepted":3,"urSeen":3,"urUniqueId":KEY,"urURL":KEY,"urPostInsecurely":true,"urInitialDelayS":900,"crashReportingEnabled":false,"crURL":endpoint,"futureSecret":KEY});
    let server = ScriptedServer::start({
        let mut replies = vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            generation_status(),
            Reply::json({
                let mut prior = options.clone();
                prior["crashReportingEnabled"] = true.into();
                prior
            }),
            generation_status(),
            Reply::json(serde_json::json!({})),
        ];
        replies.extend(preference_observation(Reply::json(options), 0, true));
        replies
    })
    .await?;
    let client = Client::connect(server.options()?).await?;
    let patch = CrashReportingPatch::default()
        .enabled(false)
        .url(verysync_sidecar::admin::HttpUrl::parse(&endpoint.clone())?);
    assert!(!format!("{patch:?}").contains(KEY));
    let updated = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::CrashReporting(&patch),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(updated.original, Ok(Some(_))));

    let Some(verysync_sidecar::admin::PreferenceReadback::CrashReporting(updated_settings)) =
        &updated.current
    else {
        panic!("missing CrashReporting readback");
    };
    crate::preferences::assert_completed(&updated);
    assert_eq!(updated_settings.usage_identifier(), KEY);
    assert_eq!(updated_settings.crash_report_url(), endpoint);
    assert_eq!(updated_settings.extra["futureSecret"], KEY);
    assert!(!format!("{updated:?}").contains(KEY));
    let requests = server.finish().await?;
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect();
    assert_eq!(writes.len(), 1);
    let body: serde_json::Value = serde_json::from_str(
        writes[0]
            .split_once("\r\n\r\n")
            .ok_or("crash patch absent")?
            .1,
    )?;
    assert_eq!(
        body,
        serde_json::json!({"crashReportingEnabled":false,"crURL":endpoint})
    );
    Ok(())
}

#[tokio::test]
async fn invalid_crash_destinations_and_empty_changes_make_no_request() -> TestResult {
    use verysync_sidecar::admin::CrashReportingPatch;
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    for address in [
        "file:///private/collector",
        "https://user:private@collector.invalid/",
        "http://127.0.0.1:0/",
        "https://collector.invalid/#fragment",
        "https://collector.invalid/\nprivate",
    ] {
        assert!(matches!(
            verysync_sidecar::admin::HttpUrl::parse(address),
            Err(Error::InvalidInput { .. })
        ));
    }
    {
        let patch = CrashReportingPatch::default();
        assert!(matches!(
            client
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::CrashReporting(&patch),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap()
                    )
                )
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn general_options_preserve_native_integral_and_fractional_disk_values_and_disabled_progress(
) -> TestResult {
    use verysync_sidecar::{
        admin::DiskFreeRequirement, admin::DiskSpaceUnit, admin::GeneralOptionsPatch,
    };
    for value in [1.0, 0.25] {
        let expected = DiskFreeRequirement::new(value, DiskSpaceUnit::Megabytes)?;
        let mut options = complete_configuration_fixture()["options"].clone();
        options["minHomeDiskFree"] = if value == 1.0 {
            serde_json::json!({"value":1,"unit":"MB"})
        } else {
            serde_json::json!({"value":0.25,"unit":"MB"})
        };
        options["progressUpdateIntervalS"] = (-1).into();
        let server = ScriptedServer::start({
            let mut replies = vec![
                linux_version(),
                identity(),
                linux_version(),
                identity(),
                generation_status(),
                Reply::json(complete_configuration_fixture()["options"].clone()),
                generation_status(),
                Reply::json(serde_json::json!({})),
            ];
            replies.extend(preference_observation(Reply::json(options), 0, true));
            replies
        })
        .await?;
        let client = Client::connect(server.options()?).await?;
        let updated = client
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::General(
                    &GeneralOptionsPatch::default()
                        .min_home_disk_free(expected.clone())
                        .progress_update_interval_seconds(-1),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?;
        assert!(matches!(updated.original, Ok(Some(_))));

        let Some(verysync_sidecar::admin::PreferenceReadback::General(updated_settings)) =
            &updated.current
        else {
            panic!("missing General readback");
        };
        crate::preferences::assert_completed(&updated);
        assert_eq!(updated_settings.min_home_disk_free, Some(expected));
        assert_eq!(updated_settings.progress_update_interval_seconds, -1);
        assert_eq!(updated_settings.extra["futureSecret"], KEY);
        let serialized = serde_json::to_value(updated_settings)?;
        assert!(serialized.get("trafficClass").is_none());
        assert_eq!(serialized["futureSecret"], KEY);
        assert!(!format!("{updated:?}").contains(KEY));
        let requests = server.finish().await?;
        let writes: Vec<_> = requests
            .iter()
            .filter(|r| r.starts_with("PATCH "))
            .collect();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].starts_with("PATCH /prefix/rest/config/options "));
        let body: serde_json::Value = serde_json::from_str(
            writes[0]
                .split_once("\r\n\r\n")
                .ok_or("general patch absent")?
                .1,
        )?;
        assert_eq!(body.as_object().ok_or("general patch not object")?.len(), 2);
        assert_eq!(body["progressUpdateIntervalS"], -1);
        assert_eq!(body["minHomeDiskFree"]["value"].is_u64(), value == 1.0);
    }
    Ok(())
}

#[tokio::test]
async fn invalid_general_options_are_refused_for_partial_and_full_snapshot_edits_before_write(
) -> TestResult {
    use verysync_sidecar::{
        admin::DiskFreeRequirement, admin::DiskSpaceUnit, admin::GeneralOptionsPatch,
    };
    for value in [f64::NAN, f64::INFINITY, -1.0, 101.0] {
        assert!(DiskFreeRequirement::new(value, DiskSpaceUnit::Percent).is_err());
    }
    let unknown: DiskFreeRequirement =
        serde_json::from_value(serde_json::json!({"value":1,"unit":KEY}))?;
    assert!(matches!(unknown.unit(), DiskSpaceUnit::Unknown(_)));
    assert!(!format!("{unknown:?}").contains(KEY));
    let server = ScriptedServer::start(vec![
        Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
        identity(),
        identity(),
        Reply::json(complete_configuration_fixture()),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let mut snapshot = client.admin().configuration().await?;
    for patch in [
        GeneralOptionsPatch::default().progress_update_interval_seconds(-2),
        GeneralOptionsPatch::default().min_home_disk_free(unknown),
    ] {
        assert!(matches!(
            snapshot.set_general_options(&patch),
            Err(Error::InvalidInput { .. })
        ));
        assert!(matches!(
            client
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::General(&patch),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap()
                    )
                )
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    assert_eq!(server.finish().await?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn ldap_patch_preserves_other_settings_and_never_selects_gui_mode() -> TestResult {
    use verysync_sidecar::admin::LdapPatch;
    let server=ScriptedServer::start({let mut replies=vec![linux_version(),
identity(),
linux_version(),
identity(),
generation_status(),
Reply::json(serde_json::json!({"address":"","bindDN":"","transport":"plain","insecureSkipVerify":false,"searchBaseDN":"","searchFilter":""})),
generation_status(),
Reply::json(serde_json::json!({}))]; replies.extend(preference_observation(Reply::json(serde_json::json!({"address":"private-directory.invalid:389","bindDN":"uid=%s,dc=private","transport":"plain","insecureSkipVerify":false,"searchBaseDN":"","searchFilter":"(uid=%s)","futureSecret":KEY})),0,true));replies}).await?;
    let client = Client::connect(server.options()?).await?;
    let updated = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Ldap(
                &LdapPatch::default().search_filter("(uid=%s)"),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(updated.original, Ok(Some(_))));
    crate::preferences::assert_completed(&updated);
    assert_eq!(
        (match &updated.current {
            Some(verysync_sidecar::admin::PreferenceReadback::Ldap(value)) => value,
            _ => panic!("missing Ldap readback"),
        })
        .extra["futureSecret"],
        KEY
    );
    let debug = format!("{updated:?}");
    assert!(!debug.contains(KEY) && !debug.contains("private-directory"));
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].starts_with("PATCH /prefix/rest/config/ldap "));
    let body: serde_json::Value = serde_json::from_str(
        writes[0]
            .split_once("\r\n\r\n")
            .ok_or("missing LDAP patch")?
            .1,
    )?;
    assert_eq!(body, serde_json::json!({"searchFilter":"(uid=%s)"}));
    assert!(!requests
        .iter()
        .any(|r| r.starts_with("PATCH /prefix/rest/config/gui ")));
    Ok(())
}

#[tokio::test]
async fn ldap_and_gui_mode_invalid_changes_are_rejected_before_any_write() -> TestResult {
    use verysync_sidecar::{admin::GuiAuthMode, admin::LdapPatch, admin::LdapTransport};
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    for invalid in ["user:password@host:389", "host:0"] {
        assert!(matches!(
            verysync_sidecar::admin::HostPort::parse(invalid),
            Err(Error::InvalidInput { .. })
        ));
    }
    for patch in [
        LdapPatch::default(),
        LdapPatch::default().bind_dn("invalid\0value"),
        LdapPatch::default().transport(LdapTransport::Unknown(KEY.to_owned())),
    ] {
        assert!(matches!(
            client
                .admin()
                .change_preferences(
                    verysync_sidecar::admin::PreferenceChange::Ldap(&patch),
                    verysync_sidecar::OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                            .unwrap()
                    )
                )
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    assert!(matches!(
        client
            .admin()
            .set_gui_auth_mode(
                &GuiAuthMode::Unknown(KEY.to_owned()),
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap()
            )
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn blank_generation_stops_preference_writes() -> TestResult {
    use verysync_sidecar::admin::{PreferenceChange, SystemPreferencesPatch};
    for blank in ["", " \t "] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            Reply::json(serde_json::json!({"myID":ID,"startTime":blank})),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .admin()
            .change_preferences(
                PreferenceChange::System(&SystemPreferencesPatch::default().proxy_enabled(true)),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert!(matches!(
            report.original,
            Err(Error::InvalidResponse {
                issue: verysync_sidecar::operation::ResponseIssue::MissingGeneration,
                ..
            })
        ));
        assert!(!report.write.dispatched);
        assert!(server
            .finish()
            .await?
            .iter()
            .all(|request| request.starts_with("GET ")));
    }
    Ok(())
}

#[tokio::test]
async fn only_gui_readback_retries_and_stops_after_one_disconnect_retry() -> TestResult {
    use verysync_sidecar::admin::{GuiPreferencesPatch, PreferenceChange, SystemPreferencesPatch};
    for gui in [false, true] {
        let current = if gui {
            serde_json::json!({"enabled":true,"authMode":"static","user":"","password":"","apiKey":KEY,"metricsWithoutAuth":false,"theme":"default","debugging":false,"insecureAdminAccess":false,"insecureSkipHostcheck":false,"insecureAllowFrameLoading":false,"sendBasicAuthPrompt":false,"sessionCookieDurationS":0,"sessionCookiePath":"/"})
        } else {
            serde_json::json!({"auditEnabled":false,"auditFile":"","thumnailEnabled":false,"thumnailCacheDir":"","userProxyEnabled":false,"userProxyAddress":"before.invalid:1080"})
        };
        let mut replies = vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            generation_status(),
            Reply::json(current),
            generation_status(),
            Reply::status(200),
            Reply::status(0),
        ];
        if gui {
            replies.push(Reply::status(0));
        }
        let (done, exited) = tokio::sync::oneshot::channel();
        let server = ScriptedServer::watch_for_extra_requests(replies, exited).await?;
        let client = Client::connect(server.options()?).await?;
        let gui_patch = GuiPreferencesPatch::default().theme("changed");
        let system_patch = SystemPreferencesPatch::default().proxy_enabled(true);
        let change = if gui {
            PreferenceChange::Gui(&gui_patch)
        } else {
            PreferenceChange::System(&system_patch)
        };
        let report = client
            .admin()
            .change_preferences(
                change,
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert!(matches!(report.original, Ok(Some(_))));
        assert!(matches!(
            report.observation_error,
            Some(Error::Transport { .. })
        ));
        done.send(()).unwrap();
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 9 + usize::from(gui));
        assert_eq!(
            requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
            1
        );
    }
    Ok(())
}

fn gui_document() -> serde_json::Value {
    serde_json::json!({
        "enabled": true, "authMode": "static", "user": "synthetic",
        "password": "synthetic-hash", "apiKey": KEY, "metricsWithoutAuth": false,
        "theme": "default", "debugging": false, "insecureAdminAccess": false,
        "insecureSkipHostcheck": false, "insecureAllowFrameLoading": false,
        "sendBasicAuthPrompt": false, "sessionCookieDurationS": 0, "sessionCookiePath": "/"
    })
}

fn gui_patch_sequence(reply: Reply) -> Vec<Reply> {
    vec![
        linux_version(),
        identity(),
        linux_version(),
        identity(),
        generation_status(),
        Reply::json(gui_document()),
        generation_status(),
        reply,
    ]
}

#[tokio::test]
async fn refused_gui_patches_never_reconnect_or_submit_a_password() -> TestResult {
    use verysync_sidecar::admin::{GuiCredentials, GuiPreferencesPatch, PreferenceChange};
    use verysync_sidecar::OperationOptions;

    for credentials in [false, true] {
        for reply in [
            Reply::status(400),
            Reply::status(401),
            Reply::status(403),
            Reply::status(500),
            Reply {
                headers: "Content-Length: 100\r\n".into(),
                ..Reply::status(500)
            },
            Reply::json(serde_json::json!({"error":"license","code":3000})),
            Reply::json(serde_json::json!({"error":"refused"})),
        ] {
            let status = reply.status;
            let complete = reply.headers.is_empty();
            let (done, exited) = tokio::sync::oneshot::channel();
            let server =
                ScriptedServer::watch_for_extra_requests(gui_patch_sequence(reply), exited).await?;
            let client = Client::connect(server.options()?).await?;
            let options = OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
            );
            let (write, error) = if credentials {
                let report = client
                    .admin()
                    .change_gui_credentials(
                        &GuiCredentials::new("synthetic", "new-password")?,
                        options,
                    )
                    .await?;
                assert_eq!(report.reconnect_attempts, 0);
                assert!(report.retry_decision.is_none() && report.login.is_none());
                (report.write, report.original.unwrap_err())
            } else {
                let report = client
                    .admin()
                    .change_preferences(
                        PreferenceChange::Gui(&GuiPreferencesPatch::default().theme("changed")),
                        options,
                    )
                    .await?;
                assert!(report.client.is_none() && report.current.is_none());
                assert!(report.observation_error.is_none());
                (report.write, report.original.unwrap_err())
            };
            assert!(write.dispatched);
            assert_eq!(write.status, Some(status));
            assert_eq!(write.response_complete, complete);
            match status {
                401 => assert!(matches!(error, Error::Authentication { .. })),
                403 => assert!(matches!(error, Error::AccessDenied { .. })),
                200 => assert!(matches!(
                    error,
                    Error::LicenseRequired { .. } | Error::MutationOutcomeUnknown { .. }
                )),
                _ => assert!(matches!(error, Error::MutationOutcomeUnknown { .. })),
            }
            done.send(()).unwrap();
            let requests = server.finish().await?;
            assert_eq!(requests.len(), 8);
            assert_eq!(
                requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
                1
            );
            assert!(!requests.iter().any(|r| r.starts_with("POST ")));
        }
    }
    Ok(())
}

#[tokio::test]
async fn invalid_gui_document_stops_before_the_trailing_generation_read() -> TestResult {
    use verysync_sidecar::admin::{GuiPreferencesPatch, PreferenceChange};
    for missing in [false, true] {
        let mut invalid = gui_document();
        if missing {
            invalid.as_object_mut().unwrap().remove("theme");
        } else {
            invalid["theme"] = serde_json::json!(42);
        }
        let mut replies = gui_patch_sequence(Reply::status(200));
        replies.extend([
            linux_version(),
            identity(),
            generation_status(),
            Reply::json(invalid),
        ]);
        let (done, exited) = tokio::sync::oneshot::channel();
        let server = ScriptedServer::watch_for_extra_requests(replies, exited).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .admin()
            .change_preferences(
                PreferenceChange::Gui(&GuiPreferencesPatch::default().theme("changed")),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert!(matches!(report.original, Ok(Some(_))));
        assert!(matches!(
            report.observation_error,
            Some(Error::InvalidInput { .. })
        ));
        assert_eq!(report.selected_fields, 1);
        assert!(report.current.is_none() && report.matching_fields.is_none());
        done.send(()).unwrap();
        assert_eq!(server.finish().await?.len(), 12);
    }
    Ok(())
}

#[tokio::test]
async fn lost_gui_patch_reply_still_allows_read_only_reconciliation() -> TestResult {
    use verysync_sidecar::admin::{GuiPreferencesPatch, PreferenceChange};
    let mut replies = gui_patch_sequence(Reply::status(0));
    replies.extend([linux_version(), identity()]);
    let mut current = gui_document();
    current["theme"] = serde_json::json!("changed");
    replies.extend(preference_observation(Reply::json(current), 0, true));
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .admin()
        .change_preferences(
            PreferenceChange::Gui(&GuiPreferencesPatch::default().theme("changed")),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(
        report.original,
        Err(Error::MutationOutcomeUnknown { .. })
    ));
    assert_eq!(report.write.status, None);
    assert_eq!(report.matching_fields, Some(1));
    assert!(report.observation_error.is_none());
    let requests = server.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
        1
    );
    Ok(())
}
