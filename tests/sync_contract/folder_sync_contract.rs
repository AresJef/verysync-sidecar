//! Synthetic folder sync contracts.

use crate::mock_server;
use mock_server::*;
#[path = "folder_sync_contract/folder_options_contracts.rs"]
mod folder_options_contracts;
#[path = "folder_sync_contract/folder_peer_encryption_contracts.rs"]
mod folder_peer_encryption_contracts;
#[path = "folder_sync_contract/folder_policy_contracts.rs"]
mod folder_policy_contracts;
#[path = "folder_sync_contract/folder_registration_ids.rs"]
mod folder_registration_ids;
#[path = "folder_sync_contract/folder_workflow_contracts.rs"]
mod folder_workflow_contracts;

#[tokio::test]
async fn recovery_nonempty_ack_is_unknown_without_retry_and_pause_is_not_resumed() -> TestResult {
    use verysync_sidecar::FolderId;
    let folder = serde_json::json!({"id":"recovery","label":"synthetic","path":"/synthetic","paused":false,"type":"sendonly"});
    let mut paused = folder.clone();
    paused["paused"] = true.into();
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder]})),
        Reply::json(serde_json::json!({"unexpected_private_body":KEY})),
        identity(),
        Reply::json(serde_json::json!({"folders":[paused]})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("recovery")?;
    let error = client
        .folders()
        .request_override_remote_changes(&folder)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert!(matches!(
        client
            .folders()
            .request_override_remote_changes(&folder)
            .await,
        Err(Error::FolderPaused { .. })
    ));
    let requests = server.finish().await?;
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("POST ") || r.starts_with("PATCH "))
        .collect();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].starts_with("POST /prefix/rest/db/override?folder=recovery "));
    Ok(())
}

#[tokio::test]
async fn recovery_guards_modes_and_marker_body_failure_is_not_success() -> TestResult {
    use verysync_sidecar::FolderId;
    let folder = serde_json::json!({"id":"recovery ?%","label":"synthetic","path":"/synthetic","paused":false,"type":"receiveonly"});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        Reply {
            status: 200,
            body: Vec::new(),
            headers: String::new(),
            delay: Duration::ZERO,
        },
        identity(),
        Reply::json(serde_json::json!({"folders":[folder]})),
        Reply::json(serde_json::json!({"success":false,"error":KEY})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("recovery ?%")?;
    assert!(matches!(
        client
            .folders()
            .request_override_remote_changes(&folder)
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    client
        .folders()
        .request_revert_local_changes(&folder)
        .await?;
    let error = client
        .folders()
        .request_marker_repair(&folder)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    let requests = server.finish().await?;
    let posts: Vec<_> = requests.iter().filter(|r| r.starts_with("POST ")).collect();
    assert_eq!(posts.len(), 2);
    assert!(posts[0].starts_with("POST /prefix/rest/db/revert?folder=recovery+%3F%25 "));
    assert!(posts[1].starts_with("POST /prefix/rest/folder/marker/repair?folder=recovery+%3F%25 "));
    Ok(())
}

#[tokio::test]
async fn selective_browse_presence_flags_opaque_cursor_and_destructive_intent_are_exact(
) -> TestResult {
    use verysync_sidecar::{
        folders::FolderScope, folders::SelectiveAction, folders::SelectiveBrowseOptions,
        folders::SelectiveSearchOptions, FolderId,
    };
    let folder =
        serde_json::json!({"id":"scope ?%","label":"synthetic","path":"/synthetic","paused":false});
    let node = serde_json::json!({"name":"private-name","isdir":false,"size":15,"selectived":false,"exists":false});
    let mut replies = vec![linux_version(), identity()];
    for response in [
        serde_json::json!({"private-name":node}),
        serde_json::json!({"search":true,"items":[],"hasMore":true,"nextCursor":format!("opaque /?% {KEY}")}),
        serde_json::json!({"search":false,"items":[],"hasMore":false}),
        serde_json::json!({"code":3000,"error":KEY}),
        serde_json::json!({}),
    ] {
        replies.push(identity());
        replies.push(Reply::json(serde_json::json!({"folders":[folder.clone()]})));
        replies.push(Reply::json(response));
    }
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("scope ?%")?;
    let tree = client
        .folders()
        .browse_selective(
            &folder,
            &SelectiveBrowseOptions::new(FolderScope::Root).levels(2),
        )
        .await?;
    assert_eq!(tree.entries.len(), 1);
    let options = SelectiveSearchOptions::new(format!("needle {KEY}"))?
        .limit(verysync_sidecar::PageSize::new(1).unwrap());
    let first = client.folders().search_selective(&folder, &options).await?;
    let error = client
        .folders()
        .search_selective(&folder, &options.after_cursor(first.next_cursor.unwrap()))
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidResponse { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    let target =
        FolderScope::Subpath(verysync_sidecar::RelativeSubpath::parse("nested/二 ?%.bin").unwrap());
    let error = client
        .folders()
        .request_selection(&folder, &target, SelectiveAction::RemoveFromAll)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::LicenseRequired { code: 3000, .. }));
    client
        .folders()
        .browse_selective(
            &folder,
            &SelectiveBrowseOptions::new(FolderScope::Root).directories_only(true),
        )
        .await?;
    assert!(verysync_sidecar::RelativeSubpath::parse("../escape").is_err());
    {
        let options = SelectiveBrowseOptions::new(FolderScope::Root).levels(0);
        assert!(client
            .folders()
            .browse_selective(&folder, &options)
            .await
            .is_err());
    }
    let requests = server.finish().await?;
    let targets: Vec<_> = requests
        .iter()
        .filter(|r| r.contains("/db/browse/selective?") || r.starts_with("POST "))
        .map(|r| {
            url::Url::parse(&format!(
                "http://synthetic.invalid{}",
                r.split_whitespace().nth(1).unwrap()
            ))
            .unwrap()
        })
        .collect();
    assert_eq!(targets.len(), 5);
    assert!(!targets[0].query_pairs().any(|(k, _)| k == "dirsonly"));
    assert!(targets[2]
        .query_pairs()
        .any(|(k, v)| k == "cursor" && v == format!("opaque /?% {KEY}")));
    let change: Vec<_> = targets[3].query_pairs().collect();
    assert_eq!(
        change,
        vec![
            ("folder".into(), "scope ?%".into()),
            ("path".into(), "nested/二 ?%.bin".into()),
            ("selected".into(), "false".into()),
            ("removefromall".into(), "true".into())
        ]
    );
    assert!(targets[4]
        .query_pairs()
        .any(|(k, v)| k == "dirsonly" && v == "true"));
    Ok(())
}

#[tokio::test]
async fn scheduling_partial_bandwidth_and_priority_scope_preserve_protocol_and_failures(
) -> TestResult {
    use verysync_sidecar::{
        folders::BandwidthPatch, folders::FolderPullOrder, sync::ListPage, FolderId,
    };
    let folder = serde_json::json!({"id":"scope /?%","label":"synthetic","path":"/synthetic","paused":false,"order":"alphabetic","secret":KEY});
    let options = serde_json::json!({"maxSendKbps":0,"maxRecvKbps":0,"limitBandwidthInLan":false,"secret":KEY});
    let server=ScriptedServer::start({let mut replies=vec![linux_version(),
identity(),
linux_version(),
identity(),
generation_status(),
Reply::json(options.clone()),
generation_status(),
Reply::json(serde_json::json!({}))]; replies.extend(preference_observation(Reply::json(serde_json::json!({"options":options})["options"].clone()),2,true));replies.extend([identity(),
Reply::json(serde_json::json!({"folders":[folder.clone()]})),
Reply::json(serde_json::json!({})),
identity(),
Reply::json(serde_json::json!({"folders":[folder.clone()]})),
identity(),
Reply::json(serde_json::json!({"folders":[folder.clone()]})),
Reply::json(serde_json::json!({"progress":[],"queued":[{"name":"last ?%.bin","type":"FILE_INFO_TYPE_FILE","size":1}],"rest":[],"page":2,"perpage":3})),
identity(),
Reply::json(serde_json::json!({"folders":[folder]})),
Reply::json(serde_json::json!({"queued":[]}))]);replies}).await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("scope /?%")?;
    let result = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Bandwidth(
                &BandwidthPatch::default().max_send_kib_per_second(
                    verysync_sidecar::RateLimitKibPerSecond::Limited(
                        std::num::NonZeroU32::new(64).unwrap(),
                    ),
                ),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(result.original, Ok(Some(_))));
    assert!(result.observation_error.is_none());
    assert!(
        !result
            .completion()
            .eq(&verysync_sidecar::OperationCompletion::Completed)
            && (match &result.current {
                Some(verysync_sidecar::admin::PreferenceReadback::Bandwidth(value)) => value,
                _ => panic!("missing Bandwidth readback"),
            })
            .max_send_kib_per_second
                == 0
    );
    assert!(!format!("{result:?}").contains(KEY));
    let order = client
        .folders()
        .set_pull_order(&folder, &FolderPullOrder::LargestFirst)
        .await?;
    assert!(!order.requested_order_match);
    assert_eq!(order.configuration.extra["secret"], KEY);
    assert!(!format!("{order:?}").contains(KEY));
    assert!(client
        .folders()
        .set_pull_order(&folder, &FolderPullOrder::Unknown(KEY.into()))
        .await
        .is_err());
    for patch in [
        BandwidthPatch::default(),
        BandwidthPatch::default().max_receive_kib_per_second(
            verysync_sidecar::RateLimitKibPerSecond::Limited(
                std::num::NonZeroU32::new(u32::MAX).unwrap(),
            ),
        ),
    ] {
        assert!(client
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Bandwidth(&patch),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await
            .is_err());
    }
    let file = verysync_sidecar::RelativeSubpath::parse("last ?%.bin")?;
    let page = ListPage::new(2, 3)?;
    let need = client
        .folders()
        .prioritize_file(&folder, &file, page)
        .await?;
    assert_eq!(need.queued[0].name, "last ?%.bin");
    let error = client
        .folders()
        .prioritize_file(&folder, &file, page)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    let requests = server.finish().await?;
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("POST ") || r.starts_with("PATCH "))
        .collect();
    assert_eq!(writes.len(), 4);
    assert!(writes[0].starts_with("PATCH /prefix/rest/config/options "));
    let body: serde_json::Value =
        serde_json::from_str(writes[0].split_once("\r\n\r\n").unwrap().1)?;
    assert_eq!(body, serde_json::json!({"maxSendKbps":64}));
    let target = writes[2]
        .split_whitespace()
        .nth(1)
        .ok_or("priority target missing")?;
    let url = url::Url::parse(&format!("http://synthetic.invalid{target}"))?;
    assert_eq!(
        url.query_pairs().collect::<Vec<_>>(),
        vec![
            ("folder".into(), "scope /?%".into()),
            ("file".into(), "last ?%.bin".into()),
            ("page".into(), "2".into()),
            ("perpage".into(), "3".into())
        ]
    );
    Ok(())
}

#[tokio::test]
async fn priority_refuses_paused_or_changed_targets_and_device_rates_do_not_overflow() -> TestResult
{
    use verysync_sidecar::{devices::DevicePatch, sync::ListPage, DeviceId, FolderId};
    let remote = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let server=ScriptedServer::start(vec![
        linux_version(),identity(),
        identity(),Reply::json(serde_json::json!({"folders":[{"id":"scope","label":"synthetic","path":"/synthetic","paused":true}]})),
        Reply::json(serde_json::json!({"myID":remote})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let file = verysync_sidecar::RelativeSubpath::parse("relative.bin")?;
    let folder = FolderId::parse("scope")?;
    let page = ListPage::new(1, 10)?;
    assert!(matches!(
        client.folders().prioritize_file(&folder, &file, page).await,
        Err(Error::FolderPaused { .. })
    ));
    assert!(matches!(
        client.folders().prioritize_file(&folder, &file, page).await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert!(client
        .devices()
        .update(
            &DeviceId::parse(remote)?,
            &DevicePatch::default().max_send_kib_per_second(
                verysync_sidecar::RateLimitKibPerSecond::Limited(
                    std::num::NonZeroU32::new(u32::MAX).unwrap()
                )
            )
        )
        .await
        .is_err());
    let requests = server.finish().await?;
    assert!(requests
        .iter()
        .all(|r| !r.starts_with("POST ") && !r.starts_with("PATCH ")));
    Ok(())
}

#[tokio::test]
async fn ignore_http_success_parse_rejection_is_typed_and_get_preserves_stored_error() -> TestResult
{
    use verysync_sidecar::{folders::IgnorePatterns, FolderId};
    let folder = serde_json::json!({"id":"ignore ?%","label":"synthetic","path":"/synthetic","paused":false});
    let invalid = serde_json::json!({"ignore":[format!("[{KEY}")],"expanded":[],"error":format!("private parser {KEY}"),"future":KEY});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        Reply::json(invalid.clone()),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder]})),
        Reply::json(invalid),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("ignore ?%")?;
    let rules = IgnorePatterns::new(vec![format!("[{KEY}")])?;
    let error = client
        .folders()
        .set_ignore_patterns(&folder, &rules)
        .await
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains(KEY));
    let Error::IgnorePatternsRejected { snapshot, .. } = error else {
        return Err("expected parse rejection".into());
    };
    assert_eq!(snapshot.patterns.as_deref(), Some(rules.patterns()));
    assert!(snapshot.parse_error.as_ref().unwrap().contains(KEY));
    let actual = client.folders().ignore_patterns(&folder).await?;
    assert_eq!(actual.patterns.as_deref(), Some(rules.patterns()));
    assert!(actual.parse_error.is_some());
    assert!(!format!("{actual:?}").contains(KEY));
    let requests = server.finish().await?;
    let posts: Vec<_> = requests.iter().filter(|r| r.starts_with("POST ")).collect();
    assert_eq!(posts.len(), 1);
    assert!(posts[0].starts_with("POST /prefix/rest/db/ignores?folder=ignore+%3F%25 "));
    Ok(())
}

#[tokio::test]
async fn ignore_failed_readback_is_unknown_and_reset_restores_defaults_without_empty_body(
) -> TestResult {
    use verysync_sidecar::{folders::IgnorePatterns, FolderId};
    let folder =
        serde_json::json!({"id":"scope","label":"synthetic","path":"/synthetic","paused":false});
    let empty = serde_json::json!({"ignore":null,"expanded":[],"error":null});
    let defaults = serde_json::json!({"ignore":["*.tmp"],"expanded":["*.tmp"],"error":null});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        Reply::json(empty),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        Reply {
            status: 500,
            body: KEY.as_bytes().to_vec(),
            headers: String::new(),
            delay: Duration::ZERO,
        },
        identity(),
        Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        Reply::json(defaults.clone()),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder]})),
        Reply::json(defaults),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("scope")?;
    let error = client
        .folders()
        .set_ignore_patterns(&folder, &IgnorePatterns::new(Vec::new())?)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    let reset = client.folders().reset_ignore_patterns(&folder).await?;
    assert_eq!(reset.patterns.unwrap(), vec!["*.tmp"]);
    let requests = server.finish().await?;
    let posts: Vec<_> = requests.iter().filter(|r| r.starts_with("POST ")).collect();
    assert_eq!(posts.len(), 2);
    let submitted: serde_json::Value =
        serde_json::from_str(posts[0].split_once("\r\n\r\n").ok_or("body missing")?.1)?;
    assert_eq!(submitted, serde_json::json!({"ignore":[]}));
    assert!(posts[1].starts_with("POST /prefix/rest/db/resetIgnores?folder=scope "));
    assert_eq!(posts[1].split_once("\r\n\r\n").ok_or("body missing")?.1, "");
    Ok(())
}

#[tokio::test]
async fn scan_scopes_encode_repeated_subpaths_and_refuse_invalid_or_changed_targets() -> TestResult
{
    use verysync_sidecar::{folders::FolderScanPatch, FolderId, PathStyle, TargetPath};
    let folder = serde_json::json!({"id":"scope /?%","label":"synthetic","path":"/synthetic","paused":false});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder]})),
        Reply::json(serde_json::json!({})),
        identity(),
        Reply::json(serde_json::json!({})),
        Reply::json(serde_json::json!({"myID":"BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB"})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("scope /?%")?;
    for paths in [
        vec![],
        vec![TargetPath::remote(PathStyle::Unix, "../escape")?],
        vec![TargetPath::remote(PathStyle::Unix, "/absolute")?],
        vec![TargetPath::remote(PathStyle::Windows, "relative")?],
    ] {
        assert!(matches!(
            client.sync().request_scan_subpaths(&folder, &paths).await,
            Err(Error::InvalidInput { .. })
        ));
    }
    for patch in [
        FolderScanPatch::default(),
        FolderScanPatch::default().watcher_delay_seconds(f64::NAN),
        FolderScanPatch::default().watcher_delay_seconds(-1.0),
        FolderScanPatch::default().progress_interval_seconds(
            verysync_sidecar::folders::ScanProgressInterval::Seconds(std::num::NonZeroU32::MAX),
        ),
        FolderScanPatch::default().rescan_interval_seconds(u32::MAX),
    ] {
        assert!(matches!(
            client
                .sync()
                .update_scan_configuration(&folder, &patch)
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    assert!(client
        .sync()
        .update_scan_configuration(
            &FolderId::parse("..")?,
            &FolderScanPatch::default().watcher(false)
        )
        .await
        .is_err());
    client
        .sync()
        .request_scan_subpaths(
            &folder,
            &[
                TargetPath::remote(PathStyle::Unix, "one/二 ?%.bin")?,
                TargetPath::remote(PathStyle::Unix, "two.bin")?,
            ],
        )
        .await?;
    client.sync().request_all_scans().await?;
    assert!(matches!(
        client.sync().request_all_scans().await,
        Err(Error::IdentityMismatch { .. })
    ));
    let requests = server.finish().await?;
    let scans: Vec<_> = requests.iter().filter(|r| r.starts_with("POST ")).collect();
    assert_eq!(scans.len(), 2);
    let url = url::Url::parse(&format!(
        "http://synthetic.invalid{}",
        scans[0].split_whitespace().nth(1).ok_or("target missing")?
    ))?;
    assert_eq!(
        url.query_pairs().collect::<Vec<_>>(),
        vec![
            ("folder".into(), "scope /?%".into()),
            ("sub".into(), "one/二 ?%.bin".into()),
            ("sub".into(), "two.bin".into())
        ]
    );
    assert!(scans[1].starts_with("POST /prefix/rest/db/scan "));
    Ok(())
}

#[tokio::test]
async fn scan_partial_patch_preserves_fields_and_unknown_outcome_is_not_retried() -> TestResult {
    use verysync_sidecar::{folders::FolderScanPatch, FolderId};
    let folder = serde_json::json!({"id":"scope /?%","label":"synthetic","path":"/synthetic","paused":false,"rescanIntervalS":0,"fsWatcherEnabled":false,"fsWatcherDelayS":1.5,"fsWatcherTimeoutS":2,"scanProgressIntervalS":-1,"disableInitialScan":false,"futureSecret":KEY});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        Reply::json(serde_json::json!({})),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        identity(),
        Reply::json(serde_json::json!({"folders":[folder]})),
        Reply {
            status: 500,
            body: KEY.as_bytes().to_vec(),
            headers: String::new(),
            delay: Duration::ZERO,
        },
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("scope /?%")?;
    let changed = client
        .sync()
        .update_scan_configuration(&folder, &FolderScanPatch::default().watcher(true))
        .await?;
    assert!(!changed.requested_fields_match && !changed.configuration.watcher_enabled);
    assert_eq!(changed.configuration.extra["futureSecret"], KEY);
    assert!(!format!("{changed:?}").contains(KEY));
    let error = client
        .sync()
        .update_scan_configuration(
            &folder,
            &FolderScanPatch::default().rescan_interval_seconds(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    let requests = server.finish().await?;
    let patches: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect();
    assert_eq!(patches.len(), 2);
    assert!(patches[0].starts_with("PATCH /prefix/rest/config/folders/scope%20%2F%3F%25 "));
    let body: serde_json::Value =
        serde_json::from_str(patches[0].split_once("\r\n\r\n").ok_or("body missing")?.1)?;
    assert_eq!(body, serde_json::json!({"fsWatcherEnabled":true}));
    Ok(())
}

#[tokio::test]
async fn scan_remote_windows_scope_uses_target_syntax_without_host_rewriting() -> TestResult {
    use verysync_sidecar::{FolderId, PathStyle, TargetPath};
    let server = ScriptedServer::start(vec![
        Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[{"id":"scope","label":"synthetic","path":"C:\\synthetic","paused":false}]})),
        Reply::json(serde_json::json!({})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("scope")?;
    for path in [
        r"C:relative",
        r"C:\absolute",
        r"\\host\share",
        r"a\..\escape",
        "/root",
        "a/../escape",
        ".",
    ] {
        assert!(matches!(
            client
                .sync()
                .request_scan_subpaths(&folder, &[TargetPath::remote(PathStyle::Windows, path)?])
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    client
        .sync()
        .request_scan_subpaths(
            &folder,
            &[TargetPath::remote(PathStyle::Windows, r"folder\二 %.bin")?],
        )
        .await?;
    let requests = server.finish().await?;
    let target = requests[4]
        .split_whitespace()
        .nth(1)
        .ok_or("target missing")?;
    let url = url::Url::parse(&format!("http://synthetic.invalid{target}"))?;
    assert_eq!(url.query_pairs().last().unwrap().1, r"folder\二 %.bin");
    Ok(())
}

#[tokio::test]
async fn sync_missing_folder_and_changed_target_do_not_return_empty_data() -> TestResult {
    use verysync_sidecar::{sync::ListPage, FolderId};
    let different = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[]})),
        Reply::json(serde_json::json!({"myID":different})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client
            .sync()
            .folder_need(&FolderId::parse("missing")?, ListPage::new(1, 2)?)
            .await,
        Err(Error::FolderNotFound { .. })
    ));
    assert!(matches!(
        client.sync().batch_folder_status().await,
        Err(Error::IdentityMismatch { .. })
    ));
    let requests = server.finish().await?;
    assert!(!requests
        .iter()
        .any(|r| r.contains("/db/need") || r.contains("/batch/db/status")));
    Ok(())
}

#[tokio::test]
async fn sync_pages_encode_exact_scope_and_reject_wrong_folder_or_malformed_lists() -> TestResult {
    use verysync_sidecar::{sync::ListPage, FolderId};
    let id = FolderId::parse(&format!("scope 中文 /?% {KEY}"))?;
    let folder = serde_json::json!({"id":id.as_str(),"label":"synthetic","path":"/synthetic","paused":false});
    let server=ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),Reply::json(serde_json::json!({"folders":[folder.clone()]})),
        Reply::json(serde_json::json!({"folder":format!("different-{KEY}"),"errors":[],"page":2,"perpage":3})),
        identity(),Reply::json(serde_json::json!({"folders":[folder]})),
        Reply::json(serde_json::json!({"progress":null,"queued":[],"rest":[]})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let error = client
        .sync()
        .folder_errors(&id, ListPage::new(2, 3)?)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::FolderIdentityMismatch { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert!(matches!(
        client.sync().folder_need(&id, ListPage::new(1, 2)?).await,
        Err(Error::InvalidResponse { .. })
    ));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 8);
    let target = requests[4].lines().next().ok_or("missing encoded target")?;
    assert!(target.starts_with("GET /prefix/rest/folder/errors?folder="));
    assert!(target.contains("%E4%B8%AD%E6%96%87") && target.contains("%2F%3F%25"));
    assert!(target.contains("&page=2&perpage=3"));
    Ok(())
}
