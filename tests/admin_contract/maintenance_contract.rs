//! Synthetic maintenance contracts.

use crate::mock_server;
use mock_server::*;
#[path = "maintenance_contract/auxiliary_maintenance_contracts.rs"]
mod auxiliary_maintenance_contracts;
#[path = "maintenance_contract/hardware_contracts.rs"]
mod hardware_contracts;
#[path = "maintenance_contract/native_helper_contracts.rs"]
mod native_helper_contracts;
#[path = "maintenance_contract/system_actions_contracts.rs"]
mod system_actions_contracts;

#[tokio::test]
async fn audit_workflow_reports_empty_snapshot_only_after_complete_verified_read() -> TestResult {
    use serde_json::json;
    use verysync_sidecar::{files::AuditHistoryResetOutcome as Outcome, OperationOptions};
    for (before, native, after, want) in [
        (0, 200, None, Outcome::AlreadyEmpty),
        (1, 200, Some(0), Outcome::CurrentHistoryEmpty),
        (1, 0, Some(0), Outcome::CurrentHistoryEmpty),
        (1, 200, Some(1), Outcome::CurrentHistoryHasRecords),
        (1, 403, None, Outcome::Rejected),
        (1, 200, Some(2), Outcome::Unconfirmed),
    ] {
        let page = |count| {
            Reply::json(json!({
                "data":if count == 0 {None} else {Some(vec![json!({"synthetic":KEY})])},
                "total":count,"error":null
            }))
        };
        let mut replies = vec![linux_version(), identity(), identity(), page(before)];
        if before != 0 {
            replies.extend([
                identity(),
                Reply {
                    status: native,
                    ..Reply::json(json!({"error":null}))
                },
            ]);
        }
        if let Some(after) = after {
            replies.extend([identity(), page(after)]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .files()
            .reset_audit_history_and_verify(OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
            ))
            .await?;
        assert_eq!(report.outcome, want, "{report:?}");
        assert_eq!(report.write.dispatched, before != 0);
        assert!(!format!("{report:?} {report}").contains(KEY));
        if native == 0 {
            assert!(matches!(
                report.original,
                Some(Err(Error::MutationOutcomeUnknown { .. }))
            ));
        }
        if after == Some(2) {
            assert!(report.observation_error.is_some());
        }
        let requests = server.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.starts_with("GET /prefix/rest/history/reset "))
                .count(),
            usize::from(before != 0)
        );
    }
    Ok(())
}

#[tokio::test]
async fn index_reset_requires_explicit_scope_and_exact_native_ack_without_readback() -> TestResult {
    use verysync_sidecar::{admin::IndexResetScope, FolderId};
    for all in [false, true] {
        let mut replies = vec![linux_version(), identity(), identity()];
        let scope = if all {
            IndexResetScope::AllFolders
        } else {
            IndexResetScope::Folder(FolderId::parse(KEY)?)
        };
        if !all {
            replies.push(Reply::json(serde_json::json!({"folders":[{"id":KEY,"label":"","path":"/synthetic","paused":true}]})));
        }
        let message = if all {
            "resetting database".to_owned()
        } else {
            format!("resetting folder {KEY}")
        };
        replies.push(Reply::json(serde_json::json!({"ok":message,"private":KEY})));
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let ack = client.admin().request_index_reset(&scope).await?;
        assert_eq!(ack.scope, scope);
        assert!(ack.restart_expected);
        assert_eq!(ack.native_message(), message);
        assert_eq!(ack.extra["private"], KEY);
        assert!(!format!("{ack:?}").contains(KEY));
        let requests = server.finish().await?;
        let posts = requests
            .iter()
            .filter(|r| r.starts_with("POST "))
            .collect::<Vec<_>>();
        assert_eq!(posts.len(), 1);
        let target = if all {
            "POST /prefix/rest/system/reset ".to_owned()
        } else {
            format!("POST /prefix/rest/system/reset?folder={KEY} ")
        };
        assert!(posts[0].starts_with(&target));
        assert!(requests.last().is_some_and(|r| r.starts_with("POST ")));
    }
    Ok(())
}

#[tokio::test]
async fn index_reset_unknown_ack_is_unknown_once_and_missing_folder_never_resets_all() -> TestResult
{
    use verysync_sidecar::{admin::IndexResetScope, FolderId};
    for body in [
        serde_json::json!({}),
        serde_json::json!({"ok":"other native action","private":KEY}),
    ] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(body),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .admin()
            .request_index_reset(&IndexResetScope::AllFolders)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
        assert!(!format!("{error:?} {error}").contains(KEY));
        assert_eq!(
            server
                .finish()
                .await?
                .iter()
                .filter(|r| r.starts_with("POST "))
                .count(),
            1
        );
    }
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[]})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client
            .admin()
            .request_index_reset(&IndexResetScope::Folder(FolderId::parse("absent")?))
            .await,
        Err(Error::FolderNotFound { .. })
    ));
    assert!(!server
        .finish()
        .await?
        .iter()
        .any(|r| r.starts_with("POST ")));
    Ok(())
}

#[tokio::test]
async fn cloned_profile_calls_wait_until_the_entire_previous_response_body_is_read() -> TestResult {
    use verysync_sidecar::admin::CoreProfileRequest;
    let gzip = vec![
        31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let profile = || Reply {
        body: gzip.clone(),
        ..Reply::json(serde_json::Value::Null)
    };
    let (body_started, body_ready) = tokio::sync::oneshot::channel();
    let (competitor_started, competitor_ready) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::with_controls(
        vec![
            linux_version(),
            identity(),
            identity(),
            profile(),
            identity(),
            profile(),
        ],
        None,
        Some((4, body_started, competitor_ready)),
    )
    .await?;
    let first_client = Client::connect(server.options()?).await?;
    let second_client = first_client.clone();
    let cpu = CoreProfileRequest::Cpu {
        duration_seconds: 1,
    };
    let first = tokio::spawn(async move { first_client.admin().collect_core_profile(cpu).await });
    tokio::time::timeout(Duration::from_secs(5), body_ready).await??;
    let second = tokio::spawn(async move {
        use std::future::Future;
        let admin = second_client.admin();
        let mut request = std::pin::pin!(admin.collect_core_profile(cpu));
        std::future::poll_fn(|cx| {
            assert!(request.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        competitor_started.send(()).expect("profile gate closed");
        request.await
    });
    let (one, two) = tokio::try_join!(first, second)?;
    assert_eq!(one?.body_bytes(), gzip);
    assert_eq!(two?.body_bytes(), gzip);
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 6);
    assert!(requests[3].starts_with("GET /prefix/rest/debug/cpuprof?duration=1s "));
    assert!(requests[4].starts_with("GET /prefix/rest/system/status "));
    assert!(requests[5].starts_with("GET /prefix/rest/debug/cpuprof?duration=1s "));
    Ok(())
}

#[tokio::test]
async fn profiles_validate_duration_preserve_native_bytes_and_metrics_base_path() -> TestResult {
    use verysync_sidecar::admin::CoreProfileRequest;
    let gzip = vec![
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 43, 174, 204, 43, 201, 72, 45, 201, 76, 214, 45, 41, 74,
        204, 43, 46, 200, 47, 42, 209, 205, 78, 173, 4, 0, 65, 73, 34, 84, 23, 0, 0, 0,
    ];
    let metrics = format!("# HELP synthetic private {KEY}\n# TYPE synthetic gauge\nsynthetic 1\n");
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply {
            body: gzip.clone(),
            ..Reply::json(serde_json::Value::Null)
        },
        identity(),
        Reply {
            body: metrics.as_bytes().to_vec(),
            ..Reply::json(serde_json::Value::Null)
        },
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    for duration_seconds in [0, 31, 255] {
        assert!(matches!(
            client
                .admin()
                .collect_core_profile(CoreProfileRequest::Cpu { duration_seconds })
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    let profile = client
        .admin()
        .collect_core_profile(CoreProfileRequest::Cpu {
            duration_seconds: 1,
        })
        .await?;
    assert_eq!(profile.body_bytes(), gzip);
    assert!(!format!("{profile:?}").contains(KEY));
    assert_eq!(profile.into_body_bytes(), gzip);
    let snapshot = client.admin().core_metrics().await?;
    assert_eq!(snapshot.native_text(), metrics);
    assert!(!format!("{snapshot:?}").contains(KEY));
    assert_eq!(snapshot.into_native_text(), metrics);
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 6);
    assert!(requests[3].starts_with("GET /prefix/rest/debug/cpuprof?duration=1s "));
    assert!(requests[5].starts_with("GET /prefix/metrics "));
    assert!(requests[5]
        .to_ascii_lowercase()
        .contains("x-api-key: synthetic-transport-key"));
    Ok(())
}

#[tokio::test]
async fn invalid_profile_success_is_unknown_once_and_metrics_html_is_not_a_snapshot() -> TestResult
{
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply {
            body: KEY.as_bytes().to_vec(),
            ..Reply::json(serde_json::Value::Null)
        },
        identity(),
        Reply {
            body: b"<html>not metrics</html>".to_vec(),
            ..Reply::json(serde_json::Value::Null)
        },
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let error = client
        .admin()
        .collect_core_profile(verysync_sidecar::admin::CoreProfileRequest::Heap)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert!(matches!(
        client.admin().core_metrics().await,
        Err(Error::InvalidResponse { .. })
    ));
    let requests = server.finish().await?;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("GET /prefix/rest/debug/heapprof "))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn changed_profile_identity_prevents_native_profiling_request() -> TestResult {
    let server=ScriptedServer::start(vec![
        linux_version(),
        identity(),
        Reply::json(serde_json::json!({"myID":"BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB"})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client
            .admin()
            .collect_core_profile(verysync_sidecar::admin::CoreProfileRequest::Heap)
            .await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert_eq!(server.finish().await?.len(), 3);
    Ok(())
}

#[test]
fn maintenance_schema_preserves_null_unknown_levels_and_redacts_private_data() -> TestResult {
    use verysync_sidecar::{
        admin::CoreErrorLog, admin::CoreLogLevel, admin::CoreLogLevels, admin::CoreLogSnapshot,
    };
    let empty: CoreErrorLog =
        serde_json::from_value(serde_json::json!({"errors":null,"private":KEY}))?;
    assert!(empty.is_empty());
    for value in [
        serde_json::json!({}),
        serde_json::json!({"errors":{}}),
        serde_json::json!({"errors":[{"message":KEY}]}),
    ] {
        assert!(serde_json::from_value::<CoreErrorLog>(value).is_err());
    }
    assert!(serde_json::from_value::<CoreLogSnapshot>(serde_json::json!({})).is_err());
    let log: CoreLogSnapshot = serde_json::from_value(
        serde_json::json!({"messages":[{"when":KEY,"level":"UNMODELED","message":KEY,"unknown":KEY}],"private":KEY}),
    )?;
    let entry = &log.messages.as_ref().ok_or("entry absent")?[0];
    assert_eq!(entry.level, "UNMODELED");
    assert_eq!(entry.extra["unknown"], KEY);
    let levels: CoreLogLevels = serde_json::from_value(
        serde_json::json!({"levels":{"main":KEY},"packages":{"main":KEY},"private":KEY}),
    )?;
    assert_eq!(
        levels.levels.get("main"),
        Some(&CoreLogLevel::Other(KEY.to_owned()))
    );
    assert!(!format!(
        "{empty:?} {log:?} {entry:?} {levels:?} {:?}",
        levels.levels["main"]
    )
    .contains(KEY));
    Ok(())
}

#[tokio::test]
async fn maintenance_invalid_inputs_issue_no_requests() -> TestResult {
    use verysync_sidecar::admin::CoreLogLevel;
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    for message in ["".to_owned(), "bad\0message".to_owned(), "x".repeat(8193)] {
        let oversized = message.len() > 8192;
        assert!(match client.admin().record_core_error(&message).await {
            Err(Error::InvalidInput { .. }) => !oversized,
            Err(Error::LimitExceeded { limit: 8192, .. }) => oversized,
            _ => false,
        });
    }
    for stamp in ["", "bad\nvalue"] {
        assert!(matches!(
            client.admin().core_log(Some(stamp)).await,
            Err(Error::InvalidInput { .. })
        ));
    }
    for levels in [
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::from([(
            "main".to_owned(),
            CoreLogLevel::Other("TRACE".to_owned()),
        )]),
    ] {
        assert!(matches!(
            client.admin().set_core_log_levels(&levels).await,
            Err(Error::InvalidInput { .. })
        ));
    }
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn maintenance_diagnostics_keep_remote_windows_paths_and_log_timestamp_query() -> TestResult {
    let stamp = "2026-11-14T04:00:00.123+08:00";
    let server = ScriptedServer::start(vec![
        Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"databaseSize":12,"locations":{"confdir":"Q:\\private\\二 %"},"private":KEY})),
        identity(),
        Reply::json(serde_json::json!({"messages":null})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let diagnostic = client.admin().core_diagnostics().await?;
    let path = &diagnostic.locations["confdir"];
    assert_eq!(path.style(), verysync_sidecar::PathStyle::Windows);
    assert_eq!(path.to_protocol()?, "Q:\\private\\二 %");
    assert!(path.local_path().is_none());
    assert_eq!(diagnostic.extra["private"], KEY);
    assert!(!format!("{diagnostic:?}").contains("Q:"));
    assert!(client
        .admin()
        .core_log(Some(stamp))
        .await?
        .messages
        .is_none());
    let requests = server.finish().await?;
    let expected = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("since", stamp)
        .finish();
    assert!(requests
        .last()
        .ok_or("last request absent")?
        .starts_with(&format!("GET /prefix/rest/system/log?{expected} ")));
    Ok(())
}

#[tokio::test]
async fn maintenance_nonempty_ack_or_failed_readback_is_unknown_without_retry() -> TestResult {
    for invalid_ack in [true, false] {
        let mut replies = vec![linux_version(), identity(), identity()];
        if invalid_ack {
            replies.push(Reply::json(serde_json::json!({"unexpected":KEY})));
        } else {
            replies.push(Reply {
                body: Vec::new(),
                ..Reply::json(serde_json::Value::Null)
            });
            replies.push(identity());
            replies.push(Reply {
                status: 500,
                body: KEY.as_bytes().to_vec(),
                ..Reply::json(serde_json::Value::Null)
            });
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .admin()
            .record_core_error("explicit synthetic message")
            .await
            .unwrap_err();
        assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
        assert!(!format!("{error:?} {error}").contains(KEY));
        let requests = server.finish().await?;
        let writes = requests
            .iter()
            .filter(|r| r.starts_with("POST "))
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].starts_with("POST /prefix/rest/system/error "));
        assert_eq!(
            writes[0].split("\r\n\r\n").nth(1),
            Some("explicit synthetic message")
        );
    }
    Ok(())
}

#[tokio::test]
async fn maintenance_invalid_diagnostics_are_not_successful_empty_metadata() -> TestResult {
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(), Reply::json(serde_json::json!({"locations":{},"private":KEY})),
        identity(), Reply::json(serde_json::json!({"databaseSize":0,"locations":{"confdir":"/bad\0path"},"private":KEY})),
        identity(), Reply::json(serde_json::json!({"databaseSize":-1,"locations":{},"private":KEY})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    for _ in 0..3 {
        let error = client.admin().core_diagnostics().await.unwrap_err();
        assert!(matches!(error, Error::InvalidResponse { .. }));
        assert!(!format!("{error:?} {error}").contains(KEY));
    }
    assert_eq!(server.finish().await?.len(), 8);
    Ok(())
}

#[tokio::test]
async fn maintenance_level_update_is_partial_and_returns_actual_ignored_readback() -> TestResult {
    use verysync_sidecar::admin::CoreLogLevel;
    let levels = || {
        Reply::json(
            serde_json::json!({"levels":{"main":"INFO","other":"WARN"},"packages":{"main":"Main","other":KEY}}),
        )
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        levels(),
        Reply {
            body: Vec::new(),
            ..Reply::json(serde_json::Value::Null)
        },
        identity(),
        levels(),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let update = client
        .admin()
        .set_core_log_levels(&std::collections::BTreeMap::from([(
            "main".to_owned(),
            CoreLogLevel::Debug,
        )]))
        .await?;
    assert!(!update.requested_levels_match);
    assert_eq!(
        update.configuration.levels.get("main"),
        Some(&CoreLogLevel::Info)
    );
    assert_eq!(
        update.configuration.levels.get("other"),
        Some(&CoreLogLevel::Warn)
    );
    assert!(!format!("{update:?}").contains(KEY));
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].starts_with("POST /prefix/rest/system/loglevels "));
    let body: serde_json::Value =
        serde_json::from_str(writes[0].split("\r\n\r\n").nth(1).ok_or("body absent")?)?;
    assert_eq!(body, serde_json::json!({"main":"DEBUG"}));
    Ok(())
}

#[tokio::test]
async fn audit_retention_reads_config_and_leaves_native_history_untouched() -> TestResult {
    use verysync_sidecar::files::AuditHistoryRetention as Retention;
    for (settings, expected) in [
        (Some((false, 100)), Ok(Retention::Disabled)),
        (Some((true, 100)), Ok(Retention::Limited(100))),
        (Some((true, 0)), Ok(Retention::Unlimited)),
        (Some((true, u32::MAX)), Ok(Retention::Unrecognized)),
        (None, Err(403)),
    ] {
        let response = if let Some((enabled, limit)) = settings {
            Reply::json(serde_json::json!({
                "folderHistoryEnabled":enabled, "folderHistoryMaxRecords":limit,
            }))
        } else {
            Reply::status(403)
        };
        let fixture =
            ScriptedServer::start(vec![linux_version(), identity(), identity(), response]).await?;
        let client = Client::connect(fixture.options()?).await?;
        match (client.files().audit_history_settings().await, expected) {
            (Ok(settings), Ok(expected)) => {
                assert_eq!(settings.retention(), expected);
                println!("configured retention: {}", settings.retention());
            }
            (Err(Error::AccessDenied { response, .. }), Err(status)) => {
                assert_eq!(response.status(), status);
                println!("retention unknown: read refused by HTTP {status}");
            }
            (actual, expected) => {
                panic!("retention result mismatch: {actual:?}, expected {expected:?}")
            }
        }
        let requests = fixture.finish().await?;
        assert_eq!(requests.len(), 4);
        assert!(requests
            .iter()
            .all(|request| request.starts_with("GET ") && !request.contains("/reset")));
        assert!(requests[3].starts_with("GET /prefix/rest/config/options "));
    }
    Ok(())
}

#[tokio::test]
async fn audit_settings_report_ignored_enable_and_preserve_null_pages() -> TestResult {
    let server=ScriptedServer::start(vec![linux_version(),identity(),identity(),Reply::json(serde_json::json!({})),Reply::json(serde_json::json!({"folderHistoryEnabled":false,"folderHistoryMaxRecords":100000,"private":KEY})),identity(),Reply::json(serde_json::json!({"data":null,"error":null,"total":0}))]).await?;
    let client = Client::connect(server.options()?).await?;
    let update = client
        .files()
        .set_audit_history_settings(verysync_sidecar::files::AuditHistoryPolicy::new(
            true, 100000,
        )?)
        .await?;
    assert!(!update.requested_fields_match && !update.configuration.enabled);
    for (page, size) in [(0, 10), (1, 0), (1, 1001)] {
        assert!(matches!(
            verysync_sidecar::ListPage::new(page, size),
            Err(Error::InvalidInput { .. })
        ));
    }
    let page = client
        .files()
        .audit_history(verysync_sidecar::ListPage::new(2, 10)?)
        .await?;
    assert!(page.records.is_none() && page.error.is_none() && page.total == 0);
    assert!(!format!("{page:?} {update:?}").contains(KEY));
    let requests = server.finish().await?;
    assert!(requests
        .last()
        .is_some_and(|r| r.starts_with("GET /prefix/rest/history/list?page=2&perpage=10 ")));
    let patch = requests
        .iter()
        .find(|r| r.starts_with("PATCH "))
        .ok_or("patch")?;
    let body: serde_json::Value =
        serde_json::from_str(patch.split("\r\n\r\n").nth(1).ok_or("body")?)?;
    assert_eq!(
        body,
        serde_json::json!({"folderHistoryEnabled":true,"folderHistoryMaxRecords":100000})
    );
    Ok(())
}

#[tokio::test]
async fn audit_reset_get_requires_identity_explicit_error_field_and_no_retry() -> TestResult {
    for reply in [
        serde_json::json!({"error":null}),
        serde_json::json!({}),
        serde_json::json!({"error":KEY}),
    ] {
        let valid = reply.get("error").is_some_and(serde_json::Value::is_null);
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(reply),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let result = client.files().reset_audit_history().await;
        assert_eq!(result.is_ok(), valid);
        if let Err(error) = result {
            assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
            assert!(!format!("{error:?} {error}").contains(KEY));
        }
        assert_eq!(
            server
                .finish()
                .await?
                .iter()
                .filter(|r| r.starts_with("GET /prefix/rest/history/reset "))
                .count(),
            1
        );
    }
    Ok(())
}
