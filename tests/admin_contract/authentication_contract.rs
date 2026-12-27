//! Synthetic authentication contracts.

use crate::mock_server;
use mock_server::*;
#[path = "authentication_contract/gui_listener_contracts.rs"]
mod gui_listener_contracts;
#[path = "authentication_contract/gui_login_outcome.rs"]
mod gui_login_outcome;

#[tokio::test]
async fn gui_session_uses_scoped_csrf_cookies_without_api_keys_and_verifies_logout() -> TestResult {
    use verysync_sidecar::{admin::GuiCredentials, admin::GuiLoginOptions, admin::GuiSession};
    let csrf = "synthetic-private-csrf";
    let cookie = "synthetic-private-session";
    let root = Reply {
        headers: format!("Set-Cookie: CSRF-Token-AAAAAAA={csrf}; Path=/prefix/\r\n"),
        ..Reply::json(serde_json::json!({}))
    };
    let login = Reply {
        status: 204,
        body: vec![],
        headers: format!("Set-Cookie: sessionid-AAAAAAA={cookie}; Path=/prefix/\r\n"),
        delay: Duration::ZERO,
    };
    let denied = || Reply::status(403);
    let server = ScriptedServer::start(vec![
        root,
        login,
        linux_version(),
        identity(),
        identity(),
        identity(),
        Reply {
            status: 204,
            body: vec![],
            ..Reply::json(serde_json::json!({}))
        },
        denied(),
        denied(),
    ])
    .await?;
    let options = GuiLoginOptions::new(
        ManagementEndpoint::http(&server.base)?,
        GuiCredentials::new("hidden-gui-user", "hidden-gui-password")?,
    )
    .expected_device_id(verysync_sidecar::DeviceId::parse(ID)?)
    .stay_logged_in(true);
    let session = GuiSession::login(options).await?;
    assert_eq!(session.system_status().await?.device_id.as_str(), ID);
    let debug = format!("{session:?}");
    for value in [csrf, cookie, "hidden-gui-user", "hidden-gui-password"] {
        assert!(!debug.contains(value));
    }
    let stale = session.clone();
    let logout = session.logout().await?;
    assert!(logout.write_acknowledged && logout.session_rejected);
    assert!(matches!(
        stale.system_status().await,
        Err(Error::AccessDenied { .. })
    ));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 9);
    assert!(requests[0].starts_with("GET /prefix "));
    assert!(requests[1].starts_with("POST /prefix/rest/noauth/auth/password "));
    let body: serde_json::Value = serde_json::from_str(
        requests[1]
            .split_once("\r\n\r\n")
            .ok_or("missing GUI credentials")?
            .1,
    )?;
    assert_eq!(
        body,
        serde_json::json!({"username":"hidden-gui-user","password":"hidden-gui-password","stayLoggedIn":true,"forumUser":false})
    );
    assert!(requests
        .iter()
        .all(|r| !r.to_ascii_lowercase().contains("x-api-key:")));
    assert!(requests[1]
        .to_ascii_lowercase()
        .contains(&format!("x-csrf-token-aaaaaaa: {csrf}")));
    assert!(!requests[1].contains(cookie));
    assert!(requests[2].contains(cookie));
    assert!(requests[8].contains(cookie));
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("POST /prefix/rest/noauth/auth/password "))
            .count(),
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("POST /prefix/rest/noauth/auth/logout "))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn gui_session_rejects_wrong_cookie_scope_before_password_submission() -> TestResult {
    use verysync_sidecar::{
        admin::GuiCredentials, admin::GuiLoginOptions, admin::GuiSession, DeviceId,
    };
    for header in [
        "CSRF-Token-BBBBBBB=private; Path=/prefix/",
        "CSRF-Token-AAAAAAA=private; Domain=other.invalid",
        "CSRF-Token-AAAAAAA=private; Path=/different/",
        "CSRF-Token-AAAAAAA=private; Secure",
        "CSRF-Token-AAAAAAA=; Path=/prefix/",
    ] {
        let server = ScriptedServer::start(vec![Reply {
            headers: format!("Set-Cookie: {header}\r\n"),
            ..Reply::json(serde_json::json!({}))
        }])
        .await?;
        let options = GuiLoginOptions::new(
            ManagementEndpoint::http(&server.base)?,
            GuiCredentials::new("hidden-gui-user", "hidden-gui-password")?,
        )
        .expected_device_id(DeviceId::parse(ID)?);
        assert!(matches!(
            GuiSession::login(options)
                .await
                .map_err(verysync_sidecar::Error::from),
            Err(Error::InvalidResponse { .. })
        ));
        assert_eq!(server.finish().await?.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn gui_session_redacts_cookie_and_password_echoes_from_version_errors() -> TestResult {
    use verysync_sidecar::{
        admin::GuiCredentials, admin::GuiLoginOptions, admin::GuiSession, DeviceId,
    };
    let server=ScriptedServer::start(vec![
        Reply {headers:"Set-Cookie: CSRF-Token-AAAAAAA=private-csrf-token; Path=/prefix/\r\n".to_owned(),..Reply::json(serde_json::json!({}))},
        Reply {status:204,body:vec![],headers:"Set-Cookie: sessionid-AAAAAAA=private-session-token; Path=/prefix/\r\n".to_owned(),delay:Duration::ZERO},
        Reply::json(serde_json::json!({"version":"v-private-csrf-token-private-session-token-hidden-gui-user-hidden-gui-password","os":"linux","arch":"amd64"})),
    ]).await?;
    let options = GuiLoginOptions::new(
        ManagementEndpoint::http(&server.base)?,
        GuiCredentials::new("hidden-gui-user", "hidden-gui-password")?,
    )
    .expected_device_id(DeviceId::parse(ID)?);
    let error = GuiSession::login(options)
        .await
        .map_err(verysync_sidecar::Error::from)
        .unwrap_err();
    assert!(matches!(error, Error::IncompatibleVersion { .. }));
    let debug = format!("{error:?} {error}");
    for value in [
        "private-csrf-token",
        "private-session-token",
        "hidden-gui-user",
        "hidden-gui-password",
    ] {
        assert!(!debug.contains(value));
    }
    assert_eq!(server.finish().await?.len(), 3);
    Ok(())
}

#[tokio::test]
async fn key_rotation_deadline_retains_only_pending_patch_headers() -> TestResult {
    use verysync_sidecar::{admin::ReplacementApiKey, operation::OperationReply, NonZeroTimeout};

    for headers_sent in [true, false] {
        let replies = vec![linux_version(), identity(), identity(), Reply::status(503)];
        let (ready, arrived) = tokio::sync::oneshot::channel();
        let (release, waiting) = tokio::sync::oneshot::channel();
        let gate = (4, ready, waiting);
        let server = if headers_sent {
            ScriptedServer::with_controls(replies, None, Some(gate)).await?
        } else {
            ScriptedServer::with_deferred_reply(replies, gate).await?
        };
        let options = server
            .options()?
            .request_timeout(NonZeroTimeout::from_secs(10)?);
        let client = Client::connect(options).await?;
        let rotation = client.admin().rotate_management_api_key(
            ReplacementApiKey::parse("synthetic-next-management-key")?,
            NonZeroTimeout::from_secs(1)?,
        );
        let (result, observed) = tokio::join!(rotation, arrived);
        observed?;
        release.send(()).map_err(|_| "PATCH gate closed")?;
        let error = result.unwrap_err();
        assert!(matches!(
            &error,
            Error::MutationOutcomeUnknown { source, .. } if matches!(**source, Error::Timeout { .. })
        ));
        assert_eq!(error.http_status(), headers_sent.then_some(503));
        assert_eq!(
            error.reply(),
            headers_sent.then_some(OperationReply::HttpHeaders { status: 503 })
        );
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 4);
        assert!(requests[2].starts_with("GET /prefix/rest/system/status "));
        assert!(requests[3].starts_with("PATCH /prefix/rest/config/gui "));
    }
    Ok(())
}

#[tokio::test]
async fn key_rotation_cancel_after_write_releases_lock_and_allows_explicit_recovery() -> TestResult
{
    use verysync_sidecar::admin::FolderDefaultsPatch;
    const NEXT: &str = "synthetic-next-management-key";
    let version = linux_version;
    let (sent, received) = tokio::sync::oneshot::channel();
    let server=ScriptedServer::with_signal(vec![
        version(),identity(),identity(),Reply::json(serde_json::json!({})),
        Reply {delay:Duration::from_millis(250),..version()},
        version(),identity(),version(),identity(),generation_status(),Reply::json(complete_configuration_fixture()["defaults"]["folder"].clone()),generation_status(),Reply::json(serde_json::json!({})),generation_status(),
        Reply::json(serde_json::json!({"label":"","paused":true,"rescanIntervalS":0,"fsWatcherEnabled":false})),
generation_status(),generation_status(),Reply::json(serde_json::json!({"configInSync":true})),generation_status()],Some((5,sent))).await?;
    let client = Client::connect(server.options()?).await?;
    {
        let operation = client.admin().rotate_management_api_key(
            verysync_sidecar::admin::ReplacementApiKey::parse(NEXT)?,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
        );
        tokio::pin!(operation);
        tokio::select! {
            event=received => event?,
            _=&mut operation => return Err("credential operation finished before controlled pending read".into()),
        }
        let blocked = client
            .admin()
            .rotate_management_api_key(
                verysync_sidecar::admin::ReplacementApiKey::parse(
                    "synthetic-other-management-key",
                )?,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(50)).unwrap(),
            )
            .await;
        assert!(matches!(blocked, Err(Error::Timeout { .. })));
        // Drop the operation after the server observed PATCH and the subsequent
        // pending read. No timeout estimate decides whether the write happened.
    }
    let recovered = client
        .admin()
        .reconnect_with_api_key(ApiKey::new(NEXT)?)
        .await?;
    let update = tokio::time::timeout(
        Duration::from_secs(2),
        recovered.admin().change_preferences(
            verysync_sidecar::admin::PreferenceChange::FolderDefaults(
                &FolderDefaultsPatch::default().paused(true),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        ),
    )
    .await??;
    assert!(matches!(update.original, Ok(Some(_))));
    crate::preferences::assert_completed(&update);
    let requests = server.finish().await?;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("PATCH /prefix/rest/config/gui "))
            .count(),
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("PATCH /prefix/rest/config/defaults/folder "))
            .count(),
        1
    );
    assert!(requests[5]
        .to_ascii_lowercase()
        .contains(&format!("x-api-key: {NEXT}")));
    Ok(())
}

#[tokio::test]
async fn key_rotation_new_identity_mismatch_is_unknown_and_never_retried() -> TestResult {
    let version = linux_version;
    let other = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(
        vec![
            version(),
            identity(),
            identity(),
            Reply::json(serde_json::json!({})),
            version(),
            Reply::json(serde_json::json!({"myID":other})),
        ],
        done_rx,
    )
    .await?;
    let operation: verysync_sidecar::Result<_> = async {
        let client = Client::connect(server.options()?).await?;
        client
            .admin()
            .rotate_management_api_key(
                verysync_sidecar::admin::ReplacementApiKey::parse("synthetic-next-management-key")?,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap(),
            )
            .await
    }
    .await;
    let signalled = done_tx.send(());
    // Join before propagating setup or write failures. The script bounds each exchange.
    let requests = server.finish().await.map_err(|watch| {
        format!(
            "client error: {:?}, watcher: {watch}",
            operation.as_ref().err()
        )
    })?;
    signalled.map_err(|_| "watcher exited before client completion")?;
    let error = operation.unwrap_err();
    assert!(
        matches!(error, Error::MutationOutcomeUnknown { source, .. } if matches!(*source, Error::IdentityMismatch { .. }))
    );

    assert_eq!(requests.len(), 6);
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn key_rotation_writes_once_reconciles_unknown_ack_and_preserves_version_policy() -> TestResult
{
    const NEXT: &str = "synthetic-next-management-key";
    for (unverified, acknowledged, old_accepted, first_denied) in [
        (false, true, false, false),
        (true, false, false, true),
        (false, true, true, false),
    ] {
        let version = || {
            Reply::json(
                serde_json::json!({"version":if unverified {"v99.0.0"} else {"v2.33.2"},"os":"linux","arch":"amd64"}),
            )
        };
        let denied = || Reply {
            status: 403,
            ..Reply::json(serde_json::json!({"private":KEY}))
        };
        let mut replies = vec![
            version(),
            identity(),
            identity(),
            Reply {
                status: if acknowledged { 200 } else { 500 },
                ..Reply::json(serde_json::json!({"private":NEXT}))
            },
        ];
        if first_denied {
            replies.push(denied());
        }
        replies.extend([version(),identity(),Reply::json(serde_json::json!({"enabled":true,"authMode":"static","user":"private-synthetic-user","password":KEY,"apiKey":NEXT,"futureSecret":KEY}))]);
        if old_accepted {
            replies.extend([version(), identity()]);
        } else {
            replies.push(denied());
        }
        replies.push(identity());
        let server = ScriptedServer::start(replies).await?;
        let options = server.options()?.version_policy(if unverified {
            VersionPolicy::AllowUnverified
        } else {
            VersionPolicy::ValidatedOnly
        });
        let client = Client::connect(options).await?;
        let rotation = client
            .admin()
            .rotate_management_api_key(
                verysync_sidecar::admin::ReplacementApiKey::parse(NEXT)?,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
            )
            .await?;
        assert_eq!(rotation.write_acknowledged, acknowledged);
        assert!(rotation.requested_key_matches);
        assert_eq!(rotation.previous_key_rejected, !old_accepted);
        assert_eq!(
            rotation.client.system_status().await?.device_id.as_str(),
            ID
        );
        let debug = format!("{rotation:?}");
        assert!(
            !debug.contains(KEY)
                && !debug.contains(NEXT)
                && !debug.contains("private-synthetic-user")
        );
        let requests = server.finish().await?;
        let writes = requests
            .iter()
            .filter(|r| r.starts_with("PATCH "))
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].starts_with("PATCH /prefix/rest/config/gui "));
        let body: serde_json::Value = serde_json::from_str(
            writes[0]
                .split_once("\r\n\r\n")
                .ok_or("missing key patch")?
                .1,
        )?;
        assert_eq!(body, serde_json::json!({"apiKey":NEXT}));
        assert!(writes[0]
            .to_ascii_lowercase()
            .contains(&format!("x-api-key: {KEY}")));
        assert!(requests
            .last()
            .ok_or("missing authenticated read")?
            .to_ascii_lowercase()
            .contains(&format!("x-api-key: {NEXT}")));
    }
    Ok(())
}

#[tokio::test]
async fn invalid_key_rotation_inputs_send_no_request() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    for (key, timeout) in [
        (KEY, Duration::from_secs(1)),
        ("short", Duration::from_secs(1)),
        ("synthetic-next-management-key", Duration::ZERO),
    ] {
        let result = match (
            verysync_sidecar::admin::ReplacementApiKey::parse(key),
            verysync_sidecar::NonZeroTimeout::new(timeout),
        ) {
            (Ok(key), Ok(timeout)) => client.admin().rotate_management_api_key(key, timeout).await,
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        assert!(matches!(result, Err(Error::InvalidInput { .. })));
    }
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}
