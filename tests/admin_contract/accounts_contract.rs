//! Synthetic accounts contracts.

use crate::mock_server;
use mock_server::*;

#[tokio::test]
async fn license_expiry_absence_zero_null_container_and_identity_changes_remain_distinct(
) -> TestResult {
    use verysync_sidecar::{admin::LicenseEntries, admin::LicenseExpiry, admin::LicenseStatus};
    let null: LicenseStatus = serde_json::from_value(serde_json::json!({"licenses":null}))?;
    assert!(matches!(null.licenses(), Some(LicenseEntries::Null)));
    let status: LicenseStatus = serde_json::from_value(
        serde_json::json!({"licenses":[{"subject":"Pro","expire":0},{"subject":"future-subject"}]}),
    )?;
    let Some(LicenseEntries::List(records)) = status.licenses() else {
        return Err("license list absent".into());
    };
    assert_eq!(
        records[0].expiry_at(i64::MAX),
        Some(LicenseExpiry::Perpetual)
    );
    assert_eq!(records[1].expiry_at(0), None);
    assert_eq!(records[1].trial(), None);
    let changed = ID.replacen('A', "B", 1);
    for after_write in [false, true] {
        let mut replies = vec![
            linux_version(),
            mock_server::identity(),
            Reply::json(serde_json::json!({"myID":if after_write {ID} else {&changed}})),
        ];
        if after_write {
            replies.extend([
                Reply::json(serde_json::json!({})),
                Reply::json(serde_json::json!({"myID":changed,"myLicense":{}})),
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .admin()
            .fetch_licenses()
            .await
            .err()
            .ok_or("license identity failure expected")?;
        if after_write {
            assert!(
                matches!(error,Error::MutationOutcomeUnknown { source,.. } if matches!(*source,Error::IdentityMismatch { .. }))
            );
        } else {
            assert!(matches!(error, Error::IdentityMismatch { .. }));
        }
        let requests = server.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.contains("/rest/license/fetch"))
                .count(),
            usize::from(after_write)
        );
    }
    Ok(())
}

#[tokio::test]
async fn license_metadata_preserves_native_collection_shapes_and_explicit_expiry_reference(
) -> TestResult {
    use verysync_sidecar::{admin::LicenseEntries, admin::LicenseExpiry};
    for collection in [
        serde_json::json!([{ "subject":"Pro","expire":10,"issued_at":1,"trial":true,"futurePrivate":KEY}]),
        serde_json::json!({KEY:{"subject":"Pro","expire":10,"issued_at":1,"trial":true,"futurePrivate":KEY}}),
    ] {
        let server=ScriptedServer::start(vec![linux_version(),mock_server::identity(),Reply::json(serde_json::json!({"myID":ID,"myLicense":{"licenses":collection,"futurePrivate":KEY}}))]).await?;
        let client = Client::connect(server.options()?).await?;
        let status = client.admin().license_status().await?;
        assert_eq!(status.extra()["futurePrivate"], KEY);
        let record = match status.licenses().ok_or("license collection absent")? {
            LicenseEntries::List(v) => &v[0],
            LicenseEntries::Map(v) => v.values().next().ok_or("map license absent")?,
            LicenseEntries::Null => return Err("unexpected null licenses".into()),
        };
        assert!(record.is_pro());
        assert_eq!(record.subject(), "Pro");
        assert_eq!(record.trial(), Some(true));
        assert_eq!(record.issued_unix_seconds(), Some(1));
        assert_eq!(record.expiry_at(9), Some(LicenseExpiry::NotExpired));
        assert_eq!(record.expiry_at(10), Some(LicenseExpiry::Expired));
        assert_eq!(record.extra()["futurePrivate"], KEY);
        assert!(!format!("{status:?} {record:?}").contains(KEY));
        assert_eq!(server.finish().await?.len(), 3);
    }
    Ok(())
}

#[tokio::test]
async fn license_refresh_and_trial_are_separate_single_changing_get_requests() -> TestResult {
    use verysync_sidecar::admin::LicenseRequestKind;
    let status = || Reply::json(serde_json::json!({"myID":ID,"myLicense":{}}));
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"privateAck":KEY})),
        status(),
        identity(),
        Reply::json(serde_json::json!({})),
        status(),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let refresh = client.admin().fetch_licenses().await?;
    assert_eq!(refresh.request, LicenseRequestKind::Refresh);
    assert!(refresh.status.licenses().is_none());
    assert!(!format!("{refresh:?}").contains(KEY));
    let trial = client.admin().request_pro_trial().await?;
    assert_eq!(trial.request, LicenseRequestKind::ProTrial);
    assert!(trial.status.licenses().is_none());
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 8);
    assert!(requests[3].starts_with("GET /prefix/rest/license/fetch "));
    assert!(requests[6].starts_with("GET /prefix/rest/license/trial "));
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.contains("/rest/license/"))
            .count(),
        2
    );
    Ok(())
}

#[tokio::test]
async fn license_business_reports_record_type_and_never_repeat_a_lost_request() -> TestResult {
    use serde_json::json;
    use verysync_sidecar::{
        admin::LicenseRequestKind, admin::ProLicenseObservation, OperationOptions,
    };
    let observe = |license| Reply::json(json!({"myID":ID,"myLicense":license}));
    let free = json!({"licenses":[]});
    for (command, http, after, expected, processed) in [
        (
            LicenseRequestKind::Refresh,
            200,
            json!({"licenses":[{"subject":"Pro","expire":0,"trial":false}]}),
            Some(ProLicenseObservation::NonTrial),
            true,
        ),
        (
            LicenseRequestKind::Refresh,
            0,
            free.clone(),
            Some(ProLicenseObservation::NoActiveRecord),
            false,
        ),
        (
            LicenseRequestKind::ProTrial,
            0,
            json!({"licenses":[{"subject":"Pro","expire":120,"trial":true}]}),
            Some(ProLicenseObservation::Trial),
            false,
        ),
        (
            LicenseRequestKind::Refresh,
            200,
            json!({"licenses":[{"subject":"Pro","expire":100,"trial":false}]}),
            Some(ProLicenseObservation::NoActiveRecord),
            true,
        ),
        (
            LicenseRequestKind::Refresh,
            200,
            json!({"licenses":[{"subject":"Pro","trial":false}]}),
            Some(ProLicenseObservation::Unconfirmed),
            true,
        ),
        (LicenseRequestKind::Refresh, 403, free.clone(), None, false),
    ] {
        let mut replies = vec![
            linux_version(),
            mock_server::identity(),
            observe(free.clone()),
            Reply::status(http),
        ];
        if http != 403 {
            replies.push(observe(after));
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .admin()
            .request_license_and_verify(
                command,
                100,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(
            report.before.as_ref().map(|status| status.pro_at(100)),
            Some(ProLicenseObservation::NoActiveRecord)
        );
        assert_eq!(
            report.observed.as_ref().map(|status| status.pro_at(100)),
            expected
        );
        assert_eq!(report.original.is_ok(), processed);
        assert!(report.write.dispatched);
        assert_eq!(report.write.response_complete, http != 0);
        assert_eq!(
            server
                .finish()
                .await?
                .iter()
                .filter(|r| r.contains("/rest/license/"))
                .count(),
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn license_missing_metadata_bad_ack_and_explicit_nested_errors_never_become_success(
) -> TestResult {
    for native in [
        serde_json::json!({"myID":ID}),
        serde_json::json!({"myID":ID,"myLicense":null}),
        serde_json::json!({"myID":ID,"myLicense":[]}),
        serde_json::json!({"myID":ID,"myLicense":{"licenses":false}}),
    ] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            mock_server::identity(),
            Reply::json(native),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        assert!(matches!(
            client.admin().license_status().await,
            Err(Error::InvalidResponse { .. })
        ));
        assert_eq!(server.finish().await?.len(), 3);
    }
    for ack in [
        serde_json::json!([]),
        serde_json::json!({"error":{"code":5000,"message":KEY}}),
    ] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            mock_server::identity(),
            mock_server::identity(),
            Reply::json(ack),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let e = client
            .admin()
            .fetch_licenses()
            .await
            .err()
            .ok_or("license error expected")?;
        assert!(matches!(e, Error::MutationOutcomeUnknown { .. }));
        assert!(!format!("{e:?}").contains(KEY));
        assert_eq!(server.finish().await?.len(), 4);
    }
    Ok(())
}

#[tokio::test]
async fn official_account_acknowledgement_is_separate_from_matching_observed_state() -> TestResult {
    use verysync_sidecar::{
        admin::OfficialAccountCredentials, admin::OfficialAccountState,
        admin::OfficialAccountStatus,
    };
    let unknown: OfficialAccountStatus = serde_json::from_value(serde_json::json!({"uid":null}))?;
    assert_eq!(unknown.state(), OfficialAccountState::Unknown);
    assert!(unknown.extra()["uid"].is_null());
    for login in [false, true] {
        let observed = if login {
            serde_json::json!({})
        } else {
            serde_json::json!({"uid":99})
        };
        let server = ScriptedServer::start(vec![
            linux_version(),
            mock_server::identity(),
            mock_server::identity(),
            Reply::json(serde_json::json!({})),
            Reply::json(serde_json::json!({"myID":ID,"account":observed})),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let receipt = if login {
            client
                .admin()
                .login_official_account(&OfficialAccountCredentials::new("synthetic-account", KEY)?)
                .await?
        } else {
            client.admin().logout_official_account().await?
        };
        assert!(!receipt.expected_state_matches);
        assert_eq!(
            receipt.status.state(),
            if login {
                OfficialAccountState::LoggedOut
            } else {
                OfficialAccountState::LoggedIn
            }
        );
        assert_eq!(server.finish().await?.len(), 5);
    }
    Ok(())
}

#[tokio::test]
async fn official_account_business_reports_keep_the_first_reply_and_check_the_selected_uid(
) -> TestResult {
    use serde_json::json;
    use verysync_sidecar::{
        admin::OfficialAccountCredentials, admin::OfficialAccountWorkflowOutcome as Outcome,
        operation::OperationNextStep, operation::OperationObservation, operation::OperationReply,
        OperationOptions,
    };
    let options = || {
        OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
        )
    };
    let status = |account| Reply::json(json!({"myID":ID,"account":account}));
    let credentials = OfficialAccountCredentials::new("synthetic-only", KEY)?;
    for (case, before, code, after, expected_count, expected_outcome) in [
        (
            "same UID no-op",
            json!({"uid":99}),
            0,
            None,
            0,
            Outcome::AlreadyMatches,
        ),
        (
            "different UID protected",
            json!({"uid":77}),
            0,
            None,
            0,
            Outcome::NotSubmitted,
        ),
        (
            "acknowledged exact UID",
            json!({}),
            200,
            Some(json!({"uid":99})),
            1,
            Outcome::CurrentMatches,
        ),
        (
            "unanswered exact UID",
            json!({}),
            0,
            Some(json!({"uid":99})),
            1,
            Outcome::CurrentMatches,
        ),
        (
            "acknowledged wrong UID",
            json!({}),
            200,
            Some(json!({"uid":77})),
            1,
            Outcome::CurrentDiffers,
        ),
        (
            "account logout no-op",
            json!({}),
            0,
            None,
            0,
            Outcome::AlreadyMatches,
        ),
        ("cloud refusal", json!({}), 401, None, 1, Outcome::Rejected),
        (
            "logout with lost reply",
            json!({"uid":99}),
            0,
            Some(json!({})),
            1,
            Outcome::CurrentMatches,
        ),
        (
            "unanswered unspecified account",
            json!({}),
            0,
            Some(json!({"uid":99})),
            1,
            Outcome::Unconfirmed,
        ),
    ] {
        let mut replies = vec![linux_version(), mock_server::identity(), status(before)];
        if expected_count != 0 {
            replies.push(Reply::status(code));
        }
        if let Some(after) = after {
            replies.push(status(after));
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = if case.contains("logout") {
            client
                .admin()
                .logout_official_account_and_verify(Some(99), options())
                .await?
        } else {
            let expected = (case != "unanswered unspecified account").then_some(99);
            client
                .admin()
                .login_official_account_and_verify(&credentials, expected, options())
                .await?
        };
        assert_eq!(report.outcome, expected_outcome, "{case}: {report:?}");
        let summary = report.operation_summary();
        assert_eq!(summary.effect, expected_outcome);
        if case == "logout with lost reply" {
            assert_eq!(summary.reply, OperationReply::Unobserved);
            assert_eq!(summary.observation, OperationObservation::CurrentState);
            assert_eq!(summary.next_step, OperationNextStep::Done);
        }
        let text = report.to_string();
        assert!(
            !text.contains("synthetic-only") && !format!("{report:?}").contains("synthetic-only")
        );
        println!("workflow {case}: {text} {}", summary.next_step);
        assert_eq!(report.write.dispatched, expected_count == 1);
        assert_eq!(
            report.write.response_complete,
            expected_count == 1 && code != 0
        );
        assert!(!format!("{report:?} {report}").contains(KEY));
        if expected_count == 1 && code == 0 {
            assert!(matches!(
                report.original,
                Some(Err(Error::MutationOutcomeUnknown { .. }))
            ));
        }
        let seen = server.finish().await?;
        let distinct_writes: Vec<_> = seen
            .iter()
            .filter(|route| route.contains("/rest/account/"))
            .collect();
        assert_eq!(distinct_writes.len(), expected_count, "{case}");
    }
    Ok(())
}

#[tokio::test]
async fn official_account_identity_changes_prevent_writes_or_make_post_readback_unknown(
) -> TestResult {
    use verysync_sidecar::admin::OfficialAccountCredentials;
    let changed = ID.replacen('A', "B", 1);
    for after_write in [false, true] {
        let mut replies = vec![
            linux_version(),
            mock_server::identity(),
            Reply::json(serde_json::json!({"myID":if after_write {ID} else {&changed}})),
        ];
        if after_write {
            replies.extend([
                Reply::json(serde_json::json!({})),
                Reply::json(serde_json::json!({"myID":changed,"account":{}})),
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .admin()
            .login_official_account(&OfficialAccountCredentials::new("synthetic-account", KEY)?)
            .await
            .err()
            .ok_or("identity error expected")?;
        if after_write {
            assert!(
                matches!(error,Error::MutationOutcomeUnknown { source,.. } if matches!(*source,Error::IdentityMismatch { .. }))
            );
        } else {
            assert!(matches!(error, Error::IdentityMismatch { .. }));
        }
        let requests = server.finish().await?;
        assert_eq!(
            requests.iter().filter(|r| r.starts_with("POST ")).count(),
            usize::from(after_write)
        );
    }
    Ok(())
}

#[tokio::test]
async fn official_accounts_preserve_unknown_state_and_separate_single_login_and_logout(
) -> TestResult {
    use verysync_sidecar::{admin::OfficialAccountCredentials, admin::OfficialAccountState};
    let identity =
        |account: serde_json::Value| Reply::json(serde_json::json!({"myID":ID,"account":account}));
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(serde_json::json!({})),
        identity(serde_json::json!({"futurePrivate":KEY})),
        identity(serde_json::json!({})),
        Reply::json(serde_json::json!({"nativeAcknowledgement":KEY})),
        identity(serde_json::json!({"uid":42,"futurePrivate":KEY})),
        identity(serde_json::json!({"uid":42})),
        Reply::json(serde_json::json!({})),
        identity(serde_json::json!({})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert_eq!(
        client.admin().official_account_status().await?.state(),
        OfficialAccountState::Unknown
    );
    let credentials = OfficialAccountCredentials::new(" user@example.invalid ", KEY)?;
    assert!(!format!("{credentials:?}").contains(KEY));
    let login = client.admin().login_official_account(&credentials).await?;
    assert!(login.expected_state_matches);
    assert_eq!(login.status.state(), OfficialAccountState::LoggedIn);
    assert_eq!(login.status.user_id(), Some(42));
    assert_eq!(login.status.extra()["futurePrivate"], KEY);
    assert!(!format!("{login:?}").contains(KEY));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(login.acknowledgement.body_bytes())?
            ["nativeAcknowledgement"],
        KEY
    );
    let logout = client.admin().logout_official_account().await?;
    assert!(logout.expected_state_matches);
    assert_eq!(logout.status.state(), OfficialAccountState::LoggedOut);
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 9);
    assert!(requests[4].starts_with("POST /prefix/rest/account/login "));
    let body: serde_json::Value = serde_json::from_str(
        requests[4]
            .split_once("\r\n\r\n")
            .ok_or("account body missing")?
            .1,
    )?;
    assert_eq!(
        body,
        serde_json::json!({"username":" user@example.invalid ","password":KEY})
    );
    assert!(requests[7].starts_with("GET /prefix/rest/account/logout "));
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.contains("/rest/account/"))
            .count(),
        2
    );
    Ok(())
}

#[tokio::test]
async fn official_account_nested_rejection_is_typed_and_malformed_ack_is_unknown_once() -> TestResult
{
    use verysync_sidecar::admin::OfficialAccountCredentials;
    for malformed in [false, true] {
        let ack = if malformed {
            serde_json::json!({"error":{"code":"future-code","message":KEY}})
        } else {
            serde_json::json!({"error":{"code":5000,"message":KEY,"futurePrivate":KEY}})
        };
        let server = ScriptedServer::start(vec![
            linux_version(),
            mock_server::identity(),
            mock_server::identity(),
            Reply::json(ack),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let credentials = OfficialAccountCredentials::new("synthetic-account", KEY)?;
        let error = client
            .admin()
            .login_official_account(&credentials)
            .await
            .err()
            .ok_or("account error expected")?;
        assert!(!format!("{error:?} {error}").contains(KEY));
        if malformed {
            assert!(
                matches!(error,Error::MutationOutcomeUnknown { source,.. } if matches!(*source,Error::InvalidResponse { .. }))
            );
        } else {
            assert!(matches!(
                error,
                Error::OfficialAccountRejected { code: 5000, .. }
            ));
        }
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 4);
        assert_eq!(
            requests.iter().filter(|r| r.starts_with("POST ")).count(),
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn official_account_missing_state_and_failed_post_readback_never_become_logout_success(
) -> TestResult {
    use verysync_sidecar::admin::OfficialAccountCredentials;
    assert!(OfficialAccountCredentials::new("", KEY).is_err());
    assert!(OfficialAccountCredentials::new("   ", KEY).is_err());
    assert!(OfficialAccountCredentials::new("user\n", KEY).is_err());
    assert!(OfficialAccountCredentials::new("user", "").is_err());
    assert!(OfficialAccountCredentials::new("user", "private\0password").is_err());
    for state in [
        serde_json::json!({"myID":ID}),
        serde_json::json!({"myID":ID,"account":null}),
        serde_json::json!({"myID":ID,"account":[]}),
        serde_json::json!({"myID":ID,"account":{"uid":"42"}}),
    ] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            mock_server::identity(),
            Reply::json(state),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        assert!(matches!(
            client.admin().official_account_status().await,
            Err(Error::InvalidResponse { .. })
        ));
        assert_eq!(server.finish().await?.len(), 3);
    }
    let server = ScriptedServer::start(vec![
        linux_version(),
        mock_server::identity(),
        mock_server::identity(),
        Reply::json(serde_json::json!({})),
        mock_server::identity(),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(
        matches!(client.admin().logout_official_account().await,Err(Error::MutationOutcomeUnknown { source,.. }) if matches!(*source,Error::InvalidResponse { .. }))
    );
    assert_eq!(server.finish().await?.len(), 5);
    Ok(())
}

#[tokio::test]
async fn known_license_envelope_is_not_http_success_and_raw_response_remains_explicit() -> TestResult
{
    use verysync_sidecar::{raw::RawMethod, raw::RawRequest, raw::RequestEffect, FolderId};
    let folder =
        serde_json::json!({"id":"scope","label":"synthetic","path":"/synthetic","paused":false});
    let license = serde_json::json!({"code":3000,"error":KEY});
    let server = ScriptedServer::start(vec![
        linux_version(),
        mock_server::identity(),
        mock_server::identity(),
        Reply::json(serde_json::json!({"folders":[folder]})),
        Reply::json(license.clone()),
        mock_server::identity(),
        Reply::json(license.clone()),
        Reply::json(license),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    for error in [
        client
            .folders()
            .request_scan(&FolderId::parse("scope")?)
            .await
            .unwrap_err(),
        client
            .network()
            .bandwidth_configuration()
            .await
            .unwrap_err(),
    ] {
        assert!(!format!("{error:?} {error}").contains(KEY));
        let Error::LicenseRequired { code, response, .. } = error else {
            return Err("expected known license rejection".into());
        };
        assert_eq!(code, 3000);
        assert_eq!(response.status(), 200);
        assert!(std::str::from_utf8(response.body_bytes())?.contains(KEY));
    }
    let raw = client
        .raw_request(RawRequest::new(
            RawMethod::Get,
            ["rest", "synthetic"],
            RequestEffect::ReadOnly,
        )?)
        .await?;
    assert_eq!(raw.status(), 200);
    assert!(std::str::from_utf8(raw.body_bytes())?.contains(KEY));
    let requests = server.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("POST ")).count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn rejected_account_login_masks_distinct_credentials_before_preview_truncation() -> TestResult
{
    use verysync_sidecar::{admin::OfficialAccountCredentials, OperationOptions};
    let user = "synthetic-official-name";
    let password = "independent-synthetic-preview-boundary";
    let echo = format!(
        "{user} {KEY} {password} {}{password}{}",
        "a".repeat(472),
        "x".repeat(5000)
    );
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        Reply::json(serde_json::json!({"myID":ID,"account":{}})),
        Reply {
            body: echo.as_bytes().to_vec(),
            ..Reply::status(403)
        },
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .admin()
        .login_official_account_and_verify(
            &OfficialAccountCredentials::new(user, password)?,
            Some(99),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
            ),
        )
        .await?;
    let error = report.original.ok_or("missing login")?.unwrap_err();
    assert_eq!(
        error.location().entry(),
        "AdminClient::login_official_account_and_verify"
    );
    let response = error.response().ok_or("missing refusal")?;
    assert_eq!(response.body_bytes(), &echo.as_bytes()[..4096]);
    let preview = response.safe_text_preview();
    for text in [preview.as_str(), &preview.to_string()] {
        for sensitive in [KEY, user, "indep"] {
            assert!(!text.contains(sensitive));
        }
        assert!(text.contains("[REDACTED]"));
    }
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 4);
    assert!(requests[3].contains(password) && requests[3].contains(user));
    Ok(())
}

#[tokio::test]
async fn license_routes_and_received_body_limits_keep_the_public_entry() -> TestResult {
    use verysync_sidecar::operation::{ErrorStage, LimitResource, OperationReply};
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::status(403),
        identity(),
        Reply::status(403),
        Reply {
            body: vec![b'x'; 513],
            ..Reply::status(200)
        },
    ])
    .await?;
    let client = Client::connect(
        server
            .options()?
            .response_limit(verysync_sidecar::ResponseLimit::new(512).unwrap()),
    )
    .await?;
    for (error, entry) in [
        (
            client.admin().fetch_licenses().await.unwrap_err(),
            "AdminClient::fetch_licenses",
        ),
        (
            client.admin().request_pro_trial().await.unwrap_err(),
            "AdminClient::request_pro_trial",
        ),
    ] {
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.http_status(), Some(403));
    }
    let error = client.system_status().await.unwrap_err();
    assert_eq!(error.location().entry(), "Client::system_status");
    assert_eq!(error.stage(), ErrorStage::Receive);
    assert_eq!(
        error.reply(),
        Some(OperationReply::HttpHeaders { status: 200 })
    );
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: LimitResource::ResponseBodyBytes,
            limit: 512,
            ..
        }
    ));
    assert_eq!(server.finish().await?.len(), 7);
    Ok(())
}

#[tokio::test]
async fn interrupted_license_submission_keeps_headers_through_unknown_outcome() -> TestResult {
    use verysync_sidecar::{
        admin::LicenseRequestKind,
        operation::{
            OperationDiagnosticEventKind, OperationDiagnostics, OperationDispatch, OperationReply,
        },
        OperationOptions,
    };
    for cancel in [true, false] {
        let listener = http_wire::bind().await?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
        let diagnostics = OperationDiagnostics::new();
        let (signal, receiver) = tokio::sync::watch::channel(false);
        let server = async {
            for reply in [
                linux_version(),
                identity(),
                Reply::json(serde_json::json!({"myID":ID,"myLicense":{}})),
            ] {
                let (mut stream, _) = listener.accept().await?;
                http_wire::headers(&mut stream, 16384, Duration::from_secs(3)).await?;
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            reply.body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.write_all(&reply.body).await?;
            }
            let (mut stream, _) = listener.accept().await?;
            http_wire::headers(&mut stream, 16384, Duration::from_secs(3)).await?;
            stream
                .write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 2\r\n\r\n{")
                .await?;
            if cancel {
                while !diagnostics.snapshot().events.iter().any(|event| {
                    matches!(
                        event.kind,
                        OperationDiagnosticEventKind::Response {
                            status: 503,
                            complete: false
                        }
                    )
                }) {
                    tokio::task::yield_now().await;
                }
                signal.send(true)?;
            } else {
                // Receipt of a separate verification request proves that the
                // dispatch deadline elapsed while the first body was pending.
                let (mut verification, _) = listener.accept().await?;
                http_wire::headers(&mut verification, 16384, Duration::from_secs(3)).await?;
                verification
                    .write_all(b"HTTP/1.1 403 Denied\r\nContent-Length: 0\r\n\r\n")
                    .await?;
            }
            TestResult::Ok(())
        };
        let request = async {
            let client = Client::connect(ConnectOptions::new(endpoint, ApiKey::new(KEY)?)).await?;
            client
                .admin()
                .request_license_and_verify(
                    LicenseRequestKind::Refresh,
                    42,
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(1200)).unwrap(),
                    )
                    .cancel_wait_on(receiver)
                    .with_diagnostics(diagnostics.clone()),
                )
                .await
        };
        let (server, report) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, request)
        })
        .await?;
        server?;
        let report = report?;
        assert!(report.write.dispatched && !report.write.response_complete);
        assert_eq!(report.write.status, Some(503));
        let error = report.original.unwrap_err();
        assert!(error.is_outcome_unknown());
        assert_eq!(
            (error.is_cancelled(), error.is_timeout()),
            (cancel, !cancel)
        );
        for cause in [&error, error.operation_cause()] {
            assert_eq!(cause.http_status(), Some(503));
            assert_eq!(cause.dispatch(), Some(OperationDispatch::Dispatched));
            assert_eq!(
                cause.reply(),
                Some(OperationReply::HttpHeaders { status: 503 })
            );
            assert_eq!(
                cause.location().entry(),
                "AdminClient::request_license_and_verify"
            );
        }
    }
    Ok(())
}
