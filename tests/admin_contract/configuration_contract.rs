//! Synthetic configuration contracts.

use crate::mock_server;
use mock_server::*;
#[path = "configuration_contract/default_ignore_contracts.rs"]
mod default_ignore_contracts;
#[path = "configuration_contract/default_versioning_contracts.rs"]
mod default_versioning_contracts;
#[path = "configuration_contract/narrow_configuration_contracts.rs"]
mod narrow_configuration_contracts;
#[path = "configuration_contract/whole_section_configuration_contracts.rs"]
mod whole_section_configuration_contracts;

#[tokio::test]
async fn verified_configuration_keeps_the_original_write_separate_from_the_current_values(
) -> TestResult {
    use verysync_sidecar::{
        admin::ConfigurationScope, admin::GeneralOptionsPatch, operation::OperationNextStep,
        operation::OperationObservation, operation::OperationReply, OperationCompletion,
        OperationOptions,
    };
    let version =
        || Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"}));
    let generation = |name| Reply::json(serde_json::json!({"myID":ID,"startTime":name}));
    let current = || generation("selected");
    for case in [
        "lost-matched",
        "changed-generation",
        "known-refusal",
        "already-matched",
    ] {
        let baseline = complete_configuration_fixture();
        let mut desired = baseline.clone();
        desired["options"]["keepTemporariesH"] = 25.into();
        let mut replies = vec![
            version(),
            current(),
            current(),
            Reply::json(baseline.clone()),
            version(),
            current(),
            current(),
            current(),
            Reply::json(if case == "already-matched" {
                desired.clone()
            } else {
                baseline.clone()
            }),
            current(),
        ];
        match case {
            "known-refusal" => replies.push(Reply::status(403)),
            "changed-generation" => replies.extend([
                Reply::json(serde_json::json!({})),
                generation("replacement"),
            ]),
            "lost-matched" => replies.extend([
                Reply::status(0),
                current(),
                current(),
                Reply::json(desired.clone()),
                current(),
            ]),
            _ => (),
        }
        if matches!(case, "lost-matched" | "already-matched") {
            replies.extend([
                Reply::json(serde_json::json!({"configInSync":false})),
                current(),
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let mut snapshot = client.admin().configuration().await?;
        snapshot.set_general_options(&GeneralOptionsPatch::default().keep_temporaries_hours(25))?;
        let report = client
            .admin()
            .save_configuration_and_verify(
                &snapshot,
                ConfigurationScope::Options,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
                ),
            )
            .await?;
        let summary = report.operation_summary();
        assert_eq!(summary.effect, report.scope_matches);
        if case == "lost-matched" {
            assert_eq!(summary.reply, OperationReply::Unobserved);
            assert_eq!(summary.observation, OperationObservation::CurrentState);
        }
        if case == "known-refusal" {
            assert_eq!(summary.next_step, OperationNextStep::CheckWriteAccess);
        }
        println!("workflow {case}: {}", summary.next_step);
        match case {
            "lost-matched" => {
                assert!(
                    matches!(&report.original, Err(Error::MutationOutcomeUnknown { .. })),
                    "{report:?}"
                );
                assert_eq!(report.scope_matches, Some(true));
                assert_eq!(report.completion(), OperationCompletion::Completed);
                assert!(report
                    .application_state
                    .as_ref()
                    .is_some_and(|state| !state.config_in_sync));
            }
            "changed-generation" => {
                assert!(matches!(&report.original, Ok(Some(_))));
                assert!(matches!(
                    &report.observation_error,
                    Some(Error::StateChanged {
                        kind: verysync_sidecar::operation::ChangeKind::Configuration,
                        ..
                    })
                ));
                assert_eq!(report.completion(), OperationCompletion::Unconfirmed);
            }
            "known-refusal" => {
                assert!(matches!(&report.original, Err(Error::AccessDenied { .. })));
                assert_eq!(report.completion(), OperationCompletion::GoalNotMet);
            }
            _ => {
                assert!(matches!(&report.original, Ok(None)));
                assert_eq!(report.completion(), OperationCompletion::Completed);
            }
        }
        assert!(!format!("{report:?}").contains(KEY));
        let requests = server.finish().await?;
        let writes: Vec<_> = requests.iter().filter(|r| r.starts_with("PUT ")).collect();
        assert_eq!(writes.len(), usize::from(case != "already-matched"));
        if let Some(request) = writes.first() {
            assert!(request.starts_with("PUT /prefix/rest/config/options "));
            let submitted: serde_json::Value =
                serde_json::from_str(request.split_once("\r\n\r\n").ok_or("missing body")?.1)?;
            assert_eq!(submitted, desired["options"]);
        }
    }
    Ok(())
}

#[tokio::test]
async fn full_save_preserves_native_values_and_rejects_stale_or_unknown_outcomes() -> TestResult {
    use verysync_sidecar::admin::GeneralOptionsPatch;
    for case in ["matching", "stale", "invalid-readback"] {
        let original = complete_configuration_fixture();
        let mut observed = original.clone();
        observed["options"]["keepTemporariesH"] = 25.into();
        let mut replies = vec![
            Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
            identity(),
            identity(),
            Reply::json(original.clone()),
            identity(),
            Reply::json(if case == "stale" {
                observed.clone()
            } else {
                original.clone()
            }),
        ];
        if case != "stale" {
            replies.extend([
                Reply::json(serde_json::json!({})),
                identity(),
                Reply::json(if case == "matching" {
                    observed.clone()
                } else {
                    serde_json::json!({"private":KEY})
                }),
            ]);
            if case == "matching" {
                replies.push(Reply::json(serde_json::json!({"configInSync":false})));
            }
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let mut snapshot = client.admin().configuration().await?;
        assert_eq!(snapshot.version(), 37);
        assert_eq!(snapshot.native_document(), &original);
        assert_eq!(
            snapshot.folders()?[0].path.style(),
            verysync_sidecar::PathStyle::Windows
        );
        assert_eq!(
            snapshot.folders()?[0].path.to_protocol()?,
            r"C:\Synthetic Data"
        );
        assert!(!format!("{snapshot:?}").contains(KEY));
        snapshot.set_general_options(&GeneralOptionsPatch::default().keep_temporaries_hours(25))?;
        let result = client.admin().replace_configuration(&snapshot).await;
        match case {
            "matching" => {
                let update = result?;
                assert!(update.requested_fields_match);
                assert!(!update.application_state.config_in_sync);
                assert_eq!(update.configuration.native_document(), &observed);
                assert!(!format!("{update:?}").contains(KEY));
            }
            "stale" => assert!(matches!(
                result,
                Err(Error::StateChanged {
                    kind: verysync_sidecar::operation::ChangeKind::Configuration,
                    ..
                })
            )),
            _ => assert!(matches!(result, Err(Error::MutationOutcomeUnknown { .. }))),
        }
        let requests = server.finish().await?;
        let writes = requests
            .iter()
            .filter(|r| r.starts_with("PUT "))
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), usize::from(case != "stale"));
        if let Some(write) = writes.first() {
            assert!(write.starts_with("PUT /prefix/rest/config "));
            let body: serde_json::Value = serde_json::from_str(
                write
                    .split_once("\r\n\r\n")
                    .ok_or("missing full configuration")?
                    .1,
            )?;
            assert_eq!(body, observed);
        }
    }
    Ok(())
}

#[tokio::test]
async fn full_configuration_cannot_be_saved_to_another_identity() -> TestResult {
    let version =
        || Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"}));
    let first = ScriptedServer::start(vec![
        version(),
        identity(),
        identity(),
        Reply::json(complete_configuration_fixture()),
    ])
    .await?;
    let client = Client::connect(first.options()?).await?;
    let snapshot = client.admin().configuration().await?;
    assert_eq!(first.finish().await?.len(), 4);
    let other_id = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let other = ScriptedServer::start(vec![
        version(),
        Reply::json(serde_json::json!({"myID":other_id})),
    ])
    .await?;
    let other_client = Client::connect(other.options()?).await?;
    assert!(matches!(
        other_client.admin().replace_configuration(&snapshot).await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert_eq!(other.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn default_patch_readback_and_native_application_are_independent() -> TestResult {
    use verysync_sidecar::admin::FolderDefaultsPatch;
    let server = ScriptedServer::start({let mut replies=vec![linux_version(),
identity(),
linux_version(),
identity(),
generation_status(),
Reply::json(complete_configuration_fixture()["defaults"]["folder"].clone()),
generation_status(),
Reply::json(serde_json::json!({}))]; replies.extend(preference_observation(Reply::json(serde_json::json!({"label":"another writer","paused":false,"rescanIntervalS":0,"fsWatcherEnabled":true,"secretKey":KEY})),0,true));replies.extend([Reply::json(serde_json::json!({"configInSync":false,"private":KEY}))]);replies}).await?;
    let client = Client::connect(server.options()?).await?;
    let update = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::FolderDefaults(
                &FolderDefaultsPatch::default().label("requested"),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(update.original, Ok(Some(_))));
    assert!(update.observation_error.is_none());
    assert!(!update
        .completion()
        .eq(&verysync_sidecar::OperationCompletion::Completed));
    assert_eq!(
        (match &update.current {
            Some(verysync_sidecar::admin::PreferenceReadback::FolderDefaults(value)) => value,
            _ => panic!("missing FolderDefaults readback"),
        })
        .extra["secretKey"],
        KEY
    );
    assert!(!format!("{update:?}").contains(KEY));
    let state = client.admin().configuration_sync_state().await?;
    assert!(!state.config_in_sync);
    assert!(!format!("{state:?}").contains(KEY));
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].starts_with("PATCH /prefix/rest/config/defaults/folder "));
    let body: serde_json::Value = serde_json::from_str(
        writes[0]
            .split("\r\n\r\n")
            .nth(1)
            .ok_or("missing request body")?,
    )?;
    assert_eq!(body, serde_json::json!({"label":"requested"}));
    assert!(requests
        .last()
        .is_some_and(|r| r.starts_with("GET /prefix/rest/system/config/insync ")));
    Ok(())
}

#[tokio::test]
async fn accepted_default_patch_with_invalid_readback_is_unknown_without_retry() -> TestResult {
    use verysync_sidecar::admin::FolderDefaultsPatch;
    let (done, exited) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(
        vec![
            linux_version(),
            identity(),
            linux_version(),
            identity(),
            generation_status(),
            Reply::json(complete_configuration_fixture()["defaults"]["folder"].clone()),
            generation_status(),
            Reply::json(serde_json::json!({})),
            generation_status(),
            Reply::json(serde_json::json!({"private":KEY})),
        ],
        exited,
    )
    .await?;
    let client = Client::connect(server.options()?).await?;
    let report = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::FolderDefaults(
                &FolderDefaultsPatch::default().paused(true),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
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
    assert!(matches!(error, Error::InvalidInput { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    done.send(()).unwrap();
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 10);
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
        1
    );
    Ok(())
}
