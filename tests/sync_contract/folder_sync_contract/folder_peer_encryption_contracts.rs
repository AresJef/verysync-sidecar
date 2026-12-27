//! A folder encryption edit preserves the entire list apart from one peer field.
use super::*;
use serde_json::{json, Value};
use verysync_sidecar::{DeviceId, FolderId};

const FOLDER: &str = "synthetic-encrypted-folder";
const PASSWORD: &str = "synthetic phrase with whitespace  空格 ";

fn devices(peer: &str) -> Reply {
    Reply::json(
        json!({"devices":[{"deviceID":peer,"name":"peer","addresses":["dynamic"],
        "compression":"metadata","paused":true}]}),
    )
}

fn folder(peers: &Value) -> Reply {
    Reply::json(
        json!({"folders":[{"id":FOLDER,"label":"fixture","path":"/private-fixture",
        "paused":true,"devices":peers}]}),
    )
}

#[tokio::test]
async fn folder_peer_workflow_does_not_repeat_writes_or_treat_changed_neighbors_as_preserved(
) -> TestResult {
    use verysync_sidecar::{folders::FolderPeerChange, OperationCompletion, OperationOptions};
    let generation = || Reply::json(json!({"myID":ID,"startTime":"owned-generation"}));
    let peer = ID.replacen('A', "B", 1);
    let other = ID.replacen('A', "C", 1);
    let members = json!([
        {"deviceID":peer,"encryptionPassword":"previous","held":true},
        {"deviceID":other,"encryptionPassword":"other synthetic secret","future":1}
    ]);
    for (case, outcome) in [
        ("already", OperationCompletion::Completed),
        ("lost", OperationCompletion::Completed),
        ("neighbor changed", OperationCompletion::GoalNotMet),
    ] {
        let mut observed = members.clone();
        observed[0]["encryptionPassword"] = PASSWORD.into();
        if case == "neighbor changed" {
            observed[1]["future"] = 2.into();
        }
        let mut replies = vec![
            linux_version(),
            generation(),
            linux_version(),
            generation(),
            generation(),
            devices(&peer),
            folder(if case == "already" {
                &observed
            } else {
                &members
            }),
            generation(),
        ];
        if case != "already" {
            replies.extend([
                Reply::status(0),
                generation(),
                folder(&observed),
                generation(),
            ]);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let change = FolderPeerChange::EncryptionPassword(
            &verysync_sidecar::folders::FolderPeerEncryption::Set(
                verysync_sidecar::folders::EncryptionPassword::parse(PASSWORD)?,
            ),
        );
        assert!(!format!("{change:?}").contains(PASSWORD));
        let report = client
            .folders()
            .change_peer_and_verify(
                &FolderId::parse(FOLDER)?,
                &DeviceId::parse(&peer)?,
                change,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(6)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(report.completion(), outcome, "{case} {report:?}");
        assert_eq!(report.password_is_set, Some(true));
        assert_eq!(
            report.other_peers_preserved,
            Some(case != "neighbor changed")
        );
        if case != "already" {
            assert!(matches!(
                report.original,
                Err(Error::MutationOutcomeUnknown { .. })
            ));
        }
        let requests = server.finish().await?;
        let writes: Vec<_> = requests
            .iter()
            .filter(|request| request.starts_with("PATCH "))
            .collect();
        assert_eq!(writes.len(), usize::from(case != "already"));
        if let Some(request) = writes.first() {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").ok_or("body missing")?.1)?;
            assert_eq!(body["devices"][0]["encryptionPassword"], PASSWORD);
            assert_eq!(body["devices"][1], members[1]);
        }
    }
    Ok(())
}

#[tokio::test]
async fn folder_peer_encryption_preserves_other_settings_and_reports_actual_password_state(
) -> TestResult {
    let peer = ID.replacen('A', "B", 1);
    let other = ID.replacen('A', "C", 1);
    let before = json!([
        {"deviceID":peer,"introducedBy":other,"unknown":{"keep":true}},
        {"deviceID":other,"encryptionPassword":"synthetic other secret","futureField":[1,2]},
    ]);
    for (requested, observed, expected_state, expected_match) in [
        (Some(PASSWORD), Some(PASSWORD), Some(true), true),
        (None, Some(""), Some(false), true),
        (
            Some(PASSWORD),
            Some("different synthetic password"),
            Some(true),
            false,
        ),
        (Some(PASSWORD), None, None, false),
    ] {
        let mut actual = before.clone();
        if let Some(value) = observed {
            actual[0]["encryptionPassword"] = value.into();
        }
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            devices(&peer),
            folder(&before),
            Reply::json(json!({})),
            folder(&actual),
            identity(),
            folder(&actual),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let folder_id = FolderId::parse(FOLDER)?;
        let peer_id = DeviceId::parse(&peer)?;
        let update = client
            .folders()
            .set_peer_encryption_password(
                &folder_id,
                &peer_id,
                &match requested {
                    Some(value) => verysync_sidecar::folders::FolderPeerEncryption::Set(
                        verysync_sidecar::folders::EncryptionPassword::parse(value)?,
                    ),
                    None => verysync_sidecar::folders::FolderPeerEncryption::Clear,
                },
            )
            .await?;
        assert_eq!(update.password_is_set, expected_state);
        assert_eq!(update.requested_password_matches, expected_match);
        assert_eq!(
            client
                .folders()
                .peer_encryption_password_is_set(&folder_id, &peer_id)
                .await?,
            expected_state
        );
        assert!(!format!("{update:?}").contains(PASSWORD));
        let requests = server.finish().await?;
        let mut patches = requests.iter().filter(|line| line.starts_with("PATCH "));
        let patch = patches.next().ok_or("missing sole mutation")?;
        assert!(patches.next().is_none());
        assert!(patch.starts_with(&format!("PATCH /prefix/rest/config/folders/{FOLDER} ")));
        let written: Value =
            serde_json::from_str(patch.split_once("\r\n\r\n").ok_or("body absent")?.1)?;
        let mut expected = before.clone();
        expected[0]["encryptionPassword"] = requested.unwrap_or("").into();
        assert_eq!(written, json!({"devices":expected}));
    }
    Ok(())
}

#[tokio::test]
async fn folder_peer_encryption_requires_a_unique_existing_association_before_writing() -> TestResult
{
    let peer = ID.replacen('A', "B", 1);
    for (members, duplicate) in [
        (json!([]), false),
        (json!([{"deviceID":peer},{"deviceID":peer}]), true),
    ] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            devices(&peer),
            folder(&members),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let result = client
            .folders()
            .set_peer_encryption_password(
                &FolderId::parse(FOLDER)?,
                &DeviceId::parse(&peer)?,
                &verysync_sidecar::folders::FolderPeerEncryption::Set(
                    verysync_sidecar::folders::EncryptionPassword::parse(PASSWORD)?,
                ),
            )
            .await;
        if duplicate {
            assert!(matches!(result, Err(Error::InvalidResponse { .. })));
        } else {
            assert!(matches!(result, Err(Error::FolderPeerNotAssociated { .. })));
        }
        assert!(server
            .finish()
            .await?
            .iter()
            .all(|request| request.starts_with("GET ")));
    }
    Ok(())
}

#[tokio::test]
async fn folder_peer_encryption_invalid_post_write_readback_is_uncertain_and_redacted() -> TestResult
{
    let peer = ID.replacen('A', "B", 1);
    for actual in [
        json!([]),
        json!([{"deviceID":peer,"encryptionPassword":{"private":PASSWORD}}]),
    ] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            devices(&peer),
            folder(&json!([{"deviceID":peer}])),
            Reply::json(json!({})),
            folder(&actual),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .folders()
            .set_peer_encryption_password(
                &FolderId::parse(FOLDER)?,
                &DeviceId::parse(&peer)?,
                &verysync_sidecar::folders::FolderPeerEncryption::Set(
                    verysync_sidecar::folders::EncryptionPassword::parse(PASSWORD)?,
                ),
            )
            .await
            .expect_err("write outcome must stay uncertain");
        assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
        assert!(!format!("{error:?} {error}").contains(PASSWORD));
        assert_eq!(
            server
                .finish()
                .await?
                .iter()
                .filter(|r| r.starts_with("PATCH "))
                .count(),
            1
        );
    }
    Ok(())
}

fn introduction_script(case: &str, introducer: &str, peer: &str) -> Vec<Reply> {
    let generation = |value: &str| Reply::json(json!({"myID":ID,"startTime":value}));
    let original = || generation("synthetic-generation-one");
    let device = |id: &str, is_introducer: bool, source: Option<&str>| {
        json!({
            "deviceID":id,"name":"synthetic-private-device","addresses":["dynamic"],
            "compression":"metadata","paused":false,"introducer":is_introducer,"introducedBy":source
        })
    };
    let devices = |present: bool| {
        let mut rows = vec![device(introducer, true, None)];
        if present {
            rows.push(device(peer, false, Some(introducer)));
        }
        Reply::json(json!({"devices":rows}))
    };
    let folder = |path: &str, present: bool| {
        Reply::json(json!({
            "folders":[{"id":FOLDER,"label":"synthetic-private-folder","path":path,"paused":false,
            "devices":if present {json!([{"deviceID":peer}])} else {json!([])}}]
        }))
    };
    let mut replies = vec![
        linux_version(),
        original(),
        linux_version(),
        original(),
        original(),
    ];
    if case == "read refused" {
        replies.push(Reply {
            status: 403,
            ..Reply::json(json!({"error":"synthetic-private-response"}))
        });
        return replies;
    }
    let before = case != "stable withdrawal";
    let after = before && case != "relationship";
    replies.extend([
        devices(before),
        folder("/synthetic-secret-original-path", before),
        original(),
        Reply::json(json!({"connections":{}})),
        devices(after),
        folder(
            if case == "path" {
                "/synthetic-secret-replacement-path"
            } else {
                "/synthetic-secret-original-path"
            },
            after,
        ),
    ]);
    if !matches!(case, "relationship" | "path") {
        replies.push(if case == "generation" {
            generation("synthetic-generation-two")
        } else {
            original()
        });
    }
    replies
}

#[tokio::test]
async fn legacy_introduction_keeps_exact_error_and_no_writes() -> TestResult {
    use verysync_sidecar::OperationOptions;
    let introducer = ID.replacen('A', "B", 1);
    let peer = ID.replacen('A', "C", 1);
    for case in [
        "relationship",
        "path",
        "generation",
        "read refused",
        "stable withdrawal",
    ] {
        let replies = introduction_script(case, &introducer, &peer);
        let reads = replies.len();
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let report = client
            .folders()
            .observe_introduction(
                &FolderId::parse(FOLDER)?,
                &DeviceId::parse(&introducer)?,
                &DeviceId::parse(&peer)?,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            )
            .await;
        match case {
            "stable withdrawal" => assert!(report?.both_absent()),
            "read refused" => assert!(matches!(report, Err(Error::AccessDenied { .. }))),
            _ => {
                let error = report.unwrap_err();
                assert!(matches!(
                    error,
                    Error::StateChanged {
                        kind: verysync_sidecar::operation::ChangeKind::Introduction { .. },
                        ..
                    }
                ));
                println!("workflow legacy {case}: {error}");
            }
        }
        let requests = server.finish().await?;
        assert_eq!(requests.len(), reads);
        assert!(requests.iter().all(|r| r.starts_with("GET ")));
        println!("workflow legacy {case}: {reads} GET, zero modifications");
    }
    Ok(())
}

#[tokio::test]
async fn detailed_introduction_reports_stage_changes_source_and_no_writes() -> TestResult {
    use std::error::Error as _;
    use verysync_sidecar::{
        folders::FolderIntroductionChange as Change, folders::FolderIntroductionReadStage as Stage,
        operation::ChangeKind, OperationOptions,
    };
    let introducer = ID.replacen('A', "B", 1);
    let peer = ID.replacen('A', "C", 1);
    for (case, stage, expected) in [
        (
            "relationship",
            Stage::CompareSnapshots,
            vec![
                Change::PeerRegistration,
                Change::PeerOrigin,
                Change::FolderAssociation,
            ],
        ),
        ("path", Stage::CompareSnapshots, vec![Change::FolderPath]),
        (
            "generation",
            Stage::FinalIdentity,
            vec![Change::EngineGeneration],
        ),
        ("read refused", Stage::FirstSnapshot, vec![]),
        ("stable withdrawal", Stage::FinalIdentity, vec![]),
    ] {
        let replies = introduction_script(case, &introducer, &peer);
        let reads = replies.len();
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let result = client
            .folders()
            .observe_introduction(
                &FolderId::parse(FOLDER)?,
                &DeviceId::parse(&introducer)?,
                &DeviceId::parse(&peer)?,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            )
            .await;
        if case == "stable withdrawal" {
            assert!(result?.both_absent());
        } else {
            let error = result.unwrap_err();
            let display = error.to_string();
            let debug = format!("{error:?}");
            for private in [
                &*introducer,
                &*peer,
                FOLDER,
                "synthetic-secret-",
                "synthetic-private-response",
            ] {
                assert!(
                    !display.contains(private) && !debug.contains(private),
                    "{case}"
                );
            }
            println!(
                "workflow detailed {case}: Display={display} Debug={debug} Source={:?}",
                error.source()
            );
            match error {
                Error::StateChanged {
                    kind:
                        ChangeKind::Introduction {
                            stage: actual,
                            ref changes,
                        },
                    ..
                } => {
                    assert_eq!(actual, stage);
                    assert_eq!(changes, &expected);
                    assert!(error.source().is_none());
                }
                Error::AccessDenied { .. } if case == "read refused" => {
                    assert_eq!(error.http_status(), Some(403));
                    assert!(error.source().is_none());
                }
                _ => return Err(format!("unexpected diagnostic for {case}").into()),
            }
        }
        let requests = server.finish().await?;
        assert_eq!(requests.len(), reads);
        assert!(requests.iter().all(|r| r.starts_with("GET ")));
        println!("workflow detailed {case}: {reads} GET, zero modifications");
    }
    Ok(())
}

#[tokio::test]
async fn rejected_peer_patches_mask_nested_and_neighbor_passwords() -> TestResult {
    use verysync_sidecar::{folders::FolderPeerChange, OperationOptions};
    let peer = ID.replacen('A', "B", 1);
    let other = ID.replacen('A', "C", 1);
    let password = "synthetic-new-peer-credential";
    let neighbor = "independent-neighbor-credential";
    let members = json!([
        {"deviceID":peer,"encryptionPassword":"previous"},
        {"deviceID":other,"encryptionPassword":neighbor}
    ]);
    let generation = || Reply::json(json!({"myID":ID,"startTime":"owned-generation"}));
    for workflow in [false, true] {
        let mut replies = vec![linux_version(), generation()];
        if workflow {
            replies.extend([linux_version(), generation()]);
        }
        replies.extend([generation(), devices(&peer), folder(&members)]);
        if workflow {
            replies.push(generation());
        }
        let echo = json!({"devices":[{"encryptionPassword":password},{"encryptionPassword":neighbor}],"key":KEY});
        let raw = serde_json::to_vec(&echo)?;
        replies.push(Reply {
            body: raw.clone(),
            ..Reply::status(403)
        });
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let folder_id = FolderId::parse(FOLDER)?;
        let device = DeviceId::parse(&peer)?;
        let (error, entry) = if workflow {
            (
                client
                    .folders()
                    .change_peer_and_verify(
                        &folder_id,
                        &device,
                        FolderPeerChange::EncryptionPassword(
                            &verysync_sidecar::folders::FolderPeerEncryption::Set(
                                verysync_sidecar::folders::EncryptionPassword::parse(password)?,
                            ),
                        ),
                        OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                        ),
                    )
                    .await?
                    .original
                    .unwrap_err(),
                "FoldersClient::change_peer_and_verify",
            )
        } else {
            (
                client
                    .folders()
                    .set_peer_encryption_password(
                        &folder_id,
                        &device,
                        &verysync_sidecar::folders::FolderPeerEncryption::Set(
                            verysync_sidecar::folders::EncryptionPassword::parse(password)?,
                        ),
                    )
                    .await
                    .unwrap_err(),
                "FoldersClient::set_peer_encryption_password",
            )
        };
        assert_eq!(error.location().entry(), entry);
        let response = error.response().ok_or("missing patch response")?;
        assert_eq!(response.body_bytes(), raw);
        let preview = response.safe_text_preview();
        for text in [preview.as_str(), &preview.to_string()] {
            for secret in [password, neighbor, KEY] {
                assert!(!text.contains(secret));
            }
        }
        let requests = server.finish().await?;
        let writes: Vec<_> = requests
            .iter()
            .filter(|r| r.starts_with("PATCH "))
            .collect();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].contains(password) && writes[0].contains(neighbor));
    }
    Ok(())
}
