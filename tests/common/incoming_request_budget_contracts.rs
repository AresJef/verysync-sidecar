//! Signed native request-budget selections, separate from limiter runtime proof.
use super::{complete_configuration_fixture, Client, Reply, ScriptedServer, TestResult, ID};
use super::{generation_status, preference_observation};

#[tokio::test]
async fn incoming_request_budgets_decode_native_negative_zero_and_large_signed_values() -> TestResult
{
    for selected in [-1_i64, i64::MIN, 0, 32768, i64::from(u32::MAX) + 1] {
        let mut options = complete_configuration_fixture()["options"].clone();
        options["maxConcurrentIncomingRequestKiB"] = selected.into();
        let server = ScriptedServer::start(vec![
            Reply::json(serde_json::json!({"version":"v2.33.2","os":"linux","arch":"amd64"})),
            Reply::json(serde_json::json!({"myID":ID})),
            Reply::json(options),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let actual = client.admin().general_options().await?;
        assert_eq!(
            serde_json::to_value(actual)?["maxConcurrentIncomingRequestKiB"],
            selected
        );
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 3);
        assert!(requests[2].starts_with("GET /prefix/rest/config/options "));
    }
    Ok(())
}

#[tokio::test]
async fn incoming_request_budgets_patch_and_snapshot_edits_preserve_signed_values() -> TestResult {
    use verysync_sidecar::admin::GeneralOptionsPatch;
    for selected in [-1_i64, i64::MIN, 0, i64::MAX] {
        let mut options = complete_configuration_fixture()["options"].clone();
        options["maxConcurrentIncomingRequestKiB"] = selected.into();
        let server = ScriptedServer::start({
            let mut replies = vec![
                Reply::json(serde_json::json!({"version":"v2.33.2","os":"linux","arch":"amd64"})),
                Reply::json(serde_json::json!({"myID":ID})),
                Reply::json(serde_json::json!({"version":"v2.33.2","os":"linux","arch":"amd64"})),
                Reply::json(serde_json::json!({"myID":ID})),
                generation_status(),
                Reply::json({
                    let mut prior = complete_configuration_fixture()["options"].clone();
                    prior["maxConcurrentIncomingRequestKiB"] = 42.into();
                    prior
                }),
                generation_status(),
                Reply::json(serde_json::json!({})),
            ];
            replies.extend(preference_observation(Reply::json(options), 0, true));
            replies.extend([
                Reply::json(serde_json::json!({"myID":ID})),
                Reply::json(complete_configuration_fixture()),
            ]);
            replies
        })
        .await?;
        let client = Client::connect(server.options()?).await?;
        let patch = GeneralOptionsPatch::default().max_concurrent_incoming_request_kib(selected);
        let update = client
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::General(&patch),
                verysync_sidecar::OperationOptions::new(std::time::Duration::from_secs(30)),
            )
            .await?;
        assert!(update
            .completion()
            .eq(&verysync_sidecar::OperationCompletion::Completed));
        assert_eq!(
            (match &update.current {
                Some(verysync_sidecar::admin::PreferenceReadback::General(value)) => value,
                _ => panic!("missing General readback"),
            })
            .max_concurrent_incoming_request_kib,
            selected
        );
        let mut snapshot = client.admin().configuration().await?;
        snapshot.set_general_options(&patch)?;
        assert_eq!(
            snapshot.native_document()["options"]["maxConcurrentIncomingRequestKiB"],
            selected
        );
        let requests = server.finish().await?;
        let writes: Vec<_> = requests
            .iter()
            .filter(|r| r.starts_with("PATCH "))
            .collect();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].starts_with("PATCH /prefix/rest/config/options "));
        let (_, body) = writes[0]
            .split_once("\r\n\r\n")
            .ok_or("missing patch body")?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body)?,
            serde_json::json!({"maxConcurrentIncomingRequestKiB":selected})
        );
    }
    Ok(())
}
