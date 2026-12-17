//! Synthetic upgrades contracts.

#[path = "common/mock_server.rs"]
pub mod mock_server;
use mock_server::*;

#[tokio::test]
async fn upgrade_metadata_requires_flags_and_redacts_unknown_values() -> TestResult {
    let mut replies = vec![linux_version(), identity()];
    for response in [
        serde_json::json!({"running":"v2.33.2","latest":"v2.33.2","newer":false}),
        serde_json::json!({"running":"","latest":"v2.33.2","newer":false,"majorNewer":false}),
        serde_json::json!({"running":"v2.33.2","latest":"v2.33.2","newer":false,"majorNewer":false,"private":KEY}),
    ] {
        replies.push(identity());
        replies.push(Reply::json(response));
    }
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client
            .upgrades()
            .query_provider_once(std::time::Duration::from_secs(30))
            .await
            .and_then(|report| report.result),
        Err(Error::InvalidResponse { .. })
    ));
    assert!(matches!(
        client
            .upgrades()
            .query_provider_once(std::time::Duration::from_secs(30))
            .await
            .and_then(|report| report.result),
        Err(Error::InvalidResponse { .. })
    ));
    let result = client
        .upgrades()
        .query_provider_once(std::time::Duration::from_secs(30))
        .await
        .and_then(|report| report.result)?;
    assert_eq!(result.extra["private"], KEY);
    assert!(!result.newer && !result.major_newer && !format!("{result:?}").contains(KEY));
    let requests = server.finish().await?;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("GET /prefix/rest/system/upgrade "))
            .count(),
        3
    );
    Ok(())
}
#[tokio::test]
async fn kernel_upgrade_unknown_ack_is_not_retried_and_fixed_ack_is_recognized() -> TestResult {
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"ok":KEY})),
        identity(),
        Reply::json(serde_json::json!({"ok":"restarting"})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let error = client
        .upgrades()
        .request_provider_upgrade(std::time::Duration::from_secs(30))
        .await
        .and_then(|report| report.result)
        .unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    client
        .upgrades()
        .request_provider_upgrade(std::time::Duration::from_secs(30))
        .await
        .and_then(|report| report.result)?;
    let requests = server.finish().await?;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("POST /prefix/rest/system/upgrade "))
            .count(),
        2
    );
    Ok(())
}
#[tokio::test]
async fn invalid_fixed_archive_is_rejected_before_any_modifying_or_identity_request() -> TestResult
{
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let asset = verysync_sidecar::releases::official_programs()?
        .into_iter()
        .next()
        .ok_or("fixed asset missing")?;
    let root = tempfile::tempdir()?;
    let path = root.path().join("bad-archive");
    let file = std::fs::File::create(&path)?;
    file.set_len(asset.archive_bytes())?;
    drop(file);
    assert!(matches!(
        client
            .upgrades()
            .upload_archive(&path, &asset, std::time::Duration::from_secs(30))
            .await
            .and_then(|report| report.result),
        Err(Error::ProgramRejected { .. })
    ));
    assert!(matches!(
        client
            .upgrades()
            .upload_archive(
                "relative-archive",
                &asset,
                std::time::Duration::from_secs(30)
            )
            .await
            .and_then(|report| report.result),
        Err(Error::InvalidPath { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}
