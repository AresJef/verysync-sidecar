//! Explicit scheduling for owned reconnect fixtures, never a library default.
use verysync_sidecar::{network::NetworkPatch, Client};
pub async fn configure(client: &Client) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let previous = client
        .network()
        .network_configuration()
        .await?
        .reconnection_interval_seconds;
    let actual = client
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::Network(
                &NetworkPatch::default().reconnection_interval_seconds(5),
            ),
            verysync_sidecar::OperationOptions::new(std::time::Duration::from_secs(30)),
        )
        .await?;
    assert!(actual
        .completion()
        .eq(&verysync_sidecar::OperationCompletion::Completed));
    assert_eq!(
        (match &actual.current {
            Some(verysync_sidecar::admin::PreferenceReadback::Network(value)) => value,
            _ => panic!("missing Network readback"),
        })
        .reconnection_interval_seconds,
        5
    );
    println!("owned reconnect fixture redial seconds: previous={previous} explicit=5");
    Ok(())
}
