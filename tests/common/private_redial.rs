//! Explicit scheduling for owned reconnect fixtures, never a library default.
use verysync_sidecar::{network::NetworkPatch, Client};
/// Set and verify the isolated fixture's explicit redial interval.
///
/// # Errors
///
/// Returns an error if reading or updating the fixture network preferences fails.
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
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    crate::preferences::assert_completed(&actual);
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

/// Resume both registered peers after association. Pass the listener first
/// so it can accept the first dial when only one address is concrete.
///
/// # Errors
///
/// Returns an error if either peer rejects the resume request or the request fails.
pub async fn resume_pair(
    a: &verysync_sidecar::ManagedInstance,
    b: &verysync_sidecar::ManagedInstance,
) -> crate::managed_fixture::TestResult {
    for (local, remote) in [(a, b), (b, a)] {
        let peer = &remote.client().instance().device_id;
        let update = local.client().devices().set_paused(peer, false).await?;
        assert!(update.requested_fields_match);
    }
    Ok(())
}
