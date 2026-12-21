//! Peers engine tests.

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/preferences.rs"]
pub mod preferences;
#[path = "common/private_redial.rs"]
mod private_redial;
#[path = "common/sync_diagnostics.rs"]
mod sync_diagnostics;
#[path = "common/net.rs"]
pub mod test_net;
#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "peers_engine/devices.rs"]
mod devices;
#[path = "peers_engine/invitations.rs"]
mod invitations;
#[path = "peers_engine/p2p_isolation.rs"]
mod p2p_isolation;
#[path = "peers_engine/p2p_three_nodes.rs"]
mod p2p_three_nodes;
#[path = "peers_engine/sharing.rs"]
mod sharing;
