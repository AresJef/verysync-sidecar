//! Peer contract tests.

#[path = "common/mock_server.rs"]
pub mod mock_server;
#[path = "common/preferences.rs"]
pub mod preferences;

#[path = "peer_contract/connectivity_contract.rs"]
mod connectivity_contract;
#[path = "peer_contract/devices_contract.rs"]
mod devices_contract;
#[path = "peer_contract/invitations_contract.rs"]
mod invitations_contract;
#[path = "peer_contract/network_contract.rs"]
mod network_contract;
#[path = "peer_contract/registration_contract.rs"]
mod registration_contract;
