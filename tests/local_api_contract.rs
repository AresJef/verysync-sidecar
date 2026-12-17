//! Synthetic local api contracts.

#[path = "common/mock_server.rs"]
pub mod mock_server;
use mock_server::*;
#[path = "local_api_contract/local_api_action_contracts.rs"]
mod local_api_action_contracts;
#[path = "local_api_contract/local_api_common_contracts.rs"]
mod local_api_common_contracts;
#[path = "local_api_contract/local_api_contracts.rs"]
mod local_api_contracts;
#[path = "local_api_contract/local_api_event_contracts.rs"]
mod local_api_event_contracts;
#[path = "local_api_contract/local_api_write_contracts.rs"]
mod local_api_write_contracts;

use verysync_sidecar::local_api::LocalApiConnectOptions;
fn options(server: &ScriptedServer) -> verysync_sidecar::Result<LocalApiConnectOptions> {
    LocalApiConnectOptions::new(ManagementEndpoint::http(&server.base)?)
}
