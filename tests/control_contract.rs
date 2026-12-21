//! Control contract tests.

#[path = "common/concurrent_http.rs"]
pub mod concurrent_http;
#[path = "common/control_fault_origin.rs"]
mod control_fault_origin;
#[path = "common/env.rs"]
pub mod fixture_env;
#[path = "common/http_wire.rs"]
pub mod http_wire;
#[path = "common/private_peer_process.rs"]
pub mod private_peer_process;
#[path = "common/wait.rs"]
mod wait;
pub use http_wire::net as test_net;

#[path = "control_contract/control_fault_fixture.rs"]
mod control_fault_fixture;
#[path = "control_contract/control_observation_contract.rs"]
mod control_observation_contract;
#[path = "control_contract/control_preflight_contract.rs"]
mod control_preflight_contract;
#[path = "control_contract/control_preview_contract.rs"]
mod control_preview_contract;
