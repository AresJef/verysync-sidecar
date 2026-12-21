//! Runtime engine tests.

#[path = "common/engine_fixture.rs"]
#[allow(dead_code)] // This execution target intentionally uses a subset of the shared fixture API.
mod engine_fixture;
#[path = "common/lifecycle.rs"]
pub mod lifecycle;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/setting_dat.rs"]
pub mod setting_dat;
#[path = "common/net.rs"]
pub mod test_net;
#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "runtime_engine/events.rs"]
mod events;
#[path = "runtime_engine/example_control.rs"]
mod example_control;
#[path = "runtime_engine/operations.rs"]
mod operations;
