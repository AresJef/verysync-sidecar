//! Control workflows engine tests.

#[path = "common/concurrent_http.rs"]
pub mod concurrent_http;
#[path = "common/http_wire.rs"]
pub mod http_wire;
#[path = "common/lifecycle.rs"]
pub mod lifecycle;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/setting_dat.rs"]
pub mod setting_dat;
pub use http_wire::net as test_net;

#[path = "control_workflows_engine/control_observation_engine.rs"]
mod control_observation_engine;
#[path = "control_workflows_engine/control_preflight_engine.rs"]
mod control_preflight_engine;
#[path = "control_workflows_engine/control_preview_engine.rs"]
mod control_preview_engine;
