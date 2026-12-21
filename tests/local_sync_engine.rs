//! Local sync engine tests.

#[path = "common/isolated_case_child.rs"]
mod isolated_case_child;
#[path = "common/lifecycle.rs"]
pub mod lifecycle;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/private_peer_process.rs"]
pub mod private_peer_process;
#[path = "common/storage_diagnostic.rs"]
mod storage_diagnostic;
#[path = "common/storage_service.rs"]
mod storage_service;
#[path = "common/net.rs"]
pub mod test_net;
#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "local_sync_engine/local_sync_advanced_engine.rs"]
mod local_sync_advanced_engine;
#[path = "local_sync_engine/local_sync_automation_engine.rs"]
mod local_sync_automation_engine;
#[path = "local_sync_engine/local_sync_configuration_engine.rs"]
mod local_sync_configuration_engine;
#[path = "local_sync_engine/local_sync_engine.rs"]
mod local_sync_engine;
#[path = "local_sync_engine/local_sync_protocol_advanced_engine.rs"]
mod local_sync_protocol_advanced_engine;
#[path = "local_sync_engine/local_sync_protocol_engine.rs"]
mod local_sync_protocol_engine;
#[path = "local_sync_engine/local_sync_repair_engine.rs"]
mod local_sync_repair_engine;
#[path = "local_sync_engine/local_sync_runtime_engine.rs"]
mod local_sync_runtime_engine;
use storage_service::private_fixture_directory;
