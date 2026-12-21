//! Sync contract tests.

#[path = "common/concurrent_http.rs"]
pub mod concurrent_http;
pub use mock_server::http_wire;
#[path = "common/mock_server.rs"]
pub mod mock_server;
#[path = "common/preferences.rs"]
pub mod preferences;

#[path = "sync_contract/events_contract.rs"]
mod events_contract;
#[path = "sync_contract/file_history_contract.rs"]
mod file_history_contract;
#[path = "sync_contract/files_contract.rs"]
mod files_contract;
#[path = "sync_contract/folder_sync_contract.rs"]
mod folder_sync_contract;
#[path = "sync_contract/local_sync_contract.rs"]
mod local_sync_contract;
#[path = "sync_contract/sync_observation_contract.rs"]
mod sync_observation_contract;
