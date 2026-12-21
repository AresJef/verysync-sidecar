//! Admin contract tests.

#[path = "common/mock_server.rs"]
pub mod mock_server;
#[path = "common/preferences.rs"]
pub mod preferences;

#[path = "admin_contract/accounts_contract.rs"]
mod accounts_contract;
#[path = "admin_contract/authentication_contract.rs"]
mod authentication_contract;
#[path = "admin_contract/configuration_contract.rs"]
mod configuration_contract;
#[path = "admin_contract/maintenance_contract.rs"]
mod maintenance_contract;
#[path = "admin_contract/preferences_http_contract.rs"]
mod preferences_http_contract;
#[path = "admin_contract/releases.rs"]
mod releases;
#[path = "admin_contract/resources_contract.rs"]
mod resources_contract;
#[path = "admin_contract/upgrades_contract.rs"]
mod upgrades_contract;
