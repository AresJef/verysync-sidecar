//! Files engine tests.

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/preferences.rs"]
pub mod preferences;
#[path = "common/resource_fixture.rs"]
mod resource_fixture;
#[path = "common/net.rs"]
pub mod test_net;

#[path = "files_engine/file_mutation_engine.rs"]
mod file_mutation_engine;
#[path = "files_engine/files_engine.rs"]
mod files_engine;
