//! Native same-attempt upgrade witnesses. Requests use task-owned loopback peers.
include!("../upgrade_engine/receipt_native/imports.rs");
#[path = "../upgrade_engine/upgrade_process_contracts.rs"]
mod upgrade_process_contracts;

#[path = "../upgrade_engine/receipt_native/fixture.rs"]
mod fixture;
use fixture::*;
#[path = "../upgrade_engine/receipt_native/admission.rs"]
mod admission;
use admission::*;

// Include test entry points in this namespace to preserve libtest and shard names.
include!("../upgrade_engine/receipt_native/partial_archive.rs");
include!("../upgrade_engine/receipt_native/lost_reply.rs");
include!("../upgrade_engine/receipt_native/unanswered.rs");
include!("../upgrade_engine/receipt_native/readiness.rs");
include!("../upgrade_engine/receipt_native/boundaries.rs");
include!("../upgrade_engine/receipt_native/checkpoint.rs");
include!("../upgrade_engine/receipt_native/replacement.rs");
include!("../upgrade_engine/receipt_native/blocked_cli.rs");
