//! A matching readback alone cannot prove that a dispatched PATCH succeeded.
use verysync_sidecar::{admin::PreferenceReport, OperationCompletion};

/// Require a successful PATCH or verified no-op and a complete readback.
#[track_caller]
pub fn assert_completed(report: &PreferenceReport) {
    assert!(report.original.is_ok(), "{report:?}");
    assert!(report.observation_error.is_none(), "{report:?}");
    assert_eq!(
        report.completion(),
        OperationCompletion::Completed,
        "{report:?}"
    );
    assert!(report.current.is_some(), "{report:?}");
}
