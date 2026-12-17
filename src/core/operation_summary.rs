//! Small, read-only views of the evidence already held by operation reports.

use std::fmt;

use crate::{Error, ManagementWriteEvidence, OperationCompletion};

/// How far the selected request or native command was sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OperationDispatch {
    /// The selected operation was read-only.
    NotApplicable,
    /// The operation ended before dispatch.
    NotDispatched,
    /// The available record cannot confirm whether the request was sent.
    PossiblyDispatched,
    /// The request reached its transport, or the native helper started.
    Dispatched,
}

/// What the initiating call received for the selected request or command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OperationReply {
    /// There was no modifying request in the selected operation.
    NotApplicable,
    /// No response or native exit was observed.
    Unobserved,
    /// HTTP headers arrived, but the complete bounded reply was not obtained.
    HttpHeaders {
        /// Actual upstream HTTP status.
        status: u16,
    },
    /// The initiating call obtained the entire bounded reply.
    HttpComplete {
        /// Actual upstream HTTP status, when recorded.
        status: Option<u16>,
    },
    /// The initiating call observed the native helper exit.
    ProcessExit {
        /// Exit code when supplied by the operating system.
        code: Option<i32>,
        /// Whether the contained process tree had also exited.
        tree_stopped: bool,
    },
}

impl OperationReply {
    pub(crate) fn http(status: Option<u16>, complete: bool) -> Self {
        if complete {
            Self::HttpComplete { status }
        } else {
            status.map_or(Self::Unobserved, |status| Self::HttpHeaders { status })
        }
    }
}

impl From<ManagementWriteEvidence> for OperationDispatch {
    fn from(write: ManagementWriteEvidence) -> Self {
        if write.dispatched {
            Self::Dispatched
        } else {
            Self::NotDispatched
        }
    }
}

impl From<ManagementWriteEvidence> for OperationReply {
    fn from(write: ManagementWriteEvidence) -> Self {
        Self::http(write.status, write.response_complete)
    }
}

/// The scope of the effect that the report can support.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OperationObservation {
    /// No effect can be verified from the available evidence.
    Unverified,
    /// The report established a condition at the time of a current-state read.
    CurrentState,
    /// The evidence belongs to the original run or owned process. Individual
    /// parts can still be unknown. Check the completion and effect fields.
    OriginalOperation,
}

impl OperationObservation {
    pub(crate) fn current_if(verified: bool) -> Self {
        if verified {
            Self::CurrentState
        } else {
            Self::Unverified
        }
    }
}

/// A safe next step the application can offer without parsing English.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OperationNextStep {
    /// The selected goal has been established.
    Done,
    /// Continue with a read-only check of the original operation, if available.
    ObserveOriginal,
    /// Verify the current state on the trusted target before deciding what to do.
    ReadCurrentState,
    /// Recheck the read credentials or entitlement for the original target.
    CheckReadAccess,
    /// Check the credentials or entitlement for the requested action.
    CheckWriteAccess,
    /// Verify the identity of the selected device or process first.
    VerifyTarget,
    /// Check the selected local destination before writing there again.
    CheckLocalDestination,
    /// Review the report and decide explicitly whether to start a new operation.
    ReviewBeforeNewOperation,
}

impl fmt::Display for OperationNextStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Done => "The selected goal was verified.",
            Self::ObserveOriginal => "Check the original operation before sending another request.",
            Self::ReadCurrentState => {
                "Read the current state on the original device before sending another request."
            }
            Self::CheckReadAccess => {
                "Check your read access, then inspect the current state on the original device."
            }
            Self::CheckWriteAccess => {
                "Check your credentials and permission for the selected action."
            }
            Self::VerifyTarget => {
                "Verify the original device or process before taking further action."
            }
            Self::CheckLocalDestination => {
                "Check the selected local destination before writing there again."
            }
            Self::ReviewBeforeNewOperation => {
                "Review the observed result before starting a new operation."
            }
        })
    }
}

/// A small typed view of one report. Reading it makes no requests and does not
/// copy large domain results. Use the original report for details such as result
/// rows, file digests and private receipts.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct OperationSummary<'a, Effect> {
    /// Dispatch evidence from the initiating call.
    pub dispatch: OperationDispatch,
    /// Reply evidence from the initiating call. Later reads never replace it.
    pub reply: OperationReply,
    /// How far the caller's selected goal has been established.
    pub completion: OperationCompletion,
    /// Whether the effect is a current snapshot or can be tied to the original operation.
    pub observation: OperationObservation,
    /// Small domain-specific facts and any explicitly unverified parts.
    pub effect: Effect,
    /// The original preflight, dispatch, or request error, when separately available.
    pub original_error: Option<&'a Error>,
    /// The verification error, retaining the original typed cause.
    pub observation_error: Option<&'a Error>,
    /// A receipt storage failure. The original effect and this warning can coexist.
    pub persistence_error: Option<&'a Error>,
    /// A suggested next step. The SDK does not execute this action.
    pub next_step: OperationNextStep,
}

pub(crate) fn summarize_management<'a, Effect>(
    write: ManagementWriteEvidence,
    completion: OperationCompletion,
    observation: OperationObservation,
    effect: Effect,
    original_error: Option<&'a Error>,
    observation_error: Option<&'a Error>,
) -> OperationSummary<'a, Effect> {
    let next_step = if observation_error.is_some_and(access_refused) {
        OperationNextStep::CheckReadAccess
    } else if [observation_error, original_error]
        .into_iter()
        .flatten()
        .any(|error| {
            matches!(
                operation_cause(error),
                Error::IdentityMismatch { .. } | Error::FolderIdentityMismatch { .. }
            )
        })
    {
        OperationNextStep::VerifyTarget
    } else if write.response_complete && original_error.is_some_and(access_refused) {
        OperationNextStep::CheckWriteAccess
    } else {
        match completion {
            OperationCompletion::Completed => OperationNextStep::Done,
            OperationCompletion::Unconfirmed
                if observation == OperationObservation::OriginalOperation =>
            {
                OperationNextStep::ObserveOriginal
            }
            OperationCompletion::Unconfirmed => OperationNextStep::ReadCurrentState,
            _ => OperationNextStep::ReviewBeforeNewOperation,
        }
    };
    OperationSummary {
        dispatch: write.into(),
        reply: write.into(),
        completion,
        observation,
        effect,
        original_error,
        observation_error,
        persistence_error: None,
        next_step,
    }
}

pub(crate) fn operation_cause(mut error: &Error) -> &Error {
    while let Error::MutationOutcomeUnknown { source, .. } = error {
        error = source;
    }
    error
}

pub(crate) fn access_refused(error: &Error) -> bool {
    matches!(
        operation_cause(error),
        Error::Authentication { .. } | Error::AccessDenied { .. } | Error::LicenseRequired { .. }
    )
}

#[cfg(test)]
mod api_contract {
    #[test]
    fn core_evidence_is_must_use() {
        for (source, name) in [
            (include_str!("operation_summary.rs"), "OperationSummary"),
            (
                include_str!("control_operation.rs"),
                "PreparedControlOperation",
            ),
            (
                include_str!("../managed/upgrade_receipt.rs"),
                "UpgradeReceipt",
            ),
            (
                include_str!("../managed/restart.rs"),
                "ManagedRestartReport",
            ),
            (include_str!("../admin/preferences.rs"), "PreferenceReport"),
        ] {
            assert!(
                source.contains(&format!("#[must_use]\npub struct {name}")),
                "{name}"
            );
        }
    }
}
