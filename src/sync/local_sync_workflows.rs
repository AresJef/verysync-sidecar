//! Bounded, application-owned Local Sync operation receipts and results.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::{
    operation_summary::access_refused, DeviceId, Error, LocalSyncAction, LocalSyncActionResult,
    LocalSyncJob, LocalSyncJobId, LocalSyncOperation, LocalSyncPreview, LocalSyncPreviewId,
    LocalSyncRun, LocalSyncRunId, LocalSyncSummary, ManagementWriteEvidence, OperationCompletion,
    OperationDispatch, OperationNextStep, OperationObservation, OperationOptions, OperationReply,
    OperationSummary, Result,
};

/// Apply one change to a reviewed exact Local Sync registration.
#[non_exhaustive]
pub enum LocalSyncRegistrationChange<'a> {
    /// Update explicitly selected job settings.
    Update {
        /// Reviewed job and endpoints.
        expected: &'a LocalSyncJob,
        /// Exact fields to change.
        patch: &'a crate::LocalSyncJobPatch,
    },
    /// Remove the reviewed registration while keeping its ordinary files.
    Remove(&'a LocalSyncJob),
}

/// A Local Sync registration change and separately observed current state.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct LocalSyncRegistrationChangeReport {
    /// Original PUT or DELETE dispatch facts.
    pub write: ManagementWriteEvidence,
    /// Original result. An empty reply means the registration already matched.
    pub original: Result<Option<crate::ResponseDiagnostic>>,
    /// Whether the exact job ID is currently registered on the original engine.
    pub registration_present: Option<bool>,
    /// Whether the selected update fields match, when applicable.
    pub requested_fields_match: Option<bool>,
    /// Actual current registration, when available.
    pub current: Option<LocalSyncJob>,
    /// Why the registration could not be independently checked after submission.
    pub observation_error: Option<Error>,
    pub(crate) remove: bool,
}

impl LocalSyncRegistrationChangeReport {
    /// Read current registration presence and the original write. Inspect file effects separately.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, Option<bool>> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(self.registration_present.is_some()),
            self.registration_present,
            self.original.as_ref().err(),
            self.observation_error.as_ref(),
        )
    }

    /// Classify the selected registration change without inferring file effects.
    pub fn completion(&self) -> OperationCompletion {
        let matches = if self.remove {
            self.registration_present.map(|present| !present)
        } else {
            self.requested_fields_match
        };
        match matches {
            Some(true) => OperationCompletion::Completed,
            Some(false) => OperationCompletion::GoalNotMet,
            None if !self.write.dispatched
                || (self.write.response_complete
                    && matches!(
                        self.original,
                        Err(Error::Authentication { .. }
                            | Error::AccessDenied { .. }
                            | Error::LicenseRequired { .. })
                    )) =>
            {
                OperationCompletion::GoalNotMet
            }
            None => OperationCompletion::Unconfirmed,
        }
    }
}

/// One explicit repair for a reviewed and quiescent Local Sync job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocalSyncRepairAction {
    /// Rebuild the native safety markers.
    RebuildMarkers,
    /// Replace the incompatible two-way baseline and return a new preview.
    RecoverBaseline,
}

/// A recognized native response from one Local Sync repair.
#[derive(Debug)]
#[non_exhaustive]
pub enum LocalSyncRepairReply {
    /// The native engine acknowledged the marker rebuild.
    MarkersAcknowledged,
    /// The engine identified the replacement preview.
    BaselinePreview(LocalSyncPreview),
}

/// Original repair response and current observations for the reviewed job.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct LocalSyncRepairReport {
    /// Dispatch and response evidence for the original repair.
    pub write: ManagementWriteEvidence,
    /// Recognized original response, or its failure and underlying reason.
    pub original: Result<LocalSyncRepairReply>,
    /// Current state for the original job.
    pub status: Option<crate::LocalSyncStatus>,
    /// Current baseline-recovery preview, if available.
    pub preview: Option<LocalSyncPreview>,
    /// Why the selected operation could not be verified after submission.
    pub observation_error: Option<Error>,
}

impl LocalSyncRepairReport {
    /// Classify the available native acknowledgement and readback.
    /// Check marker files and storage separately, and review a baseline
    /// preview before any subsequent file execution.
    pub fn completion(&self) -> OperationCompletion {
        match (&self.original, &self.status, &self.preview) {
            (Ok(LocalSyncRepairReply::MarkersAcknowledged), Some(_), _) => {
                OperationCompletion::Completed
            }
            (Ok(LocalSyncRepairReply::BaselinePreview(original)), Some(_), Some(current))
                if original.id == current.id && original.operation_id == current.operation_id =>
            {
                OperationCompletion::Completed
            }
            (Ok(_), Some(_), _) => OperationCompletion::PartiallyCompleted,
            (
                Err(
                    Error::Authentication { .. }
                    | Error::AccessDenied { .. }
                    | Error::LicenseRequired { .. },
                ),
                _,
                _,
            ) if self.write.response_complete => OperationCompletion::GoalNotMet,
            _ if !self.write.dispatched => OperationCompletion::GoalNotMet,
            _ => OperationCompletion::Unconfirmed,
        }
    }
}

/// Observed outcome of one command for a selected Local Sync run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LocalSyncRunControlOutcome {
    /// The requested state was already observed before writing.
    AlreadyMatched,
    /// Readback showed the requested state for the original run.
    Observed,
    /// The original run ended without reaching the selected state.
    EndedWithoutGoal,
    /// The command was not dispatched.
    NotSubmitted,
    /// The endpoint sent a complete authorization refusal.
    Rejected,
    /// The SDK could not establish the final state of the original run.
    Unconfirmed,
}

/// One Local Sync control request and evidence from the exact, selected run.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct LocalSyncRunControlReport {
    /// Selected job identifier.
    pub job: crate::LocalSyncJobId,
    /// The native operation selected by the caller.
    pub operation: crate::LocalSyncOperationId,
    /// The execution associated with that operation.
    pub run: crate::LocalSyncRunId,
    /// Pause, resume, or explicit cancellation of the native operation.
    pub control: crate::LocalSyncOperationControl,
    /// Final status of the requested goal.
    pub outcome: LocalSyncRunControlOutcome,
    /// Dispatch and reply details for any original write.
    pub write: ManagementWriteEvidence,
    /// Initial acknowledgement or error. The already-satisfied path has no write.
    pub original: Result<()>,
    /// Latest verified status belonging to the same selected operation.
    pub observed: Option<crate::LocalSyncStatus>,
    /// Native run readback associated with the confirmed observation.
    pub observed_run: Option<LocalSyncRun>,
    /// Why subsequent observation stopped without obtaining a final result.
    pub observation_error: Option<crate::Error>,
}

impl LocalSyncRunControlReport {
    /// Read the command acknowledgement and the latest status of the original run.
    pub fn operation_summary(&self) -> OperationSummary<'_, LocalSyncRunControlOutcome> {
        use crate::operation_summary::summarize_management;
        summarize_management(
            self.write,
            self.completion(),
            if self.observed.is_some() {
                OperationObservation::OriginalOperation
            } else {
                OperationObservation::Unverified
            },
            self.outcome,
            self.original.as_ref().err(),
            self.observation_error.as_ref(),
        )
    }

    /// Classify the selected operation state. Inspect destination files separately
    /// to check effects that were in flight.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            LocalSyncRunControlOutcome::AlreadyMatched | LocalSyncRunControlOutcome::Observed => {
                OperationCompletion::Completed
            }
            LocalSyncRunControlOutcome::EndedWithoutGoal
            | LocalSyncRunControlOutcome::NotSubmitted
            | LocalSyncRunControlOutcome::Rejected => OperationCompletion::GoalNotMet,
            LocalSyncRunControlOutcome::Unconfirmed => OperationCompletion::Unconfirmed,
        }
    }
}

/// The original conflict-resolution reply and the replacement plan's state.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct LocalSyncConflictReport {
    /// One explicit plan change, when needed.
    pub write: ManagementWriteEvidence,
    /// The replacement acknowledged by VerySync, a refusal, or an unknown
    /// result. The inner value is empty when the selection was already clear.
    pub original: Result<Option<LocalSyncPreview>>,
    /// Unresolved conflicts selected by path in the reviewed preview.
    pub selected_before: Option<u64>,
    /// The current replacement preview that matches the original acknowledgement.
    pub replacement: Option<LocalSyncPreview>,
    /// Unresolved conflicts still selected in the replacement.
    pub selected_remaining: Option<u64>,
    /// All unresolved conflicts in the replacement, including outside the selection.
    pub all_remaining: Option<u64>,
    /// Failure validating the replacement after the original modification.
    pub observation_error: Option<crate::Error>,
}

impl LocalSyncConflictReport {
    /// Classify the selected conflicts. The plan still needs explicit execution.
    pub fn completion(&self) -> OperationCompletion {
        match (
            self.write.dispatched,
            &self.original,
            self.selected_remaining,
        ) {
            (false, Ok(None), _) if self.selected_before == Some(0) => {
                OperationCompletion::Completed
            }
            (_, Ok(Some(_)), Some(0)) => OperationCompletion::Completed,
            (_, Ok(Some(_)), Some(left)) if self.selected_before.is_some_and(|old| left < old) => {
                OperationCompletion::PartiallyCompleted
            }
            (false, _, _) | (_, Ok(Some(_)), Some(_)) => OperationCompletion::GoalNotMet,
            _ => OperationCompletion::Unconfirmed,
        }
    }
}

/// A shared deadline and explicit result limits for a Local Sync workflow.
#[derive(Clone, Debug)]
pub struct LocalSyncWorkflowOptions {
    pub(crate) operation: OperationOptions,
    pub(crate) max_results: u64,
    pub(crate) page_size: u16,
}

impl LocalSyncWorkflowOptions {
    /// Select the maximum number of records to retain, up to 50,000.
    /// A run that requires a larger result set is refused before submission.
    pub fn new(max_results: u64, operation: OperationOptions) -> Self {
        Self {
            operation,
            max_results,
            page_size: 100,
        }
    }

    /// Select a native page size from 1 through 1,000. Smaller pages are
    /// useful for management connections with a small response bound.
    pub fn page_size(mut self, page_size: u16) -> Self {
        self.page_size = page_size;
        self
    }

    pub(crate) fn verify_limits(&self) -> Result<()> {
        if !(1..=50_000).contains(&self.max_results) || !(1..=1000).contains(&self.page_size) {
            return Err(crate::local_sync::invalid(
                "Local Sync workflow record or page bound is outside its supported range",
            ));
        }
        Ok(())
    }
}

/// The evidence available after one Local Sync execution or observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LocalSyncRunOutcome {
    /// The SDK verified the terminal run and all of its action results.
    Completed,
    /// The exact run has some completed actions but other actions or checks remain.
    PartiallyCompleted,
    /// The terminal run reports failed or skipped work, with no completed actions.
    Failed,
    /// The original run reported cancellation. Some actions may have completed.
    Cancelled,
    /// The workflow ended before submitting a run.
    NotSubmitted,
    /// The selected endpoint returned a complete authentication or license refusal.
    Rejected,
    /// The original run or its result cannot be established from available evidence.
    Unconfirmed,
}

const LEGACY_RECEIPT_BYTES: usize = 32 * 1024;
// 10,000 ranges with two 20-digit endpoints, plus the escaped bounded IDs.
const RECEIPT_BYTES: usize = 448 * 1024;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptSelection {
    pub(crate) all: bool,
    pub(crate) ranges: Vec<[u64; 2]>,
}

impl ReceiptSelection {
    fn count(&self, preview_count: u64) -> Option<u64> {
        if self.ranges.len() > 10_000 || self.ranges.windows(2).any(|pair| pair[0][1] >= pair[1][0])
        {
            return None;
        }
        let covered = self
            .ranges
            .iter()
            .try_fold(0_u64, |total, &[first, last]| {
                if first > last || last >= preview_count {
                    return None;
                }
                total.checked_add(last - first + 1)
            })?;
        if self.all {
            preview_count.checked_sub(covered)
        } else {
            Some(covered)
        }
    }

    pub(crate) fn contains(&self, action: u64) -> bool {
        let index = self.ranges.partition_point(|range| range[1] < action);
        let in_range = self
            .ranges
            .get(index)
            .is_some_and(|range| range[0] <= action);
        self.all != in_range
    }
}

/// An application-owned reference to one acknowledged run. Store the encoded
/// form in a private location. It contains IDs but no credentials or authority
/// to submit another run. A later observer uses an independently selected client.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[must_use]
pub struct LocalSyncRunReceipt {
    pub(crate) schema: u16,
    pub(crate) device: DeviceId,
    pub(crate) version_sha256: [u8; 32],
    pub(crate) job: LocalSyncJobId,
    pub(crate) preview: LocalSyncPreviewId,
    pub(crate) run: LocalSyncRunId,
    pub(crate) started: String,
    pub(crate) selection_count: u64,
    pub(crate) preview_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) selection: Option<ReceiptSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) generation_sha256: Option<[u8; 32]>,
}

impl LocalSyncRunReceipt {
    /// The acknowledged job.
    pub fn job(&self) -> &LocalSyncJobId {
        &self.job
    }
    /// The preview the caller authorized.
    pub fn preview(&self) -> &LocalSyncPreviewId {
        &self.preview
    }
    /// The exact acknowledged run.
    pub fn run(&self) -> &LocalSyncRunId {
        &self.run
    }

    /// Encode a bounded, versioned reference for private persistence.
    ///
    /// A new version-2 receipt carries the original selection as ranges.
    /// A decoded version-1 receipt can still be encoded in its original format.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.verify()?;
        let bytes = serde_json::to_vec(self).map_err(|_| {
            crate::local_sync::invalid("could not encode the Local Sync run receipt")
        })?;
        self.verify_size(bytes.len())?;
        Ok(bytes)
    }

    /// Read a version-1 or version-2 receipt. Version 1 retained counts only.
    /// A subset of a preview cannot be confirmed from a version-1 receipt.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > RECEIPT_BYTES {
            return Err(crate::local_sync::invalid(
                "the Local Sync run receipt exceeds its size limit",
            ));
        }
        let receipt: Self = serde_json::from_slice(bytes).map_err(|_| {
            crate::local_sync::invalid("the Local Sync run receipt has an invalid format")
        })?;
        receipt.verify_size(bytes.len())?;
        receipt.verify()?;
        Ok(receipt)
    }

    fn verify_size(&self, size: usize) -> Result<()> {
        let limit = if self.schema == 1 {
            LEGACY_RECEIPT_BYTES
        } else {
            RECEIPT_BYTES
        };
        if size > limit {
            return Err(crate::local_sync::invalid(
                "the Local Sync run receipt exceeds its size limit",
            ));
        }
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<()> {
        let scope = match (self.schema, &self.selection) {
            (1, None) => self.generation_sha256.is_none(),
            (2, Some(scope)) => scope.count(self.preview_count) == Some(self.selection_count),
            _ => false,
        };
        if !scope
            || !(1..=50_000).contains(&self.selection_count)
            || self.selection_count > self.preview_count
            || crate::timestamps::parse_rfc3339(&self.started).is_none()
        {
            return Err(crate::local_sync::invalid(
                "the Local Sync run receipt has unsupported version or fields",
            ));
        }
        Ok(())
    }

    pub(crate) fn selection_known(&self) -> bool {
        self.selection.is_some() || self.selection_count == self.preview_count
    }
}

impl fmt::Debug for LocalSyncRunReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSyncRunReceipt")
            .field("schema", &self.schema)
            .field("selection_count", &self.selection_count)
            .finish_non_exhaustive()
    }
}

/// Original response and observed effects of one exact Local Sync execution.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct LocalSyncRunReport {
    /// The available terminal classification.
    pub outcome: LocalSyncRunOutcome,
    /// Dispatch and response facts from this invocation. A read-only observation has no dispatch.
    pub write: ManagementWriteEvidence,
    /// The acknowledgement or original error. A read-only observation leaves this unset.
    pub initial: Option<Result<LocalSyncRun>>,
    /// Reference to the one identified run, when available.
    pub receipt: Option<LocalSyncRunReceipt>,
    /// Terminal snapshot only after its match to the acknowledged run is verified.
    pub terminal: Option<LocalSyncRun>,
    /// Counts for the selected work when the native summary covers the
    /// exclusions. The native summary can count unselected actions as skipped.
    pub selected_summary: Option<LocalSyncSummary>,
    /// Action rows checked for the acknowledged run after each page was read.
    /// If a page's origin cannot be confirmed, this keeps only rows from
    /// earlier verified pages. A legacy subset receipt can show native rows
    /// without proving original selection membership.
    pub results: Vec<LocalSyncActionResult>,
    pub(crate) verified_completed: u64,
    /// The observation error, including an expired deadline or replaced run.
    pub observation_error: Option<Error>,
    /// Failure saving the acknowledged run to caller-owned storage.
    /// The receipt and verified effects remain available to the caller.
    pub persistence_error: Option<Error>,
}

/// Verified work and the remaining verification boundary for a Local Sync run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LocalSyncRunEffect {
    /// The available outcome for the identified run.
    pub outcome: LocalSyncRunOutcome,
    /// Successful actions verified as members of the original selection.
    pub verified_completed: u64,
    /// Number of rows checked for the original run. Older receipts may not
    /// establish selection membership for these rows.
    pub observed_rows: usize,
    /// Whether the observed terminal snapshot was verified for the original run.
    pub terminal_verified: bool,
}

impl Default for LocalSyncRunReport {
    fn default() -> Self {
        Self {
            outcome: LocalSyncRunOutcome::NotSubmitted,
            write: Default::default(),
            initial: None,
            receipt: None,
            terminal: None,
            selected_summary: None,
            results: Vec::new(),
            verified_completed: 0,
            observation_error: None,
            persistence_error: None,
        }
    }
}

impl LocalSyncRunReport {
    /// Give a summary of native action results. Independent file delivery checks
    /// can still be required by the caller after the engine finishes.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            LocalSyncRunOutcome::Completed => OperationCompletion::Completed,
            LocalSyncRunOutcome::PartiallyCompleted => OperationCompletion::PartiallyCompleted,
            LocalSyncRunOutcome::Cancelled if self.verified_completed > 0 => {
                OperationCompletion::PartiallyCompleted
            }
            LocalSyncRunOutcome::Unconfirmed => OperationCompletion::Unconfirmed,
            _ => OperationCompletion::GoalNotMet,
        }
    }

    /// Read the original request and exact-run evidence without making any calls.
    /// To recover details, use the existing receipt and read-only observer.
    pub fn operation_summary(&self) -> OperationSummary<'_, LocalSyncRunEffect> {
        let original_error = self
            .initial
            .as_ref()
            .and_then(|result| result.as_ref().err());
        let observation_error = self.observation_error.as_ref();
        let observation = if self.terminal.is_some() || !self.results.is_empty() {
            OperationObservation::OriginalOperation
        } else {
            OperationObservation::Unverified
        };
        let next_step = match self.outcome {
            LocalSyncRunOutcome::Completed => OperationNextStep::Done,
            _ if observation_error.is_some_and(access_refused) => {
                OperationNextStep::CheckReadAccess
            }
            LocalSyncRunOutcome::Rejected => OperationNextStep::CheckWriteAccess,
            _ if matches!(observation_error, Some(Error::IdentityMismatch { .. })) => {
                OperationNextStep::VerifyTarget
            }
            LocalSyncRunOutcome::Unconfirmed | LocalSyncRunOutcome::PartiallyCompleted
                if self.receipt.is_some() && observation_error.is_some() =>
            {
                OperationNextStep::ObserveOriginal
            }
            LocalSyncRunOutcome::Unconfirmed => OperationNextStep::ReadCurrentState,
            _ => OperationNextStep::ReviewBeforeNewOperation,
        };
        let (dispatch, reply) = if self.initial.is_none() && self.receipt.is_some() {
            (
                OperationDispatch::NotApplicable,
                OperationReply::NotApplicable,
            )
        } else {
            (self.write.into(), self.write.into())
        };
        OperationSummary {
            dispatch,
            reply,
            completion: self.completion(),
            observation,
            effect: LocalSyncRunEffect {
                outcome: self.outcome,
                verified_completed: self.verified_completed,
                observed_rows: self.results.len(),
                terminal_verified: self.terminal.is_some(),
            },
            original_error,
            observation_error,
            persistence_error: self.persistence_error.as_ref(),
            next_step,
        }
    }
}

impl fmt::Display for LocalSyncRunReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self.outcome {
            LocalSyncRunOutcome::Completed => "VerySync completed the selected run and its action results were verified.",
            LocalSyncRunOutcome::PartiallyCompleted if self.observation_error.is_some() => {
                let noun = if self.verified_completed == 1 { "action" } else { "actions" };
                write!(f, "Verified {} successful selected {noun}. ", self.verified_completed)?;
                "The remaining actions could not be fully verified. Check this run's results before submitting it again."
            }
            LocalSyncRunOutcome::PartiallyCompleted => "Some selected actions succeeded. Check the results for any failed or unverified actions.",
            LocalSyncRunOutcome::Failed => "The selected run ended with unsuccessful actions. Review the action results.",
            LocalSyncRunOutcome::Cancelled => "VerySync reports that the selected run was cancelled. Review the actions it already performed.",
            LocalSyncRunOutcome::NotSubmitted => "The call ended before submitting the Local Sync run.",
            LocalSyncRunOutcome::Rejected => "VerySync declined the run. Check the selected job's permissions and license.",
            LocalSyncRunOutcome::Unconfirmed if self.receipt.is_some() && self.observation_error.is_some() =>
                "No successful selected actions were verified. Check this run's results before submitting it again.",
            LocalSyncRunOutcome::Unconfirmed => "The selected run could not be fully verified. Check the action results for this run before submitting another execution.",
        };
        f.write_str(text)?;
        if let Some(summary) = &self.selected_summary {
            write!(
                f,
                " Among selected actions, VerySync reports {} completed, {} failed and {} skipped.",
                summary.completed, summary.failed, summary.skipped
            )?;
        } else if let Some(run) = &self.terminal {
            write!(
                f,
                " VerySync's summary for the full preview reports {} completed, {} failed and {} skipped.",
                run.summary.completed, run.summary.failed, run.summary.skipped
            )?;
        }
        if let Some(Error::InvalidConfiguration { reason }) = &self.observation_error {
            write!(f, " The check stopped because {reason}.")?;
        }
        if self.outcome == LocalSyncRunOutcome::NotSubmitted {
            if let Some(Err(source)) = &self.initial {
                write!(f, " {source}")?;
            }
        }
        if self.persistence_error.is_some() {
            f.write_str(" The application could not save the original run receipt. Keep the receipt from this report for a later read.")?;
        }
        Ok(())
    }
}

/// One preview operation, its proven identity and its inspected action pages.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct LocalSyncPreviewReport {
    /// Dispatch and completeness of the single preview request.
    pub write: ManagementWriteEvidence,
    /// Original acknowledgement or error.
    pub initial: Result<LocalSyncOperation>,
    /// The exact produced preview, when it could be established.
    pub preview: Option<LocalSyncPreview>,
    /// Action rows already checked against the identified preview.
    pub actions: Vec<LocalSyncAction>,
    /// A failure to observe the preview or obtain all its action rows.
    pub observation_error: Option<Error>,
}

impl LocalSyncPreviewReport {
    /// Summarize the preview readback. This workflow executes no file actions.
    pub fn completion(&self) -> OperationCompletion {
        if self.preview.is_some() {
            if self.observation_error.is_none() {
                OperationCompletion::Completed
            } else {
                OperationCompletion::PartiallyCompleted
            }
        } else if self.write.dispatched {
            OperationCompletion::Unconfirmed
        } else {
            OperationCompletion::GoalNotMet
        }
    }
}

/// What the SDK verified about the requested Local Sync job registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LocalSyncRegistrationOutcome {
    /// The acknowledged new job matches the requested registration.
    CurrentMatches,
    /// An unanswered request was followed by one new job matching all requested fields.
    MatchingNewRegistrationObserved,
    /// The acknowledged job's latest settings differ from the requested values.
    CurrentDiffers,
    /// The operation stopped before attempting job creation.
    NotSubmitted,
    /// The endpoint returned a complete refusal for job creation.
    Rejected,
    /// The SDK could not identify one matching new registration.
    Unconfirmed,
}

/// Evidence from one Local Sync job creation. Automatic triggers can run
/// independently once their settings are saved.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct LocalSyncRegistrationReport {
    /// What the SDK verified about the selected job.
    pub outcome: LocalSyncRegistrationOutcome,
    /// Dispatch and completeness of the single optional changing request.
    pub write: ManagementWriteEvidence,
    /// The original acknowledged job or the original error.
    pub original: Result<LocalSyncJob>,
    /// A current matching job or a directly identified job with different settings.
    pub observed: Option<LocalSyncJob>,
    /// A read failure, or why the available jobs could not be reconciled.
    pub observation_error: Option<Error>,
}

impl LocalSyncRegistrationReport {
    /// Read whether the selected registration was found. Scheduling and file effects are separate.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, LocalSyncRegistrationOutcome> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(self.observed.is_some()),
            self.outcome,
            self.original.as_ref().err(),
            self.observation_error.as_ref(),
        )
    }

    /// Summarize registration only. Runtime automation and file effects have
    /// their own evidence.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            LocalSyncRegistrationOutcome::CurrentMatches
            | LocalSyncRegistrationOutcome::MatchingNewRegistrationObserved => {
                OperationCompletion::Completed
            }
            LocalSyncRegistrationOutcome::Unconfirmed => OperationCompletion::Unconfirmed,
            _ => OperationCompletion::GoalNotMet,
        }
    }
}

impl fmt::Display for LocalSyncRegistrationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.outcome {
            LocalSyncRegistrationOutcome::CurrentMatches => "The acknowledged Local Sync job has the requested settings.",
            LocalSyncRegistrationOutcome::MatchingNewRegistrationObserved => "One new Local Sync job has the requested settings. The original reply remains unconfirmed.",
            LocalSyncRegistrationOutcome::CurrentDiffers => "The acknowledged Local Sync job reports different settings.",
            LocalSyncRegistrationOutcome::NotSubmitted => "The call ended before submitting the Local Sync job.",
            LocalSyncRegistrationOutcome::Rejected => "VerySync declined this Local Sync job. Check the permissions and license for the selected device.",
            LocalSyncRegistrationOutcome::Unconfirmed => "The new Local Sync job could not be identified. Check existing jobs before submitting another registration.",
        })?;
        if self.outcome == LocalSyncRegistrationOutcome::NotSubmitted {
            if let Err(source) = &self.original {
                write!(f, " {source}")?;
            }
        }
        Ok(())
    }
}
