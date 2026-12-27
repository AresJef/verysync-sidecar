//! Event streams, synchronization and local jobs.
pub(crate) mod events;
pub(crate) mod local_sync;
pub(crate) mod local_sync_events;
pub(crate) mod local_sync_workflows;
pub(crate) mod sync_observation;

pub use crate::events::EngineEvent;
pub use crate::events::EventCursor;
pub use crate::events::EventFilter;
pub use crate::events::EventGap;
pub use crate::events::EventGapReason;
pub use crate::events::EventKind;
pub(crate) use crate::events::EventOptions;
pub use crate::events::EventSource;
pub use crate::events::EventStreamItem;
pub use crate::events::EventSubscription;
pub use crate::local_sync::CreateLocalSyncJob;
pub use crate::local_sync::LocalSyncAction;
pub use crate::local_sync::LocalSyncActionRange;
pub use crate::local_sync::LocalSyncActionResult;
pub use crate::local_sync::LocalSyncCalendarRule;
pub use crate::local_sync::LocalSyncCalendarRuleInfo;
pub use crate::local_sync::LocalSyncConfiguration;
pub use crate::local_sync::LocalSyncConflictPolicy;
pub use crate::local_sync::LocalSyncConflictResolution;
pub use crate::local_sync::LocalSyncConflictSide;
pub use crate::local_sync::LocalSyncControlReceipt;
pub use crate::local_sync::LocalSyncHealth;
pub use crate::local_sync::LocalSyncHistory;
pub use crate::local_sync::LocalSyncHistoryRecord;
pub use crate::local_sync::LocalSyncJob;
pub use crate::local_sync::LocalSyncJobId;
pub use crate::local_sync::LocalSyncJobPatch;
pub use crate::local_sync::LocalSyncJobRemoval;
pub use crate::local_sync::LocalSyncJobUpdate;
pub use crate::local_sync::LocalSyncMarkerRepair;
pub use crate::local_sync::LocalSyncMode;
pub use crate::local_sync::LocalSyncOperation;
pub use crate::local_sync::LocalSyncOperationControl;
pub use crate::local_sync::LocalSyncOperationId;
pub use crate::local_sync::LocalSyncPreview;
pub use crate::local_sync::LocalSyncPreviewId;
pub use crate::local_sync::LocalSyncProgress;
pub use crate::local_sync::LocalSyncRun;
pub use crate::local_sync::LocalSyncRunId;
pub use crate::local_sync::LocalSyncSchedule;
pub use crate::local_sync::LocalSyncSelection;
pub use crate::local_sync::LocalSyncSelectionSummary;
pub use crate::local_sync::LocalSyncStatus;
pub use crate::local_sync::LocalSyncSummary;
pub use crate::local_sync::StorageDirectory;
pub use crate::local_sync::StorageEndpoint;
pub use crate::local_sync::StorageEntry;
pub use crate::local_sync::StorageProbe;
pub use crate::local_sync::StorageProtocol;
pub use crate::local_sync::{
    EventBuffer, EventByteBudget, EventStreamPolicy, LocalSyncEventWait, LocalSyncWatchPolicy,
    ManagementEventSource, OffsetPage, ScheduleTimezone,
};
pub use crate::local_sync::{
    NativeTimeoutOverride, SftpPrivateKey, StorageBackend, StorageRemoteUri, StorageTarget,
};
pub use crate::local_sync_events::LocalSyncEvent;
pub use crate::local_sync_events::LocalSyncEventBatch;
pub use crate::local_sync_events::LocalSyncEventCancellation;
pub use crate::local_sync_events::LocalSyncEventCursor;
pub use crate::local_sync_events::LocalSyncEventGap;
pub use crate::local_sync_events::LocalSyncEventOptions;
pub use crate::local_sync_events::LocalSyncEventStreamItem;
pub use crate::local_sync_events::LocalSyncEventSubscription;
pub use crate::local_sync_workflows::LocalSyncConflictReport;
pub use crate::local_sync_workflows::LocalSyncPreviewReport;
pub use crate::local_sync_workflows::LocalSyncRegistrationChange;
pub use crate::local_sync_workflows::LocalSyncRegistrationChangeReport;
pub use crate::local_sync_workflows::LocalSyncRegistrationOutcome;
pub use crate::local_sync_workflows::LocalSyncRegistrationReport;
pub use crate::local_sync_workflows::LocalSyncRepairAction;
pub use crate::local_sync_workflows::LocalSyncRepairReply;
pub use crate::local_sync_workflows::LocalSyncRepairReport;
pub use crate::local_sync_workflows::LocalSyncRunControlOutcome;
pub use crate::local_sync_workflows::LocalSyncRunControlReport;
pub use crate::local_sync_workflows::LocalSyncRunEffect;
pub use crate::local_sync_workflows::LocalSyncRunOutcome;
pub use crate::local_sync_workflows::LocalSyncRunReceipt;
pub use crate::local_sync_workflows::LocalSyncRunReport;
pub use crate::local_sync_workflows::LocalSyncWorkflowOptions;
pub use crate::sync_observation::CompletionSnapshot;
pub use crate::sync_observation::DeviceStatistics;
pub use crate::sync_observation::FileDownloadProgress;
pub use crate::sync_observation::FolderDownloadProgress;
pub use crate::sync_observation::FolderErrorPage;
pub use crate::sync_observation::FolderStatistics;
pub use crate::sync_observation::FolderSyncError;
pub use crate::sync_observation::IndexBrowseOptions;
pub use crate::sync_observation::IndexFileAvailability;
pub use crate::sync_observation::IndexFileInfo;
pub use crate::sync_observation::IndexFileMetadata;
pub use crate::sync_observation::IndexFileSignature;
pub use crate::sync_observation::IndexTree;
pub use crate::sync_observation::IndexTreeEntry;
pub use crate::sync_observation::LastFileObservation;
pub use crate::sync_observation::ListPage;
pub use crate::sync_observation::NeedPage;
pub use crate::sync_observation::SyncFile;
pub use crate::sync_observation::SyncFileKind;
pub use crate::sync_observation::SyncFilePage;

crate::internal::redact::private_debug!(SyncClient<'_>, LocalSyncClient<'_>);

/// Borrowed sync operations sharing the connection and mutation lock.
#[derive(Clone, Copy)]
pub struct SyncClient<'a>(pub(crate) &'a crate::Client);

/// Borrowed local sync operations sharing the connection and mutation lock.
#[derive(Clone, Copy)]
pub struct LocalSyncClient<'a>(pub(crate) &'a crate::Client);
