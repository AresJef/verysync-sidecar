//! Shared byte and cardinality ceilings. Byte counts use binary units.

pub(crate) const DEFAULT_RESPONSE_LIMIT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_RESPONSE_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_HEADER_COUNT: usize = 128;
pub(crate) const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
pub(crate) const MAX_RETRY_BUDGETS: usize = 4096;
// Leave room for bursts after retiring at least three quarters of a full table.
pub(crate) const RETRY_BUDGETS_SHRINK_WATERMARK: usize = MAX_RETRY_BUDGETS / 4;

pub(crate) const MAX_TARGET_PATH_BYTES: usize = 32 * 1024;
pub(crate) const MAX_URL_BYTES: usize = 4_096;
pub(crate) const MAX_API_KEY_BYTES: usize = 4_096;
pub(crate) const MIN_REPLACEMENT_API_KEY_BYTES: usize = 20;
// Match the existing sync page size and one-day transfer deadline.
pub(crate) const MAX_PAGE_SIZE: u16 = 1000;
pub(crate) const MAX_PAGE_OFFSET_PRODUCT: u64 = i32::MAX as u64;
pub(crate) const MAX_TIMEOUT_SECS: u64 = 86_400;

pub(crate) const MAX_RESPONSE_DIAGNOSTIC_BYTES: usize = 4 * 1024;
pub(crate) const MAX_BATCH_DIAGNOSTIC_TOTAL_BYTES: usize = 64 * 1024;
pub(crate) const MAX_PROCESS_DIAGNOSTIC_BYTES: usize = 64 * 1024;
pub(crate) const MAX_VERSION_DIAGNOSTIC_BYTES: usize = 256;
pub(crate) const DEFAULT_SAFE_PREVIEW_BYTES: usize = 512;

// Hyper can reject a block before application-level accounting runs.
#[cfg(test)]
pub(crate) const HTTP1_MAX_HEADERS_CONSERVATIVE: usize = 100;

pub(crate) const MIN_EVENT_BYTE_BUDGET: usize = 64 * 1024;
pub(crate) const DEFAULT_EVENT_BYTE_BUDGET: usize = 4 * 1024 * 1024;
pub(crate) const MAX_EVENT_BYTE_BUDGET: usize = 16 * 1024 * 1024;
pub(crate) const MIN_SHARED_RING_BYTES: usize = MIN_EVENT_BYTE_BUDGET;
pub(crate) const DEFAULT_SHARED_RING_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_SHARED_RING_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MIN_LOCAL_SYNC_EVENT_BYTES: usize = MIN_EVENT_BYTE_BUDGET;
pub(crate) const DEFAULT_LOCAL_SYNC_EVENT_BYTES: usize = DEFAULT_EVENT_BYTE_BUDGET;
pub(crate) const MAX_LOCAL_SYNC_EVENT_BYTES: usize = MAX_EVENT_BYTE_BUDGET;

pub(crate) const DEFAULT_SHORT_TASK_CONCURRENCY: usize = 16;
#[cfg(windows)]
pub(crate) const MAX_PINNED_HANDLES: usize = 4096;
#[cfg(unix)]
pub(crate) const MAX_DETACHED_REAPER_SLOTS: usize = 256;

pub(crate) const MAX_STANDARD_RECEIPT_BYTES: usize = 8_192;
pub(crate) const MAX_LOCAL_SYNC_RECEIPT_V1_BYTES: usize = 32 * 1024;
pub(crate) const MAX_LOCAL_SYNC_RECEIPT_V2_BYTES: usize = 448 * 1024;
pub(crate) const MAX_FOLDER_ID_BYTES: usize = 256;
pub(crate) const MAX_MSGPACK_DEPTH: usize = 64;
pub(crate) const MAX_MSGPACK_NODES: usize = 131_072;
pub(crate) const MAX_MSGPACK_ARRAY_LEN: usize = 65_536;
pub(crate) const MAX_MSGPACK_MAP_PAIRS: usize = 65_536;

pub(crate) const MAX_TRUSTED_CERT_COUNT: usize = 64;
pub(crate) const MAX_TRUSTED_CERT_TOTAL_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_RAW_COMPONENTS: usize = 64;
pub(crate) const MAX_RAW_COMPONENTS_BYTES: usize = 8 * 1024;
pub(crate) const MAX_RAW_QUERY_COUNT: usize = 128;
pub(crate) const MAX_RAW_QUERY_BYTES: usize = 16 * 1024;
pub(crate) const MAX_RAW_HEADERS_COUNT: usize = 64;
pub(crate) const MAX_RAW_HEADERS_BYTES: usize = 16 * 1024;
pub(crate) const MAX_RAW_BODY_BYTES: usize = 16 * 1024 * 1024;
#[cfg(feature = "download")]
pub(crate) const MAX_FALLBACK_SOURCES: usize = 16;
pub(crate) const MAX_PREVIEW_SETTINGS: usize = 64;
pub(crate) const MAX_REPLACE_FOLDER_CONFIGURATIONS: usize = 1_024;
pub(crate) const MAX_PATCH_TEXT_BYTES: usize = 1_024;
pub(crate) const MAX_PATCH_ARRAY_ITEMS: usize = 64;
pub(crate) const MAX_PATCH_ALLOWED_TRANSPORTS: usize = 16;
pub(crate) const MAX_PATCH_TOTAL_BYTES: usize = 256 * 1024;
pub(crate) const DEFAULT_INVENTORY_LIMIT: usize = 256;
pub(crate) const MAX_INVENTORY_LIMIT: usize = 1_024;
pub(crate) const MAX_READ_DIR_HARD_CAP: usize = 8_192;
pub(crate) const MAX_BACKUP_PENDING_NAME_BYTES: usize = 16 * 1024 * 1024;

#[test]
fn resource_budgets_match_wire_and_storage_contracts() {
    assert_eq!(
        [DEFAULT_RESPONSE_LIMIT_BYTES, MAX_RESPONSE_LIMIT_BYTES],
        [1 << 20, 32 << 20]
    );
    assert_eq!(
        [
            HTTP1_MAX_HEADERS_CONSERVATIVE,
            MAX_RESPONSE_HEADER_COUNT,
            MAX_RESPONSE_HEADER_BYTES
        ],
        [100, 128, 65536]
    );
    assert_eq!(
        [
            MAX_STANDARD_RECEIPT_BYTES,
            MAX_LOCAL_SYNC_RECEIPT_V1_BYTES,
            MAX_LOCAL_SYNC_RECEIPT_V2_BYTES
        ],
        [8192, 32768, 458752]
    );
    assert_eq!(
        [
            MAX_MSGPACK_DEPTH,
            MAX_MSGPACK_NODES,
            MAX_MSGPACK_ARRAY_LEN,
            MAX_MSGPACK_MAP_PAIRS
        ],
        [64, 131072, 65536, 65536]
    );
    assert_eq!(
        [
            DEFAULT_EVENT_BYTE_BUDGET,
            DEFAULT_SHARED_RING_BYTES,
            DEFAULT_LOCAL_SYNC_EVENT_BYTES
        ],
        [4 << 20, 8 << 20, 4 << 20]
    );
}
