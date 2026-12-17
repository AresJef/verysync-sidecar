//! Test-side receipt retention for a private, selected download.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    error::Error as StdError,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use verysync_sidecar::{
    files::VerifiedDownloadReport, operation::OperationDiagnosticCause,
    operation::OperationDiagnostics, Error,
};

const MAX_ROW_BYTES: usize = 24 * 1024;
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

pub struct DownloadAttempt<'a> {
    pub operation: &'a str,
    pub phase: &'a str,
    pub file: &'a str,
    pub budget: Duration,
}

impl DownloadAttempt<'_> {
    pub fn record_start(&self, journal: &mut File) -> io::Result<()> {
        persist(
            journal,
            &json!({
                "kind": "download_start", "operation": self.operation, "phase": self.phase,
                "file": self.file, "budget_ms": self.budget.as_millis(), "unix_ns": unix_ns(),
            }),
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the test callers' explicit receipt inputs."
    )]
    pub fn record_end(
        &self,
        journal: &mut File,
        elapsed: Duration,
        result: &verysync_sidecar::Result<VerifiedDownloadReport>,
        diagnostics: &OperationDiagnostics,
        destination: &Path,
        service_requests: Option<&[Value]>,
        sentinel_preserved: Option<bool>,
    ) -> io::Result<Value> {
        let report = result.as_ref().ok();
        let published = report.map(|r| r.completed.is_some());
        let mut row = json!({
            "kind": "download_end", "operation": self.operation, "phase": self.phase,
            "file": self.file, "unix_ns": unix_ns(), "budget_ms": self.budget.as_millis(),
            "elapsed_ms": elapsed.as_millis(),
            "remaining_ms": self.budget.saturating_sub(elapsed).as_millis(),
            "source_digest_ready": report.map(|r| r.source_sha256.is_some()),
            "outer_error": result.as_ref().err().map(safe_error),
            "initial_error": report.and_then(|r| r.initial_error.as_ref()).map(safe_error),
            "error": report.and_then(|r| r.error.as_ref()).map(safe_error),
            "cleanup_error": report.and_then(|r| r.cleanup_error.as_ref()).map(safe_error),
            "sdk_body_attempts": report.map(|r| r.data_requests),
            "service_body_arrivals": service_requests.map(<[Value]>::len),
            "service_responses": service_requests,
            "client_body_observation": {
                // The public result does not identify the raw GET status separately.
                "http_status": null,
                "staged_bytes": report.map(|r| r.staged_bytes),
                "verified_and_published": published,
            },
            "modifying_reply": "not_applicable",
            "staged_bytes": report.map(|r| r.staged_bytes),
            "staging_retained": report.map(|r| r.retained_staging_path().is_some()),
            "published": published,
            "completion": report.map(VerifiedDownloadReport::completion),
            "sdk_diagnostics": diagnostics.snapshot(),
            "sentinel_preserved": sentinel_preserved,
        });
        // Preserve the original result even if the independent file check fails.
        row["destination"] = match destination_facts(destination) {
            Ok(observed) => observed,
            Err(error) => json!({"observation_error": io_cause(&error)}),
        };
        persist(journal, &row)?;
        Ok(row)
    }
}

fn unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn persist(journal: &mut File, row: &Value) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(row)?;
    if bytes.len() >= MAX_ROW_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "download receipt limit exceeded",
        ));
    }
    bytes.push(b'\n');
    journal.write_all(&bytes)?;
    journal.sync_data()
}

fn io_cause(error: &io::Error) -> Value {
    json!({"type": "io", "kind": format!("{:?}", error.kind()), "os_code": error.raw_os_error()})
}

fn safe_error(error: &Error) -> Value {
    let (variant, stage_or_reason) = match error {
        Error::LocalIo { operation, .. } => ("LocalIo", Some(*operation)),
        Error::Timeout { operation } => ("Timeout", Some(*operation)),
        Error::Transport { operation, .. } => ("Transport", Some(*operation)),
        Error::OperationWaitCancelled { operation } => ("OperationWaitCancelled", Some(*operation)),
        Error::ResourceTransferRejected { reason } => ("ResourceTransferRejected", Some(*reason)),
        Error::InvalidConfiguration { reason } => ("InvalidConfiguration", Some(*reason)),
        Error::InvalidResponse { operation, .. } => ("InvalidResponse", Some(*operation)),
        Error::IdentityMismatch { .. } => ("IdentityMismatch", None),
        Error::Authentication { .. } => ("Authentication", None),
        Error::AccessDenied { .. } => ("AccessDenied", None),
        Error::Http { .. } => ("Http", None),
        Error::Api { operation, .. } => ("Api", Some(*operation)),
        Error::ResponseTooLarge { .. } => ("ResponseTooLarge", None),
        _ => ("other_sdk_error", None),
    };
    let mut source = error.source();
    let mut chain = Vec::new();
    while let Some(cause) = source {
        if chain.len() == 8 {
            break;
        }
        chain.push(if let Some(io) = cause.downcast_ref::<io::Error>() {
            io_cause(io)
        } else if let Some(http) = cause.downcast_ref::<reqwest::Error>() {
            json!({"type": "reqwest", "timeout": http.is_timeout(), "connect": http.is_connect(),
                  "body": http.is_body(), "status": http.status().map(|s| s.as_u16())})
        } else if let Some(sdk) = cause.downcast_ref::<Error>() {
            json!({"type": "sdk", "cause": OperationDiagnosticCause::from_error(sdk)})
        } else {
            json!({"type": "source_detail_omitted"})
        });
        source = cause.source();
    }
    json!({
        "typed_cause": OperationDiagnosticCause::from_error(error),
        "sdk_variant": variant,
        "stage_or_reason": stage_or_reason,
        "chain": chain,
        "chain_truncated": source.is_some(),
    })
}

fn destination_facts(path: &Path) -> io::Result<Value> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(json!({"exists": false}))
        }
        Err(error) => return Err(error),
    };
    let regular = metadata.is_file();
    let digest = if regular && metadata.len() <= MAX_FILE_BYTES {
        let mut file = File::open(path)?.take(MAX_FILE_BYTES + 1);
        let mut digest = Sha256::new();
        let count = io::copy(&mut file, &mut digest)?;
        if count != metadata.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "download length changed during the independent read",
            ));
        }
        Some(format!("{:x}", digest.finalize()))
    } else {
        None
    };
    Ok(json!({"exists": true, "regular": regular, "bytes": metadata.len(), "sha256": digest}))
}
