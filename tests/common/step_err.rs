//! Credential-free failure context for owned fixtures.
use verysync_sidecar::Error;

pub fn describe(
    stage: &'static str,
    role: &'static str,
    route: Option<&'static str>,
    error: &Error,
) -> String {
    let detail = match error {
        Error::LicenseRequired { code, response } => {
            format!("LicenseRequired status={} code={code}", response.status())
        }
        Error::Authentication { status } => format!("Authentication status={status}"),
        Error::ManagedFailure { .. } => "ManagedFailure".into(),
        Error::ManagedStateInUse { .. } => "ManagedStateInUse".into(),
        Error::UnmanagedState => "UnmanagedState".into(),
        Error::ProgramRejected { .. } => "ProgramRejected".into(),
        Error::InvalidConfiguration { .. } => "InvalidConfiguration".into(),
        Error::IdentityMismatch { .. } => "IdentityMismatch".into(),
        Error::IncompatibleVersion { .. } => "IncompatibleVersion".into(),
        Error::Http { response } => format!("Http status={}", response.status()),
        Error::AccessDenied { response } => format!("AccessDenied status={}", response.status()),
        Error::Api {
            response,
            operation,
        } => format!("Api operation={operation} status={}", response.status()),
        Error::InvalidResponse {
            response,
            operation,
        } => format!(
            "InvalidResponse operation={operation} status={}",
            response.status()
        ),
        Error::ManagedProcessExited { operation, .. } => {
            format!("ManagedProcessExited operation={operation}")
        }
        Error::LocalIo { operation, source } => {
            format!("LocalIo operation={operation} kind={:?}", source.kind())
        }
        Error::Transport { operation, .. } => format!("Transport operation={operation}"),
        Error::Timeout { operation } => format!("Timeout operation={operation}"),
        Error::MutationOutcomeUnknown { source, .. } => {
            return format!(
                "MutationOutcomeUnknown {}",
                describe(stage, role, route, source)
            )
        }
        Error::OperationWaitCancelled { .. } => "OperationWaitCancelled".into(),
        Error::ResponseTooLarge { .. } => "ResponseTooLarge".into(),
        Error::InvalidCredential { .. } => "InvalidCredential".into(),
        Error::InvalidIdentity { .. } => "InvalidIdentity".into(),
        _ => "Other".into(),
    };
    format!(
        "stage={stage} role={role} route={} error={detail}",
        route.unwrap_or("unknown")
    )
}
