//! Explicit native GUI credentials and in-memory cookie sessions.
use crate::{
    Client, DeviceId, Error, GuiAuthenticationConfig, InstanceInfo, ManagementEndpoint,
    ManagementWriteEvidence, OperationCompletion, OperationOptions, OperationPhase, Result,
    VersionPolicy,
};
use reqwest::header::{HeaderName, HeaderValue};
use std::{fmt, time::Duration};

/// Use a GUI session for password login. Keep the cookie separate from API keys.
/// Local/LDAP GUI credentials, separate from an official VerySync account.
/// Debug omits both values. The library never persists the supplied password.
#[derive(Clone)]
pub struct GuiCredentials {
    pub(crate) username: String,
    pub(crate) password: String,
}
impl GuiCredentials {
    /// Select explicit nonempty username/password values, at most 4096 bytes each.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the username or password fails the GUI credential checks.
    /// Returns `LimitExceeded` when input exceeds its size budget.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Result<Self> {
        let (username, password) = (username.into(), password.into());
        for (value, context, invalid) in [
            (
                &username,
                crate::error::context!("GuiCredentials::new", Validate, Some("username")),
                username.chars().any(char::is_control),
            ),
            (
                &password,
                crate::error::context!("GuiCredentials::new", Validate, Some("password")),
                password.contains('\0'),
            ),
        ] {
            let issue = if invalid {
                crate::InputIssue::Forbidden
            } else if value.is_empty() {
                crate::InputIssue::Missing
            } else if value.len() > 4096 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::CredentialBytes,
                    limit: 4096,
                    context,
                });
            } else {
                continue;
            };
            return Err(Error::InvalidInput {
                reason: "GUI credentials are empty, oversized or contain invalid controls",
                issue,
                context,
            });
        }
        Ok(Self { username, password })
    }
    pub(crate) fn patch_body(&self, context: crate::ErrorContext) -> Result<serde_json::Value> {
        let body =
            serde_json::json!({"user":self.username,"password":self.password,"authMode":"static"});
        crate::admin::preferences::validate_patch_budget(&body)
            .map_err(|error| crate::core::validation_at(error, context))?;
        Ok(body)
    }
}
impl fmt::Debug for GuiCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuiCredentials([REDACTED])")
    }
}

/// Explicit selected endpoint and native GUI login policy. No ambient cookies,
/// browser account, proxy or credential provider is consulted.
#[derive(Clone, Debug)]
pub struct GuiLoginOptions {
    endpoint: ManagementEndpoint,
    credentials: GuiCredentials,
    expected: Option<DeviceId>,
    policy: VersionPolicy,
    timeout: Duration,
    limit: usize,
    stay_logged_in: bool,
    transport: crate::ManagementTransport,
}
impl GuiLoginOptions {
    /// Use the validated baseline, ten seconds per complete response and a
    /// one-MiB body limit. Login selects local/LDAP credentials, not forum login.
    pub fn new(endpoint: ManagementEndpoint, credentials: GuiCredentials) -> Self {
        Self {
            endpoint,
            credentials,
            expected: None,
            policy: VersionPolicy::default(),
            timeout: Duration::from_secs(10),
            limit: 1024 * 1024,
            stay_logged_in: false,
            transport: crate::ManagementTransport::default(),
        }
    }
    /// Explicitly request the native persistent-login cookie policy. The SDK
    /// still keeps cookies only in memory and does not install a cookie store.
    pub fn stay_logged_in(mut self, value: bool) -> Self {
        self.stay_logged_in = value;
        self
    }
    /// Select per-session TLS trust and an explicit proxy. The default does not
    /// read ambient proxy settings; this does not change the system trust store.
    pub fn transport(mut self, value: crate::ManagementTransport) -> Self {
        self.transport = value;
        self
    }
    /// Require the authenticated full device identity; the CSRF suffix is also
    /// checked before transmitting the password when an identity is supplied.
    pub fn expected_device_id(mut self, id: DeviceId) -> Self {
        self.expected = Some(id);
        self
    }
    /// Explicitly choose whether to permit unverified engine versions.
    pub fn version_policy(mut self, value: VersionPolicy) -> Self {
        self.policy = value;
        self
    }
    /// Set a nonzero deadline for each complete response.
    pub fn request_timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.timeout = timeout.as_duration();
        self
    }
    /// Set a nonzero maximum response body size.
    pub fn response_limit(mut self, limit: crate::ResponseLimit) -> Self {
        self.limit = limit.get();
        self
    }
}

/// Where the one GUI login attempt failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum GuiLoginPhase {
    /// No login request was sent, for example when the CSRF challenge failed.
    BeforeLoginRequest,
    /// The login request received an explicit authentication or access refusal.
    LoginRejected,
    /// The login request may have reached the engine, but its effect is unknown.
    LoginOutcomeUnknown,
    /// The login reply did not yield a usable session cookie.
    SessionCookieUnavailable,
    /// A cookie was received, but reading or checking the engine version failed.
    VerifyVersion,
    /// A cookie was received, but reading or checking the full device identity failed.
    VerifyIdentity,
}

impl GuiLoginPhase {
    pub(crate) fn error(self, cause: Error) -> GuiLoginError {
        let cause = if matches!(
            self,
            Self::LoginOutcomeUnknown | Self::SessionCookieUnavailable
        ) && !cause.is_outcome_unknown()
        {
            gui_unknown(cause)
        } else {
            cause
        };
        GuiLoginError { phase: self, cause }
    }
}

/// One sign-in failure with its original cause.
pub struct GuiLoginError {
    phase: GuiLoginPhase,
    cause: Error,
}

impl GuiLoginError {
    /// Stage reached during sign-in.
    pub fn phase(&self) -> GuiLoginPhase {
        self.phase
    }
    /// The exact error returned by conversion into the main error type.
    pub fn cause(&self) -> &Error {
        &self.cause
    }
    /// Secondary failure reading a confirmed refusal.
    pub fn rejection_body_error(&self) -> Option<&Error> {
        self.cause.secondary_error()
    }

    pub(crate) fn interrupted(
        phase: GuiLoginPhase,
        headers: &crate::internal::http::ObservedHeaders,
        error: Error,
    ) -> Self {
        if phase != GuiLoginPhase::LoginOutcomeUnknown {
            return phase.error(error);
        }
        let (status, complete) = headers.snapshot();
        if error.is_access_refused() {
            return GuiLoginPhase::LoginRejected.error(error);
        }
        let context = || crate::error::context!("GuiSession::login", Receive);
        let refusal = match (status, complete) {
            (Some(401), false) => Error::Authentication {
                status: 401,
                context: context(),
            },
            (Some(403), false) => Error::AccessDenied {
                response: crate::ResponseDiagnostic::incomplete(403),
                context: context(),
            },
            _ => return phase.error(error.observed(status, complete)),
        };
        let cause = match error {
            Error::MutationOutcomeUnknown { source, .. } => *source,
            other => other,
        }
        .observed(status, complete);

        GuiLoginPhase::LoginRejected.error(refusal.observed(status, false).secondary(Some(cause)))
    }
    fn login_request_error(error: Error) -> Self {
        let phase = if error.is_access_refused() {
            GuiLoginPhase::LoginRejected
        } else if matches!(error, Error::InvalidInput { .. }) {
            GuiLoginPhase::BeforeLoginRequest
        } else {
            GuiLoginPhase::LoginOutcomeUnknown
        };
        phase.error(error)
    }
    /// Whether the engine may have issued a session during this attempt.
    ///
    /// This is not evidence of persistence or a usable authenticated session.
    /// Resolve uncertainty at the selected endpoint before deciding to log in again.
    pub fn session_may_have_been_issued(&self) -> bool {
        !matches!(
            self.phase,
            GuiLoginPhase::BeforeLoginRequest | GuiLoginPhase::LoginRejected
        )
    }
}

impl fmt::Display for GuiLoginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.phase {
            GuiLoginPhase::BeforeLoginRequest =>
                "Sign-in stopped before the request was sent. Check the connection and sign-in settings for the selected VerySync instance.",
            GuiLoginPhase::LoginRejected =>
                "VerySync declined this sign-in. Check the credentials and permissions for the selected instance.",
            GuiLoginPhase::LoginOutcomeUnknown =>
                "We could not tell whether VerySync signed you in. Check for an existing session before trying again.",
            GuiLoginPhase::SessionCookieUnavailable =>
                "VerySync replied without a usable sign-in cookie. Check whether it created a session before trying again.",
            GuiLoginPhase::VerifyVersion =>
                "VerySync sent a sign-in cookie. The library could not verify the program version. Check which version is running before trying again.",
            GuiLoginPhase::VerifyIdentity =>
                "VerySync sent a sign-in cookie. The library could not confirm the device identity. Verify the endpoint and the expected device before trying again.",
        })
    }
}

impl fmt::Debug for GuiLoginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "GuiLoginError({self})")
    }
}

impl From<GuiLoginError> for Error {
    fn from(error: GuiLoginError) -> Self {
        error.cause
    }
}
impl std::error::Error for GuiLoginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause())
    }
}

/// Fresh GUI configuration after one explicit local-credential change.
#[derive(Clone, Debug)]
pub struct GuiCredentialUpdate {
    /// API-key connection authenticated again after the native GUI reload.
    pub client: Client,
    /// Actual GUI authentication settings. Password presence is not verification
    /// of a supplied password; verify it through a separate GUI login.
    pub configuration: GuiAuthenticationConfig,
    /// Actual username equals the explicitly requested username.
    pub username_matches: bool,
    /// The modifying request returned a successful acknowledgment.
    pub write_acknowledged: bool,
}

/// One native GUI credential change and a separately verified login.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct GuiCredentialWorkflowReport {
    /// Dispatch and response evidence for the original credential PATCH.
    pub write: ManagementWriteEvidence,
    /// Original result of the credential PATCH.
    pub original: Result<crate::ResponseReceipt>,
    /// Current authentication configuration on the original engine generation.
    pub configuration: Option<GuiAuthenticationConfig>,
    /// Whether static mode, the username and password presence were observed.
    pub configuration_matches: Option<bool>,
    /// Number of logical read-only reauthentication attempts.
    pub reconnect_attempts: u8,
    /// First reauthentication error, preserved even if a later read succeeded.
    pub first_reconnect_error: Option<Error>,
    /// Decision made after a first reauthentication failure.
    pub retry_decision: Option<crate::ReadRetryDecision>,
    /// Original readback failure or identity change.
    pub observation_error: Option<Error>,
    /// One explicit login independently checked by version and device ID.
    pub login: Option<std::result::Result<GuiSession, GuiLoginError>>,
    /// Why verification stopped or the engine generation could not be reconfirmed.
    pub login_wait_error: Option<Error>,
}

impl GuiCredentialWorkflowReport {
    /// Read whether the current configuration matches. The report retains the login result.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, Option<bool>> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(self.configuration.is_some()),
            self.configuration_matches,
            self.original.as_ref().err(),
            self.observation_error
                .as_ref()
                .or(self.login_wait_error.as_ref())
                .or_else(|| {
                    self.login
                        .as_ref()
                        .and_then(|login| login.as_ref().err())
                        .map(GuiLoginError::cause)
                }),
        )
    }

    /// Classify observed configuration and whether the supplied credentials worked.
    pub fn completion(&self) -> OperationCompletion {
        match self.configuration_matches {
            Some(true)
                if self.login.as_ref().is_some_and(|login| login.is_ok())
                    && self.login_wait_error.is_none() =>
            {
                OperationCompletion::Completed
            }
            Some(true) => OperationCompletion::PartiallyCompleted,
            Some(false) => OperationCompletion::GoalNotMet,
            None if !self.write.dispatched
                || (self.write.response_complete
                    && matches!(
                        self.original,
                        Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                    )) =>
            {
                OperationCompletion::GoalNotMet
            }
            None => OperationCompletion::Unconfirmed,
        }
    }
}

/// An explicitly authenticated native GUI session. Cookies remain in this
/// object, are omitted by Debug and are sent only to the selected endpoint.
/// The supplied password is not retained after login. Clones share the native
/// session identity; server logout invalidates that session for its clones.
#[derive(Clone)]
pub struct GuiSession {
    wire: GuiWire,
    instance: InstanceInfo,
    logout_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
}

#[derive(Clone)]
struct GuiWire {
    http: reqwest::Client,
    base: url::Url,
    endpoint: ManagementEndpoint,
    cookie: HeaderValue,
    csrf_name: HeaderName,
    csrf: HeaderValue,
    private_proxy: bool,
    limit: usize,
}
impl GuiWire {
    fn cookie_values(&self) -> Vec<&str> {
        self.cookie
            .to_str()
            .unwrap_or_default()
            .split(';')
            .filter_map(|part| part.trim().split_once('=').map(|(_, value)| value))
            .chain(self.csrf.to_str())
            .collect()
    }
    fn request_builder(
        &self,
        method: reqwest::Method,
        route: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<reqwest::RequestBuilder> {
        let url = gui_route(&self.base, route).map_err(|_| Error::InvalidInput {
            reason: "GUI route cannot be joined to its selected endpoint",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("GuiSession::login", Validate),
        })?;
        let mut request = self
            .http
            .request(method, url)
            .header(reqwest::header::COOKIE, self.cookie.clone())
            .header(self.csrf_name.clone(), self.csrf.clone());
        if let Some(body) = body {
            request = request.json(body);
        }
        Ok(request)
    }

    async fn request(
        &self,
        operation: &'static str,
        method: reqwest::Method,
        route: &str,
        body: Option<&serde_json::Value>,
        mutation: bool,
    ) -> Result<crate::RawResponse> {
        let request = self.request_builder(method, route, body)?;
        let response =
            crate::client::send_bounded(operation, request, mutation, self.limit).await?;
        crate::client::checked_with_secrets(
            operation,
            response,
            mutation,
            (!self.private_proxy
                && body.is_none()
                && !matches!(
                    operation,
                    "read GUI-authenticated version" | "read GUI-authenticated identity"
                ))
            .then_some(&self.cookie_values()),
        )
    }

    async fn post_login(
        &self,
        body: &serde_json::Value,
        context: Option<&crate::operation_options::OperationContext>,
        phase: &mut GuiLoginPhase,
        headers: &crate::internal::http::ObservedHeaders,
    ) -> std::result::Result<crate::RawResponse, GuiLoginError> {
        const OPERATION: &str = "log in to native GUI";
        let request = self
            .request_builder(
                reqwest::Method::POST,
                "rest/noauth/auth/password",
                Some(body),
            )
            .map_err(GuiLoginError::login_request_error)?;
        if let Some(context) = context {
            context.note_diagnostic_write(crate::OperationDiagnosticWrite::GuiLogin);
        }
        *phase = GuiLoginPhase::LoginOutcomeUnknown;
        let response = crate::internal::http::send_with_headers(
            OPERATION,
            request,
            true,
            self.limit,
            crate::internal::http::ResponseMode::Checked(
                crate::internal::http::HeaderSelection::SetCookie,
            ),
            |status| headers.observe_headers(status),
        )
        .await
        .map_err(|error| {
            if let (Some(context), Some(status)) = (context, headers.snapshot().0) {
                context.note_diagnostic_response(status, false);
            }
            GuiLoginError::interrupted(*phase, headers, error)
        })?;
        headers.complete();
        if let Some(context) = context {
            context.note_diagnostic_response(response.status, true);
        }
        let mut keys = self.cookie_values();
        let secrets = crate::internal::redact::json_secrets(body, &mut keys)
            .filter(|_| !self.private_proxy && context.is_none())
            .map(|_| keys.as_slice());
        crate::client::checked_with_secrets(OPERATION, response, true, secrets)
            .map_err(GuiLoginError::login_request_error)
    }
}
impl GuiSession {
    /// Perform one native local/LDAP login, without an API key. Four bounded
    /// requests establish CSRF, login, version and full identity. Login is never
    /// retried. Passwords are not retained in the returned session.
    /// Only a successful version and identity check yields a session. On
    /// failure, inspect [GuiLoginError::session_may_have_been_issued] before
    /// any explicit retry. This method never automatically logs in again or
    /// logs out an unverified session.
    ///
    /// # Errors
    ///
    /// Returns `GuiLoginError` if authentication or subsequent version or identity verification
    /// fails. Check whether a session may already have been issued.
    pub async fn login(options: GuiLoginOptions) -> std::result::Result<Self, GuiLoginError> {
        crate::error::at_entry!("GuiSession::login", async move {
            let mut phase = GuiLoginPhase::BeforeLoginRequest;
            Self::login_recording(
                options,
                None,
                &mut phase,
                &crate::internal::http::ObservedHeaders::default(),
            )
            .await
        })
        .await
    }

    pub(crate) async fn login_recording(
        options: GuiLoginOptions,
        context: Option<&crate::operation_options::OperationContext>,
        phase: &mut GuiLoginPhase,
        headers: &crate::internal::http::ObservedHeaders,
    ) -> std::result::Result<Self, GuiLoginError> {
        use GuiLoginPhase::{
            BeforeLoginRequest, SessionCookieUnavailable, VerifyIdentity, VerifyVersion,
        };
        let before_login = |error| BeforeLoginRequest.error(error);
        crate::error::require_runtime(crate::error::context!("GuiSession::login", Preflight))
            .map_err(before_login)?;
        let (http, base) = crate::internal::http::EndpointClientConfig {
            endpoint: &options.endpoint,
            timeout: options.timeout,
            transport: &options.transport,
        }
        .build()
        .map_err(before_login)?;
        let root = crate::client::send_checked_cookie(
            "read GUI CSRF cookie",
            http.get(base.clone()),
            false,
            options.limit,
        )
        .await
        .map_err(before_login)?;
        let expected_short = options.expected.as_ref().map(|id| &id.as_str()[..7]);
        let (csrf_cookie, csrf_value) =
            native_cookie(&root, "CSRF-Token-", expected_short, &base).map_err(before_login)?;
        let suffix = csrf_cookie
            .strip_prefix("CSRF-Token-")
            .ok_or_else(|| before_login(cookie_error(&root)))?
            .to_owned();
        let csrf_name = HeaderName::from_bytes(format!("X-{csrf_cookie}").as_bytes())
            .map_err(|_| before_login(cookie_error(&root)))?;
        let mut wire = GuiWire {
            http,
            base,
            endpoint: options.endpoint,
            cookie: sensitive(&format!("{csrf_cookie}={csrf_value}")).map_err(before_login)?,
            csrf_name,
            csrf: sensitive(&csrf_value).map_err(before_login)?,
            private_proxy: options.transport.private_proxy(),
            limit: options.limit,
        };
        let body = serde_json::json!({"username":options.credentials.username,"password":options.credentials.password,"stayLoggedIn":options.stay_logged_in,"forumUser":false});
        let logged_in = wire.post_login(&body, context, phase, headers).await?;
        *phase = SessionCookieUnavailable;
        let (session_cookie, session_value) =
            native_cookie(&logged_in, "sessionid-", Some(&suffix), &wire.base)
                .map_err(|error| SessionCookieUnavailable.error(error))?;
        wire.cookie = sensitive(&format!(
            "{csrf_cookie}={csrf_value}; {session_cookie}={session_value}"
        ))
        .map_err(|error| SessionCookieUnavailable.error(error))?;
        *phase = VerifyVersion;
        let version: crate::EngineVersion = parse(
            wire.request(
                "read GUI-authenticated version",
                reqwest::Method::GET,
                "rest/system/version",
                None,
                false,
            )
            .await
            .map_err(|error| VerifyVersion.error(error))?,
            "read GUI-authenticated version",
        )
        .map_err(|error| VerifyVersion.error(error))?;
        let compatibility = if version.version == crate::BASELINE_ENGINE_VERSION {
            crate::VersionCompatibility::ValidatedBaseline
        } else if options.policy == VersionPolicy::AllowUnverified {
            crate::VersionCompatibility::Unverified
        } else {
            let mut keys = wire.cookie_values();
            keys.extend([
                options.credentials.username.as_str(),
                options.credentials.password.as_str(),
            ]);
            return Err(VerifyVersion.error(Error::IncompatibleVersion {
                actual: options.transport.version_diagnostic(
                    &crate::internal::redact::redact_secrets(&version.version, &keys),
                ),
                context: crate::error::context!("GuiSession::login", Verify),
            }));
        };
        *phase = VerifyIdentity;
        let status: crate::SystemStatus = parse(
            wire.request(
                "read GUI-authenticated identity",
                reqwest::Method::GET,
                "rest/system/status",
                None,
                false,
            )
            .await
            .map_err(|error| VerifyIdentity.error(error))?,
            "read GUI-authenticated identity",
        )
        .map_err(|error| VerifyIdentity.error(error))?;
        if let Some(expected) = options.expected {
            if expected != status.device_id {
                return Err(VerifyIdentity.error(Error::IdentityMismatch {
                    expected,
                    actual: status.device_id,
                    context: crate::error::context!("GuiSession::login", Verify),
                }));
            }
        }
        Ok(Self {
            wire,
            logout_lock: Default::default(),
            instance: InstanceInfo {
                device_id: status.device_id,
                version,
                compatibility,
            },
        })
    }
    /// Inspect the authenticated identity/version snapshot without a request.
    pub fn instance(&self) -> &InstanceInfo {
        &self.instance
    }
    /// Borrow the exact selected endpoint, with no discovery or credential store.
    pub fn endpoint(&self) -> &ManagementEndpoint {
        &self.wire.endpoint
    }
    /// Read native status and recheck this session's full device identity.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` if the responding device differs from the connected device.
    /// Transport and response decoding errors also propagate.
    pub async fn system_status(&self) -> Result<crate::SystemStatus> {
        crate::error::at_entry!("GuiSession::system_status", async move {
            let status: crate::SystemStatus = parse(
                self.wire
                    .request(
                        "read GUI session status",
                        reqwest::Method::GET,
                        "rest/system/status",
                        None,
                        false,
                    )
                    .await?,
                "read GUI session status",
            )?;
            if status.device_id != self.instance.device_id {
                return Err(Error::IdentityMismatch {
                    expected: self.instance.device_id.clone(),
                    actual: status.device_id,
                    context: crate::error::context!("GuiSession::system_status", Verify),
                });
            }
            Ok(status)
        })
        .await
    }
    /// Read fresh version metadata using this GUI session, without an API key.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn version(&self) -> Result<crate::EngineVersion> {
        crate::error::at_entry!("GuiSession::version", async move {
            parse(
                self.wire
                    .request(
                        "read GUI session version",
                        reqwest::Method::GET,
                        "rest/system/version",
                        None,
                        false,
                    )
                    .await?,
                "read GUI session version",
            )
        })
        .await
    }
    /// Explicitly read GUI settings, including a separately inspectable API key.
    /// This neither changes the authentication mode nor converts this session
    /// into an API-key connection.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn gui_authentication(&self) -> Result<GuiAuthenticationConfig> {
        crate::error::at_entry!("GuiSession::gui_authentication", async move {
            self.system_status().await?;
            parse(
                self.wire
                    .request(
                        "read GUI session authentication settings",
                        reqwest::Method::GET,
                        "rest/config/gui",
                        None,
                        false,
                    )
                    .await?,
                "read GUI session authentication settings",
            )
        })
        .await
    }
    /// POST logout once, then test the same previous cookie. No API-key client
    /// is logged out or changed. Clones retain their now potentially revoked
    /// cookie and observe the native refusal on subsequent requests.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if communication fails. If dispatch leaves the effect
    /// uncertain, inspect `MutationOutcomeUnknown` and read back the affected state before
    /// another write.
    pub async fn logout(&self) -> Result<GuiLogoutReceipt> {
        crate::error::at_entry!("GuiSession::logout", async move {
            let _guard = self.logout_lock.lock().await;
            self.system_status().await?;
            let write_acknowledged = match self
                .wire
                .request(
                    "log out native GUI session",
                    reqwest::Method::POST,
                    "rest/noauth/auth/logout",
                    Some(&serde_json::json!({})),
                    true,
                )
                .await
            {
                Ok(_) => true,
                Err(Error::MutationOutcomeUnknown { .. }) => false,
                Err(error) => return Err(error),
            };
            let session_rejected = match self.system_status().await {
                Ok(_) => false,
                Err(Error::Authentication { status: 401, .. }) => true,
                Err(Error::AccessDenied { response, .. }) if response.status() == 403 => true,
                Err(error) => return Err(gui_unknown(error)),
            };
            Ok(GuiLogoutReceipt {
                write_acknowledged,
                session_rejected,
            })
        })
        .await
    }

    /// Submit one logout for this cookie and check the same cookie within one
    /// deadline. A cookie already refused by the selected endpoint needs no
    /// new request. The original reply and later access are separate facts.
    /// This verifies endpoint access for this session only.
    ///
    /// # Errors
    ///
    /// Invalid input or request setup can fail directly. In `Ok(report)`, inspect
    /// `original` for preflight or submission errors and `observation_error` for
    /// failed verification. Preserve `MutationOutcomeUnknown` after dispatch.
    /// Check the outcome for an already rejected cookie.
    pub async fn logout_and_verify(&self, options: OperationOptions) -> Result<GuiLogoutReport> {
        crate::error::at_entry!("GuiSession::logout_and_verify", async move {
            const LOGOUT: &str = "log out the selected GUI session";
            const VERIFY: &str = "check the original GUI session";
            let context = options.start()?;
            let dispatch = context.dispatch_deadline();
            let mut report = GuiLogoutReport {
                outcome: GuiLogoutOutcome::NotSubmitted,
                write: Default::default(),
                original: None,
                observation_error: None,
            };
            let mut guard = None;
            let started = context
                .wait(dispatch, LOGOUT, async {
                    context.phase(OperationPhase::Checking);
                    guard = Some(self.logout_lock.lock().await);
                    match self.system_status().await {
                        Ok(_) => {}
                        Err(source) if gui_cookie_refused(&source) => return Ok(false),
                        Err(source) => return Err(source),
                    }
                    let request = self.wire.request_builder(
                        reqwest::Method::POST,
                        "rest/noauth/auth/logout",
                        Some(&serde_json::json!({})),
                    )?;
                    if tokio::time::Instant::now() >= dispatch {
                        return Err(Error::Timeout {
                            operation: LOGOUT,
                            source: None,
                            context: crate::error::context!("GuiSession::logout_and_verify", Receive),
                        });
                    }
                    report.write.dispatched = true;
                    context.phase(OperationPhase::Submitting);
                    let response = crate::client::send_bounded_reporting_headers(
                        LOGOUT,
                        request,
                        true,
                        self.wire.limit,
                        &mut report.write.status,
                    )
                    .await?;
                    report.write.response_complete = true;
                    crate::client::checked_with_secrets(
                        LOGOUT,
                        response,
                        true,
                        (!self.wire.private_proxy).then_some(&self.wire.cookie_values()),
                    )?;
                    Ok(true)
                })
                .await;
            if matches!(started, Ok(false)) {
                report.outcome = GuiLogoutOutcome::AlreadyRejected;
            } else {
                report.original = Some(crate::client::workflow_write_result(
                    LOGOUT,
                    report.write,
                    started.map(|_| ()),
                ));
                if report.write.dispatched {
                    let refused = report.write.response_complete
                        && matches!(report.original, Some(Err(ref source)) if gui_cookie_refused(source));
                    context.phase(OperationPhase::Verifying);
                    match context
                        .wait(context.deadline, VERIFY, self.system_status())
                        .await
                    {
                        Err(source) if gui_cookie_refused(&source) => {
                            report.outcome = GuiLogoutOutcome::CookieRejected
                        }
                        Ok(_) => {
                            report.outcome = if refused {
                                GuiLogoutOutcome::RequestRejected
                            } else {
                                GuiLogoutOutcome::CookieStillAccepted
                            }
                        }
                        Err(source) => {
                            report.outcome = if refused {
                                GuiLogoutOutcome::RequestRejected
                            } else {
                                GuiLogoutOutcome::Unconfirmed
                            };
                            report.observation_error = Some(source);
                        }
                    }
                }
            }
            drop(guard);
            context.phase(OperationPhase::Finished);
            Ok(report)
        }).await
    }
}

fn gui_cookie_refused(source: &Error) -> bool {
    matches!(source, Error::Authentication { status: 401, .. })
        || matches!(source, Error::AccessDenied { response, .. } if response.status() == 403)
}

fn sensitive(value: &str) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(value).map_err(|_| Error::InvalidInput {
        reason: "native GUI cookie is not a valid header value",
        issue: crate::InputIssue::Format,
        context: crate::error::context!("GuiSession::login", Validate),
    })?;
    value.set_sensitive(true);
    Ok(value)
}
fn parse<T: serde::de::DeserializeOwned>(
    response: crate::RawResponse,
    operation: &'static str,
) -> Result<T> {
    serde_json::from_slice(&response.body).map_err(|source| Error::InvalidResponse {
        operation,
        response: Some(crate::ResponseDiagnostic::new(
            response.status,
            response.body,
        )),
        issue: crate::ResponseIssue::Decode,
        source: Some(crate::OpaqueError::new(
            source,
            crate::ErrorCategory::Transport,
        )),
        context: crate::error::context!("GuiSession::logout_and_verify", Receive),
    })
}
fn cookie_error(response: &crate::RawResponse) -> Error {
    Error::InvalidResponse {
        operation: "read native GUI authentication cookie",
        response: Some(crate::ResponseDiagnostic::new(
            response.status,
            &response.body,
        )),
        issue: crate::ResponseIssue::Decode,
        source: None,
        context: crate::error::context!("GuiSession::logout_and_verify", Receive),
    }
}
fn gui_unknown(source: Error) -> Error {
    Error::MutationOutcomeUnknown {
        operation: "reconcile native GUI authentication",
        source: Box::new(source),
        context: crate::error::context!("GuiSession::login", Dispatch),
    }
}
fn native_cookie(
    response: &crate::RawResponse,
    prefix: &str,
    suffix: Option<&str>,
    base: &url::Url,
) -> Result<(String, String)> {
    let mut found = None;
    let mut bytes = 0usize;
    for (_, raw) in response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
    {
        bytes = bytes.saturating_add(raw.len());
        if bytes > 8192 {
            return Err(cookie_error(response));
        }
        let text = std::str::from_utf8(raw).map_err(|_| cookie_error(response))?;
        let mut parts = text.split(';');
        let Some((name, value)) = parts.next().and_then(|s| s.split_once('=')) else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        let Some(short) = name.strip_prefix(prefix) else {
            continue;
        };
        if found.is_some()
            || value.is_empty()
            || value.len() > 4096
            || !value.is_ascii()
            || value.bytes().any(|b| b.is_ascii_control())
            || short.len() != 7
            || !short
                .bytes()
                .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7'))
            || suffix.is_some_and(|s| s != short)
        {
            return Err(cookie_error(response));
        }
        for part in parts {
            if let Some((key, attr)) = part.trim().split_once('=') {
                if key.eq_ignore_ascii_case("domain") {
                    let domain = attr.trim_start_matches('.').to_ascii_lowercase();
                    let host = base.host_str().unwrap_or_default().to_ascii_lowercase();
                    if domain.is_empty()
                        || !(host == domain || host.ends_with(&format!(".{domain}")))
                    {
                        return Err(cookie_error(response));
                    }
                } else if key.eq_ignore_ascii_case("path") {
                    let target = gui_route(base, "rest/").map_err(|_| cookie_error(response))?;
                    if !attr.starts_with('/')
                        || !target.path().starts_with(attr)
                        || (!attr.ends_with('/')
                            && target.path().len() > attr.len()
                            && target.path().as_bytes()[attr.len()] != b'/')
                    {
                        return Err(cookie_error(response));
                    }
                }
            } else if part.trim().eq_ignore_ascii_case("secure") && base.scheme() != "https" {
                return Err(cookie_error(response));
            }
        }
        found = Some((name.to_owned(), value.to_owned()));
    }
    found.ok_or_else(|| cookie_error(response))
}
impl fmt::Debug for GuiSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuiSession")
            .field("compatibility", &self.instance.compatibility)
            .finish_non_exhaustive()
    }
}

/// Native logout observation, independently of an API-key connection.
#[derive(Clone, Debug)]
#[must_use]
pub struct GuiLogoutReceipt {
    /// Whether the single logout POST was acknowledged.
    pub write_acknowledged: bool,
    /// The exact previous session cookie was refused with HTTP 401/403 afterward.
    pub session_rejected: bool,
}

/// What the selected GUI endpoint reports about the original cookie.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum GuiLogoutOutcome {
    /// The endpoint already refused this cookie before a logout request.
    AlreadyRejected,
    /// The same cookie was refused in a fresh read after the request.
    CookieRejected,
    /// The original cookie could still read from the endpoint afterward.
    CookieStillAccepted,
    /// A complete response refused the logout request.
    RequestRejected,
    /// The workflow ended before submitting the request.
    NotSubmitted,
    /// The original session could not be reliably observed.
    Unconfirmed,
}

/// The original logout and the fresh access result for that cookie.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct GuiLogoutReport {
    /// What could be established about the selected GUI session.
    pub outcome: GuiLogoutOutcome,
    /// Dispatch and completeness of the one optional logout.
    pub write: ManagementWriteEvidence,
    /// Preflight error or original request result. Empty if none was needed.
    pub original: Option<Result<()>>,
    /// Why the original session could not be checked after a request.
    pub observation_error: Option<Error>,
}

impl GuiLogoutReport {
    /// Read the original logout evidence and the latest result for this cookie.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, GuiLogoutOutcome> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(matches!(
                self.outcome,
                GuiLogoutOutcome::AlreadyRejected
                    | GuiLogoutOutcome::CookieRejected
                    | GuiLogoutOutcome::CookieStillAccepted
            )),
            self.outcome,
            self.original
                .as_ref()
                .and_then(|reply| reply.as_ref().err()),
            self.observation_error.as_ref(),
        )
    }

    /// Summarize access for the selected cookie and endpoint.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            GuiLogoutOutcome::AlreadyRejected | GuiLogoutOutcome::CookieRejected => {
                OperationCompletion::Completed
            }
            GuiLogoutOutcome::Unconfirmed => OperationCompletion::Unconfirmed,
            _ => OperationCompletion::GoalNotMet,
        }
    }
}

impl fmt::Display for GuiLogoutReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.outcome {
            GuiLogoutOutcome::AlreadyRejected => "The selected GUI endpoint already refused this session.",
            GuiLogoutOutcome::CookieRejected => "The selected GUI endpoint now refuses this session.",
            GuiLogoutOutcome::CookieStillAccepted => "The original GUI session can still read from the selected endpoint.",
            GuiLogoutOutcome::RequestRejected => "The selected GUI endpoint declined the logout request. Check this session before trying again.",
            GuiLogoutOutcome::NotSubmitted => "The call ended before sending a GUI logout request.",
            GuiLogoutOutcome::Unconfirmed => "The original GUI session could not be verified after the request. Check the session on the selected device.",
        })?;
        if self.outcome == GuiLogoutOutcome::NotSubmitted {
            if let Some(Err(source)) = &self.original {
                write!(f, " {source}")?;
            }
        }
        Ok(())
    }
}

fn gui_route(base: &url::Url, route: &str) -> std::result::Result<url::Url, ()> {
    let mut target = base.clone();
    target
        .path_segments_mut()
        .map_err(|_| ())?
        .pop_if_empty()
        .extend(route.split('/'));
    Ok(target)
}

#[test]
fn gui_cookie_path_preserves_the_complete_prefix() {
    for (suffix, expected) in [
        ("", "/rest/"),
        ("/api", "/api/rest/"),
        ("/api/", "/api/rest/"),
    ] {
        let base = url::Url::parse(&format!("http://127.0.0.1:8384{suffix}")).unwrap();
        assert_eq!(gui_route(&base, "rest/").unwrap().path(), expected);
    }
}

#[test]
fn gui_credential_patches_use_the_credential_limit() -> Result<()> {
    for size in [1025, 4096] {
        let value = "x".repeat(size);
        let credentials = GuiCredentials::new(&value, &value)?;
        let body = credentials.patch_body(crate::error::context!(
            "AdminClient::set_local_gui_credentials",
            Validate,
            Some("credentials")
        ))?;
        assert_eq!(body["user"], value);
        assert_eq!(body["password"], value);
        assert_eq!(body["authMode"], "static");
    }
    assert!(matches!(
        crate::admin::preferences::validate_patch_budget(&serde_json::json!({})),
        Err(Error::InvalidInput { .. })
    ));
    let long = "x".repeat(4097);
    for (username, password, parameter) in [
        (long.as_str(), "password", "username"),
        ("user", long.as_str(), "password"),
    ] {
        let error = GuiCredentials::new(username, password).unwrap_err();
        assert!(matches!(
            error,
            Error::LimitExceeded {
                resource: crate::LimitResource::CredentialBytes,
                limit: 4096,
                ..
            }
        ));
        assert_eq!(error.location().entry(), "GuiCredentials::new");
        assert_eq!(error.location().parameter(), Some(parameter));
    }
    Ok(())
}
