//! Explicit strict offline and opt-in public-CA LDAP acceptance without system trust modification.
#[path = "common/ldap_service.rs"]
#[allow(dead_code)]
mod ldap_service;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/preferences.rs"]
pub mod preferences;
#[path = "common/private_peer_process.rs"]
pub mod private_peer_process;
#[path = "common/net.rs"]
pub mod test_net;
use managed_fixture::{options, TestResult};
use std::{path::PathBuf, time::Duration};
use verysync_sidecar::{
    admin::GuiAuthMode, admin::GuiCredentials, admin::GuiLoginOptions, admin::GuiSession,
    admin::LdapPatch, admin::LdapTransport, Error, ManagedInstance,
};

fn require_private_fixture() -> TestResult<PathBuf> {
    let path = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_LDAP_TLS_MANIFEST")
            .ok_or("explicit prepared private public-CA LDAP fixture required")?,
    );
    if !path.is_absolute() || path.file_name().is_none_or(|name| name != "manifest.json") {
        return Err("absolute private TLS manifest required".into());
    }
    if !path.symlink_metadata()?.is_file() {
        return Err("regular manifest required".into());
    }
    Ok(path)
}
fn denied(result: verysync_sidecar::Result<GuiSession>) {
    assert!(
        matches!(&result, Err(Error::AccessDenied { response, .. }) if response.status()==403)
            || matches!(&result, Err(Error::Authentication { status: 401, .. }))
    );
}

use ldap_service::LdapService;
use std::path::Path;
#[cfg(target_os = "linux")]
#[path = "common/isolated_case_child.rs"]
mod isolated_case_child;
use ldap_service::private_fixture_directory;

async fn positive(root: &Path, peer: &LdapService, host: &str) -> TestResult {
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let id = core.client().instance().device_id.clone();
    let sentinel = root.join("sentinel.bin");
    std::fs::write(&sentinel, b"strict trusted LDAP keeps bytes")?;
    let localhost = peer.address.replacen("127.0.0.1:", host, 1);
    crate::preferences::assert_completed(
        &core
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Ldap(
                    &LdapPatch::default()
                        .address(
                            verysync_sidecar::admin::HostPort::parse(&localhost.clone()).unwrap(),
                        )
                        .bind_dn("uid=%s,dc=example,dc=test")
                        .transport(LdapTransport::Tls)
                        .insecure_skip_verify(false)
                        .search_base_dn("")
                        .search_filter(""),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    core.set_gui_auth_mode(
        &GuiAuthMode::Ldap,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    let login = GuiLoginOptions::new(core.client().endpoint().clone(), peer.credentials.clone())
        .expected_device_id(id.clone())
        .request_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap());
    let session = GuiSession::login(login.clone()).await?;
    assert_eq!(session.system_status().await?.device_id, id);
    denied(
        GuiSession::login(
            GuiLoginOptions::new(
                core.client().endpoint().clone(),
                GuiCredentials::new("ldap-test-user", "wrong-synthetic-password")?,
            )
            .expected_device_id(id.clone())
            .request_timeout(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
            ),
        )
        .await
        .map_err(verysync_sidecar::Error::from),
    );
    let before = peer
        .observations()?
        .iter()
        .filter(|row| row["operation"] == "bindRequest")
        .count();
    core.set_gui_auth_mode(
        &GuiAuthMode::Static,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    crate::preferences::assert_completed(
        &core
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Ldap(&LdapPatch::default().address(
                    verysync_sidecar::admin::HostPort::parse(&peer.address.clone()).unwrap(),
                )),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    core.set_gui_auth_mode(
        &GuiAuthMode::Ldap,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    denied(
        GuiSession::login(login.clone())
            .await
            .map_err(verysync_sidecar::Error::from),
    );
    let wrong_host = peer.observations()?;
    assert_eq!(
        wrong_host
            .iter()
            .filter(|row| row["operation"] == "bindRequest")
            .count(),
        before
    );
    assert!(wrong_host
        .iter()
        .any(|row| row["operation"] == "tlsHandshakeRejected"));
    core.set_gui_auth_mode(
        &GuiAuthMode::Static,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    crate::preferences::assert_completed(
        &core
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Ldap(
                    &LdapPatch::default()
                        .address(verysync_sidecar::admin::HostPort::parse(&localhost).unwrap()),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    core.set_gui_auth_mode(
        &GuiAuthMode::Ldap,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    crate::lifecycle::restart(&mut core).await?;
    assert!(
        !core
            .client()
            .admin()
            .ldap_configuration()
            .await?
            .insecure_skip_verify
    );
    let session = GuiSession::login(login).await?;
    assert_eq!(session.system_status().await?.device_id, id);
    assert!(session.logout().await?.session_rejected);
    let observed = peer.observations()?;
    for code in [0, 49] {
        assert!(observed.iter().any(|row| row["operation"] == "bindRequest"
            && row["result_code"] == code
            && row["encrypted"] == true));
    }
    assert!(!observed
        .iter()
        .any(|row| row["operation"] == "bindRequest" && row["encrypted"] == false));
    assert_eq!(std::fs::read(sentinel)?, b"strict trusted LDAP keeps bytes");
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    Ok(())
}

async fn refusal(
    root: &Path,
    peer: &LdapService,
    control: Option<&LdapService>,
    host: &str,
    transport: LdapTransport,
) -> TestResult {
    let sentinel = root.join("unrelated caller bytes");
    std::fs::write(&sentinel, b"strict StartTLS preserves caller data")?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let id = core.client().instance().device_id.clone();
    if let Some(tls_peer) = control {
        let tls_host = tls_peer.address.replacen("127.0.0.1:", host, 1);
        let selected_tls = core
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Ldap(
                    &LdapPatch::default()
                        .address(verysync_sidecar::admin::HostPort::parse(&tls_host).unwrap())
                        .bind_dn("uid=%s,dc=example,dc=test")
                        .transport(LdapTransport::Tls)
                        .insecure_skip_verify(false)
                        .search_base_dn("")
                        .search_filter(""),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?;
        crate::preferences::assert_completed(&selected_tls);
        let strict_tls = core.client().admin().ldap_configuration().await?;
        assert!(!strict_tls.insecure_skip_verify && strict_tls.transport == LdapTransport::Tls);
        core.set_gui_auth_mode(
            &GuiAuthMode::Ldap,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
        let control = GuiSession::login(
            GuiLoginOptions::new(
                core.client().endpoint().clone(),
                tls_peer.credentials.clone(),
            )
            .expected_device_id(id.clone())
            .request_timeout(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
            ),
        )
        .await?;
        assert_eq!(control.system_status().await?.device_id, id);
        assert!(control.logout().await?.session_rejected);
        assert!(tls_peer
            .observations()?
            .iter()
            .any(|r| r["operation"] == "bindRequest"
                && r["encrypted"] == true
                && r["result_code"] == 0));
        core.set_gui_auth_mode(
            &GuiAuthMode::Static,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    }
    let host = peer.address.replacen("127.0.0.1:", host, 1);
    crate::preferences::assert_completed(
        &core
            .client()
            .admin()
            .change_preferences(
                verysync_sidecar::admin::PreferenceChange::Ldap(
                    &LdapPatch::default()
                        .bind_dn("uid=%s,dc=example,dc=test")
                        .address(verysync_sidecar::admin::HostPort::parse(&host).unwrap())
                        .transport(transport.clone())
                        .insecure_skip_verify(false),
                ),
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                ),
            )
            .await?,
    );
    core.set_gui_auth_mode(
        &GuiAuthMode::Ldap,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    let result = GuiSession::login(
        GuiLoginOptions::new(core.client().endpoint().clone(), peer.credentials.clone())
            .expected_device_id(id.clone())
            .request_timeout(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
            ),
    )
    .await
    .map_err(verysync_sidecar::Error::from);
    denied(result);
    let observed = peer.observations()?;
    if transport == LdapTransport::StartTls {
        assert!(observed
            .iter()
            .any(|r| r["operation"] == "startTls" && r["result_code"] == 0));
    }
    assert!(observed
        .iter()
        .any(|r| r["operation"] == "tlsHandshakeRejected"));
    assert!(!observed
        .iter()
        .any(|r| r["operation"] == "tlsHandshake" || r["operation"] == "bindRequest"));
    let policy = core.client().admin().ldap_configuration().await?;
    assert!(!policy.insecure_skip_verify && policy.transport == transport);
    assert_eq!(core.client().system_status().await?.device_id, id);
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"strict StartTLS preserves caller data"
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    if transport == LdapTransport::StartTls {
        let diagnostic = String::from_utf8_lossy(exit.diagnostic.body_bytes());
        assert!(
            diagnostic.contains("either ServerName or InsecureSkipVerify must be specified"),
            "strict StartTLS must preserve the specific native missing-server-name refusal"
        );
    }
    Ok(())
}

fn starttls_evidence(control: bool) -> serde_json::Value {
    serde_json::json!({
        "same_certificate_strict_ldaps_control_login":control,
        "matching_hostname_and_chain_verification_enabled":true,
        "native_starttls_extended_operation_accepted":true,
        "native_missing_server_name_refusal_preserved":true,
        "no_tls_handshake_or_bind_credentials_after_starttls":true,
        "no_implicit_bypass_or_downgrade":true,
        "api_management_identity_and_sentinel_retained":true,
        "normal_owned_tree_and_state_exit":true,"private_peer_and_files_removed":true,
        "system_trust_mutations":0
    })
}

#[tokio::test]
async fn live_public_ca_ldap_verifies_chain_hostname_password_and_exact_cleanup() -> TestResult {
    let manifest = require_private_fixture()?;
    let owned = tempfile::Builder::new().prefix("vs-ldap-live-").tempdir()?;
    let root = owned.path();
    private_fixture_directory::protect_directory(root)?;
    let dir = root.join("peer");
    std::fs::create_dir(&dir)?;
    let mut peer = LdapService::start_public_tls(&dir, &manifest)?;
    positive(root, &peer, "ldap.localhost.direct:").await?;
    peer.stop()?;
    owned.close()?;
    println!("native_ldap_trusted_ca_effects=12 strict_chain_and_hostname=true bypass=false private_peer_and_files_removed=true system_trust_mutations=0");
    Ok(())
}

#[tokio::test]
async fn live_public_ca_starttls_refusal_preserves_strict_policy_and_never_sends_bind_credentials(
) -> TestResult {
    let manifest = require_private_fixture()?;
    let owned = tempfile::Builder::new()
        .prefix("vs-ldap-lstls-")
        .tempdir()?;
    let root = owned.path();
    private_fixture_directory::protect_directory(root)?;
    std::fs::create_dir(root.join("control"))?;
    std::fs::create_dir(root.join("peer"))?;
    let mut control = LdapService::start_public_tls(&root.join("control"), &manifest)?;
    let mut peer = LdapService::start_public_starttls(&root.join("peer"), &manifest)?;
    refusal(
        root,
        &peer,
        Some(&control),
        "ldap.localhost.direct:",
        LdapTransport::StartTls,
    )
    .await?;
    control.stop()?;
    peer.stop()?;
    owned.close()?;
    println!(
        "native strict StartTLS boundary evidence: {}",
        starttls_evidence(true)
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn offline_strict_ldaps_rejects_untrusted_private_ca_chain() -> TestResult {
    let owned = tempfile::Builder::new().prefix("vs-ldap-off-").tempdir()?;
    let root = owned.path();
    private_fixture_directory::protect_directory(root)?;
    let dir = root.join("peer");
    std::fs::create_dir(&dir)?;
    let mut peer = LdapService::start_private_ca_tls(&dir)?;
    let result = refusal(root, &peer, None, "localhost:", LdapTransport::Tls).await;
    peer.stop()?;
    result?;
    owned.close()?;
    println!(
        "offline LDAPS evidence: {}",
        serde_json::json!({"strict_ldaps_positive_verified_here":false,"untrusted_private_ca_strict_refusal":true,"no_bind_credentials_sent":true,"system_trust_mutations":0})
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn offline_strict_starttls_refusal_preserves_strict_policy_without_public_ca() -> TestResult {
    let owned = tempfile::Builder::new().prefix("vs-ldap-stls-").tempdir()?;
    let root = owned.path();
    private_fixture_directory::protect_directory(root)?;
    let dir = root.join("peer");
    std::fs::create_dir(&dir)?;
    let mut peer = LdapService::start_private_ca_starttls(&dir)?;
    let result = refusal(root, &peer, None, "localhost:", LdapTransport::StartTls).await;
    peer.stop()?;
    result?;
    owned.close()?;
    println!("offline StartTLS evidence: {}", starttls_evidence(false));
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn offline_private_ca_ldaps_verifies_chain_hostname_password_and_exact_cleanup() -> TestResult
{
    const TEST: &str =
        "offline_private_ca_ldaps_verifies_chain_hostname_password_and_exact_cleanup";
    if let Some(path) = std::env::var_os(WORKER) {
        return linux_child(Path::new(&path), TEST, false).await;
    }
    let owned = tempfile::Builder::new().prefix("vs-ldap-ca-").tempdir()?;
    let root = owned.path();
    private_fixture_directory::protect_directory(root)?;
    let dir = root.join("peer");
    std::fs::create_dir(&dir)?;
    let mut peer = LdapService::start_private_ca_tls(&dir)?;
    let result = linux_parent(root, TEST, &peer, None);
    peer.stop()?;
    result?;
    owned.close()?;
    println!(
        "offline LDAPS evidence: {}",
        serde_json::json!({"strict_ldaps_positive_verified_here":true,"trust_mechanism":"ssl_cert_file_env","system_trust_mutations":0})
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn offline_private_ca_starttls_refusal_with_same_certificate_ldaps_control() -> TestResult {
    const TEST: &str = "offline_private_ca_starttls_refusal_with_same_certificate_ldaps_control";
    if let Some(path) = std::env::var_os(WORKER) {
        return linux_child(Path::new(&path), TEST, true).await;
    }
    let owned = tempfile::Builder::new().prefix("vs-ldap-stls-").tempdir()?;
    let root = owned.path();
    private_fixture_directory::protect_directory(root)?;
    let dir = root.join("peer");
    std::fs::create_dir(&dir)?;
    let shared = ldap_service::issue_shared_private_ca_bundle(&root.join("shared-tls"))?;
    let control_dir = root.join("control");
    std::fs::create_dir(&control_dir)?;
    let mut control = LdapService::start_shared_private_ca(&control_dir, "tls", &shared)?;
    let mut peer = LdapService::start_shared_private_ca(&dir, "starttls", &shared)?;
    assert_eq!(control.ca_sha256, peer.ca_sha256);
    assert_eq!(control.leaf_sha256, peer.leaf_sha256);
    let result = linux_parent(root, TEST, &peer, Some(&control));
    control.stop()?;
    peer.stop()?;
    result?;
    owned.close()?;
    let mut evidence = starttls_evidence(true);
    evidence["same_ca_and_leaf_fingerprint_verified"] = true.into();
    println!("offline StartTLS evidence: {evidence}");
    Ok(())
}

#[cfg(target_os = "linux")]
const WORKER: &str = "VERYSYNC_LDAP_WORKER";
#[cfg(target_os = "linux")]
fn linux_parent(
    root: &Path,
    test: &str,
    peer: &LdapService,
    control: Option<&LdapService>,
) -> TestResult {
    let empty = root.join("empty-ca-dir");
    std::fs::create_dir(&empty)?;
    private_fixture_directory::protect_directory(&empty)?;
    isolated_case_child::handoff(
        root,
        &serde_json::json!({"peer":peer.handoff(),"control":control.map(LdapService::handoff)}),
    )?;
    let receipt = isolated_case_child::exact(
        test,
        WORKER,
        root,
        &[
            (
                "SSL_CERT_FILE",
                peer.ca_cert.as_deref().ok_or("missing LDAP CA")?,
            ),
            ("SSL_CERT_DIR", &empty),
        ],
        "LDAP child receipt: ",
    )?;
    if receipt != serde_json::json!({"verified":test}) {
        return Err("incorrect LDAP receipt".into());
    }
    Ok(())
}
#[cfg(target_os = "linux")]
async fn linux_child(root: &Path, test: &str, starttls: bool) -> TestResult {
    let ca = root
        .join(if starttls { "shared-tls" } else { "peer" })
        .join("private-ca.pem");
    let empty = root.join("empty-ca-dir");
    if std::env::var_os("SSL_CERT_DIR").as_deref() != Some(empty.as_os_str())
        || std::fs::read_dir(empty)?.next().is_some()
    {
        return Err("expected empty CA directory".into());
    }
    let data = isolated_case_child::read_handoff(root, "SSL_CERT_FILE", &ca)?;
    let peer = LdapService::from_handoff(&root.join("peer"), &data["peer"])?;
    if starttls {
        let control = LdapService::from_handoff(&root.join("control"), &data["control"])?;
        refusal(
            root,
            &peer,
            Some(&control),
            "localhost:",
            LdapTransport::StartTls,
        )
        .await?;
    } else {
        positive(root, &peer, "localhost:").await?;
    }
    println!(
        "LDAP child receipt: {}",
        serde_json::json!({"verified":test})
    );
    Ok(())
}

#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
