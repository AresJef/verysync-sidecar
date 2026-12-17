//! Bounded lost-reply fixture directed only at the supplied native test core.

use super::TestResult;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use verysync_sidecar::{
    files::ResourcePath, files::ResourceUploadConflict, files::VerifiedUploadOutcome, Client,
    ConnectOptions, ManagedInstance, ManagementEndpoint, OperationOptions,
};

const TARGET: &str = "controlled-upload-lost-reply.bin";
const SAMPLE: &[u8] = b"an isolated verified upload response test";

pub(super) async fn run(
    engine: &ManagedInstance,
    native_files: &Path,
    selected_volume: &ResourcePath,
    staging: &Path,
) -> TestResult<Value> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    assert_ne!(listener.local_addr()?.port(), 18886);
    let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
    let owned = engine.client().endpoint();
    // The proxy uses the existing dedicated API key and origin; neither is logged.
    let raw = engine
        .client()
        .raw_request(&verysync_sidecar::raw::RawRequest::new(
            verysync_sidecar::raw::RawMethod::Get,
            ["rest", "config", "gui"],
            verysync_sidecar::raw::RequestEffect::ReadOnly,
        )?)
        .await?;
    let settings: Value = serde_json::from_slice(raw.body_bytes())?;
    let text = settings["apiKey"]
        .as_str()
        .ok_or("missing owned upload-fault credential")?;
    let key = verysync_sidecar::ApiKey::new(text)?;
    let mut header = reqwest::header::HeaderValue::from_str(text)?;
    header.set_sensitive(true);
    let builder = reqwest::Client::builder()
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5));
    #[cfg(unix)]
    let (builder, origin) = (
        builder.unix_socket(owned.socket_path().ok_or("private socket required")?),
        "http://localhost/".parse::<reqwest::Url>()?,
    );
    #[cfg(windows)]
    let origin = owned.http_url().ok_or("private endpoint required")?.clone();
    let transport = builder.build()?;
    let (stop, mut stopping) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut writes = 0usize;
        let mut reads = 0usize;
        loop {
            let (mut socket, _) = tokio::select! {
                _ = &mut stopping => return TestResult::Ok((writes, reads)),
                accepted = listener.accept() => accepted?,
            };
            let (method, path, body) = incoming(&mut socket, &header).await?;
            let mutation = method == reqwest::Method::POST;
            let query = path.query().map(str::to_owned);
            let mut url = origin.clone();
            url.set_path(path.path());
            url.set_query(query.as_deref());
            let request = transport
                .request(method, url)
                .header("X-API-Key", header.clone());
            let request = if mutation {
                request
                    .header("Content-Type", "application/octet-stream")
                    .body(body)
            } else {
                request
            };
            let response = request.send().await?;
            let status = response.status().as_u16();
            let bytes = response.bytes().await?;
            if mutation {
                writes += 1;
                assert_eq!(status, 200);
                assert_eq!(&bytes[..], b"200 OK\n");
                // The native write already finished. Deliver no reply to the SDK.
            } else {
                reads += 1;
                assert!(bytes.len() <= 64 * 1024);
                let head = format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n", bytes.len());
                socket.write_all(head.as_bytes()).await?;
                socket.write_all(&bytes).await?;
            }
            socket.shutdown().await?;
        }
    });
    let client = Client::connect(
        ConnectOptions::new(endpoint, key)
            .expected_device_id(engine.client().instance().device_id.clone()),
    )
    .await?;
    let source = staging.join("upload-body.bin");
    fs::write(&source, SAMPLE)?;
    let output = native_files.join(TARGET);
    assert!(!output.exists());
    let remote = selected_volume.clone().child(TARGET)?;
    let receipt = client
        .files()
        .upload_file_and_verify(
            &remote,
            &source,
            ResourceUploadConflict::RejectExisting,
            1024,
            OperationOptions::new(Duration::from_secs(15)),
        )
        .await?;
    let _ = stop.send(());
    let (writes, reads) = tokio::time::timeout(Duration::from_secs(5), server).await???;
    assert_eq!((writes, reads), (1, 7));
    assert_eq!(receipt.outcome, VerifiedUploadOutcome::CurrentMatches);
    assert!(receipt.write.dispatched && !receipt.write.response_complete);
    let received = fs::read(&output)?;
    assert_eq!(received, SAMPLE);
    let sha256: [u8; 32] = Sha256::digest(&received).into();
    let observed = receipt.observed.ok_or("missing current upload effect")?;
    assert_eq!(
        (observed.bytes, observed.sha256),
        (SAMPLE.len() as u64, sha256)
    );
    fs::remove_file(source)?;
    fs::remove_file(output)?;
    Ok(
        json!({"fault":"mutation_reply_lost","native_status":200,"modifying_requests":writes,
        "observed_reads":reads,"bytes":received.len(),"sha256":sha256,"response_complete":false,
        "current_effect_matches":true}),
    )
}

async fn incoming(
    socket: &mut TcpStream,
    key: &reqwest::header::HeaderValue,
) -> TestResult<(reqwest::Method, reqwest::Url, Vec<u8>)> {
    let mut bytes = Vec::new();
    let end = loop {
        if let Some(offset) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break offset + 4;
        }
        let mut block = [0; 1024];
        let count = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut block)).await??;
        if count == 0 || bytes.len() + count > 16 * 1024 {
            return Err("bounded production test request ended early".into());
        }
        bytes.extend_from_slice(&block[..count]);
    };
    let text = std::str::from_utf8(&bytes[..end])?;
    let mut lines = text.lines();
    let mut request = lines
        .next()
        .ok_or("private test request missing")?
        .split_whitespace();
    let method =
        reqwest::Method::from_bytes(request.next().ok_or("request method missing")?.as_bytes())?;
    let path = request.next().ok_or("private request path missing")?;
    assert!(path.starts_with('/') && !path.starts_with("//"));
    let url = reqwest::Url::parse(&format!("http://localhost{path}"))?;
    let is_target =
        url.path().starts_with("/rest/f/api/resources/") && url.path().ends_with(TARGET);
    assert!(match method {
        reqwest::Method::GET =>
            is_target || matches!(path, "/rest/system/version" | "/rest/system/status"),
        reqwest::Method::POST => is_target,
        _ => false,
    });
    let mut authenticated = false;
    let mut length = 0usize;
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("x-api-key") {
            authenticated = value.trim().as_bytes() == key.as_bytes();
        }
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse()?;
        }
    }
    assert!(authenticated);
    assert_eq!(
        length,
        if method == reqwest::Method::POST {
            SAMPLE.len()
        } else {
            0
        }
    );
    let mut body = vec![0; length];
    let remainder = &bytes[end..];
    assert!(remainder.len() <= length);
    body[..remainder.len()].copy_from_slice(remainder);
    tokio::time::timeout(
        Duration::from_secs(5),
        socket.read_exact(&mut body[remainder.len()..]),
    )
    .await??;
    Ok((method, url, body))
}
