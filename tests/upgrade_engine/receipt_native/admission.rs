use super::*;

pub(super) async fn forwards_until_native_upload_reply(
    mut client: TcpStream,
    native: SocketAddr,
    seen: Arc<AtomicUsize>,
) -> TestResult {
    let head = bounded_request_head(&mut client).await?;
    let method = head
        .lines()
        .next()
        .ok_or("missing private witness request")?;
    let upload = method.starts_with("POST /rest/system/upgrade/upload ");
    let upgrade_route = method
        .split_whitespace()
        .nth(1)
        .is_some_and(|path| path.starts_with("/rest/system/upgrade"));
    if upgrade_route {
        let previous = seen.fetch_add(1, Ordering::SeqCst);
        assert_eq!(previous, 0, "only one upgrade request is allowed");
        assert!(
            upload,
            "the original fixture only dispatches a fixed archive"
        );
    }
    assert!(upload || method.starts_with("GET "));
    forward_native_management(client, native, head, upload, "upload-drop").await
}

pub(super) async fn forward_native_management(
    mut client: TcpStream,
    native: SocketAddr,
    head: String,
    upload: bool,
    case: &str,
) -> TestResult {
    let mut upstream = TcpStream::connect(native).await?;
    upstream
        .write_all(private_management_headers(&head).as_bytes())
        .await?;
    if !upload {
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        return Ok(());
    }
    let length = fixed_upload_length(&head)?;
    let transferred = tokio::io::copy(&mut (&mut client).take(length), &mut upstream).await?;
    assert_eq!(transferred, length);
    let mut reply = Vec::new();
    upstream.take(65537).read_to_end(&mut reply).await?;
    assert!(!reply.is_empty() && reply.len() <= 65536);
    let http = std::str::from_utf8(&reply)?;
    assert!(http.starts_with("HTTP/1.1 200 ") && http.contains("restarting"));
    receipt_event(
        case,
        "native-response-withheld",
        serde_json::json!({
            "upstream_status":200, "forwarded_body_bytes":transferred, "downstream_bytes":0,
            "native_response_sha256":hex(Sha256::digest(&reply).into())
        }),
    )?;
    crate::test_net::shutdown_best_effort(client.shutdown().await)?;
    Ok(())
}

pub(super) fn private_management_headers(head: &str) -> String {
    head.lines()
        .filter(|line| !line.is_empty() && !line.to_ascii_lowercase().starts_with("connection:"))
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\nConnection: close\r\n\r\n"
}

pub(super) async fn handle_business_admission(
    client: &mut TcpStream,
    native: SocketAddr,
    head: &str,
    case: &str,
    version_requests: &AtomicUsize,
) -> TestResult<bool> {
    if !head.starts_with("GET /rest/system/version ") {
        return Ok(false);
    }
    match version_requests.fetch_add(1, Ordering::SeqCst) + 1 {
        1 => {
            // No response bytes are written before the SDK's first read times out.
            receipt_event(
                case,
                "first-admission-read-withheld",
                serde_json::json!({
                    "forwarded_reads":0,"reply_bytes":0
                }),
            )?;
            assert!(client.read_u8().await.is_err());
        }
        2 => {
            let mut upstream = TcpStream::connect(native).await?;
            upstream
                .write_all(private_management_headers(head).as_bytes())
                .await?;
            let mut reply = Vec::new();
            upstream.take(65_537).read_to_end(&mut reply).await?;
            let response = std::str::from_utf8(&reply)?;
            assert!(
                reply.len() <= 65_536
                    && response.starts_with("HTTP/1.1 200 ")
                    && response.contains("v2.33.1")
            );
            client.write_all(&reply).await?;
            crate::test_net::shutdown_best_effort(client.shutdown().await)?;
            receipt_event(
                case,
                "admission-retry-native-reply",
                serde_json::json!({
                    "native_status":200,"native_version":"v2.33.1","forwarded_reads":1,
                    "reply_sha256":hex(Sha256::digest(&reply).into())
                }),
            )?;
        }
        _ => return Err("the active upgrade exceeded two version reads".into()),
    }
    Ok(true)
}

pub(super) async fn begin_business_upgrade(case: &str, traced: bool) -> TestResult {
    if traced {
        process_observer_barrier(case, "before-control").await?;
        calibrate_process_creation(case, "calibration-child")?;
        process_observer_barrier(case, "begin").await?;
    }
    receipt_event(case, "begin-business-operation", serde_json::json!({}))
}

pub(super) async fn end_business_upgrade(
    case: &str,
    operation: &UpgradeReceipt,
    traced: bool,
) -> TestResult {
    receipt_event(
        case,
        "end-business-operation",
        serde_json::json!({
            "operation_id":operation.operation_id()
        }),
    )?;
    if traced {
        process_observer_barrier(case, "end").await?;
        calibrate_process_creation(case, "calibration-after")?;
        process_observer_barrier(case, "after-control").await?;
    }
    Ok(())
}

pub(super) fn verify_business_admission_routes(routes: &[(String, String)]) {
    let actual = routes
        .iter()
        .map(|(method, path)| (method.as_str(), path.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            ("GET", "/rest/system/version"),
            ("GET", "/rest/system/version"),
            ("GET", "/rest/system/status"),
            ("POST", "/rest/system/upgrade/upload"),
        ]
    );
}

pub(super) fn fixed_upload_length(head: &str) -> TestResult<u64> {
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim())
        })
        .ok_or("missing fixed upload length")?
        .parse()?;
    assert!((1..=128 * 1024 * 1024).contains(&length));
    Ok(length)
}
