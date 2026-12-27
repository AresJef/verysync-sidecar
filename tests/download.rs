//! Public explicit program preparation contracts.
#![cfg(feature = "download")]

#[path = "common/http_wire.rs"]
pub mod http_wire;
use std::{io, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use verysync_sidecar::{releases::official_programs, DownloadOptions, Error};

async fn source() -> (url::Url, TcpListener) {
    let listener = http_wire::bind().await.unwrap();
    let url = format!("http://{}/fixed-archive", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    (url, listener)
}

async fn respond(listener: TcpListener, status: u16, length: u64) -> io::Result<TcpStream> {
    let (mut stream, _) = listener.accept().await?;
    let request = http_wire::exact_headers(&mut stream, 16 * 1024).await?;
    assert_eq!(request.lines().next(), Some("GET /fixed-archive HTTP/1.1"));
    let header =
        format!("HTTP/1.1 {status} Test\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
    stream.write_all(header.as_bytes()).await?;
    Ok(stream)
}

async fn stalled_source(length: u64) -> (url::Url, JoinHandle<()>) {
    let (url, listener) = source().await;
    let task = tokio::spawn(async move {
        let mut stream = respond(listener, 200, length).await.unwrap();
        stream.write_all(&[0; 64 * 1024]).await.unwrap();
        std::future::pending::<()>().await;
    });
    (url, task)
}

async fn cleaned(path: &std::path::Path) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("native file owner must finish cleanup");
}

#[tokio::test]
async fn http_length_and_checksum_failures_never_enable_a_program() {
    let root = tempfile::tempdir().unwrap();
    let asset = official_programs().unwrap().remove(0);
    let size = asset.archive_bytes();
    for (case, status, declared, body_bytes) in [
        ("status", 403, 0, 0),
        ("short", 200, 12, 0),
        ("oversized", 200, size + 1, 0),
        ("digest", 200, size, size),
    ] {
        let destination = root.path().join(case);
        let (url, listener) = source().await;
        let server = async {
            let mut stream = respond(listener, status, declared).await.unwrap();
            let mut sent = 0;
            let bytes = [0; 64 * 1024];
            while sent < body_bytes {
                let count = (body_bytes - sent).min(bytes.len() as u64);
                stream.write_all(&bytes[..count as usize]).await.unwrap();
                sent += count;
            }
            // Hold the response open so EOF cannot masquerade as a length rejection.
            let mut byte = [0];
            use tokio::io::AsyncReadExt;
            match stream.read(&mut byte).await {
                Ok(0) => (),
                Err(error) if http_wire::net::is_client_disconnect(&error) => (),
                other => panic!("expected client disconnect, got {other:?}"),
            }
            sent
        };
        let transfer = DownloadOptions::new(
            asset.clone(),
            verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
        )
        .unwrap()
        .source_url(verysync_sidecar::releases::DownloadSourceUrl::parse(url.as_str()).unwrap())
        .prepare();
        let (result, sent) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(transfer, server)
        })
        .await
        .expect("bounded rejection and peer disconnect");
        cleaned(&destination).await;
        assert_eq!(sent, body_bytes);
        if status == 403 {
            assert!(matches!(result, Err(Error::Http { .. })));
        } else {
            assert!(matches!(result, Err(Error::InvalidArtifact { .. })));
        }
    }
}

#[tokio::test]
async fn cancellation_and_deadline_clean_actual_partial_files() {
    let root = tempfile::tempdir().unwrap();
    let asset = official_programs().unwrap().remove(0);
    for timed in [false, true] {
        let destination = root.path().join(if timed { "deadline" } else { "cancel" });
        let (url, server) = stalled_source(asset.archive_bytes()).await;
        let options = DownloadOptions::new(
            asset.clone(),
            verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
        )
        .unwrap()
        .source_url(verysync_sidecar::releases::DownloadSourceUrl::parse(url.as_str()).unwrap());
        let options = if timed {
            options.timeout(verysync_sidecar::NonZeroTimeout::from_secs(4).unwrap())
        } else {
            options
        };
        // Keep the transfer owned and inspect the file on each wake before
        // polling a potentially expired deadline that removes the stage.
        let mut transfer = Box::pin(options.prepare());
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if std::fs::metadata(destination.join("archive.part")).is_ok_and(|m| m.len() > 0) {
                    break;
                }
                tokio::select! {
                    biased;
                    _=tokio::time::sleep(Duration::from_millis(5))=>(),
                    _=&mut transfer=>panic!("transfer ended before streaming bytes"),
                }
            }
        })
        .await
        .expect("observe real streamed bytes before cancellation");
        if timed {
            let error = transfer.await.expect_err("stalled transfer");
            assert!(matches!(error, Error::Timeout { .. }));
            assert_eq!(error.http_status(), Some(200));
        } else {
            drop(transfer);
        }
        cleaned(&destination).await;
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }
}

#[test]
fn runtime_shutdown_cleans_partial_files_without_a_running_executor() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("runtime-cancelled");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let asset = official_programs().unwrap().remove(0);
        let (url, _server) = stalled_source(asset.archive_bytes()).await;
        let transfer = tokio::spawn(
            DownloadOptions::new(
                asset,
                verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
            )
            .unwrap()
            .source_url(verysync_sidecar::releases::DownloadSourceUrl::parse(url.as_str()).unwrap())
            .prepare(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if std::fs::metadata(destination.join("archive.part")).is_ok_and(|m| m.len() > 0) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        // Dropping the handle leaves the task running until runtime shutdown.
        drop(transfer);
    });
    drop(runtime);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while destination.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!destination.exists());
}

#[test]
fn preparation_is_explicit_and_rejects_ambiguous_inputs_without_io() {
    let asset = official_programs().unwrap().remove(0);
    assert!(verysync_sidecar::LocalAbsolutePath::parse("relative").is_err());
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("not-created");
    let _options = DownloadOptions::new(
        asset,
        verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
    )
    .unwrap();
    assert!(verysync_sidecar::NonZeroTimeout::new(Duration::ZERO).is_err());
    for source in [
        "http://example.invalid/a",
        "https://user:secret@example.invalid/a",
        "https://example.invalid/a?token=secret",
        "https://example.invalid/a#fragment",
    ] {
        assert!(verysync_sidecar::releases::DownloadSourceUrl::parse(source).is_err());
    }
    assert!(!destination.exists());
}

#[tokio::test]
async fn an_existing_destination_is_never_modified_or_used_as_an_implicit_cache() {
    let root = tempfile::tempdir().unwrap();
    let sample = root.path().join("sample");
    std::fs::write(&sample, b"retain synthetic sample").unwrap();
    let asset = official_programs().unwrap().remove(0);
    let result = DownloadOptions::new(
        asset,
        verysync_sidecar::LocalAbsolutePath::parse(root.path()).unwrap(),
    )
    .unwrap()
    .prepare()
    .await;
    assert!(matches!(result, Err(Error::InvalidArtifact { .. })));
    assert_eq!(std::fs::read(sample).unwrap(), b"retain synthetic sample");
}

#[test]
fn source_vectors_apply_before_selecting_any_archive_or_destination() -> verysync_sidecar::Result<()>
{
    use verysync_sidecar::{
        operation::{InputIssue, LimitResource},
        releases::DownloadSourceUrl,
    };
    let mut checked = 0;
    for value in [
        "https://user:password@synthetic.invalid/archive",
        "https://synthetic.invalid:0/archive",
        "http://synthetic.invalid/archive",
    ] {
        let expected = if value.contains('@') {
            InputIssue::Format
        } else if value.contains(":0/") {
            InputIssue::OutOfRange
        } else {
            InputIssue::Forbidden
        };
        for (entry, error) in [
            (
                "DownloadSourceUrl::parse",
                DownloadSourceUrl::parse(value).unwrap_err(),
            ),
            (
                "DownloadSourceUrl::from_str",
                value.parse::<DownloadSourceUrl>().unwrap_err(),
            ),
        ] {
            assert_eq!(error.location().entry(), entry);
            assert_eq!(error.location().parameter(), Some("value"));
            assert!(matches!(error,Error::InvalidInput{issue,..} if issue==expected));
            checked += 1;
        }
    }
    let prefix = "https://synthetic.invalid/";
    let exact = format!("{prefix}{}", "a".repeat(4096 - prefix.len()));
    assert_eq!(DownloadSourceUrl::parse(&exact)?.as_str(), exact);
    let error = DownloadSourceUrl::parse(&format!("{exact}a")).unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: LimitResource::UrlBytes,
            limit: 4096,
            ..
        }
    ));
    assert_eq!(error.location().entry(), "DownloadSourceUrl::parse");
    assert_eq!(error.location().parameter(), Some("value"));
    assert_eq!(checked, 6);
    Ok(())
}
