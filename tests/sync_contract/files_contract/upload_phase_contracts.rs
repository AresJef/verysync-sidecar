use super::{linux_version, mock_server, Reply, ScriptedServer, TestResult, ID};
use std::time::Duration;
use verysync_sidecar::{Client, Error};

#[tokio::test]
async fn upload_guidance_tracks_refused_requests() -> TestResult {
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceUploadConflict, files::ResourceVolumeId,
        operation::OperationNextStep, OperationOptions, PathStyle,
    };
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("sample.bin");
    std::fs::write(&file, b"synthetic")?;
    let id = mock_server::identity;
    let reply = |status| Reply {
        status,
        ..Reply::json(serde_json::json!({}))
    };
    for (phase, code) in [
        ("pre", 401),
        ("pre", 403),
        ("write", 401),
        ("write", 403),
        ("post", 401),
        ("post", 403),
    ] {
        let mut wire = vec![
            linux_version(),
            id(),
            id(),
            reply(if phase == "pre" { code } else { 404 }),
        ];
        if phase != "pre" {
            wire.extend([
                id(),
                if phase == "write" {
                    reply(code)
                } else {
                    Reply {
                        body: b"200 OK\n".to_vec(),
                        ..reply(200)
                    }
                },
            ]);
        }
        if phase == "post" {
            wire.extend([id(), reply(code)]);
        }
        let s = ScriptedServer::start(wire).await?;
        let c = Client::connect(s.options()?).await?;
        let path = ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
            .child(&verysync_sidecar::files::PathSegment::parse("sample.bin").unwrap())?;
        let r = c
            .files()
            .upload_file_and_verify(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&file).unwrap(),
                ResourceUploadConflict::RejectExisting,
                verysync_sidecar::ByteLimit::new(1024).unwrap(),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            )
            .await?;
        let v = r.operation_summary();
        let req = s.finish().await?;
        let writes = req.iter().filter(|q| q.starts_with("POST ")).count();
        assert_eq!(
            v.next_step,
            if phase == "write" {
                OperationNextStep::CheckWriteAccess
            } else {
                OperationNextStep::CheckReadAccess
            }
        );
        let english = r.to_string();
        let message = match phase {
            "pre" => "could not read the destination before uploading",
            "write" => "refused the upload",
            _ => "acknowledged the upload, but the SDK could not read the destination",
        };
        assert!(english.contains(message), "{english}");
        let advice = if phase == "write" {
            "permission for the selected action"
        } else {
            "read access"
        };
        assert!(english.contains(advice), "{english}");
        assert_eq!(writes, usize::from(phase != "pre"));
        assert_eq!(r.write.dispatched, phase != "pre");
        assert_eq!(r.write.response_complete, phase != "pre");
        let err = if phase == "post" {
            assert!(r.original.as_ref().unwrap().is_ok());
            v.observation_error
        } else {
            v.original_error
        };
        match (code, err) {
            (401, Some(Error::Authentication { status: 401, .. })) => (),
            (403, Some(Error::AccessDenied { response, .. })) if response.status() == 403 => (),
            _ => panic!("wrong typed cause"),
        };
        assert_eq!(
            req.len(),
            match phase {
                "pre" => 4,
                "write" => 6,
                _ => 8,
            }
        );
        println!(
            "UPLOAD phase={phase} status={code} GET={} POST={writes} reply={:?} next={:?}",
            req.len() - writes,
            v.reply,
            v.next_step
        );
        println!("English: {english}");
    }
    Ok(())
}

#[tokio::test]
async fn upload_guidance_tracks_refused_requests_when_the_engine_requires_a_license() -> TestResult
{
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceUploadConflict, files::ResourceVolumeId,
        files::VerifiedUploadOutcome, operation::OperationNextStep, OperationOptions, PathStyle,
    };
    let root = tempfile::tempdir()?;
    let source = root.path().join("test-file.txt");
    std::fs::write(&source, b"synthetic source")?;
    let identity = || Reply::json(serde_json::json!({"myID": ID}));
    let license =
        || Reply::json(serde_json::json!({"code":3000,"error":"synthetic entitlement required"}));
    let absent = || Reply::status(404);
    let accepted = || Reply {
        body: b"200 OK\n".to_vec(),
        ..Reply::json(serde_json::json!({}))
    };
    for (phase, outcome, observed, expected_text) in [
        (
            "pre",
            VerifiedUploadOutcome::NotSubmitted,
            "original",
            "could not read the destination before uploading because the read requires a license",
        ),
        (
            "write",
            VerifiedUploadOutcome::CurrentAbsent,
            "original",
            "refused the upload because the action requires a license",
        ),
        (
            "post",
            VerifiedUploadOutcome::Unconfirmed,
            "readback",
            "acknowledged the upload. Verifying the destination requires a license",
        ),
    ] {
        let mut responses = vec![
            linux_version(),
            identity(),
            identity(),
            if phase == "pre" { license() } else { absent() },
        ];
        if phase != "pre" {
            responses.extend([
                identity(),
                if phase == "write" {
                    license()
                } else {
                    accepted()
                },
                identity(),
                if phase == "post" { license() } else { absent() },
            ]);
        }
        let fixture = ScriptedServer::start(responses).await?;
        let client = Client::connect(fixture.options()?).await?;
        let remote = ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
            .child(&verysync_sidecar::files::PathSegment::parse("sample.txt").unwrap())?;
        let report = client
            .files()
            .upload_file_and_verify(
                &remote,
                &verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
                ResourceUploadConflict::RejectExisting,
                verysync_sidecar::ByteLimit::new(1024).unwrap(),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
                ),
            )
            .await?;
        let summary = report.operation_summary();
        let error = if observed == "original" {
            summary.original_error
        } else {
            assert!(report.original.as_ref().unwrap().is_ok());
            summary.observation_error
        };
        assert!(matches!(
            error,
            Some(Error::LicenseRequired { code: 3000, response, .. }) if response.status() == 200
        ));
        assert_eq!(
            summary.next_step,
            OperationNextStep::ReviewBeforeNewOperation
        );
        assert_eq!(report.outcome, outcome);
        assert_eq!(report.write.dispatched, phase != "pre");
        let english = report.to_string();
        assert!(english.contains(expected_text), "{english}");
        assert!(english.contains("Check the required license on the original device"));
        let traffic = fixture.finish().await?;
        let writes = traffic
            .iter()
            .filter(|line| line.starts_with("POST "))
            .count();
        let reads = traffic
            .iter()
            .filter(|line| line.starts_with("GET "))
            .count();
        assert_eq!(
            (reads, writes),
            if phase == "pre" { (4, 0) } else { (7, 1) }
        );
        assert_eq!(std::fs::read(&source)?, b"synthetic source");
        println!("UPLOAD license phase={phase} GET={reads} POST={writes} code=3000 wire_status=200 reason={observed}");
        println!("English: {english}");
    }
    Ok(())
}

#[tokio::test]
async fn upload_preparation_and_device_changes_preserve_distinct_causes() -> TestResult {
    use verysync_sidecar::{
        files::ResourcePath, files::ResourceUploadConflict, files::ResourceVolumeId,
        operation::OperationNextStep, OperationOptions, PathStyle,
    };

    let folder = tempfile::tempdir()?;
    let actual_source = folder.path().join("sample.bin");
    std::fs::write(&actual_source, b"private upload fixture")?;
    let missing = folder.path().join("missing.bin");
    for identity_changed in [false, true] {
        let mut replies = vec![linux_version(), mock_server::identity()];
        if identity_changed {
            replies.push(Reply::json(
                serde_json::json!({"myID":ID.replacen('A',"B",1)}),
            ));
        }
        let fixture = ScriptedServer::start(replies).await?;
        let client = Client::connect(fixture.options()?).await?;
        let selected = if identity_changed {
            &actual_source
        } else {
            &missing
        };
        let path = ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
            .child(
                &verysync_sidecar::files::PathSegment::parse("only-test-destination").unwrap(),
            )?;
        let report = client
            .files()
            .upload_file_and_verify(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(selected).unwrap(),
                ResourceUploadConflict::RejectExisting,
                verysync_sidecar::ByteLimit::new(1024).unwrap(),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(4)).unwrap(),
                ),
            )
            .await?;
        let summary = report.operation_summary();
        if identity_changed {
            assert!(matches!(
                summary.original_error,
                Some(Error::IdentityMismatch { .. })
            ));
            assert_eq!(summary.next_step, OperationNextStep::VerifyTarget);
        } else {
            assert!(matches!(
                summary.original_error,
                Some(Error::LocalIo { .. })
            ));
            assert_eq!(
                summary.next_step,
                OperationNextStep::ReviewBeforeNewOperation
            );
        }
        assert!(!report.write.dispatched);
        assert!(!report.to_string().contains("Check your read access"));
        let traffic = fixture.finish().await?;
        assert_eq!(traffic.len(), if identity_changed { 3 } else { 2 });
        assert!(traffic.iter().all(|request| request.starts_with("GET ")));
    }
    Ok(())
}
