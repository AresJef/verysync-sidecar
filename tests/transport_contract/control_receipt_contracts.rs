//! Listener receipt durability and original response evidence.
use super::*;
use std::sync::{Arc, Mutex};
use verysync_sidecar::{
    admin::GuiListenAddress, admin::GuiListenerPatch, operation::ControlOperationReceipt,
    operation::ControlSubmission,
};

fn listener() -> Reply {
    Reply::json(serde_json::json!({
        "enabled":true, "authMode":"static", "user":"private-user", "password":KEY, "apiKey":KEY,
        "address":"127.0.0.1:41233", "useTLS":false, "unixSocketPermissions":""
    }))
}

#[tokio::test]
async fn receipt_checkpoint_failure_proves_zero_writes() -> TestResult {
    let server =
        ScriptedServer::start(vec![linux_version(), identity(), identity(), listener()]).await?;
    let client = Client::connect(server.options()?).await?;
    let patch = GuiListenerPatch::default().address(GuiListenAddress::tcp("127.0.0.1:41234")?);
    let operation = client.admin().prepare_gui_listener_change(&patch)?;
    let saved: Arc<Mutex<Vec<ControlOperationReceipt>>> = Arc::default();
    let report = client
        .admin()
        .execute_gui_listener_change(
            operation,
            Some(verysync_sidecar::operation::CheckpointSink::new({
                let observed = saved.clone();
                move |receipt| {
                    let mut checkpoints = observed.lock().unwrap();
                    checkpoints.push(receipt);
                    let count = checkpoints.len();
                    Box::pin(async move {
                        if count == 2 {
                            Err(std::io::Error::other(KEY))
                        } else {
                            Ok(())
                        }
                    })
                }
            })),
        )
        .await;
    assert!(matches!(report.result, Err(Error::CallbackFailed { .. })));
    assert!(
        std::error::Error::source(report.result.as_ref().unwrap_err())
            .unwrap()
            .is::<std::io::Error>()
    );
    assert_eq!(report.receipt.submission(), ControlSubmission::NotSubmitted);
    assert!(!format!("{report:?}").contains(KEY));
    {
        let checkpoints = saved.lock().unwrap();
        assert_eq!(checkpoints.len(), 2);
        assert_eq!(checkpoints[0].submission(), ControlSubmission::Prepared);
        assert_eq!(
            checkpoints[1].submission(),
            ControlSubmission::PossiblySubmitted
        );
        assert_eq!(checkpoints[0].id(), checkpoints[1].id());
    }
    assert!(server.finish().await?.iter().all(|r| r.starts_with("GET ")));
    Ok(())
}

#[tokio::test]
async fn receipt_is_versioned_bounded_and_redacted() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let address = "127.0.0.1:41234";
    let operation = client.admin().prepare_gui_listener_change(
        &GuiListenerPatch::default().address(GuiListenAddress::tcp(address)?),
    )?;
    let receipt = operation.receipt();
    let encoded = receipt.encode()?;
    let text = std::str::from_utf8(&encoded)?;
    assert!(!text.contains(KEY));
    assert!(!format!("{receipt:?}").contains(address));
    assert!(!format!("{receipt:?}").contains(ID));
    let reopened = ControlOperationReceipt::decode(&encoded)?;
    assert_eq!(reopened.id(), receipt.id());
    assert_eq!(reopened.submission(), ControlSubmission::Prepared);
    assert_eq!(reopened.target_device_id().as_str(), ID);
    assert!(ControlOperationReceipt::decode(&encoded[..encoded.len() - 1]).is_err());
    assert!(ControlOperationReceipt::decode(&vec![b' '; 100_000]).is_err());
    let mut wrong_format: serde_json::Value = serde_json::from_slice(&encoded)?;
    wrong_format["schema_version"] = serde_json::json!(999);
    assert!(ControlOperationReceipt::decode(&serde_json::to_vec(&wrong_format)?).is_err());
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn receipt_distinguishes_acknowledgement_and_uncertain_transport() -> TestResult {
    use verysync_sidecar::{
        operation::OperationDispatch, operation::OperationNextStep,
        operation::OperationObservation, operation::OperationReply,
    };
    for acknowledged in [true, false] {
        let mut reply = Reply::json(serde_json::json!({}));
        if !acknowledged {
            reply.delay = Duration::from_secs(2);
        }
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            listener(),
            linux_version(),
            identity(),
            reply,
        ])
        .await?;
        let options = server.options()?.request_timeout(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap(),
        );
        let client = Client::connect(options).await?;
        let patch = GuiListenerPatch::default().address(GuiListenAddress::tcp("127.0.0.1:41234")?);
        let operation = client.admin().prepare_gui_listener_change(&patch)?;
        let report = client
            .admin()
            .execute_gui_listener_change(operation, None)
            .await;
        let summary = report.operation_summary();
        assert_eq!(summary.observation, OperationObservation::Unverified);
        assert_eq!(summary.next_step, OperationNextStep::ReadCurrentState);
        if acknowledged {
            assert_eq!(summary.dispatch, OperationDispatch::Dispatched);
            assert_eq!(
                summary.reply,
                OperationReply::HttpComplete { status: Some(200) }
            );
        } else {
            assert_eq!(summary.dispatch, OperationDispatch::PossiblyDispatched);
            assert_eq!(summary.reply, OperationReply::Unobserved);
        }
        println!(
            "workflow acknowledged={acknowledged}: {}",
            summary.next_step
        );
        let expected = if acknowledged {
            assert!(report.result.is_ok());
            assert_eq!(report.receipt.response_status(), Some(200));
            ControlSubmission::Acknowledged { status: 200 }
        } else {
            assert!(
                matches!(report.result, Err(Error::MutationOutcomeUnknown { source, .. })
                if matches!(*source, Error::Timeout { .. }))
            );
            assert_eq!(report.receipt.response_status(), None);
            ControlSubmission::PossiblySubmitted
        };
        assert_eq!(report.receipt.submission(), expected);
        let reopened = ControlOperationReceipt::decode(&report.receipt.encode()?)?;
        assert_eq!(reopened.log_event(), report.receipt.log_event());
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 7);
        assert!(requests[..6]
            .iter()
            .all(|request| request.starts_with("GET ")));
        assert!(requests[6].starts_with("PATCH /prefix/rest/config/gui "));
    }
    Ok(())
}

#[tokio::test]
async fn receipt_cancellation_during_initial_save_leaves_zero_writes() -> TestResult {
    use tokio::sync::Notify;

    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let patch = GuiListenerPatch::default().address(GuiListenAddress::tcp("127.0.0.1:41234")?);
    let prepared = client.admin().prepare_gui_listener_change(&patch)?;
    let saving = Arc::new(Notify::new());
    let signal = saving.clone();
    let observed = std::sync::Mutex::new(None);
    let checkpoint = |receipt: ControlOperationReceipt| -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>,
    > {
        *observed.lock().unwrap() = Some(receipt.submission());
        signal.notify_one();
        Box::pin(std::future::pending())
    };
    let mut future = Box::pin(client.admin().execute_gui_listener_change(
        prepared,
        Some(verysync_sidecar::operation::CheckpointSink::new(checkpoint)),
    ));
    tokio::select! {
        _ = saving.notified() => {}
        _ = &mut future => panic!("a pending save should suspend dispatch"),
        _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("save callback was not polled"),
    }
    drop(future);
    assert_eq!(*observed.lock().unwrap(), Some(ControlSubmission::Prepared));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.starts_with("GET ")));
    Ok(())
}

#[tokio::test]
async fn persistence_error_and_unwind_stop_before_first_control_dispatch() -> TestResult {
    use super::error_contracts::SaveFailure;
    use std::error::Error as _;
    use verysync_sidecar::operation::{CallbackKind, CheckpointSink};
    for unwind in [false, true] {
        let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
        let client = Client::connect(server.options()?).await?;
        let address = url::Url::parse(&server.base)?;
        let patch = GuiListenerPatch::default().address(GuiListenAddress::tcp(&format!(
            "127.0.0.1:{}",
            address.port().unwrap()
        ))?);
        let operation = client.admin().prepare_gui_listener_change(&patch)?;
        let sink = CheckpointSink::new(move |_| async move {
            if unwind {
                panic!("synthetic persistence panic");
            }
            Err(SaveFailure)
        });
        let report = client
            .admin()
            .execute_gui_listener_change(operation, Some(sink))
            .await;
        assert_eq!(report.receipt.submission(), ControlSubmission::NotSubmitted);
        let error = report.result.unwrap_err();
        assert_eq!(error.is_callback_panic(), unwind);
        assert!(!error.is_transient_read_error());
        if unwind {
            assert!(matches!(
                error,
                Error::CallbackPanicked {
                    kind: CallbackKind::ControlCheckpoint,
                    ..
                }
            ));
        } else {
            assert!(matches!(
                error,
                Error::CallbackFailed {
                    kind: CallbackKind::ControlCheckpoint,
                    ..
                }
            ));
            assert!(error
                .source()
                .unwrap()
                .downcast_ref::<SaveFailure>()
                .is_some());
        }
        assert_eq!(server.finish().await?.len(), 2);
    }
    Ok(())
}

#[tokio::test]
async fn losing_select_branch_contains_a_panicking_checkpoint_destructor() -> TestResult {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use verysync_sidecar::operation::CheckpointSink;
    struct Cleanup(Arc<AtomicUsize>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("synthetic checkpoint cleanup failure");
        }
    }
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let address = url::Url::parse(&server.base)?;
    let patch = GuiListenerPatch::default().address(GuiListenAddress::tcp(&format!(
        "127.0.0.1:{}",
        address.port().unwrap()
    ))?);
    let prepared = client.admin().prepare_gui_listener_change(&patch)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let drops = calls.clone();
    let ready = Arc::new(tokio::sync::Notify::new());
    let entered = ready.clone();
    let sink = CheckpointSink::new(move |_| {
        let cleanup = Cleanup(drops.clone());
        let entered = entered.clone();
        async move {
            let _cleanup = cleanup;
            entered.notify_one();
            std::future::pending::<std::io::Result<()>>().await
        }
    });
    tokio::time::timeout(Duration::from_secs(5),async {
        tokio::select! {
            _=ready.notified()=>{},
            _=client.admin().execute_gui_listener_change(prepared,Some(sink))=>panic!("pending callback completed"),
        }
    }).await?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}
