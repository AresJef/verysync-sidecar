//! Unwind isolation for borrowed persistence callbacks.

use std::{
    future::{poll_fn, Future},
    panic::{catch_unwind, AssertUnwindSafe},
    task::Poll,
};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CallbackPanic {
    Factory,
    Poll,
    Drop,
}

fn guarded<T>(phase: CallbackPanic, work: impl FnOnce() -> T) -> Result<T, CallbackPanic> {
    catch_unwind(AssertUnwindSafe(work)).map_err(|payload| {
        // Even a custom panic payload may panic in its destructor.
        if let Err(second) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
            std::mem::forget(second);
        }
        phase
    })
}

pub(crate) struct GuardedDrop<T>(Option<T>);

impl<T> GuardedDrop<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Some(value))
    }

    pub(crate) fn get(&self) -> &T {
        self.0.as_ref().expect("callback is present until drop")
    }

    pub(crate) fn get_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("callback is present until drop")
    }

    fn finish(&mut self) -> Result<(), CallbackPanic> {
        let value = self.0.take();
        guarded(CallbackPanic::Drop, || drop(value))
    }
}

impl<T> Drop for GuardedDrop<T> {
    fn drop(&mut self) {
        // Cancellation has no result channel. The unwind must still stop here.
        let _ = self.finish();
    }
}

pub(crate) fn invoke<F: Future + Send>(
    factory: impl FnOnce() -> F + Send,
) -> impl Future<Output = Result<F::Output, CallbackPanic>> + Send {
    // A losing select branch can be dropped before its first poll.
    let mut factory = GuardedDrop::new(factory);
    crate::error::caller_scope(async move {
        let factory = factory.0.take().ok_or(CallbackPanic::Factory)?;
        let future = guarded(CallbackPanic::Factory, factory)?;
        let mut pending = GuardedDrop::new(Box::pin(future));
        let result = poll_fn(|context| {
            let Some(future) = pending.0.as_mut() else {
                return Poll::Ready(Err(CallbackPanic::Drop));
            };
            match guarded(CallbackPanic::Poll, || future.as_mut().poll(context)) {
                Ok(poll) => poll.map(Ok),
                Err(error) => Poll::Ready(Err(error)),
            }
        })
        .await;
        let dropped = pending.finish();
        let value = result?;
        dropped?;
        Ok(value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct PanicOnDrop<T: std::borrow::Borrow<AtomicUsize>>(T);

    impl<T: std::borrow::Borrow<AtomicUsize>> Drop for PanicOnDrop<T> {
        fn drop(&mut self) {
            self.0.borrow().fetch_add(1, Ordering::SeqCst);
            panic!("synthetic destructor");
        }
    }

    #[tokio::test]
    async fn cancellation_before_first_poll_guards_owned_factory() {
        let drops = Arc::new(AtomicUsize::new(0));
        let cleanup = PanicOnDrop(drops.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        tokio::select! {
            biased;
            _ = std::future::ready(()) => {}
            _ = invoke(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async move { drop(cleanup) }
            }) => panic!("unexpected completion"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancellation_before_first_poll_guards_borrowed_fn_mut() {
        fn borrowed<'a>(
            factory: impl FnMut() -> std::future::Ready<()> + Send + 'a,
        ) -> impl FnMut() -> std::future::Ready<()> + Send + 'a {
            factory
        }

        let drops = AtomicUsize::new(0);
        let mut cleanup = Some(PanicOnDrop(&drops));
        let mut calls = 0;
        let counter = &mut calls;
        let factory = borrowed(move || {
            *counter += 1;
            drop(cleanup.take());
            std::future::ready(())
        });
        tokio::select! {
            biased;
            _ = std::future::ready(()) => {}
            _ = invoke(factory) => panic!("unexpected completion"),
        }
        assert_eq!(calls, 0);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn factory_cleanup_after_invocation_is_guarded_once() {
        let drops = AtomicUsize::new(0);
        let cleanup = PanicOnDrop(&drops);
        let factory = move || {
            let _keep_alive = &cleanup;
            std::future::ready(())
        };
        assert_eq!(invoke(factory).await, Err(CallbackPanic::Factory));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn isolates_factory_later_poll_and_borrowed_callbacks() {
        let factory = || -> std::future::Ready<()> { panic!("synthetic factory") };
        assert_eq!(invoke(factory).await, Err(CallbackPanic::Factory));
        assert_eq!(
            invoke(|| async {
                tokio::task::yield_now().await;
                panic!("synthetic poll");
            })
            .await,
            Err(CallbackPanic::Poll)
        );
        let mut calls = 0;
        let text = String::from("borrowed");
        let mut save = || {
            calls += 1;
            async { text.as_str() }
        };
        assert_eq!(invoke(&mut save).await, Ok("borrowed"));
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn completed_future_reports_a_destructor_panic() {
        struct Ready<'a>(PanicOnDrop<&'a AtomicUsize>);
        impl Future for Ready<'_> {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> Poll<()> {
                assert_eq!(self.0 .0.load(Ordering::SeqCst), 0);
                Poll::Ready(())
            }
        }
        let dropped = AtomicUsize::new(0);
        assert_eq!(
            invoke(|| Ready(PanicOnDrop(&dropped))).await,
            Err(CallbackPanic::Drop)
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn select_cancellation_guards_future_drop() {
        let dropped = AtomicUsize::new(0);
        tokio::select! {
            biased;
            _ = invoke(|| async {
                let _guard = PanicOnDrop(&dropped);
                std::future::pending::<()>().await;
            }) => panic!("unexpected completion"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }
}
