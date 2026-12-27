//! Owned concurrent HTTP fixture.
use crate::http_wire;
use std::{future::Future, io, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinSet,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
/// Own the accept loop and all active connections.
pub struct ConcurrentHttpServer {
    accepted: watch::Receiver<usize>,
    commands: mpsc::Sender<tokio::sync::oneshot::Sender<()>>,
    owner: JoinSet<Result<usize>>,
}

impl ConcurrentHttpServer {
    /// Start serving bounded requests.
    pub fn start<F: Future<Output = Result> + Send + 'static>(
        listener: TcpListener,
        handler: impl Fn(TcpStream, Vec<u8>) -> F + Send + Sync + 'static,
    ) -> Self {
        Self::with_timeout(listener, Duration::from_secs(10), handler)
    }

    /// Bound each handler independently of the request framing deadline.
    pub fn with_timeout<F: Future<Output = Result> + Send + 'static>(
        listener: TcpListener,
        timeout: Duration,
        handler: impl Fn(TcpStream, Vec<u8>) -> F + Send + Sync + 'static,
    ) -> Self {
        Self::with_limits(listener, timeout, 32, handler)
    }

    /// Allow a bounded wave of simultaneous requests at a test barrier.
    pub fn with_limits<F: Future<Output = Result> + Send + 'static>(
        listener: TcpListener,
        timeout: Duration,
        max_active: usize,
        handler: impl Fn(TcpStream, Vec<u8>) -> F + Send + Sync + 'static,
    ) -> Self {
        let handler = std::sync::Arc::new(handler);
        Self::serve(listener, max_active, move |mut stream| {
            let handler = handler.clone();
            async move {
                let request = http_wire::request(&mut stream, 16384, Duration::from_secs(5));
                let Some(bytes) = request.await? else {
                    return Ok(0);
                };
                tokio::time::timeout(timeout, handler(stream, bytes)).await??;
                Ok(1)
            }
        })
    }

    /// Preserve streaming bodies for scenarios which control the upload boundary.
    pub fn streaming<F: Future<Output = Result> + Send + 'static>(
        listener: TcpListener,
        handler: impl Fn(TcpStream) -> F + Send + Sync + 'static,
    ) -> Self {
        let handler = std::sync::Arc::new(handler);
        Self::serve(listener, 32, move |stream| {
            let handler = handler.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(60), handler(stream)).await??;
                Ok(1)
            }
        })
    }

    fn serve<F: Future<Output = Result<usize>> + Send + 'static>(
        listener: TcpListener,
        max_active: usize,
        handler: impl Fn(TcpStream) -> F + Send + Sync + 'static,
    ) -> Self {
        let (commands, mut rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);
        let (accepted_tx, accepted) = watch::channel(0);
        let mut owner = JoinSet::new();
        owner.spawn(async move {
            let mut active = JoinSet::<Result<usize>>::new();
            let mut count = 0;
            let mut listener = listener;
            let handler = std::sync::Arc::new(handler);
            let serve = |active: &mut JoinSet<Result<usize>>, stream: TcpStream| -> Result {
                if active.len() >= max_active {
                    return Err("fixture connection bound exceeded".into());
                }
                let handler = handler.clone();
                active.spawn(async move { handler(stream).await });
                accepted_tx.send_modify(|count| *count += 1);
                Ok(())
            };
            loop {
                tokio::select! {
                    biased;
                    done = active.join_next(), if !active.is_empty() => count += done.unwrap()??,
                    accepted = listener.accept() => serve(&mut active, accepted?.0)?,
                    command = rx.recv() => {
                        // A completed connect may be queued before Tokio observes readiness.
                        // Drain the nonblocking OS queue before closing or acknowledging.
                        let socket = listener.into_std()?;
                        loop {
                            match socket.accept() {
                                Ok((peer, _)) => {
                                    peer.set_nonblocking(true)?;
                                    serve(&mut active, TcpStream::from_std(peer)?)?;
                                }
                                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                                Err(error) => return Err(error.into()),
                            }
                        }
                        let next = command.map(|reply| (reply, socket));
                        while let Some(done) = active.join_next().await { count += done??; }
                        let Some((reply, socket)) = next else { return Ok(count) };
                        listener = TcpListener::from_std(socket)?;
                        reply.send(()).map_err(|_|"drain cancelled")?;
                    }
                }
            }
        });
        Self {
            accepted,
            commands,
            owner,
        }
    }

    /// Queue two writes before the current-thread runtime can process either request.
    ///
    /// # Errors
    ///
    /// Returns an error if either connection fails or cannot send the request.
    pub async fn queue_duplicate_requests(
        &self,
        port: u16,
        request: &[u8],
    ) -> Result<[std::net::TcpStream; 2]> {
        use std::io::Write;
        let address = (std::net::Ipv4Addr::LOCALHOST, port);
        let mut peers = [
            std::net::TcpStream::connect(address)?,
            std::net::TcpStream::connect(address)?,
        ];
        // A successful client connect can precede entry into the listener's accept queue.
        // Synchronize on the server before writing, then leave both handlers for finish().
        let mut accepted = self.accepted.clone();
        tokio::time::timeout(
            Duration::from_secs(5),
            accepted.wait_for(|count| *count >= peers.len()),
        )
        .await??;
        for peer in &mut peers {
            peer.write_all(request)?;
        }
        Ok(peers)
    }

    /// Wait for accepted requests to settle.
    ///
    /// # Errors
    ///
    /// Returns an error if the server stops before acknowledging the drain.
    pub async fn drain(&self) -> Result {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.commands.send(tx).await.map_err(|_| "server stopped")?;
        rx.await?;
        Ok(())
    }

    /// Surface a failed handler while a scenario is still awaiting its operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker was already joined, failed to join or reported a handler error.
    pub async fn stopped(&mut self) -> Result<usize> {
        self.owner
            .join_next()
            .await
            .ok_or("HTTP witness already joined")??
    }

    /// Stop accepting and return the completed request count.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker was already joined, failed to join or reported a handler error.
    pub async fn finish(self) -> Result<usize> {
        let Self {
            commands,
            mut owner,
            ..
        } = self;
        drop(commands);
        owner
            .join_next()
            .await
            .ok_or("HTTP witness already joined")??
    }
}

/// Accept only expected disconnects on cancellable replies.
///
/// # Errors
///
/// Returns an error if the write fails for a reason other than a client disconnect.
pub fn cancellable(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if http_wire::net::is_client_disconnect(&e) => Ok(()),
        other => other,
    }
}
