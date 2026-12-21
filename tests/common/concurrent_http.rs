//! Owned concurrent HTTP fixture.
use crate::http_wire;
use std::{future::Future, io, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
/// Own the accept loop and all active connections.
pub struct ConcurrentHttpServer {
    commands: mpsc::Sender<tokio::sync::oneshot::Sender<()>>,
    owner: JoinSet<Result<usize>>,
}

impl ConcurrentHttpServer {
    /// Start serving bounded requests.
    pub fn start<F: Future<Output = Result> + Send + 'static>(
        listener: TcpListener,
        handler: impl Fn(TcpStream, Vec<u8>) -> F + Send + Sync + 'static,
    ) -> Self {
        let (commands, mut rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);
        let mut owner = JoinSet::new();
        owner.spawn(async move {
            let mut active = JoinSet::<Result<usize>>::new();
            let mut count = 0;
            let mut listener = listener;
            let handler = std::sync::Arc::new(handler);
            let serve = |active: &mut JoinSet<Result<usize>>, mut stream: TcpStream| -> Result {
                if active.len() >= 32 {
                    return Err("fixture connection bound exceeded".into());
                }
                let handler = handler.clone();
                active.spawn(async move {
                    let request = http_wire::request(&mut stream, 16384, Duration::from_secs(5));
                    let Some(bytes) = request.await? else {
                        return Ok(0);
                    };
                    tokio::time::timeout(Duration::from_secs(10), handler(stream, bytes)).await??;
                    Ok(1)
                });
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
        Self { commands, owner }
    }

    /// Wait for accepted requests to settle.
    pub async fn drain(&self) -> Result {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.commands.send(tx).await.map_err(|_| "server stopped")?;
        rx.await?;
        Ok(())
    }

    /// Stop accepting and return the completed request count.
    pub async fn finish(mut self) -> Result<usize> {
        drop(self.commands);
        self.owner.join_next().await.unwrap()?
    }
}

/// Accept only expected disconnects on cancellable replies.
pub fn cancellable(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if http_wire::net::is_client_disconnect(&e) => Ok(()),
        other => other,
    }
}
