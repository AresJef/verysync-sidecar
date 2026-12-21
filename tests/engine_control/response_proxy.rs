//! Test-only response faults between a public Client and its exact owned fixture.

use super::engine_fixture::{EngineFixture, TestResult};
use crate::concurrent_http::ConcurrentHttpServer as Server;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use verysync_sidecar::ManagementEndpoint;

#[derive(Clone, Copy)]
pub enum ResponseFault {
    DropAfterApply,
    HoldAfterApply,
}

pub struct ResponseProxy {
    endpoint: ManagementEndpoint,
    task: Server,
    applied: Arc<Notify>,
    release: Arc<Notify>,
    posts: Arc<AtomicUsize>,
}

impl ResponseProxy {
    pub async fn start(instance: &EngineFixture, fault: ResponseFault) -> TestResult<Self> {
        Self::start_for(instance, fault, false).await
    }
    pub async fn start_native_link(
        instance: &EngineFixture,
        fault: ResponseFault,
    ) -> TestResult<Self> {
        Self::start_for(instance, fault, true).await
    }
    async fn start_for(
        instance: &EngineFixture,
        fault: ResponseFault,
        native_link: bool,
    ) -> TestResult<Self> {
        let listener = crate::http_wire::bind().await?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
        let builder = crate::http_proxy::upstream(Duration::from_secs(10));
        #[cfg(unix)]
        let (builder, base) = (
            builder.unix_socket(instance.state_dir().join("gui.sock")),
            "http://localhost".to_owned(),
        );
        #[cfg(windows)]
        let base = format!("http://{}", instance.management_address());
        let upstream = builder.build()?;
        let mut key = reqwest::header::HeaderValue::from_str(instance.api_key())?;
        key.set_sensitive(true);

        let applied = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let posts = Arc::new(AtomicUsize::new(0));
        let (notify, resume, count) = (applied.clone(), release.clone(), posts.clone());
        let task = Server::start(listener, move |mut socket, bytes| {
            let (upstream, key, base) = (upstream.clone(), key.clone(), base.clone());
            let (notify, resume, count) = (notify.clone(), resume.clone(), count.clone());
            async move {
                let (headers, body) = crate::http_wire::parts(&bytes)?;
                let authorized =
                    headers
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .any(|(name, value)| {
                            name.eq_ignore_ascii_case("x-api-key")
                                && value.trim().as_bytes() == key.as_bytes()
                        });
                if !authorized {
                    return Err(
                        "fault-proxy request lacks its dedicated management credential".into(),
                    );
                }
                let mut first = headers
                    .lines()
                    .next()
                    .ok_or("missing request line")?
                    .split_whitespace();
                let method = first.next().ok_or("missing method")?.to_owned();
                let route = first.next().ok_or("missing route")?.to_owned();
                let approved_route = matches!(
                    route.as_str(),
                    "/rest/system/version"
                        | "/rest/system/status"
                        | "/rest/config"
                        | "/rest/config/defaults/folder"
                        | "/rest/config/folders"
                ) || (native_link && route == "/rest/svc/link/await");
                if !approved_route
                    || (native_link && method != "GET")
                    || (!native_link && !matches!(method.as_str(), "GET" | "POST"))
                {
                    return Err("fault proxy received an unapproved fixture route".into());
                }
                let mutation = if native_link {
                    method == "GET" && route == "/rest/svc/link/await"
                } else {
                    method == "POST" && route == "/rest/config/folders"
                };
                if mutation && count.fetch_add(1, Ordering::SeqCst) != 0 {
                    return Err("unexpected repeated proxy mutation".into());
                }
                let mut request = upstream
                    .request(
                        reqwest::Method::from_bytes(method.as_bytes())?,
                        format!("{base}{route}"),
                    )
                    .header("X-API-Key", key.clone());
                if !body.is_empty() {
                    request = request
                        .header("Content-Type", "application/json")
                        .body(body.to_vec());
                }
                let mut response = request.send().await?;
                let status = response.status().as_u16();
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await? {
                    if body.len() + chunk.len() > 1024 * 1024 {
                        return Err("fault-proxy upstream response exceeds its bound".into());
                    }
                    body.extend_from_slice(&chunk);
                }
                if mutation {
                    if !(200..300).contains(&status) {
                        return Err("fixture mutation was rejected before fault injection".into());
                    }
                    notify.notify_one();
                    match fault {
                        ResponseFault::DropAfterApply => return Ok(()),
                        ResponseFault::HoldAfterApply => resume.notified().await,
                    }
                }
                let head = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                // Timeout/cancellation may have closed this owned client socket.
                crate::concurrent_http::cancellable(socket.write_all(head.as_bytes()).await)?;
                crate::concurrent_http::cancellable(socket.write_all(&body).await)?;
                Ok(())
            }
        });
        Ok(Self {
            endpoint,
            task,
            applied,
            release,
            posts,
        })
    }
    pub fn endpoint(&self) -> ManagementEndpoint {
        self.endpoint.clone()
    }
    pub async fn mutation_applied(&self) {
        self.applied.notified().await;
    }
    pub fn release_response(&self) {
        self.release.notify_one();
    }
    pub fn post_count(&self) -> usize {
        self.posts.load(Ordering::SeqCst)
    }
    pub fn mutation_count(&self) -> usize {
        self.posts.load(Ordering::SeqCst)
    }
    pub async fn finish(self) -> TestResult<()> {
        self.release.notify_one();
        tokio::time::timeout(Duration::from_secs(10), self.task.finish()).await??;
        if self.posts.load(Ordering::SeqCst) > 1 {
            return Err("unexpected repeated proxy mutation".into());
        }
        Ok(())
    }
}
