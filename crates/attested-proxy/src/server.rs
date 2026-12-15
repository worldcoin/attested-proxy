//! Accepting connections and routing requests.

use std::{
    collections::HashSet, convert::Infallible, future::Future, io, sync::Arc, time::Duration,
};

use attested_request::Verifier;
use attested_request_tower::{AttestedRequest, AttestedRequestLayer};
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::{conn::auto, graceful::GracefulShutdown},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tower::{Layer as _, ServiceExt as _};

use crate::{
    ProxySettings,
    forward::{ConnectionSlot, Forward, ProxyBody},
};

/// The attested proxy: verifies requests and forwards them to the upstream.
#[derive(Clone)]
pub struct Proxy {
    router: Router,
    settings: Arc<ProxySettings>,
    capacity: Arc<Semaphore>,
    tunnels: TaskTracker,
    force_shutdown: CancellationToken,
}

#[derive(Clone)]
struct Router {
    unprotected_paths: Arc<HashSet<String>>,
    forward: Forward,
    protected: AttestedRequest<Forward>,
}

impl Router {
    async fn route(self, request: Request<Incoming>) -> Response<ProxyBody> {
        if self.unprotected_paths.contains(request.uri().path()) {
            return self
                .forward
                .oneshot(request)
                .await
                .unwrap_or_else(|never| match never {});
        }
        match self.protected.oneshot(request).await {
            Ok(response) => response.map(BodyExt::boxed_unsync),
            Err(never) => match never {},
        }
    }
}

impl Proxy {
    /// A proxy verifying with `verifier`.
    #[must_use]
    pub fn new(verifier: Arc<Verifier>, settings: ProxySettings) -> Self {
        let capacity = Arc::new(Semaphore::new(settings.max_connections));
        let tunnels = TaskTracker::new();
        let force_shutdown = CancellationToken::new();
        let forward = Forward::new(
            settings.upstream.clone(),
            settings.upstream_connect_timeout,
            settings.upstream_response_timeout,
            tunnels.clone(),
            force_shutdown.clone(),
        );
        let protected = AttestedRequestLayer::new(verifier)
            .body_limits(settings.body_limits)
            .layer(forward.clone());
        Self {
            router: Router {
                unprotected_paths: Arc::new(settings.unprotected_paths.iter().cloned().collect()),
                forward,
                protected,
            },
            settings: Arc::new(settings),
            capacity,
            tunnels,
            force_shutdown,
        }
    }

    /// Serves `listener` until `shutdown` resolves, then lets in-flight requests and tunnels
    /// finish for up to [`ProxySettings::shutdown_grace`].
    ///
    /// Connections and WebSocket tunnels together are limited to
    /// [`ProxySettings::max_connections`]; once reached, new connections wait in the listen
    /// backlog rather than being accepted and starved.
    ///
    /// # Errors
    ///
    /// Returns an error when accepting connections fails.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let graceful = GracefulShutdown::new();
        let connections = TaskTracker::new();
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(self.settings.header_read_timeout);
        let active = metrics::gauge!("attested_proxy.connections.active");
        tokio::pin!(shutdown);

        loop {
            let slot = tokio::select! {
                slot = Arc::clone(&self.capacity).acquire_owned() => slot.expect("the semaphore is never closed"),
                () = &mut shutdown => break,
            };
            let (stream, _) = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    // Per-connection failures, such as a peer resetting during the handshake.
                    Err(error) if is_transient(&error) => continue,
                    Err(error) => return Err(error),
                },
                () = &mut shutdown => break,
            };
            let slot = ConnectionSlot(Arc::new(std::sync::Mutex::new(Some(slot))));
            let router = self.router.clone();
            let (activity, idle) = watch::channel(Some(0));
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                let stream = ActiveStream::start(&activity, request.version());
                request.extensions_mut().insert(slot.clone());
                let router = router.clone();
                async move {
                    let response = router.route(request).await;
                    let response = if let Some(stream) = stream {
                        response.map(|body| {
                            // Keep the stream active through the last response frame or cancellation.
                            body.map_frame(move |frame| {
                                let _keep_alive = &stream;
                                frame
                            })
                            .boxed_unsync()
                        })
                    } else {
                        response
                    };
                    Ok::<_, Infallible>(response)
                }
            });
            let connection = builder
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .into_owned();
            let connection = graceful.watch(connection);
            let active = active.clone();
            let force_shutdown = self.force_shutdown.clone();
            let header_timeout = self.settings.header_read_timeout;
            connections.spawn(async move {
                active.increment(1);
                // Errors here are clients misbehaving or going away; hyper already answered.
                let _ = force_shutdown
                    .run_until_cancelled(with_idle_timeout(connection, idle, header_timeout))
                    .await;
                active.decrement(1);
            });
        }

        drop(listener);
        self.drain(graceful, connections).await;
        Ok(())
    }

    async fn drain(&self, graceful: GracefulShutdown, connections: TaskTracker) {
        let grace = self.settings.shutdown_grace;
        connections.close();
        self.tunnels.close();
        let drained = tokio::time::timeout(grace, async {
            graceful.shutdown().await;
            connections.wait().await;
            self.tunnels.wait().await;
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                grace_secs = grace.as_secs(),
                tunnels = self.tunnels.len(),
                "shutdown grace elapsed; closing remaining connections",
            );
            self.force_shutdown.cancel();
            connections.wait().await;
            self.tunnels.wait().await;
        }
    }
}

/// Count concurrent HTTP/2 streams. After the first HTTP/1 request, Hyper owns the timer.
struct ActiveStream(watch::Sender<Option<usize>>);

impl ActiveStream {
    fn start(activity: &watch::Sender<Option<usize>>, version: http::Version) -> Option<Self> {
        if version != http::Version::HTTP_2 {
            activity.send_replace(None);
            return None;
        }
        activity.send_modify(|count| *count = count.map(|n| n + 1));
        Some(Self(activity.clone()))
    }
}

impl Drop for ActiveStream {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count = count.map(|n| n - 1));
    }
}

/// Bound protocol detection, initial headers and idle gaps between HTTP/2 streams.
async fn with_idle_timeout<T>(
    connection: impl Future<Output = T>,
    mut activity: watch::Receiver<Option<usize>>,
    timeout: Duration,
) -> Option<T> {
    tokio::pin!(connection);
    loop {
        let count = *activity.borrow_and_update();
        let Some(count) = count else {
            return Some(connection.await);
        };
        tokio::select! {
            biased;
            result = &mut connection => return Some(result),
            changed = activity.changed() => {
                if changed.is_err() {
                    return Some(connection.await);
                }
            }
            () = tokio::time::sleep(timeout), if count == 0 => {
                metrics::counter!("attested_proxy.connections.header_timeout").increment(1);
                return None;
            }
        }
    }
}

fn is_transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

/// Serves liveness on `/health` and readiness on `/ready` until `shutdown` resolves.
///
/// # Errors
///
/// Returns an error when accepting connections fails.
pub async fn serve_admin(
    listener: TcpListener,
    ready: Arc<dyn Fn() -> bool + Send + Sync>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    use http::StatusCode;

    tokio::pin!(shutdown);
    loop {
        let (stream, _) = tokio::select! {
            accepted = listener.accept() => accepted?,
            () = &mut shutdown => return Ok(()),
        };
        let ready = Arc::clone(&ready);
        let (activity, idle) = watch::channel(Some(0));
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            let _stream = ActiveStream::start(&activity, request.version());
            let status = match request.uri().path() {
                "/health" => StatusCode::OK,
                "/ready" if ready() => StatusCode::OK,
                "/ready" => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::NOT_FOUND,
            };
            let mut response = Response::new(http_body_util::Empty::<bytes::Bytes>::new());
            *response.status_mut() = status;
            std::future::ready(Ok::<_, Infallible>(response))
        });
        tokio::spawn(async move {
            let mut builder = auto::Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5));
            let _ = with_idle_timeout(
                builder.serve_connection(TokioIo::new(stream), service),
                idle,
                Duration::from_secs(5),
            )
            .await;
        });
    }
}
