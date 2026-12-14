//! A sidecar that verifies World App attested-key canonical requests and proxies them to a
//! sibling service.
//!
//! The sidecar is the service's only ingress. It verifies every request with
//! `attested-request-tower`, except the exact paths listed as unprotected (the load balancer's
//! health check), and forwards it to one fixed upstream, tunnelling WebSocket upgrades. Verified
//! requests reach the upstream with [`PLATFORM_HEADER`], [`KEY_THUMBPRINT_HEADER`] and
//! [`REQUEST_BINDING_HEADER`]; copies sent by a client are removed, as are the signature headers.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Context as _;
use attested_request::{
    Verifier,
    remote_jwks::{JwksFetchError, RemoteJwks},
    replay::ReplayGuard,
};
use http::Uri;
use rand::Rng as _;
use tokio::net::TcpListener;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

pub mod config;
#[cfg(feature = "dynamodb")]
pub mod dynamodb_replay;
mod forward;
mod issuers;
#[cfg(feature = "redis")]
pub mod redis_replay;
mod server;

pub use crate::{
    forward::{KEY_THUMBPRINT_HEADER, PLATFORM_HEADER, REQUEST_BINDING_HEADER},
    server::{Proxy, serve_admin},
};

/// Runtime settings of a [`Proxy`].
#[derive(Debug, Clone)]
pub struct ProxySettings {
    /// The upstream origin, `http://host:port`.
    pub upstream: Uri,
    /// Paths forwarded without verification, matched exactly.
    pub unprotected_paths: Vec<String>,
    /// Bounds on reading a request body before verification.
    pub body_limits: attested_request_tower::BodyLimits,
    /// Deadline for receiving a request's headers.
    pub header_read_timeout: Duration,
    /// Deadline for connecting to the upstream.
    pub upstream_connect_timeout: Duration,
    /// Deadline for the upstream's response headers.
    pub upstream_response_timeout: Duration,
    /// Maximum concurrent client connections and WebSocket tunnels together.
    pub max_connections: usize,
    /// How long in-flight work may take to finish on shutdown.
    pub shutdown_grace: Duration,
}

/// Runs the sidecar until SIGTERM or SIGINT.
///
/// Readiness requires at least one issuer with usable keys and stops on shutdown.
/// Local public keys are loaded once at startup; rotate them by restarting the sidecar.
///
/// # Errors
///
/// Returns an error when configuration or local keys are invalid, or either listener fails.
pub async fn run(config: config::Config) -> anyhow::Result<()> {
    anyhow::ensure!(
        config.replay_redis_url.is_none() || config.replay_dynamodb_table.is_none(),
        "configure one replay store, not both"
    );
    let issuers::TrustedIssuers { tokens, health } = issuers::TrustedIssuers::new(&config)?;
    let mut verifier = Verifier::builder(tokens, &config.authority)
        .scheme(&config.scheme)
        .max_age(Duration::from_secs(config.max_age_secs))
        .max_future_skew(Duration::from_secs(config.max_future_skew_secs));
    let replay_timeout = Duration::from_millis(config.replay_timeout_ms);
    if let Some(url) = &config.replay_redis_url {
        verifier = verifier.replay_guard(redis_replay_guard(url, replay_timeout).await?);
    }
    let mut _replay_table_checks = None;
    if let Some(table) = &config.replay_dynamodb_table {
        let (guard, checks) = dynamodb_replay_guard(table, replay_timeout).await?;
        verifier = verifier.replay_guard(guard);
        _replay_table_checks = Some(checks);
    }
    let verifier = Arc::new(
        verifier
            .build()
            .context("configuring request verification")?,
    );

    let _jwks_refresh: Vec<_> = health
        .remote
        .iter()
        .map(|(issuer, jwks)| {
            AbortOnDropHandle::new(tokio::spawn(keep_jwks_fresh(jwks.clone(), issuer.clone())))
        })
        .collect();

    let shutting_down = Arc::new(AtomicBool::new(false));
    let ready = {
        let shutting_down = Arc::clone(&shutting_down);
        Arc::new(move || !shutting_down.load(Ordering::SeqCst) && health.is_usable())
    };
    let admin_listener = TcpListener::bind(config.admin_listen)
        .await
        .with_context(|| format!("binding the admin listener on {}", config.admin_listen))?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding the proxy listener on {}", config.listen))?;

    let admin_stop = CancellationToken::new();
    let proxy_stop = CancellationToken::new();
    let admin = serve_admin(admin_listener, ready, admin_stop.cancelled());
    let proxy = Proxy::new(verifier, config.proxy_settings()).serve(listener, async {
        tokio::select! {
            () = shutdown_signal() => {},
            () = proxy_stop.cancelled() => {},
        }
        shutting_down.store(true, Ordering::SeqCst);
    });
    tokio::pin!(admin, proxy);

    tokio::select! {
        result = &mut admin => {
            // Stop accepting traffic and drain if the health server fails.
            tracing::error!(error = ?result, "admin server stopped unexpectedly; draining proxy");
            shutting_down.store(true, Ordering::SeqCst);
            proxy_stop.cancel();
            proxy.await.context("draining the proxy after admin failure")?;
            result.context("serving the admin listener")?;
            anyhow::bail!("admin server stopped unexpectedly");
        }
        result = &mut proxy => {
            admin_stop.cancel();
            let admin_result = admin.await;
            result.context("serving the proxy")?;
            admin_result.context("serving the admin listener")
        }
    }
}

#[cfg(feature = "redis")]
async fn redis_replay_guard(url: &str, timeout: Duration) -> anyhow::Result<Arc<dyn ReplayGuard>> {
    install_crypto_provider();
    let guard = redis_replay::RedisReplayGuard::connect(url, timeout)
        .await
        .context("connecting to the replay store")?;
    Ok(Arc::new(guard))
}

#[cfg(not(feature = "redis"))]
#[allow(
    clippy::unused_async,
    reason = "matches the signature of the redis variant"
)]
async fn redis_replay_guard(_: &str, _: Duration) -> anyhow::Result<Arc<dyn ReplayGuard>> {
    anyhow::bail!("replay tracking with Redis needs the `redis` feature")
}

/// Bounds loading the AWS configuration and each table check, which also waits for credentials.
#[cfg(feature = "dynamodb")]
const DYNAMODB_CHECK_DEADLINE: Duration = Duration::from_secs(10);

/// Credentials are refreshed this long before they expire. Comfortably longer than
/// [`DYNAMODB_CHECK_INTERVAL`], so the periodic check refreshes them rather than a claim, whose
/// deadline is far shorter.
#[cfg(feature = "dynamodb")]
const DYNAMODB_CREDENTIALS_BUFFER: Duration = Duration::from_mins(5);

#[cfg(feature = "dynamodb")]
const DYNAMODB_CHECK_INTERVAL: Duration = Duration::from_mins(1);

#[cfg(feature = "dynamodb")]
async fn dynamodb_replay_guard(
    table: &str,
    timeout: Duration,
) -> anyhow::Result<(Arc<dyn ReplayGuard>, AbortOnDropHandle<()>)> {
    let connect = async {
        let aws = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .identity_cache(
                aws_config::identity::IdentityCache::lazy()
                    .buffer_time(DYNAMODB_CREDENTIALS_BUFFER)
                    .build(),
            )
            .load()
            .await;
        let guard = dynamodb_replay::DynamoDbReplayGuard::new(
            aws_sdk_dynamodb::Client::new(&aws),
            table,
            timeout,
        );
        guard.check_table(DYNAMODB_CHECK_DEADLINE).await?;
        anyhow::Ok(guard)
    };
    let guard = tokio::time::timeout(DYNAMODB_CHECK_DEADLINE, connect)
        .await
        .context("timed out")
        .flatten()
        .with_context(|| format!("checking the replay table {table}"))?;
    let checks = AbortOnDropHandle::new(tokio::spawn(keep_checking_table(
        guard.clone(),
        table.to_owned(),
    )));
    Ok((Arc::new(guard), checks))
}

#[cfg(feature = "dynamodb")]
async fn keep_checking_table(guard: dynamodb_replay::DynamoDbReplayGuard, table: String) {
    loop {
        tokio::time::sleep(DYNAMODB_CHECK_INTERVAL).await;
        if let Err(error) = guard.check_table(DYNAMODB_CHECK_DEADLINE).await {
            tracing::warn!(error = format!("{error:#}"), table = %table, "replay table check failed");
        }
    }
}

#[cfg(not(feature = "dynamodb"))]
#[allow(
    clippy::unused_async,
    reason = "matches the signature of the dynamodb variant"
)]
async fn dynamodb_replay_guard(
    _: &str,
    _: Duration,
) -> anyhow::Result<(Arc<dyn ReplayGuard>, AbortOnDropHandle<()>)> {
    anyhow::bail!("replay tracking with DynamoDB needs the `dynamodb` feature")
}

/// Redis over TLS uses rustls' process default, which rustls cannot pick once the AWS SDK also
/// enables aws-lc-rs. Keeps a provider already installed by an embedder.
#[cfg(feature = "redis")]
fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Identifies the sidecar to the JWKS endpoint. Some edges, such as AWS WAF's managed rules,
/// refuse requests without a `User-Agent`, which reqwest omits by default.
const USER_AGENT: &str = concat!("attested-proxy/", env!("CARGO_PKG_VERSION"));

fn jwks_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .https_only(true)
        .user_agent(USER_AGENT)
}

/// Fetches the JWKS until it succeeds, with capped exponential backoff and jitter, then keeps it
/// refreshed. Reports the cache's health throughout, including before the first success.
async fn keep_jwks_fresh(jwks: RemoteJwks, issuer: String) {
    let _report = AbortOnDropHandle::new(tokio::spawn(report_jwks_health(
        jwks.clone(),
        issuer.clone(),
    )));
    let mut delay = Duration::from_millis(500);
    while let Err(error) = jwks.refresh().await {
        let class = fetch_failure_class(&error);
        let jitter = rand::thread_rng().gen_range(0.5..1.0);
        let retry_delay = delay.mul_f64(jitter);
        tracing::warn!(
            error = %error,
            class,
            issuer = %issuer,
            retry_in_ms = retry_delay.as_millis(),
            "initial JWKS fetch failed",
        );
        tokio::time::sleep(retry_delay).await;
        delay = (delay * 2).min(Duration::from_secs(30));
    }
    // The refresh task logs its own failures; `age_seconds` shows when they persist.
    if let Err(error) = AbortOnDropHandle::new(jwks.spawn_refresh_task()).await {
        tracing::error!(error = %error, issuer = %issuer, "JWKS refresh task stopped");
    }
}

async fn report_jwks_health(jwks: RemoteJwks, issuer: String) {
    let age = metrics::gauge!("attested_proxy.jwks.age_seconds", "issuer" => issuer.clone());
    let usable = metrics::gauge!("attested_proxy.jwks.usable", "issuer" => issuer);
    loop {
        if let Some(elapsed) = jwks.age() {
            age.set(elapsed.as_secs_f64());
        }
        usable.set(if jwks.is_usable() { 1.0 } else { 0.0 });
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

/// A low-cardinality metric tag: the HTTP status code, or the kind of failure.
fn fetch_failure_class(error: &JwksFetchError) -> String {
    match error {
        JwksFetchError::Status(status) => status.as_str().to_owned(),
        JwksFetchError::Request(error) if error.is_timeout() => "timeout".to_owned(),
        JwksFetchError::Request(_) => "request".to_owned(),
        JwksFetchError::TooLarge => "too_large".to_owned(),
        JwksFetchError::Invalid(_) => "invalid".to_owned(),
        JwksFetchError::Empty => "empty".to_owned(),
        JwksFetchError::Task(_) => "task".to_owned(),
    }
}

async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("installing the SIGTERM handler");
        tokio::select! {
            _ = interrupt => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = interrupt.await;
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, http::HeaderMap, routing::get};

    use super::*;

    #[tokio::test]
    async fn the_jwks_client_identifies_itself() {
        let app = Router::new().route(
            "/",
            get(|headers: HeaderMap| async move {
                headers
                    .get(http::header::USER_AGENT)
                    .map(|value| value.to_str().unwrap().to_owned())
                    .unwrap_or_default()
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        // Plain HTTP only so the test needs no certificate.
        let client = jwks_client().https_only(false).build().unwrap();
        let user_agent = client
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(user_agent, USER_AGENT);
    }

    #[cfg(feature = "redis")]
    #[test]
    fn redis_over_tls_has_a_crypto_provider() {
        install_crypto_provider();
        let _ = rustls::ClientConfig::builder();
    }

    #[test]
    fn status_failures_are_classed_by_code() {
        let error = JwksFetchError::Status(reqwest::StatusCode::FORBIDDEN);
        assert_eq!(fetch_failure_class(&error), "403");
        assert_eq!(fetch_failure_class(&JwksFetchError::Empty), "empty");
    }
}
