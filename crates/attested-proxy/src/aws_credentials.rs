//! AWS credentials served from memory and refreshed in the background, so a replay claim never
//! waits for STS or the pod identity agent inside its deadline.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::Context as _;
use arc_swap::ArcSwap;
use aws_credential_types::{
    Credentials,
    provider::{ProvideCredentials, SharedCredentialsProvider, error::CredentialsError, future},
};
use tokio_util::task::AbortOnDropHandle;

/// Credentials are replaced this long before they expire.
const REFRESH_BEFORE_EXPIRY: Duration = Duration::from_mins(5);
/// Longest wait between refreshes, and the wait for credentials that never expire.
const MAX_REFRESH_INTERVAL: Duration = Duration::from_mins(5);
/// Shortest wait between refreshes, which also spaces out retries after a failure.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// The latest credentials from a source, refreshed by a background task.
#[derive(Debug, Clone)]
pub(crate) struct RefreshedCredentials {
    current: Arc<ArcSwap<Credentials>>,
}

impl RefreshedCredentials {
    /// Loads the first credentials from `source` within `deadline` and starts refreshing them.
    /// Refreshing stops when the returned handle is dropped.
    pub(crate) async fn load(
        source: SharedCredentialsProvider,
        deadline: Duration,
    ) -> anyhow::Result<(Self, AbortOnDropHandle<()>)> {
        let initial = fetch(&source, deadline).await?;
        let credentials = Self {
            current: Arc::new(ArcSwap::from_pointee(initial)),
        };
        let refresh = AbortOnDropHandle::new(tokio::spawn(
            credentials.clone().keep_fresh(source, deadline),
        ));
        Ok((credentials, refresh))
    }

    async fn keep_fresh(self, source: SharedCredentialsProvider, deadline: Duration) {
        loop {
            let wait = next_refresh(self.current.load().expiry(), SystemTime::now());
            tokio::time::sleep(wait).await;
            if let Err(error) = self.refresh(&source, deadline).await {
                tracing::warn!(
                    error = format!("{error:#}"),
                    "refreshing AWS credentials failed"
                );
            }
        }
    }

    async fn refresh(
        &self,
        source: &SharedCredentialsProvider,
        deadline: Duration,
    ) -> anyhow::Result<()> {
        self.current.store(Arc::new(fetch(source, deadline).await?));
        Ok(())
    }
}

impl ProvideCredentials for RefreshedCredentials {
    fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        let current = Credentials::clone(&self.current.load());
        let expired = current
            .expiry()
            .is_some_and(|expiry| expiry <= SystemTime::now());
        future::ProvideCredentials::ready(if expired {
            Err(CredentialsError::not_loaded(
                "the AWS credentials expired and could not be refreshed",
            ))
        } else {
            Ok(current)
        })
    }
}

async fn fetch(
    source: &SharedCredentialsProvider,
    deadline: Duration,
) -> anyhow::Result<Credentials> {
    tokio::time::timeout(deadline, source.provide_credentials())
        .await
        .context("loading AWS credentials timed out")?
        .context("loading AWS credentials")
}

fn next_refresh(expiry: Option<SystemTime>, now: SystemTime) -> Duration {
    expiry
        .and_then(|expiry| expiry.checked_sub(REFRESH_BEFORE_EXPIRY))
        .map_or(MAX_REFRESH_INTERVAL, |refresh_at| {
            refresh_at.duration_since(now).unwrap_or_default()
        })
        .clamp(MIN_REFRESH_INTERVAL, MAX_REFRESH_INTERVAL)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[derive(Debug)]
    struct Source {
        delay: Duration,
        calls: AtomicU32,
    }

    impl ProvideCredentials for Source {
        fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
        where
            Self: 'a,
        {
            future::ProvideCredentials::new(async move {
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(self.delay).await;
                Ok(Credentials::new(
                    format!("key-{call}"),
                    "secret",
                    None,
                    None,
                    "test",
                ))
            })
        }
    }

    fn source(delay: Duration) -> SharedCredentialsProvider {
        SharedCredentialsProvider::new(Source {
            delay,
            calls: AtomicU32::new(0),
        })
    }

    #[tokio::test]
    async fn a_slow_refresh_keeps_serving_the_current_credentials() {
        let shared = source(Duration::ZERO);
        let (credentials, _refresh) = RefreshedCredentials::load(shared, Duration::from_secs(1))
            .await
            .unwrap();

        let slow = source(Duration::from_secs(5));
        let refreshing = tokio::spawn({
            let credentials = credentials.clone();
            async move { credentials.refresh(&slow, Duration::from_secs(10)).await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;

        let served =
            tokio::time::timeout(Duration::from_millis(50), credentials.provide_credentials())
                .await
                .expect("served without waiting for the refresh")
                .unwrap();
        assert_eq!(served.access_key_id(), "key-0");
        refreshing.abort();
    }

    #[tokio::test]
    async fn a_refresh_replaces_the_credentials_and_a_failed_one_keeps_them() {
        let shared = source(Duration::ZERO);
        let (credentials, _refresh) =
            RefreshedCredentials::load(shared.clone(), Duration::from_secs(1))
                .await
                .unwrap();

        credentials
            .refresh(&shared, Duration::from_secs(1))
            .await
            .unwrap();
        let served = credentials.provide_credentials().await.unwrap();
        assert_eq!(served.access_key_id(), "key-1");

        let slow = source(Duration::from_secs(5));
        let error = credentials
            .refresh(&slow, Duration::from_millis(20))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("timed out"));
        let served = credentials.provide_credentials().await.unwrap();
        assert_eq!(served.access_key_id(), "key-1");
    }

    #[tokio::test]
    async fn expired_credentials_are_not_served() {
        let credentials = RefreshedCredentials {
            current: Arc::new(ArcSwap::from_pointee(Credentials::new(
                "key",
                "secret",
                None,
                Some(SystemTime::now() - Duration::from_secs(1)),
                "test",
            ))),
        };
        assert!(credentials.provide_credentials().await.is_err());
    }

    #[test]
    fn refreshes_are_scheduled_before_expiry_within_bounds() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let in_an_hour = Some(now + Duration::from_hours(1));
        assert_eq!(next_refresh(in_an_hour, now), MAX_REFRESH_INTERVAL);
        let in_seven_minutes = Some(now + Duration::from_mins(7));
        assert_eq!(next_refresh(in_seven_minutes, now), Duration::from_mins(2));
        let expiring = Some(now + Duration::from_mins(1));
        assert_eq!(next_refresh(expiring, now), MIN_REFRESH_INTERVAL);
        assert_eq!(next_refresh(None, now), MAX_REFRESH_INTERVAL);
    }
}
