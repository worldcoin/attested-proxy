//! A replay guard backed by Redis, shared by every replica that points at the same instance.

use std::{error::Error, time::Duration};

use attested_request::{replay::ReplayGuard, token::BoxFuture};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};

const KEY_PREFIX: &str = "attested-proxy:replay:";
const STARTED_AT: &str = "attested-proxy:replay-started-at-ms";

const REPLAY_SCRIPT: &str = r"
local marker, binding = KEYS[1], KEYS[2]
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local started = redis.call('GET', marker)
if not started then
    started = now
    redis.call('SET', marker, started)
end
if not binding then
    return 'OK'
end
if now - tonumber(started) <= tonumber(ARGV[1]) then
    return redis.error_reply('ERR replay store is recovering')
end
return redis.call('SET', binding, 1, 'NX', 'PX', ARGV[1])
";

/// Claims request bindings with `SET key 1 NX PX ttl`, which is atomic in Redis.
#[derive(Clone)]
pub struct RedisReplayGuard {
    connection: ConnectionManager,
    timeout: Duration,
}

impl RedisReplayGuard {
    /// Connects to `url`. Each claim, including reconnects behind it, is bounded by `timeout`.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the first connection fails.
    pub async fn connect(url: &str, timeout: Duration) -> redis::RedisResult<Self> {
        let client = redis::Client::open(url)?;
        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(timeout))
            .set_response_timeout(Some(timeout));
        let mut connection = ConnectionManager::new_with_config(client, config).await?;
        redis::cmd("EVAL")
            .arg(REPLAY_SCRIPT)
            .arg(1)
            .arg(STARTED_AT)
            .query_async::<()>(&mut connection)
            .await?;
        Ok(Self {
            connection,
            timeout,
        })
    }
}

impl ReplayGuard for RedisReplayGuard {
    fn claim<'a>(
        &'a self,
        binding: &'a str,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<bool, Box<dyn Error + Send + Sync>>> {
        let mut connection = self.connection.clone();
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
        Box::pin(async move {
            let mut command = redis::cmd("EVAL");
            command
                .arg(REPLAY_SCRIPT)
                .arg(2)
                .arg(STARTED_AT)
                .arg(format!("{KEY_PREFIX}{binding}"))
                .arg(ttl_ms);
            let claim = command.query_async::<Option<String>>(&mut connection);
            let reply = tokio::time::timeout(self.timeout, claim).await??;
            Ok(reply.is_some())
        })
    }
}
