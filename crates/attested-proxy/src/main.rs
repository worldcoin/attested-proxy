//! The attested-proxy sidecar.

use clap::Parser as _;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = telemetry_batteries::TelemetryConfig::from_env()
        .map_err(|error| anyhow::anyhow!("failed to configure telemetry: {error:?}"))?;
    let _telemetry = init_telemetry(config)?;
    attested_proxy::run(attested_proxy::config::Config::parse()).await
}

fn init_telemetry(
    mut config: telemetry_batteries::TelemetryConfig,
) -> anyhow::Result<telemetry_batteries::TelemetryGuard> {
    // The byte buffer has no timed flush. On an idle proxy it can hold multiple
    // 15-second JWKS samples. Keep the bounded queue and send each sample promptly.
    config.metrics.statsd.buffer_size = 0;
    telemetry_batteries::init_with_config(config)
        .map_err(|error| anyhow::anyhow!("failed to initialize telemetry: {error:?}"))
}

#[cfg(test)]
mod tests {
    use std::{net::UdpSocket, time::Duration};

    #[test]
    fn first_unusable_sample_reaches_statsd_without_request_traffic() {
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut config = telemetry_batteries::TelemetryConfig {
            preset: telemetry_batteries::TelemetryPreset::None,
            ..Default::default()
        };
        config.metrics.backend = telemetry_batteries::MetricsBackend::Statsd;
        config.metrics.statsd.host = "127.0.0.1".into();
        config.metrics.statsd.port = sink.local_addr().unwrap().port();
        let _guard = super::init_telemetry(config).unwrap();

        metrics::gauge!("attested_proxy.jwks.usable", "issuer" => "example.test").set(0.0);
        let mut packet = [0; 256];
        let len = sink.recv(&mut packet).unwrap();
        assert_eq!(
            &packet[..len],
            b"attested_proxy.jwks.usable:0|g|#issuer:example.test"
        );
    }
}
