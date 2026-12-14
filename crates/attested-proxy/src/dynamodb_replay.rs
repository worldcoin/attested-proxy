//! A replay guard backed by a DynamoDB table, shared by every replica that writes to it.
//!
//! The table's partition key is the string attribute [`BINDING_ATTRIBUTE`]. Enable DynamoDB TTL
//! on [`EXPIRES_AT_ATTRIBUTE`] so expired claims are eventually deleted; until then they are
//! overwritten, because TTL deletion can lag by days.

use std::{
    error::Error,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Context as _;
use attested_request::{replay::ReplayGuard, token::BoxFuture};
use aws_sdk_dynamodb::{
    Client,
    operation::put_item::PutItemError,
    types::{AttributeValue, KeyType, ScalarAttributeType, TableDescription},
};

/// The table's partition key: the request binding, a string.
pub const BINDING_ATTRIBUTE: &str = "binding";
/// When the claim expires, in Unix seconds. Use it as the table's TTL attribute.
pub const EXPIRES_AT_ATTRIBUTE: &str = "expires_at";

/// Claims request bindings with a conditional `PutItem`, which is atomic in DynamoDB.
#[derive(Debug, Clone)]
pub struct DynamoDbReplayGuard {
    client: Client,
    table: String,
    timeout: Duration,
}

impl DynamoDbReplayGuard {
    /// Uses `table` through `client`. Each claim, including the SDK's retries, is bounded by
    /// `timeout`.
    #[must_use]
    pub fn new(client: Client, table: impl Into<String>, timeout: Duration) -> Self {
        Self {
            client,
            table: table.into(),
            timeout,
        }
    }

    /// Checks that the table exists and has the expected key, within `deadline`. Doing this at
    /// startup also loads AWS credentials before the first claim needs them.
    ///
    /// # Errors
    ///
    /// Returns an error when the table cannot be described or has another key.
    pub async fn check_table(&self, deadline: Duration) -> anyhow::Result<()> {
        let describe = self.client.describe_table().table_name(&self.table).send();
        let output = tokio::time::timeout(deadline, describe)
            .await
            .context("describing the replay table timed out")?
            .context("describing the replay table")?;
        let table = output.table();
        let key = table.map(TableDescription::key_schema).unwrap_or_default();
        let binding_is_string = table
            .map(TableDescription::attribute_definitions)
            .unwrap_or_default()
            .iter()
            .any(|attribute| {
                attribute.attribute_name() == BINDING_ATTRIBUTE
                    && *attribute.attribute_type() == ScalarAttributeType::S
            });
        match key {
            [partition]
                if partition.attribute_name() == BINDING_ATTRIBUTE
                    && *partition.key_type() == KeyType::Hash
                    && binding_is_string =>
            {
                Ok(())
            }
            _ => anyhow::bail!(
                "the replay table's key must be the string partition key `{BINDING_ATTRIBUTE}` alone"
            ),
        }
    }
}

impl ReplayGuard for DynamoDbReplayGuard {
    fn claim<'a>(
        &'a self,
        binding: &'a str,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<bool, Box<dyn Error + Send + Sync>>> {
        Box::pin(async move {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
            let end = now + ttl;
            // Rounding up keeps the claim for at least `ttl`.
            let expires_at = end.as_secs() + u64::from(end.subsec_nanos() > 0);
            let put = self
                .client
                .put_item()
                .table_name(&self.table)
                .item(BINDING_ATTRIBUTE, AttributeValue::S(binding.to_owned()))
                .item(
                    EXPIRES_AT_ATTRIBUTE,
                    AttributeValue::N(expires_at.to_string()),
                )
                .condition_expression("attribute_not_exists(#binding) OR #expires_at <= :now")
                .expression_attribute_names("#binding", BINDING_ATTRIBUTE)
                .expression_attribute_names("#expires_at", EXPIRES_AT_ATTRIBUTE)
                .expression_attribute_values(":now", AttributeValue::N(now.as_secs().to_string()))
                .send();
            match tokio::time::timeout(self.timeout, put).await? {
                Ok(_) => Ok(true),
                Err(error)
                    if matches!(
                        error.as_service_error(),
                        Some(PutItemError::ConditionalCheckFailedException(_))
                    ) =>
                {
                    Ok(false)
                }
                Err(error) => Err(error.into()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_dynamodb::config::{BehaviorVersion, Credentials, Region};
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method},
    };

    use super::*;

    const TTL: Duration = Duration::from_secs(360);

    fn guard(server: &MockServer, timeout: Duration) -> DynamoDbReplayGuard {
        let config = aws_sdk_dynamodb::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("eu-central-1"))
            .credentials_provider(Credentials::for_tests())
            .endpoint_url(server.uri())
            .build();
        DynamoDbReplayGuard::new(Client::from_conf(config), "replay", timeout)
    }

    fn answer(target: &str, response: ResponseTemplate) -> Mock {
        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                format!("DynamoDB_20120810.{target}"),
            ))
            .respond_with(response)
    }

    fn dynamo_error(status: u16, kind: &str) -> ResponseTemplate {
        ResponseTemplate::new(status)
            .insert_header("content-type", "application/x-amz-json-1.0")
            .set_body_json(json!({
                "__type": format!("com.amazonaws.dynamodb.v20120810#{kind}"),
                "message": kind,
            }))
    }

    #[tokio::test]
    async fn a_first_claim_writes_the_binding_and_its_expiry() {
        let server = MockServer::start().await;
        answer(
            "PutItem",
            ResponseTemplate::new(200).set_body_json(json!({})),
        )
        .expect(1)
        .mount(&server)
        .await;

        let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let claimed = guard(&server, Duration::from_secs(5))
            .claim("bm9uY2U=", TTL)
            .await
            .unwrap();
        assert!(claimed);

        let requests = server.received_requests().await.unwrap();
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["TableName"], "replay");
        assert_eq!(body["Item"]["binding"]["S"], "bm9uY2U=");
        let expires_at: u64 = body["Item"]["expires_at"]["N"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(expires_at >= (before + TTL).as_secs());
        assert!(expires_at <= (before + TTL).as_secs() + 2);
        assert_eq!(
            body["ConditionExpression"],
            "attribute_not_exists(#binding) OR #expires_at <= :now"
        );
    }

    #[tokio::test]
    async fn a_failed_condition_is_a_replay() {
        let server = MockServer::start().await;
        answer(
            "PutItem",
            dynamo_error(400, "ConditionalCheckFailedException"),
        )
        .mount(&server)
        .await;

        let claimed = guard(&server, Duration::from_secs(5))
            .claim("bm9uY2U=", TTL)
            .await
            .unwrap();
        assert!(!claimed);
    }

    #[tokio::test]
    async fn other_dynamodb_errors_fail_the_claim() {
        let server = MockServer::start().await;
        answer("PutItem", dynamo_error(400, "ResourceNotFoundException"))
            .mount(&server)
            .await;

        let result = guard(&server, Duration::from_secs(5))
            .claim("bm9uY2U=", TTL)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn a_slow_table_fails_the_claim_within_the_timeout() {
        let server = MockServer::start().await;
        answer(
            "PutItem",
            ResponseTemplate::new(200)
                .set_body_json(json!({}))
                .set_delay(Duration::from_secs(5)),
        )
        .mount(&server)
        .await;

        let started = std::time::Instant::now();
        let result = guard(&server, Duration::from_millis(100))
            .claim("bm9uY2U=", TTL)
            .await;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn table(key_schema: &Value, attributes: &Value) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .insert_header("content-type", "application/x-amz-json-1.0")
            .set_body_json(json!({
                "Table": {
                    "TableName": "replay",
                    "KeySchema": key_schema,
                    "AttributeDefinitions": attributes,
                }
            }))
    }

    #[tokio::test]
    async fn a_table_keyed_by_the_binding_passes_the_check() {
        let server = MockServer::start().await;
        answer(
            "DescribeTable",
            table(
                &json!([{"AttributeName": "binding", "KeyType": "HASH"}]),
                &json!([{"AttributeName": "binding", "AttributeType": "S"}]),
            ),
        )
        .mount(&server)
        .await;

        guard(&server, Duration::from_secs(5))
            .check_table(Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_table_with_another_key_fails_the_check() {
        let server = MockServer::start().await;
        answer(
            "DescribeTable",
            table(
                &json!([
                    {"AttributeName": "binding", "KeyType": "HASH"},
                    {"AttributeName": "expires_at", "KeyType": "RANGE"},
                ]),
                &json!([
                    {"AttributeName": "binding", "AttributeType": "S"},
                    {"AttributeName": "expires_at", "AttributeType": "N"},
                ]),
            ),
        )
        .mount(&server)
        .await;

        let error = guard(&server, Duration::from_secs(5))
            .check_table(Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("partition key"), "{error:#}");
    }

    #[tokio::test]
    async fn a_missing_table_fails_the_check() {
        let server = MockServer::start().await;
        answer(
            "DescribeTable",
            dynamo_error(400, "ResourceNotFoundException"),
        )
        .mount(&server)
        .await;

        let error = guard(&server, Duration::from_secs(5))
            .check_table(Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("describing the replay table"));
    }
}
