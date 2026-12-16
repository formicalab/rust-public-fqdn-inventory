//! Azure Resource Graph (ARG) KQL query execution with subscription batching and pagination.
//!
//! ARG accepts at most 1,000 subscription IDs per request and returns up to 1,000 rows per page.
//! [`query_all`] handles both chunking and `$skipToken` paging transparently so callers receive
//! every matching resource across an entire tenant in a single call.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::azure::ArmClient;
use crate::error::Result;

const RESOURCE_GRAPH_API_PATH: &str =
    "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01";

/// Azure Resource Graph accepts at most 1,000 subscription IDs per query request.
pub const MAX_SUBSCRIPTIONS_PER_QUERY: usize = 1_000;

/// Maximum rows returned per Resource Graph page.
const PAGE_SIZE: u32 = 1_000;

#[derive(Debug, Serialize)]
struct ResourceGraphRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    subscriptions: Option<&'a [String]>,
    query: &'a str,
    options: ResourceGraphOptions,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceGraphOptions {
    result_format: &'static str,
    #[serde(rename = "$top")]
    top: u32,
    #[serde(rename = "$skipToken", skip_serializing_if = "Option::is_none")]
    skip_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceGraphResponse {
    #[serde(default)]
    data: Vec<Value>,
    #[serde(rename = "$skipToken")]
    skip_token: Option<String>,
}

/// Executes a KQL query against Azure Resource Graph across the given subscriptions,
/// automatically batching subscriptions in chunks of 1,000 and following `$skipToken`
/// pagination until all rows are collected.
pub async fn query_all(
    client: &ArmClient,
    subscription_ids: &[String],
    label: &str,
    kql_query: &str,
) -> Result<Vec<Value>> {
    if subscription_ids.is_empty() {
        return Ok(Vec::new());
    }

    let started = Instant::now();
    let mut all_rows = Vec::new();
    let mut pages = 0usize;

    for chunk in subscription_ids.chunks(MAX_SUBSCRIPTIONS_PER_QUERY) {
        let mut skip_token: Option<String> = None;

        loop {
            let request = ResourceGraphRequest {
                subscriptions: Some(chunk),
                query: kql_query,
                options: ResourceGraphOptions {
                    result_format: "objectArray",
                    top: PAGE_SIZE,
                    skip_token: skip_token.take(),
                },
            };

            let response: ResourceGraphResponse = client
                .post_json(RESOURCE_GRAPH_API_PATH, &request)
                .await?;

            pages += 1;
            all_rows.extend(response.data);

            match response.skip_token {
                Some(token) if !token.is_empty() => skip_token = Some(token),
                _ => break,
            }
        }
    }

    if client.is_verbose() {
        eprintln!(
            "[arg:{label}] {} row(s) across {pages} page(s) in {:.2}s",
            all_rows.len(),
            started.elapsed().as_secs_f64()
        );
    }

    Ok(all_rows)
}
