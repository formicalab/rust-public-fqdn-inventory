//! Azure Resource Graph (ARG) KQL query execution with subscription batching and pagination.
//!
//! ARG accepts at most 1,000 subscription IDs per request and returns up to 1,000 rows per page.
//! [`query_all`] handles both chunking and `$skipToken` paging transparently so callers receive
//! every matching resource across an entire tenant in a single call.
//!
//! Chunks and pages are processed strictly one after another. That keeps the result order
//! deterministic (chunk by chunk, page by page) and the number of requests per query minimal;
//! parallelism across *queries* comes from the callers, which run many `query_all` calls
//! concurrently under the shared [`ArmClient`] concurrency limit. Throttling (`429`) is handled
//! by the client's retry logic, including ARG's `x-ms-user-quota-resets-after` header.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::azure::ArmClient;
use crate::error::Result;

/// ARM path of the Resource Graph query endpoint (relative to `ARM_BASE_URL`).
const RESOURCE_GRAPH_API_PATH: &str =
    "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01";

/// Azure Resource Graph accepts at most 1,000 subscription IDs per query request.
const MAX_SUBSCRIPTIONS_PER_QUERY: usize = 1_000;

/// Maximum rows returned per Resource Graph page (the ARG hard limit for `$top`).
const PAGE_SIZE: u32 = 1_000;

/// JSON body of an ARG query request. Borrows the query and subscription chunk so building one
/// request per page does not copy them.
#[derive(Debug, Serialize)]
struct ResourceGraphRequest<'a> {
    /// Subscriptions to scope the query to.
    subscriptions: &'a [String],
    /// KQL query text.
    query: &'a str,
    /// Paging and result-shape options.
    options: ResourceGraphOptions,
}

/// The `options` object of an ARG request.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceGraphOptions {
    /// `objectArray` returns each row as a JSON object keyed by column name.
    result_format: &'static str,
    /// Page size (`$top`).
    #[serde(rename = "$top")]
    top: u32,
    /// Continuation token from the previous page; absent for the first page.
    #[serde(rename = "$skipToken", skip_serializing_if = "Option::is_none")]
    skip_token: Option<String>,
}

/// The parts of an ARG response this tool needs.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceGraphResponse {
    /// Rows of this page (as `objectArray` objects).
    #[serde(default)]
    data: Vec<Value>,
    /// Token for the next page; absent or empty on the last page.
    #[serde(rename = "$skipToken")]
    skip_token: Option<String>,
}

/// Renders `values` as the body of a KQL `in (...)` list: each quoted, with `'` doubled.
pub fn quoted_list<S: AsRef<str>>(values: &[S]) -> String {
    values
        .iter()
        .map(|v| format!("'{}'", v.as_ref().replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Executes a KQL query against Azure Resource Graph across the given subscriptions,
/// automatically batching subscriptions in chunks of 1,000 and following `$skipToken`
/// pagination until all rows are collected.
///
/// `label` only identifies the query in verbose diagnostics. Returns an empty vector without any
/// request when `subscription_ids` is empty (there is nothing to query). Rows are returned in
/// chunk/page order.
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
        // Each chunk is paged independently: the skip token is only valid for the request that
        // produced it, i.e. for the same subscription chunk and query.
        let mut skip_token: Option<String> = None;

        loop {
            let request = ResourceGraphRequest {
                subscriptions: chunk,
                query: kql_query,
                options: ResourceGraphOptions {
                    result_format: "objectArray",
                    top: PAGE_SIZE,
                    skip_token: skip_token.take(),
                },
            };

            let response: ResourceGraphResponse =
                client.post_json(RESOURCE_GRAPH_API_PATH, &request).await?;

            pages += 1;
            all_rows.extend(response.data);

            // An absent or empty token marks the last page of this chunk.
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
