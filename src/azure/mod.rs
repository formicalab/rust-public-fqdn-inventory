//! Azure Resource Manager (ARM) and Azure Resource Graph (ARG) HTTP transport layer.
//!
//! [`ArmClient`] shares a single HTTP/2 `reqwest::Client` (backed by Windows `native-tls`)
//! and [`TokenProvider`] across all tasks, enforces a global concurrency semaphore, handles
//! ARM `nextLink` pagination, and automatically retries `429` / `408` / `5xx` responses
//! while honoring both `Retry-After` and ARG's `x-ms-user-quota-resets-after` headers.

pub mod resource_graph;
pub mod subscriptions;

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;

use crate::auth::TokenProvider;
use crate::error::{AppError, Result};

pub const ARM_BASE_URL: &str = "https://management.azure.com";

const MAX_RETRIES: usize = 6;
const BASE_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Shared asynchronous HTTP client for Azure Resource Manager (ARM) and Resource Graph REST calls.
///
/// Reuses a single HTTP/2 connection pool and in-memory bearer token cache across all
/// concurrent tasks, bounding in-flight requests with a semaphore and retrying transient
/// throttling (`429`) and server (`5xx`) responses.
#[derive(Debug, Clone)]
pub struct ArmClient {
    http: Client,
    token_provider: Arc<TokenProvider>,
    concurrency_limit: Arc<Semaphore>,
    verbose: bool,
}

#[derive(Debug, serde::Deserialize)]
struct ArmListPage<T> {
    #[serde(default = "Vec::new")]
    value: Vec<T>,
    #[serde(rename = "nextLink")]
    next_link: Option<String>,
}

impl ArmClient {
    pub fn new(
        token_provider: Arc<TokenProvider>,
        max_concurrency: usize,
        verbose: bool,
    ) -> Result<Self> {
        let http = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .pool_max_idle_per_host(max_concurrency)
            .user_agent(concat!(
                env!("CARGO_PKG_NAME"),
                "/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()?;

        Ok(Self {
            http,
            token_provider,
            concurrency_limit: Arc::new(Semaphore::new(max_concurrency.max(1))),
            verbose,
        })
    }

    /// Acquires (and caches) a valid ARM access token to verify authentication upfront.
    pub async fn verify_auth(&self) -> Result<azure_core::credentials::AccessToken> {
        self.token_provider.get_token().await
    }

    pub fn is_verbose(&self) -> bool {
        self.verbose
    }

    /// Sends an authenticated GET request to an ARM path or full URL and deserializes JSON.
    pub async fn get_json<T: DeserializeOwned>(&self, path_or_url: &str) -> Result<T> {
        self.send_json::<(), T>(Method::GET, path_or_url, None).await
    }

    /// Sends an authenticated GET request, returning `Ok(None)` when Azure responds `404` or `400`
    /// (useful for optional subresources like firewall/network rule sets not supported on Basic SKUs).
    pub async fn get_json_optional<T: DeserializeOwned>(
        &self,
        path_or_url: &str,
    ) -> Result<Option<T>> {
        match self.get_json::<T>(path_or_url).await {
            Ok(v) => Ok(Some(v)),
            Err(AppError::AzureApi { status, .. })
                if status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Follows ARM `nextLink` pagination and collects every item across all pages.
    pub async fn get_all_pages<T: DeserializeOwned>(&self, initial_path: &str) -> Result<Vec<T>> {
        let mut items = Vec::new();
        let mut next_url = Some(resolve_arm_url(initial_path));

        while let Some(url) = next_url {
            let page: ArmListPage<T> = self.get_json(&url).await?;
            items.extend(page.value);
            next_url = page.next_link;
        }

        Ok(items)
    }

    /// Sends an authenticated POST request with a JSON body and deserializes the JSON response.
    pub async fn post_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path_or_url: &str,
        body: &B,
    ) -> Result<T> {
        self.send_json(Method::POST, path_or_url, Some(body)).await
    }

    async fn send_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        method: Method,
        path_or_url: &str,
        body: Option<&B>,
    ) -> Result<T> {
        let url = resolve_arm_url(path_or_url);

        for attempt in 0..=MAX_RETRIES {
            let token = self.token_provider.get_token().await?;

            // Acquire a concurrency permit only for the network round-trip, never while sleeping for backoff.
            let response = {
                let _permit = self
                    .concurrency_limit
                    .acquire()
                    .await
                    .expect("semaphore is never closed");

                let mut req = self
                    .http
                    .request(method.clone(), &url)
                    .bearer_auth(token.token.secret());
                if let Some(payload) = body {
                    req = req.json(payload);
                }
                req.send().await
            };

            match response {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        return Ok(resp.json::<T>().await?);
                    }

                    let headers = resp.headers().clone();
                    let text = resp.text().await.unwrap_or_default();

                    if is_retryable_status(status) && attempt < MAX_RETRIES {
                        let delay = retry_delay(&headers, attempt);
                        if self.verbose {
                            eprintln!(
                                "[retry] {method} {url} -> {status}, waiting {:.2}s (attempt {}/{MAX_RETRIES})",
                                delay.as_secs_f64(),
                                attempt + 1
                            );
                        }
                        tokio::time::sleep(delay).await;
                        continue;
                    }

                    return Err(AppError::AzureApi {
                        status,
                        url,
                        body: text,
                    });
                }
                Err(err) if (err.is_timeout() || err.is_connect()) && attempt < MAX_RETRIES => {
                    let delay = exponential_backoff(attempt);
                    if self.verbose {
                        eprintln!(
                            "[retry] {method} {url} transport error: {err}, waiting {:.2}s (attempt {}/{MAX_RETRIES})",
                            delay.as_secs_f64(),
                            attempt + 1
                        );
                    }
                    tokio::time::sleep(delay).await;
                }
                Err(err) => return Err(AppError::Http(err)),
            }
        }

        unreachable!("retry loop always returns on final attempt")
    }
}

fn resolve_arm_url(path_or_url: &str) -> String {
    if path_or_url.starts_with("https://") || path_or_url.starts_with("http://") {
        path_or_url.to_owned()
    } else if path_or_url.starts_with('/') {
        format!("{ARM_BASE_URL}{path_or_url}")
    } else {
        format!("{ARM_BASE_URL}/{path_or_url}")
    }
}

fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
}

fn retry_delay(headers: &HeaderMap, attempt: usize) -> Duration {
    if let Some(delay) = parse_retry_after_header(headers) {
        return delay.min(MAX_BACKOFF);
    }
    if let Some(delay) = parse_arg_quota_reset_header(headers) {
        return delay.min(MAX_BACKOFF);
    }
    exponential_backoff(attempt)
}

fn exponential_backoff(attempt: usize) -> Duration {
    let shift = attempt.min(6) as u32;
    // Small deterministic jitter prevents concurrent workers from retrying in lockstep after a 429 burst.
    let jitter_ms = ((attempt as u64).wrapping_mul(137) % 250) + 50;
    BASE_BACKOFF
        .saturating_mul(1u32 << shift)
        .saturating_add(Duration::from_millis(jitter_ms))
        .min(MAX_BACKOFF)
}

fn parse_retry_after_header(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get("retry-after")?.to_str().ok()?.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(Duration::from_secs(secs.max(1)));
    }
    if let Ok(secs) = value.parse::<f64>()
        && secs.is_finite()
        && secs > 0.0
    {
        return Some(Duration::from_secs_f64(secs));
    }
    None
}

/// Parses Azure Resource Graph's `x-ms-user-quota-resets-after` header (`HH:MM:SS[.fff]`).
fn parse_arg_quota_reset_header(headers: &HeaderMap) -> Option<Duration> {
    let value = headers
        .get("x-ms-user-quota-resets-after")?
        .to_str()
        .ok()?
        .trim();
    let mut parts = value.split(':');
    let hours: u64 = parts.next()?.parse().ok()?;
    let minutes: u64 = parts.next()?.parse().ok()?;
    let seconds: f64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    let total_secs = (hours * 3600 + minutes * 60) as f64 + seconds;
    Some(Duration::from_secs_f64(total_secs))
}

#[cfg(test)]
mod tests {
    use reqwest::header::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn resolves_relative_and_absolute_arm_urls() {
        assert_eq!(
            resolve_arm_url("/subscriptions?api-version=2022-12-01"),
            "https://management.azure.com/subscriptions?api-version=2022-12-01"
        );
        assert_eq!(
            resolve_arm_url("subscriptions"),
            "https://management.azure.com/subscriptions"
        );
        assert_eq!(
            resolve_arm_url("https://management.azure.com/subscriptions?$skiptoken=abc"),
            "https://management.azure.com/subscriptions?$skiptoken=abc"
        );
    }

    #[test]
    fn parses_retry_after_and_arg_quota_reset_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("retry-after"),
            HeaderValue::from_static("7"),
        );
        assert_eq!(retry_delay(&headers, 0), Duration::from_secs(7));

        let mut arg_headers = HeaderMap::new();
        arg_headers.insert(
            HeaderName::from_static("x-ms-user-quota-resets-after"),
            HeaderValue::from_static("00:00:04.5"),
        );
        assert_eq!(retry_delay(&arg_headers, 0), Duration::from_millis(4500));
    }

    #[test]
    fn caps_retry_delay_at_max_backoff() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("retry-after"),
            HeaderValue::from_static("120"),
        );
        assert_eq!(retry_delay(&headers, 0), MAX_BACKOFF);
    }
}
