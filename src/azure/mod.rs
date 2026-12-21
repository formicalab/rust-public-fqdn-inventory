//! Azure Resource Manager (ARM) and Azure Resource Graph (ARG) HTTP transport layer.
//!
//! [`ArmClient`] shares a single HTTP/2 `reqwest::Client` (backed by Windows `native-tls`)
//! and [`TokenProvider`] across all tasks, enforces a global concurrency semaphore, handles
//! ARM `nextLink` pagination, and automatically retries `429` / `408` / `5xx` responses
//! (and transient transport failures) while honoring both `Retry-After` and ARG's
//! `x-ms-user-quota-resets-after` headers.
//!
//! # Request lifecycle
//!
//! For every call, [`ArmClient::send_json`] loops up to `MAX_RETRIES + 1` times:
//! 1. obtain a bearer token (cached by [`TokenProvider`], refreshed shortly before expiry);
//! 2. wait for a concurrency permit, which is held only while the request is in flight (headers
//!    received) and never while sleeping between retries, so a throttled request does not starve
//!    other tasks of capacity;
//! 3. on success, read the full body and deserialize it;
//! 4. on a retryable failure, sleep for the server-requested delay (or an exponential backoff
//!    with jitter) and try again; on any other failure return an error immediately.
//!
//! Compression (`gzip` / `deflate`) is negotiated automatically by `reqwest`; large Resource Graph
//! pages therefore travel compressed.

pub mod resource_graph;
pub mod subscriptions;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::header::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;

use crate::auth::TokenProvider;
use crate::error::{AppError, Result};

/// Base URL of the Azure Resource Manager endpoint; relative request paths are resolved against it.
pub const ARM_BASE_URL: &str = "https://management.azure.com";

/// Maximum number of retries per request (so at most `MAX_RETRIES + 1` attempts).
const MAX_RETRIES: usize = 6;
/// Backoff for the first retry when the server gives no hint; doubles on every further attempt.
const BASE_BACKOFF: Duration = Duration::from_millis(500);
/// Upper bound for any single wait, including server-provided `Retry-After` values, so a
/// misbehaving endpoint cannot stall the whole run for minutes per attempt.
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Total timeout for one HTTP request, covering connect, send and reading the whole body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Polling interval for long-running operations whose responses carry no `Retry-After`.
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// A successful (2xx) response whose body has been fully buffered but not parsed.
struct RawResponse {
    /// HTTP status (`200`, `202`, ...).
    status: StatusCode,
    /// Response headers (`Location` / `Retry-After` drive long-running operation polling).
    headers: HeaderMap,
    /// The complete response body (empty for most `202` responses).
    body: bytes::Bytes,
}

/// Shared asynchronous HTTP client for Azure Resource Manager (ARM) and Resource Graph REST calls.
///
/// Reuses a single HTTP/2 connection pool and in-memory bearer token cache across all
/// concurrent tasks, bounding in-flight requests with a semaphore and retrying transient
/// throttling (`429`) and server (`5xx`) responses.
///
/// Cloning is cheap: the HTTP client, token provider and semaphore are reference counted, so all
/// clones share the same pool, token cache and concurrency budget.
#[derive(Debug, Clone)]
pub struct ArmClient {
    /// Connection-pooling HTTP client (HTTP/2 with ALPN, gzip/deflate enabled).
    http: Client,
    /// Source of bearer tokens (cached, shared across all tasks).
    token_provider: Arc<TokenProvider>,
    /// Global bound on in-flight requests (`--concurrency`).
    concurrency_limit: Arc<Semaphore>,
    /// Whether retries and other progress diagnostics are printed to `stderr` (`--verbose`).
    verbose: bool,
}

/// One page of an ARM list response (`{ "value": [...], "nextLink": "..." }`).
#[derive(Debug, serde::Deserialize)]
struct ArmListPage<T> {
    /// Items of this page; absent in some empty responses.
    #[serde(default = "Vec::new")]
    value: Vec<T>,
    /// Absolute URL of the next page, or `None` on the last page.
    #[serde(rename = "nextLink")]
    next_link: Option<String>,
}

impl ArmClient {
    /// Creates a client allowing at most `max_concurrency` simultaneous requests (minimum 1).
    ///
    /// The HTTP connection pool keeps up to `max_concurrency` idle connections per host. HTTP/2
    /// adaptive flow-control windows are enabled so that large Resource Graph pages are not
    /// throttled by the small default per-stream window.
    pub fn new(
        token_provider: Arc<TokenProvider>,
        max_concurrency: usize,
        verbose: bool,
    ) -> Result<Self> {
        let http = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .pool_max_idle_per_host(max_concurrency)
            .http2_adaptive_window(true)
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

    /// Returns `true` when `--verbose` diagnostics should be printed.
    pub fn is_verbose(&self) -> bool {
        self.verbose
    }

    /// Sends an authenticated GET request to an ARM path or full URL and deserializes JSON.
    pub async fn get_json<T: DeserializeOwned>(&self, path_or_url: &str) -> Result<T> {
        self.send_json::<(), T>(Method::GET, path_or_url, None)
            .await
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
    ///
    /// Pages are fetched sequentially because each page's URL comes from the previous response.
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

    /// POSTs to an ARM *action* that runs as a long-running operation and returns its final JSON.
    ///
    /// ARM answers such actions with `202 Accepted` and a `Location` header; the result is
    /// obtained by polling that URL (`202` = still running, `200` = done) with the `Retry-After`
    /// delay (5s when absent). A direct `200` is accepted too. Fails with an I/O error when the
    /// operation does not finish within `max_wait`. Transient failures of each request
    /// are retried like every other call; `403` and other client errors are returned immediately.
    pub async fn post_long_running<T: DeserializeOwned>(
        &self,
        path_or_url: &str,
        max_wait: Duration,
    ) -> Result<T> {
        let deadline = tokio::time::Instant::now() + max_wait;
        let first = self
            .send_raw::<()>(Method::POST, &resolve_arm_url(path_or_url), None)
            .await?;
        if first.status == StatusCode::OK {
            return Ok(serde_json::from_slice(&first.body)?);
        }
        let Some(poll_url) = first
            .headers
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            return Err(AppError::from(std::io::Error::other(format!(
                "long-running operation returned {} without a Location header",
                first.status
            ))));
        };

        let mut wait = parse_retry_after_header(&first.headers).unwrap_or(DEFAULT_POLL_INTERVAL);
        loop {
            if tokio::time::Instant::now() + wait > deadline {
                return Err(AppError::from(std::io::Error::other(format!(
                    "long-running operation did not finish within {}s",
                    max_wait.as_secs()
                ))));
            }
            tokio::time::sleep(wait).await;
            let polled = self.send_raw::<()>(Method::GET, &poll_url, None).await?;
            if polled.status == StatusCode::OK {
                return Ok(serde_json::from_slice(&polled.body)?);
            }
            wait = parse_retry_after_header(&polled.headers).unwrap_or(DEFAULT_POLL_INTERVAL);
        }
    }

    /// Sends a request through [`Self::send_raw`] and deserializes the JSON body.
    async fn send_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        method: Method,
        path_or_url: &str,
        body: Option<&B>,
    ) -> Result<T> {
        let raw = self
            .send_raw(method, &resolve_arm_url(path_or_url), body)
            .await?;
        Ok(serde_json::from_slice(&raw.body)?)
    }

    /// Core request loop shared by all verbs: authenticates, bounds concurrency, retries
    /// transient failures and returns the first successful (2xx) response unparsed (see the
    /// module docs for the lifecycle).
    ///
    /// Retried: HTTP `429`, `408` and every `5xx`, plus transport errors (timeouts, connection
    /// failures, connection resets while sending or while reading the body). Any other status
    /// (e.g. `401`, `403`, `404`) is returned immediately as [`AppError::AzureApi`] carrying the
    /// response body. After `MAX_RETRIES` retries the last failure is returned.
    async fn send_raw<B: Serialize + Sync>(
        &self,
        method: Method,
        url: &str,
        body: Option<&B>,
    ) -> Result<RawResponse> {
        let url = url.to_owned();

        for attempt in 0..=MAX_RETRIES {
            // Cheap in the common case: the provider returns its cached token.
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
                        let headers = resp.headers().clone();
                        // Buffer the whole body first (instead of `resp.json()`) so a connection
                        // dropped mid-download is retried like any other transport error.
                        match resp.bytes().await {
                            Ok(body) => {
                                return Ok(RawResponse {
                                    status,
                                    headers,
                                    body,
                                });
                            }
                            Err(err)
                                if is_transient_transport_error(&err) && attempt < MAX_RETRIES =>
                            {
                                self.wait_before_retry(
                                    &method,
                                    &url,
                                    &format!("body read error: {err}"),
                                    exponential_backoff(attempt),
                                    attempt,
                                )
                                .await;
                                continue;
                            }
                            Err(err) => return Err(AppError::Http(err)),
                        }
                    }

                    // Work out the wait before consuming the response (headers are borrowed from it).
                    let retry = (is_retryable_status(status) && attempt < MAX_RETRIES)
                        .then(|| retry_delay(resp.headers(), attempt));
                    let text = resp.text().await.unwrap_or_default();

                    if let Some(delay) = retry {
                        self.wait_before_retry(&method, &url, &status.to_string(), delay, attempt)
                            .await;
                        continue;
                    }

                    return Err(AppError::AzureApi {
                        status,
                        url,
                        body: text,
                    });
                }
                Err(err) if is_transient_transport_error(&err) && attempt < MAX_RETRIES => {
                    self.wait_before_retry(
                        &method,
                        &url,
                        &format!("transport error: {err}"),
                        exponential_backoff(attempt),
                        attempt,
                    )
                    .await;
                }
                Err(err) => return Err(AppError::Http(err)),
            }
        }

        unreachable!("retry loop always returns on final attempt")
    }

    /// Logs the retry (in verbose mode) and sleeps for `delay`. Called without holding a
    /// concurrency permit so other requests can use the capacity while this one waits.
    async fn wait_before_retry(
        &self,
        method: &Method,
        url: &str,
        reason: &str,
        delay: Duration,
        attempt: usize,
    ) {
        if self.verbose {
            eprintln!(
                "[retry] {method} {url} -> {reason}, waiting {:.2}s (attempt {}/{MAX_RETRIES})",
                delay.as_secs_f64(),
                attempt + 1
            );
        }
        tokio::time::sleep(delay).await;
    }
}

/// Returns `true` for transport-level failures that are worth retrying: timeouts, failed
/// connections, and requests/bodies interrupted by a connection reset or HTTP/2 stream error.
fn is_transient_transport_error(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect() || err.is_request() || err.is_body()
}

/// Turns an ARM path (`/subscriptions?...`, `subscriptions`) into an absolute URL; absolute
/// `http(s)` URLs (such as `nextLink` values) are returned unchanged.
fn resolve_arm_url(path_or_url: &str) -> String {
    if path_or_url.starts_with("https://") || path_or_url.starts_with("http://") {
        path_or_url.to_owned()
    } else if path_or_url.starts_with('/') {
        format!("{ARM_BASE_URL}{path_or_url}")
    } else {
        format!("{ARM_BASE_URL}/{path_or_url}")
    }
}

/// HTTP statuses that indicate a transient condition: `429` (throttled), `408` (request timeout)
/// and any `5xx`.
fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
}

/// Chooses how long to wait before retrying a failed response.
///
/// Preference order: the standard `Retry-After` header, then Azure Resource Graph's
/// `x-ms-user-quota-resets-after` header (sent with ARG throttling `429`s), then exponential
/// backoff. Server-provided values are capped at [`MAX_BACKOFF`].
fn retry_delay(headers: &HeaderMap, attempt: usize) -> Duration {
    if let Some(delay) = parse_retry_after_header(headers) {
        return delay.min(MAX_BACKOFF);
    }
    if let Some(delay) = parse_arg_quota_reset_header(headers) {
        return delay.min(MAX_BACKOFF);
    }
    exponential_backoff(attempt)
}

/// Process-wide counter feeding [`next_jitter_ms`].
static JITTER_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns a pseudo-random jitter in `50..300` ms.
///
/// Every call advances a shared counter that is scrambled with the SplitMix64 finalizer, so
/// concurrent tasks that hit the same throttling burst at the same attempt number still get
/// different delays. (A jitter derived from the attempt number alone would be identical for all of
/// them.) No cryptographic quality is needed, which avoids a dependency on a random number crate.
fn next_jitter_ms() -> u64 {
    let mut z = JITTER_COUNTER
        .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z % 250) + 50
}

/// Exponential backoff `BASE_BACKOFF * 2^attempt` (exponent capped at 6) plus jitter, never more
/// than [`MAX_BACKOFF`]. `attempt` is the zero-based number of the attempt that just failed.
fn exponential_backoff(attempt: usize) -> Duration {
    let shift = attempt.min(6) as u32;
    // Small random jitter prevents concurrent workers from retrying in lockstep after a 429 burst.
    BASE_BACKOFF
        .saturating_mul(1u32 << shift)
        .saturating_add(Duration::from_millis(next_jitter_ms()))
        .min(MAX_BACKOFF)
}

/// Parses the `Retry-After` header: either whole seconds (minimum 1 s) or fractional seconds.
/// HTTP-date values are not supported and yield `None` (the caller then falls back to backoff).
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

    #[test]
    fn exponential_backoff_grows_stays_capped_and_is_jittered() {
        // Attempt 0 waits 500 ms + 50..300 ms jitter; later attempts double and saturate at the cap.
        let first = exponential_backoff(0);
        assert!(first >= Duration::from_millis(550) && first < Duration::from_millis(800));
        assert!(exponential_backoff(2) >= Duration::from_millis(2_050));
        assert_eq!(exponential_backoff(10), MAX_BACKOFF);

        // Concurrent callers must not all receive the same delay for the same attempt.
        let distinct: std::collections::HashSet<_> =
            (0..32).map(|_| exponential_backoff(0)).collect();
        assert!(distinct.len() > 1);
    }
}
