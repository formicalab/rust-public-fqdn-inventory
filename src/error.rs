//! Typed application errors for Azure authentication, HTTP transport, ARM APIs, and JSON parsing.

use reqwest::StatusCode;
use thiserror::Error;

/// Unified error type returned across authentication, Azure REST/ARG calls, and serialization.
#[derive(Debug, Error)]
pub enum AppError {
    /// Failed to acquire an Entra ID bearer token via `az` / `azd`.
    #[error("authentication failed: {0}")]
    Auth(#[source] azure_core::Error),

    /// Network or HTTP client error while talking to Azure APIs.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    /// Non-success HTTP status returned by ARM or Azure Resource Graph after retries.
    ///
    /// Callers can match on `status` (for example `404` / `400` for optional subresources).
    #[error("Azure API returned {status} for {url}: {body}")]
    AzureApi {
        /// HTTP status of the final response.
        status: StatusCode,
        /// Absolute request URL.
        url: String,
        /// Raw response body (usually an ARM JSON error document), kept for diagnostics.
        body: String,
    },

    /// Failed to serialize or deserialize a JSON payload.
    #[error("JSON deserialization failed: {0}")]
    Json(#[from] serde_json::Error),

    /// Failed to write an output file to disk.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to generate an Excel (`.xlsx`) workbook.
    ///
    /// Boxed to keep `AppError` (and therefore every `Result` in the program) small.
    #[error("Excel export failed: {0}")]
    Excel(#[from] Box<rust_xlsxwriter::XlsxError>),
}

/// Lets `?` convert a plain `rust_xlsxwriter::XlsxError` (the `#[from]` above only covers the
/// already-boxed form).
impl From<rust_xlsxwriter::XlsxError> for AppError {
    fn from(err: rust_xlsxwriter::XlsxError) -> Self {
        Self::Excel(Box::new(err))
    }
}

/// Convenience result alias using [`AppError`].
pub type Result<T> = std::result::Result<T, AppError>;
