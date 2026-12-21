//! Azure Entra ID authentication using developer CLI credentials with in-memory token caching.
//!
//! Because [`AzureCliCredential`] spawns an `az` subprocess on every `get_token` call,
//! [`TokenProvider`] caches the acquired ARM bearer token behind an async `RwLock` and
//! refreshes it proactively 5 minutes before expiry so hundreds of concurrent REST calls
//! reuse a single token with zero extra CLI invocations.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use azure_core::credentials::{AccessToken, TokenCredential};
use azure_core::time::OffsetDateTime;
use azure_identity::{AzureCliCredential, AzureCliCredentialOptions, DeveloperToolsCredential};
use tokio::sync::RwLock;

use crate::error::{AppError, Result};

/// OAuth2 scope for Azure Resource Manager (ARM) and Azure Resource Graph APIs.
pub const ARM_SCOPE: &str = "https://management.azure.com/.default";

/// Refresh cached tokens before they expire to avoid races on in-flight requests.
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(300);

/// Thread-safe ARM bearer token provider backed by Azure developer CLI credentials.
///
/// `AzureCliCredential` invokes the `az` process on each `get_token` call, so this
/// wrapper caches the token in memory across concurrent tasks and refreshes it only
/// when it is missing or nearing expiration.
///
/// Refreshes are single-flight: readers take a shared lock on the fast path, and only when the
/// token is stale does one task take the exclusive lock and call the credential. Tasks that arrive
/// meanwhile wait for the lock and then find the fresh token on the double-check, so a burst of
/// hundreds of requests at expiry spawns exactly one `az` process.
#[derive(Debug)]
pub struct TokenProvider {
    /// Underlying credential (`az` CLI, or `azd` as a fallback) that mints new tokens.
    credential: Arc<dyn TokenCredential>,
    /// OAuth2 scope requested for every token (see [`ARM_SCOPE`]).
    scope: &'static str,
    /// Most recently acquired token, if any.
    cached: RwLock<Option<AccessToken>>,
}

impl TokenProvider {
    /// Creates a provider using default developer credentials (`az` CLI, falling back to `azd`).
    ///
    /// When `tenant_id` is specified, uses `AzureCliCredential` scoped to that tenant.
    pub fn new(tenant_id: Option<String>) -> Result<Self> {
        let credential: Arc<dyn TokenCredential> = match tenant_id {
            Some(tid) => AzureCliCredential::new(Some(AzureCliCredentialOptions {
                tenant_id: Some(tid),
                ..Default::default()
            }))
            .map_err(AppError::Auth)?,
            None => DeveloperToolsCredential::new(None).map_err(AppError::Auth)?,
        };

        Ok(Self::from_credential(credential, ARM_SCOPE))
    }

    /// Creates a provider around an arbitrary credential and scope (used by [`TokenProvider::new`]
    /// and by tests that inject a fake credential).
    pub fn from_credential(credential: Arc<dyn TokenCredential>, scope: &'static str) -> Self {
        Self {
            credential,
            scope,
            cached: RwLock::new(None),
        }
    }

    /// Returns a valid bearer token string, fetching and caching a new token if needed.
    pub async fn get_token(&self) -> Result<AccessToken> {
        // Fast path: shared lock, no credential call.
        if let Some(token) = self.cached.read().await.as_ref()
            && is_token_fresh(token, SystemTime::now())
        {
            return Ok(token.clone());
        }

        // Slow path: exclusive lock held across the credential call on purpose (single-flight).
        let mut guard = self.cached.write().await;
        // Another task may have refreshed the token while we waited for the write lock.
        if let Some(token) = guard.as_ref()
            && is_token_fresh(token, SystemTime::now())
        {
            return Ok(token.clone());
        }

        let fresh = self
            .credential
            .get_token(&[self.scope], None)
            .await
            .map_err(AppError::Auth)?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }
}

/// A token is fresh while it stays valid for longer than [`TOKEN_REFRESH_MARGIN`] after `now`.
fn is_token_fresh(token: &AccessToken, now: SystemTime) -> bool {
    let refresh_deadline: OffsetDateTime = (now + TOKEN_REFRESH_MARGIN).into();
    token.expires_on > refresh_deadline
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use azure_core::credentials::TokenRequestOptions;

    use super::*;

    #[derive(Debug)]
    struct CountingCredential {
        calls: AtomicUsize,
        ttl: Duration,
    }

    impl CountingCredential {
        fn new(ttl: Duration) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                ttl,
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl TokenCredential for CountingCredential {
        async fn get_token(
            &self,
            _scopes: &[&str],
            _options: Option<TokenRequestOptions<'_>>,
        ) -> azure_core::Result<AccessToken> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let expires_on: OffsetDateTime = (SystemTime::now() + self.ttl).into();
            Ok(AccessToken::new(format!("token-{n}"), expires_on))
        }
    }

    #[tokio::test]
    async fn caches_valid_token_across_calls() {
        let cred = CountingCredential::new(Duration::from_secs(3600));
        let provider = TokenProvider::from_credential(cred.clone(), ARM_SCOPE);

        let first = provider.get_token().await.unwrap();
        let second = provider.get_token().await.unwrap();

        assert_eq!(first.token.secret(), "token-1");
        assert_eq!(second.token.secret(), "token-1");
        assert_eq!(cred.calls(), 1);
    }

    #[tokio::test]
    async fn refreshes_token_within_expiry_margin() {
        let cred = CountingCredential::new(Duration::from_secs(60));
        let provider = TokenProvider::from_credential(cred.clone(), ARM_SCOPE);

        let first = provider.get_token().await.unwrap();
        let second = provider.get_token().await.unwrap();

        assert_eq!(first.token.secret(), "token-1");
        assert_eq!(second.token.secret(), "token-2");
        assert_eq!(cred.calls(), 2);
    }
}
