//! Azure subscription discovery and tenant/subscription filtering via ARM REST.
//!
//! One paged `GET /subscriptions` call lists every subscription the signed-in identity can see
//! (including thousands in large tenants; pagination via `nextLink` is handled by
//! [`ArmClient::get_all_pages`]). Filtering to enabled / tenant / requested subscriptions then
//! happens locally.

use serde::Deserialize;

use crate::azure::ArmClient;
use crate::error::Result;

/// ARM path (with API version) of the subscription list endpoint.
const SUBSCRIPTIONS_API_PATH: &str = "/subscriptions?api-version=2022-12-01";

/// An Azure subscription returned by the ARM Subscriptions API.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    /// Subscription GUID.
    pub subscription_id: String,
    /// Friendly name shown in the portal.
    pub display_name: String,
    /// Lifecycle state (`Enabled`, `Disabled`, `Warned`, `PastDue`, `Deleted`).
    pub state: String,
    /// Entra tenant that owns the subscription; absent in some responses.
    #[serde(default)]
    pub tenant_id: Option<String>,
}

impl Subscription {
    /// Only `Enabled` subscriptions can be queried; the comparison ignores case.
    pub fn is_enabled(&self) -> bool {
        self.state.eq_ignore_ascii_case("Enabled")
    }
}

/// Lists accessible Azure subscriptions and filters to enabled subscriptions matching
/// the optional tenant ID and explicit subscription ID filter list.
pub async fn list_enabled_subscriptions(
    client: &ArmClient,
    tenant_id_filter: Option<&str>,
    subscription_filter: &[String],
) -> Result<Vec<Subscription>> {
    let all: Vec<Subscription> = client.get_all_pages(SUBSCRIPTIONS_API_PATH).await?;
    Ok(filter_subscriptions(
        all,
        tenant_id_filter,
        subscription_filter,
    ))
}

/// Keeps enabled subscriptions that belong to `tenant_id_filter` (when given; subscriptions without
/// a tenant ID are dropped in that case) and, when `subscription_filter` is non-empty, whose ID is
/// listed there. All ID comparisons are case-insensitive. The original order is preserved.
fn filter_subscriptions(
    subscriptions: Vec<Subscription>,
    tenant_id_filter: Option<&str>,
    subscription_filter: &[String],
) -> Vec<Subscription> {
    subscriptions
        .into_iter()
        .filter(|sub| sub.is_enabled())
        .filter(|sub| match tenant_id_filter {
            Some(tid) => sub
                .tenant_id
                .as_deref()
                .is_some_and(|sub_tid| sub_tid.eq_ignore_ascii_case(tid)),
            None => true,
        })
        .filter(|sub| {
            subscription_filter.is_empty()
                || subscription_filter
                    .iter()
                    .any(|wanted| wanted.eq_ignore_ascii_case(&sub.subscription_id))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub(id: &str, state: &str, tenant: Option<&str>) -> Subscription {
        Subscription {
            subscription_id: id.to_owned(),
            display_name: format!("Sub {id}"),
            state: state.to_owned(),
            tenant_id: tenant.map(str::to_owned),
        }
    }

    #[test]
    fn filters_disabled_wrong_tenant_and_unselected_subscriptions() {
        let input = vec![
            sub("sub-1", "Enabled", Some("tenant-a")),
            sub("sub-2", "Disabled", Some("tenant-a")),
            sub("sub-3", "Enabled", Some("tenant-b")),
            sub("sub-4", "Enabled", Some("TENANT-A")),
        ];

        let tenant_only = filter_subscriptions(input.clone(), Some("tenant-a"), &[]);
        assert_eq!(
            tenant_only
                .iter()
                .map(|s| s.subscription_id.as_str())
                .collect::<Vec<_>>(),
            vec!["sub-1", "sub-4"]
        );

        let specific = filter_subscriptions(input, Some("tenant-a"), &["SUB-4".to_owned()]);
        assert_eq!(
            specific
                .iter()
                .map(|s| s.subscription_id.as_str())
                .collect::<Vec<_>>(),
            vec!["sub-4"]
        );
    }
}
