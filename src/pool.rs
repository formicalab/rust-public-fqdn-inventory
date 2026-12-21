//! Bounded-concurrency helpers shared by every fan-out stage (TLS probing, DNS batches, Azure
//! reads, reverse lookups, ...).
//!
//! Spawning one task per work item up front would park tens of thousands of tasks (and their
//! captured data) on a semaphore for a very large tenant. These helpers instead keep at most
//! `limit` tasks alive at any moment and drain finished results continuously.

use std::future::Future;

use tokio::task::JoinSet;

/// Runs `work` for every item with at most `limit` tasks alive at any time and feeds each
/// result to `on_result` as soon as it completes.
///
/// Unlike spawning one task per item up front (all of them parked on a semaphore), the number of
/// live tasks stays at `limit` even for tens of thousands of items, and finished results are
/// drained continuously rather than piling up in the `JoinSet`. Tasks that panic are skipped
/// (their result is simply absent), matching the callers' "missing result" fallbacks.
pub async fn run_bounded<I, R, Fut>(
    items: I,
    limit: usize,
    work: impl Fn(I::Item) -> Fut,
    mut on_result: impl FnMut(R),
) where
    I: IntoIterator,
    Fut: Future<Output = R> + Send + 'static,
    R: Send + 'static,
{
    let limit = limit.max(1);
    let mut items = items.into_iter();
    let mut tasks = JoinSet::new();
    loop {
        // Top the pool up to `limit` live tasks...
        while tasks.len() < limit
            && let Some(item) = items.next()
        {
            tasks.spawn(work(item));
        }
        // ...then wait for one to finish. `None` means the pool is empty, which can only happen
        // once the iterator is exhausted too.
        match tasks.join_next().await {
            Some(Ok(result)) => on_result(result),
            Some(Err(_)) => {}
            None => break,
        }
    }
}

/// Runs the ready-made `jobs` (futures) with at most `limit` outstanding and returns their outputs
/// in completion order. A job that panics contributes no result.
pub async fn collect_bounded<T, F>(jobs: impl IntoIterator<Item = F>, limit: usize) -> Vec<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut results = Vec::new();
    run_bounded(jobs, limit, |job| job, |result| results.push(result)).await;
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn run_bounded_never_exceeds_limit_and_processes_every_item() {
        let live = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut seen = Vec::new();
        run_bounded(
            0..40usize,
            4,
            |n| {
                let (live, peak) = (Arc::clone(&live), Arc::clone(&peak));
                async move {
                    let now = live.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    live.fetch_sub(1, Ordering::SeqCst);
                    n
                }
            },
            |n| seen.push(n),
        )
        .await;
        seen.sort_unstable();
        assert_eq!(seen, (0..40).collect::<Vec<_>>());
        assert!(peak.load(Ordering::SeqCst) <= 4);
    }

    #[tokio::test]
    async fn collect_bounded_returns_every_output() {
        let mut out = collect_bounded((0..25u32).map(|n| async move { n * 2 }), 3).await;
        out.sort_unstable();
        assert_eq!(out, (0..25).map(|n| n * 2).collect::<Vec<_>>());
    }
}
