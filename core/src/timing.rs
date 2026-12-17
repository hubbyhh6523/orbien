//! Opt-in wall-clock stage measurements. Enable with `RUST_LOG=orbien_timing=debug`.
use std::future::Future;
use std::time::Instant;

/// Times completed futures (including returned errors), not cancelled work.
/// Callers use fixed stage names, never request identifiers or payloads.
pub async fn measure<F: Future>(stage: &'static str, work: F) -> F::Output {
    if !tracing::enabled!(target: "orbien_timing", tracing::Level::DEBUG) {
        return work.await;
    }
    let start = Instant::now();
    let result = work.await;
    tracing::debug!(target: "orbien_timing", stage, elapsed_us = start.elapsed().as_micros() as u64, "stage completed");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preserves_success_and_error() {
        assert_eq!(measure("test", async { Ok::<_, ()>(42) }).await, Ok(42));
        assert_eq!(measure("test", async { Err::<(), _>(42) }).await, Err(42));
    }
}
