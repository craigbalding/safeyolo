//! Lock-free, always-on proxy latency histograms and connection reuse counters.
//!
//! Splits end-to-end request time into proxy overhead (request preprocessing,
//! TLS handshakes, response finalization) vs upstream wait (TTFB) so operators
//! can immediately tell whether slowness is inside SafeYolo or at the origin.

use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde_json::{Value, json};

/// Logarithmic upper bounds in microseconds (50 us .. 5 s, plus +Inf).
const BUCKET_BOUNDS_US: [u64; 16] = [
    50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000, 2_500_000, 5_000_000,
];
pub(crate) const BUCKET_COUNT: usize = BUCKET_BOUNDS_US.len() + 1;

pub(crate) struct LatencyHistogram {
    buckets: [AtomicU64; BUCKET_COUNT],
    count: AtomicU64,
    sum_us: AtomicU64,
    max_us: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
        }
    }
}

impl LatencyHistogram {
    #[inline]
    pub(crate) fn observe(&self, duration: Duration) {
        self.observe_us(duration.as_micros().min(u64::MAX as u128) as u64);
    }

    #[inline]
    pub(crate) fn observe_us(&self, us: u64) {
        let idx = match BUCKET_BOUNDS_US.binary_search(&us) {
            Ok(i) | Err(i) => i,
        };
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    pub(crate) fn bucket_snapshot(&self) -> [u64; BUCKET_COUNT] {
        std::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed))
    }

    fn quantile_from_counts(counts: &[u64; BUCKET_COUNT], max_us: u64, q: f64) -> Option<f64> {
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return None;
        }
        let target = (total as f64) * q.clamp(0.0, 1.0);
        let mut cumulative = 0u64;
        for (i, &bucket_count) in counts.iter().enumerate() {
            let next = cumulative + bucket_count;
            if (next as f64) >= target && bucket_count > 0 {
                let low = if i == 0 {
                    0.0
                } else {
                    BUCKET_BOUNDS_US[i - 1] as f64
                };
                if i < BUCKET_BOUNDS_US.len() {
                    let high = BUCKET_BOUNDS_US[i] as f64;
                    let fraction =
                        ((target - cumulative as f64) / (bucket_count as f64)).clamp(0.0, 1.0);
                    return Some(low + (high - low) * fraction);
                }
                return Some((max_us as f64).max(low));
            }
            cumulative = next;
        }
        Some(max_us as f64)
    }

    /// Compute the interval p95 in whole milliseconds from the bucket delta
    /// between two snapshots. Returns `None` when fewer than `min_samples`
    /// requests occurred during the interval so idle or low-volume ticks do
    /// not false-alarm or stay stuck on historical spikes.
    pub(crate) fn interval_p95_ms(
        previous: &[u64; BUCKET_COUNT],
        current: &[u64; BUCKET_COUNT],
        min_samples: u64,
    ) -> Option<u64> {
        let mut delta = [0u64; BUCKET_COUNT];
        let mut total = 0u64;
        for i in 0..BUCKET_COUNT {
            delta[i] = current[i].saturating_sub(previous[i]);
            total = total.saturating_add(delta[i]);
        }
        if total < min_samples {
            return None;
        }
        let overflow_fallback_us = *BUCKET_BOUNDS_US.last().unwrap_or(&5_000_000);
        Self::quantile_from_counts(&delta, overflow_fallback_us, 0.95)
            .map(|us| (us / 1000.0).round() as u64)
    }

    pub(crate) fn json(&self) -> Value {
        let counts = self.bucket_snapshot();
        let count: u64 = counts.iter().sum();
        if count == 0 {
            return json!({
                "count": 0,
                "avg_ms": null,
                "p50_ms": null,
                "p95_ms": null,
                "p99_ms": null,
                "max_ms": null,
            });
        }
        let sum_us = self.sum_us.load(Ordering::Relaxed);
        let max_us = self.max_us.load(Ordering::Relaxed);
        let avg_ms = round_ms((sum_us as f64) / (count as f64) / 1000.0);
        json!({
            "count": count,
            "avg_ms": avg_ms,
            "p50_ms": Self::quantile_from_counts(&counts, max_us, 0.50).map(|us| round_ms(us / 1000.0)),
            "p95_ms": Self::quantile_from_counts(&counts, max_us, 0.95).map(|us| round_ms(us / 1000.0)),
            "p99_ms": Self::quantile_from_counts(&counts, max_us, 0.99).map(|us| round_ms(us / 1000.0)),
            "max_ms": round_ms(max_us as f64 / 1000.0),
        })
    }

    fn write_prometheus_series(
        &self,
        out: &mut String,
        metric: &str,
        labels: Option<(&str, &str)>,
    ) {
        let counts = self.bucket_snapshot();
        let mut cumulative = 0u64;
        for (i, &bound_us) in BUCKET_BOUNDS_US.iter().enumerate() {
            cumulative += counts[i];
            let seconds = (bound_us as f64) / 1_000_000.0;
            match labels {
                Some((k, v)) => {
                    let _ = writeln!(
                        out,
                        "{metric}_bucket{{{k}=\"{v}\",le=\"{seconds}\"}} {cumulative}"
                    );
                }
                None => {
                    let _ = writeln!(out, "{metric}_bucket{{le=\"{seconds}\"}} {cumulative}");
                }
            }
        }
        cumulative += counts[BUCKET_BOUNDS_US.len()];
        let sum_seconds = (self.sum_us.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        match labels {
            Some((k, v)) => {
                let _ = writeln!(
                    out,
                    "{metric}_bucket{{{k}=\"{v}\",le=\"+Inf\"}} {cumulative}"
                );
                let _ = writeln!(out, "{metric}_sum{{{k}=\"{v}\"}} {sum_seconds:.6}");
                let _ = writeln!(out, "{metric}_count{{{k}=\"{v}\"}} {cumulative}");
            }
            None => {
                let _ = writeln!(out, "{metric}_bucket{{le=\"+Inf\"}} {cumulative}");
                let _ = writeln!(out, "{metric}_sum {sum_seconds:.6}");
                let _ = writeln!(out, "{metric}_count {cumulative}");
            }
        }
    }
}

#[derive(Default)]
pub struct ProxyLatency {
    pub(crate) request_overhead: LatencyHistogram,
    pub(crate) upstream_ttfb: LatencyHistogram,
    pub(crate) response_overhead: LatencyHistogram,
    pub(crate) tls_client_handshake: LatencyHistogram,
    pub(crate) tls_origin_handshake: LatencyHistogram,
    pub(crate) stage_policy: LatencyHistogram,
    pub(crate) stage_scanner: LatencyHistogram,
    pub(crate) upstream_pool_hits: AtomicU64,
    pub(crate) upstream_pool_misses: AtomicU64,
}

impl ProxyLatency {
    #[inline]
    pub fn observe_tls_origin_handshake(&self, duration: Duration) {
        self.tls_origin_handshake.observe(duration);
    }
    #[inline]
    pub fn observe_tls_client_handshake(&self, duration: Duration) {
        self.tls_client_handshake.observe(duration);
    }
    #[inline]
    pub fn observe_stage_policy(&self, duration: Duration) {
        self.stage_policy.observe(duration);
    }
    #[inline]
    pub fn observe_stage_scanner(&self, duration: Duration) {
        self.stage_scanner.observe(duration);
    }
    #[inline]
    pub fn observe_request_overhead(&self, duration: Duration) {
        self.request_overhead.observe(duration);
    }
    #[inline]
    pub fn observe_upstream_ttfb(&self, duration: Duration) {
        self.upstream_ttfb.observe(duration);
    }
    #[inline]
    pub fn observe_response_overhead(&self, duration: Duration) {
        self.response_overhead.observe(duration);
    }

    #[doc(hidden)]
    #[inline]
    pub fn record_request_overhead_us(&self, us: u64) {
        self.request_overhead.observe_us(us);
    }

    #[doc(hidden)]
    #[inline]
    pub fn record_upstream_ttfb_us(&self, us: u64) {
        self.upstream_ttfb.observe_us(us);
    }

    #[inline]
    pub fn record_pool_hit(&self) {
        self.upstream_pool_hits.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_pool_miss(&self) {
        self.upstream_pool_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Return integer p95 proxy request overhead in milliseconds when enough
    /// samples exist to avoid idle false alarms.
    #[cfg(test)]
    pub(crate) fn request_overhead_p95_ms(&self, min_samples: u64) -> Option<u64> {
        let counts = self.request_overhead.bucket_snapshot();
        let total: u64 = counts.iter().sum();
        if total < min_samples {
            return None;
        }
        LatencyHistogram::quantile_from_counts(
            &counts,
            self.request_overhead.max_us.load(Ordering::Relaxed),
            0.95,
        )
        .map(|us| (us / 1000.0).round() as u64)
    }

    pub fn json(&self) -> Value {
        let hits = self.upstream_pool_hits.load(Ordering::Relaxed);
        let misses = self.upstream_pool_misses.load(Ordering::Relaxed);
        let total = hits.saturating_add(misses);
        let reuse_ratio =
            (total > 0).then(|| ((hits as f64 / total as f64) * 1000.0).round() / 1000.0);
        json!({
            "request_overhead": self.request_overhead.json(),
            "upstream_ttfb": self.upstream_ttfb.json(),
            "response_overhead": self.response_overhead.json(),
            "tls_handshake": {
                "client": self.tls_client_handshake.json(),
                "origin": self.tls_origin_handshake.json(),
            },
            "stages": {
                "policy": self.stage_policy.json(),
                "scanner": self.stage_scanner.json(),
            },
            "upstream_pool": {
                "hits": hits,
                "misses": misses,
                "reuse_ratio": reuse_ratio,
            },
        })
    }

    pub fn prometheus(&self) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str("\n# HELP safeyolo_proxy_request_overhead_seconds Proxy request processing time before upstream dispatch\n");
        out.push_str("# TYPE safeyolo_proxy_request_overhead_seconds histogram\n");
        self.request_overhead.write_prometheus_series(
            &mut out,
            "safeyolo_proxy_request_overhead_seconds",
            None,
        );

        out.push_str("\n# HELP safeyolo_upstream_ttfb_seconds Upstream wait time until response headers arrive\n");
        out.push_str("# TYPE safeyolo_upstream_ttfb_seconds histogram\n");
        self.upstream_ttfb.write_prometheus_series(
            &mut out,
            "safeyolo_upstream_ttfb_seconds",
            None,
        );

        out.push_str("\n# HELP safeyolo_proxy_response_overhead_seconds Proxy response finalization time after upstream headers\n");
        out.push_str("# TYPE safeyolo_proxy_response_overhead_seconds histogram\n");
        self.response_overhead.write_prometheus_series(
            &mut out,
            "safeyolo_proxy_response_overhead_seconds",
            None,
        );

        out.push_str(
            "\n# HELP safeyolo_proxy_tls_handshake_seconds TLS handshake duration by leg\n",
        );
        out.push_str("# TYPE safeyolo_proxy_tls_handshake_seconds histogram\n");
        self.tls_client_handshake.write_prometheus_series(
            &mut out,
            "safeyolo_proxy_tls_handshake_seconds",
            Some(("leg", "client")),
        );
        self.tls_origin_handshake.write_prometheus_series(
            &mut out,
            "safeyolo_proxy_tls_handshake_seconds",
            Some(("leg", "origin")),
        );

        out.push_str(
            "\n# HELP safeyolo_proxy_stage_duration_seconds Proxy pipeline stage duration\n",
        );
        out.push_str("# TYPE safeyolo_proxy_stage_duration_seconds histogram\n");
        self.stage_policy.write_prometheus_series(
            &mut out,
            "safeyolo_proxy_stage_duration_seconds",
            Some(("stage", "policy")),
        );
        self.stage_scanner.write_prometheus_series(
            &mut out,
            "safeyolo_proxy_stage_duration_seconds",
            Some(("stage", "scanner")),
        );

        let hits = self.upstream_pool_hits.load(Ordering::Relaxed);
        let misses = self.upstream_pool_misses.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "\n# HELP safeyolo_upstream_pool_hits_total Reused upstream connections (HTTP/1.1 pool and HTTP/2 sessions)\n# TYPE safeyolo_upstream_pool_hits_total counter\nsafeyolo_upstream_pool_hits_total {hits}"
        );
        let _ = writeln!(
            out,
            "# HELP safeyolo_upstream_pool_misses_total Fresh upstream connection dials\n# TYPE safeyolo_upstream_pool_misses_total counter\nsafeyolo_upstream_pool_misses_total {misses}"
        );
        out
    }
}

fn round_ms(ms: f64) -> f64 {
    (ms * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histograms_compute_quantiles_reuse_ratio_and_prometheus() {
        let latency = ProxyLatency::default();
        assert_eq!(latency.request_overhead_p95_ms(10), None);
        assert_eq!(latency.json()["request_overhead"]["count"], 0);
        assert!(latency.json()["request_overhead"]["p50_ms"].is_null());

        for us in [100u64, 200, 300, 400, 500, 600, 700, 800, 900, 2_000] {
            latency.request_overhead.observe_us(us);
        }
        latency.upstream_ttfb.observe(Duration::from_millis(12));
        latency.record_pool_hit();
        latency.record_pool_hit();
        latency.record_pool_hit();
        latency.record_pool_miss();

        let doc = latency.json();
        assert_eq!(doc["request_overhead"]["count"], 10);
        let p50 = doc["request_overhead"]["p50_ms"].as_f64().unwrap();
        let p95 = doc["request_overhead"]["p95_ms"].as_f64().unwrap();
        assert!(p50 > 0.25 && p50 <= 1.0, "unexpected p50: {p50}");
        assert!(p95 >= p50 && p95 <= 2.5, "unexpected p95: {p95}");
        assert_eq!(doc["upstream_pool"]["hits"], 3);
        assert_eq!(doc["upstream_pool"]["misses"], 1);
        assert_eq!(doc["upstream_pool"]["reuse_ratio"], 0.75);
        assert!(latency.request_overhead_p95_ms(10).is_some());

        let prom = latency.prometheus();
        assert!(prom.contains("safeyolo_proxy_request_overhead_seconds_count 10"));
        assert!(prom.contains("safeyolo_upstream_ttfb_seconds_count 1"));
        assert!(prom.contains("safeyolo_proxy_tls_handshake_seconds_count{leg=\"client\"} 0"));
        assert!(prom.contains("safeyolo_upstream_pool_hits_total 3"));
        assert!(prom.contains("safeyolo_upstream_pool_misses_total 1"));
    }

    #[test]
    fn interval_p95_detects_degradation_after_steady_state_and_recovers_on_idle_or_fast_traffic() {
        let hist = LatencyHistogram::default();
        let t0 = hist.bucket_snapshot();
        // 10,000 fast baseline requests (<1 ms).
        for _ in 0..10_000 {
            hist.observe_us(200);
        }
        let t1 = hist.bucket_snapshot();
        assert!(LatencyHistogram::interval_p95_ms(&t0, &t1, 10).unwrap() <= 1);

        // Idle interval: no new traffic returns None (no false alarm).
        let t1_idle = hist.bucket_snapshot();
        assert_eq!(LatencyHistogram::interval_p95_ms(&t1, &t1_idle, 10), None);

        // Sudden 120 ms slowdown for 20 requests must be detected immediately
        // despite 10,000 prior fast requests.
        for _ in 0..20 {
            hist.observe_us(120_000);
        }
        let t2 = hist.bucket_snapshot();
        let spike_p95 = LatencyHistogram::interval_p95_ms(&t1, &t2, 10).unwrap();
        assert!(spike_p95 >= 100, "expected spike >= 100ms, got {spike_p95}");

        // Recovery: 20 fast requests immediately drop interval p95 back below 1ms.
        for _ in 0..20 {
            hist.observe_us(200);
        }
        let t3 = hist.bucket_snapshot();
        let recovered_p95 = LatencyHistogram::interval_p95_ms(&t2, &t3, 10).unwrap();
        assert!(
            recovered_p95 <= 1,
            "expected recovered <= 1ms, got {recovered_p95}"
        );
    }
}
