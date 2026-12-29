//! Compact, persisted, ring-buffered multi-timeframe OHLCV candle rollup store for `pd`.
//!
//! Maintained outside the JMT consensus state root so any validator or full node can serve
//! historical charts, 24h pair summaries, recent fills, and portable binary candle archives
//! without requiring PostgreSQL or `pindexer`.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const DEX_CANDLE_ARCHIVE_VERSION: u32 = 1;
pub const MAX_RECENT_FILLS: usize = 20_000;

/// Per-directed-pair ring-buffer caps (roughly ~1.7 MB uncompressed / ~400 KB compressed per pair).
pub const CAP_1M: usize = 10_080; // 7 days
pub const CAP_15M: usize = 8_640; // 90 days
pub const CAP_1H: usize = 8_760; // 1 year
pub const CAP_4H: usize = 4_380; // 2 years
pub const CAP_1D: usize = 3_650; // 10 years
pub const CAP_1W: usize = 520; // 10 years

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompactCandle {
    pub start_time_ms: u64,
    pub open: f64,
    pub high: f64,
    pub low: f64,
    pub close: f64,
    pub swap_volume: f64,
    pub direct_volume: f64,
    pub trades: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DexExecutionRecord {
    pub height: u64,
    pub time_ms: u64,
    pub asset_start_hex: String,
    pub asset_end_hex: String,
    pub input: String,
    pub output: String,
    #[serde(default)]
    pub output_f64: f64,
    pub price_float: f64,
    pub hops_hex: Vec<String>,
    pub direct: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DexPairSummaryDto {
    pub asset_start_hex: String,
    pub asset_end_hex: String,
    pub direct_volume: f64,
    pub swap_volume: f64,
    pub trades: u64,
    pub last_price_float: f64,
    pub last_height: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PairRollups {
    pub candles_1m: VecDeque<CompactCandle>,
    pub candles_15m: VecDeque<CompactCandle>,
    pub candles_1h: VecDeque<CompactCandle>,
    pub candles_4h: VecDeque<CompactCandle>,
    pub candles_1d: VecDeque<CompactCandle>,
    pub candles_1w: VecDeque<CompactCandle>,
    pub total_trades: u64,
    pub last_price_float: f64,
    pub last_height: u64,
    pub last_time_ms: u64,
    pub all_time_swap_volume: f64,
    pub all_time_direct_volume: f64,
}

impl PairRollups {
    fn ingest(&mut self, rec: &DexExecutionRecord) {
        update_ring(
            &mut self.candles_1m,
            60_000,
            CAP_1M,
            rec.time_ms,
            rec.price_float,
            rec.output_f64,
            rec.direct,
        );
        update_ring(
            &mut self.candles_15m,
            15 * 60_000,
            CAP_15M,
            rec.time_ms,
            rec.price_float,
            rec.output_f64,
            rec.direct,
        );
        update_ring(
            &mut self.candles_1h,
            60 * 60_000,
            CAP_1H,
            rec.time_ms,
            rec.price_float,
            rec.output_f64,
            rec.direct,
        );
        update_ring(
            &mut self.candles_4h,
            4 * 60 * 60_000,
            CAP_4H,
            rec.time_ms,
            rec.price_float,
            rec.output_f64,
            rec.direct,
        );
        update_ring(
            &mut self.candles_1d,
            24 * 60 * 60_000,
            CAP_1D,
            rec.time_ms,
            rec.price_float,
            rec.output_f64,
            rec.direct,
        );
        update_ring(
            &mut self.candles_1w,
            7 * 24 * 60 * 60_000,
            CAP_1W,
            rec.time_ms,
            rec.price_float,
            rec.output_f64,
            rec.direct,
        );
        self.total_trades = self.total_trades.saturating_add(1);
        self.all_time_swap_volume += rec.output_f64;
        if rec.direct {
            self.all_time_direct_volume += rec.output_f64;
        }
        if rec.height >= self.last_height {
            self.last_height = rec.height;
            self.last_time_ms = rec.time_ms;
            self.last_price_float = rec.price_float;
        }
    }

    fn ring_for(&self, window: &str) -> Option<&VecDeque<CompactCandle>> {
        match window {
            "1m" => Some(&self.candles_1m),
            "15m" => Some(&self.candles_15m),
            "1h" => Some(&self.candles_1h),
            "4h" => Some(&self.candles_4h),
            "1d" => Some(&self.candles_1d),
            "1w" => Some(&self.candles_1w),
            _ => None,
        }
    }

    fn total_candles(&self) -> usize {
        self.candles_1m.len()
            + self.candles_15m.len()
            + self.candles_1h.len()
            + self.candles_4h.len()
            + self.candles_1d.len()
            + self.candles_1w.len()
    }
}

fn update_ring(
    ring: &mut VecDeque<CompactCandle>,
    step_ms: u64,
    cap: usize,
    time_ms: u64,
    price: f64,
    output_f64: f64,
    direct: bool,
) {
    let bucket_ms = (time_ms / step_ms) * step_ms;
    if let Some(back) = ring.back_mut() {
        if back.start_time_ms == bucket_ms {
            back.high = back.high.max(price);
            back.low = back.low.min(price);
            back.close = price;
            back.swap_volume += output_f64;
            if direct {
                back.direct_volume += output_f64;
            }
            back.trades = back.trades.saturating_add(1);
            return;
        }
        if bucket_ms < back.start_time_ms {
            // Rare out-of-order historical fill (e.g. interpolated timestamp): merge in place.
            if let Some(pos) = ring.iter().position(|c| c.start_time_ms == bucket_ms) {
                if let Some(existing) = ring.get_mut(pos) {
                    existing.high = existing.high.max(price);
                    existing.low = existing.low.min(price);
                    existing.close = price;
                    existing.swap_volume += output_f64;
                    if direct {
                        existing.direct_volume += output_f64;
                    }
                    existing.trades = existing.trades.saturating_add(1);
                }
                return;
            }
            let insert_pos = ring
                .iter()
                .position(|c| c.start_time_ms > bucket_ms)
                .unwrap_or(ring.len());
            ring.insert(
                insert_pos,
                CompactCandle {
                    start_time_ms: bucket_ms,
                    open: price,
                    high: price,
                    low: price,
                    close: price,
                    swap_volume: output_f64,
                    direct_volume: if direct { output_f64 } else { 0.0 },
                    trades: 1,
                },
            );
            while ring.len() > cap {
                ring.pop_front();
            }
            return;
        }
    }

    ring.push_back(CompactCandle {
        start_time_ms: bucket_ms,
        open: price,
        high: price,
        low: price,
        close: price,
        swap_volume: output_f64,
        direct_volume: if direct { output_f64 } else { 0.0 },
        trades: 1,
    });
    while ring.len() > cap {
        ring.pop_front();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DexCandleStore {
    pub version: u32,
    pub last_indexed_height: u64,
    pub pairs: BTreeMap<(String, String), PairRollups>,
    pub recent_fills: VecDeque<DexExecutionRecord>,
}

impl Default for DexCandleStore {
    fn default() -> Self {
        Self::new()
    }
}

impl DexCandleStore {
    pub fn new() -> Self {
        Self {
            version: DEX_CANDLE_ARCHIVE_VERSION,
            last_indexed_height: 0,
            pairs: BTreeMap::new(),
            recent_fills: VecDeque::new(),
        }
    }

    pub fn load_or_new(path: &Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::new();
        };
        match postcard::from_bytes::<Self>(&bytes) {
            Ok(store) if store.version == DEX_CANDLE_ARCHIVE_VERSION => store,
            Ok(store) => {
                tracing::warn!(
                    path = %path.display(),
                    found_version = store.version,
                    expected_version = DEX_CANDLE_ARCHIVE_VERSION,
                    "ignoring incompatible dex_candles archive version; starting fresh"
                );
                Self::new()
            }
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = ?e,
                    "failed to decode dex_candles archive; starting fresh"
                );
                Self::new()
            }
        }
    }

    pub fn to_archive_bytes(&self) -> Result<Vec<u8>> {
        postcard::to_allocvec(self).map_err(|e| anyhow::anyhow!("encode dex_candles: {e:?}"))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<usize> {
        let bytes = self.to_archive_bytes()?;
        write_atomic_bytes(path, &bytes)?;
        Ok(bytes.len())
    }

    pub fn ingest_record(&mut self, rec: DexExecutionRecord) {
        const MAX_TRACKED_PAIRS: usize = 4096;
        let key = (rec.asset_start_hex.clone(), rec.asset_end_hex.clone());
        if !self.pairs.contains_key(&key) && self.pairs.len() >= MAX_TRACKED_PAIRS {
            if let Some(evict_key) = self
                .pairs
                .iter()
                .min_by_key(|(_, v)| v.last_time_ms)
                .map(|(k, _)| k.clone())
            {
                self.pairs.remove(&evict_key);
            }
        }
        self.pairs.entry(key).or_default().ingest(&rec);
        self.recent_fills.push_back(rec);
        while self.recent_fills.len() > MAX_RECENT_FILLS {
            self.recent_fills.pop_front();
        }
    }

    pub fn ingest_batch(&mut self, mut recs: Vec<DexExecutionRecord>, new_height: u64) -> usize {
        recs.sort_by(|a, b| a.height.cmp(&b.height).then_with(|| a.time_ms.cmp(&b.time_ms)));
        let prev_height = self.last_indexed_height;
        let mut ingested = 0usize;
        for rec in recs {
            if prev_height > 0 && rec.height <= prev_height {
                continue;
            }
            self.ingest_record(rec);
            ingested += 1;
        }
        self.last_indexed_height = self.last_indexed_height.max(new_height);
        ingested
    }

    pub fn query_executions(
        &self,
        base_hex: Option<&str>,
        quote_hex: Option<&str>,
        height: Option<u64>,
        limit: usize,
    ) -> Vec<DexExecutionRecord> {
        let limit = limit.clamp(1, 500);
        if let (Some(b), Some(qt)) = (base_hex, quote_hex) {
            let mut fwd = Vec::new();
            let mut rev = Vec::new();
            for r in self.recent_fills.iter().rev() {
                if let Some(h) = height {
                    if r.height != h {
                        continue;
                    }
                }
                if r.asset_start_hex == b && r.asset_end_hex == qt {
                    if fwd.len() < limit {
                        fwd.push(r.clone());
                    }
                } else if r.asset_start_hex == qt && r.asset_end_hex == b {
                    if rev.len() < limit {
                        rev.push(r.clone());
                    }
                }
                if fwd.len() >= limit && rev.len() >= limit {
                    break;
                }
            }
            fwd.extend(rev);
            fwd.sort_by(|a, b| b.time_ms.cmp(&a.time_ms).then_with(|| b.height.cmp(&a.height)));
            fwd
        } else {
            self.recent_fills
                .iter()
                .rev()
                .filter(|r| height.map_or(true, |h| r.height == h))
                .take(limit)
                .cloned()
                .collect()
        }
    }

    pub fn query_candles(
        &self,
        base_hex: &str,
        quote_hex: &str,
        window: &str,
        limit: usize,
    ) -> Option<(Vec<CompactCandle>, Vec<CompactCandle>)> {
        let limit = limit.clamp(1, 1000);
        if window == "1b" {
            let fwd = aggregate_block_candles(
                self.recent_fills
                    .iter()
                    .filter(|r| r.asset_start_hex == base_hex && r.asset_end_hex == quote_hex),
                limit,
            );
            let rev = aggregate_block_candles(
                self.recent_fills
                    .iter()
                    .filter(|r| r.asset_start_hex == quote_hex && r.asset_end_hex == base_hex),
                limit,
            );
            return Some((fwd, rev));
        }

        let valid_window = matches!(window, "1m" | "15m" | "1h" | "4h" | "1d" | "1w");
        if !valid_window {
            return None;
        }
        let fwd = self
            .pairs
            .get(&(base_hex.to_string(), quote_hex.to_string()))
            .and_then(|p| p.ring_for(window))
            .map(|ring| tail_clone(ring, limit))
            .unwrap_or_default();
        let rev = self
            .pairs
            .get(&(quote_hex.to_string(), base_hex.to_string()))
            .and_then(|p| p.ring_for(window))
            .map(|ring| tail_clone(ring, limit))
            .unwrap_or_default();
        Some((fwd, rev))
    }

    pub fn query_pairs(&self, now_ms: u64, limit: usize) -> (&'static str, Vec<DexPairSummaryDto>) {
        let limit = limit.clamp(1, 200);
        let cutoff_ms = now_ms.saturating_sub(24 * 60 * 60_000);
        let mut pairs_24h = Vec::new();
        for ((a1, a2), p) in &self.pairs {
            let mut swap_volume = 0.0;
            let mut direct_volume = 0.0;
            let mut trades = 0u64;
            for c in p.candles_1h.iter().rev() {
                if c.start_time_ms < cutoff_ms {
                    break;
                }
                swap_volume += c.swap_volume;
                direct_volume += c.direct_volume;
                trades = trades.saturating_add(c.trades as u64);
            }
            if trades > 0 {
                pairs_24h.push(DexPairSummaryDto {
                    asset_start_hex: a1.clone(),
                    asset_end_hex: a2.clone(),
                    direct_volume,
                    swap_volume,
                    trades,
                    last_price_float: p.last_price_float,
                    last_height: p.last_height,
                });
            }
        }
        let (window, mut out) = if !pairs_24h.is_empty() {
            ("24h", pairs_24h)
        } else {
            let all_time: Vec<DexPairSummaryDto> = self
                .pairs
                .iter()
                .filter(|(_, p)| p.total_trades > 0)
                .map(|((a1, a2), p)| DexPairSummaryDto {
                    asset_start_hex: a1.clone(),
                    asset_end_hex: a2.clone(),
                    direct_volume: p.all_time_direct_volume,
                    swap_volume: p.all_time_swap_volume,
                    trades: p.total_trades,
                    last_price_float: p.last_price_float,
                    last_height: p.last_height,
                })
                .collect();
            ("all", all_time)
        };
        out.sort_by(|a, b| {
            b.swap_volume
                .partial_cmp(&a.swap_volume)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out.truncate(limit);
        (window, out)
    }

    pub fn total_candles(&self) -> usize {
        self.pairs.values().map(PairRollups::total_candles).sum()
    }
}

pub fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create dir {}", parent.display()))?;
    }
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive"),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("create temp archive {}", tmp.display()))?;
    let write_res = f
        .write_all(bytes)
        .and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("write/fsync temp archive {}", tmp.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn tail_clone(ring: &VecDeque<CompactCandle>, limit: usize) -> Vec<CompactCandle> {
    let skip = ring.len().saturating_sub(limit);
    ring.iter().skip(skip).cloned().collect()
}

fn aggregate_block_candles<'a>(
    recs: impl Iterator<Item = &'a DexExecutionRecord>,
    limit: usize,
) -> Vec<CompactCandle> {
    let mut buckets: BTreeMap<u64, CompactCandle> = BTreeMap::new();
    for r in recs {
        let entry = buckets.entry(r.height).or_insert(CompactCandle {
            start_time_ms: r.time_ms,
            open: r.price_float,
            high: r.price_float,
            low: r.price_float,
            close: r.price_float,
            swap_volume: 0.0,
            direct_volume: 0.0,
            trades: 0,
        });
        entry.high = entry.high.max(r.price_float);
        entry.low = entry.low.min(r.price_float);
        entry.close = r.price_float;
        entry.swap_volume += r.output_f64;
        if r.direct {
            entry.direct_volume += r.output_f64;
        }
        entry.trades = entry.trades.saturating_add(1);
    }
    let mut v: Vec<CompactCandle> = buckets.into_values().collect();
    if v.len() > limit {
        v = v.split_off(v.len() - limit);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rec(height: u64, time_ms: u64, price: f64, output: f64, direct: bool) -> DexExecutionRecord {
        DexExecutionRecord {
            height,
            time_ms,
            asset_start_hex: "aa".repeat(32),
            asset_end_hex: "bb".repeat(32),
            input: "100".to_string(),
            output: (output as u64).to_string(),
            output_f64: output,
            price_float: price,
            hops_hex: vec!["aa".repeat(32), "bb".repeat(32)],
            direct,
        }
    }

    #[test]
    fn ohlcv_merges_within_and_across_buckets() {
        let mut store = DexCandleStore::new();
        let base_t = 1_700_000_040_000u64; // aligned to 1m
        let recs = vec![
            mk_rec(1, base_t + 1_000, 10.0, 50.0, true),
            mk_rec(2, base_t + 20_000, 15.0, 30.0, false),
            mk_rec(3, base_t + 40_000, 8.0, 20.0, true),
            mk_rec(4, base_t + 70_000, 12.0, 100.0, true),
        ];
        assert_eq!(store.ingest_batch(recs, 4), 4);
        assert_eq!(store.last_indexed_height, 4);

        let Some((fwd, rev)) = store.query_candles(&"aa".repeat(32), &"bb".repeat(32), "1m", 10) else {
            panic!("expected candles");
        };
        assert!(rev.is_empty());
        assert_eq!(fwd.len(), 2);
        assert_eq!(fwd[0].open, 10.0);
        assert_eq!(fwd[0].high, 15.0);
        assert_eq!(fwd[0].low, 8.0);
        assert_eq!(fwd[0].close, 8.0);
        assert_eq!(fwd[0].swap_volume, 100.0);
        assert_eq!(fwd[0].direct_volume, 70.0);
        assert_eq!(fwd[0].trades, 3);
        assert_eq!(fwd[1].open, 12.0);
        assert_eq!(fwd[1].trades, 1);

        // 1b query aggregates per block height
        let Some((b_fwd, _)) = store.query_candles(&"aa".repeat(32), &"bb".repeat(32), "1b", 2) else {
            panic!("expected block candles");
        };
        assert_eq!(b_fwd.len(), 2);
        assert_eq!(b_fwd[0].close, 8.0);
        assert_eq!(b_fwd[1].close, 12.0);
    }

    #[test]
    fn ring_buffer_cap_evicts_oldest() {
        let mut ring = VecDeque::new();
        for i in 0..10u64 {
            update_ring(&mut ring, 60_000, 4, i * 60_000, i as f64 + 1.0, 10.0, true);
        }
        assert_eq!(ring.len(), 4);
        assert_eq!(ring.front().map(|c| c.start_time_ms), Some(6 * 60_000));
        assert_eq!(ring.back().map(|c| c.start_time_ms), Some(9 * 60_000));
    }

    #[test]
    fn atomic_roundtrip_and_height_idempotency() {
        let tmp_dir = std::env::temp_dir().join(format!("penumbra-dex-candles-test-{}", std::process::id()));
        let path = tmp_dir.join("dex_candles.postcard");
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let mut store = DexCandleStore::new();
        let t = 1_700_000_000_000u64;
        assert_eq!(
            store.ingest_batch(vec![mk_rec(10, t, 2.5, 100.0, true), mk_rec(11, t + 5_000, 3.0, 50.0, true)], 11),
            2
        );
        let written = match store.save_atomic(&path) {
            Ok(n) => n,
            Err(e) => panic!("save_atomic failed: {e}"),
        };
        assert!(written > 0);

        let mut reloaded = DexCandleStore::load_or_new(&path);
        assert_eq!(reloaded.last_indexed_height, 11);
        assert_eq!(reloaded.total_candles(), store.total_candles());

        // Re-ingesting height <= 11 must be a no-op; height 12 must ingest.
        let added = reloaded.ingest_batch(
            vec![mk_rec(11, t + 5_000, 99.0, 999.0, true), mk_rec(12, t + 10_000, 4.0, 25.0, true)],
            12,
        );
        assert_eq!(added, 1);
        assert_eq!(reloaded.last_indexed_height, 12);
        let (window, pairs) = reloaded.query_pairs(t + 10_000, 10);
        assert_eq!(window, "24h");
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].trades, 3);
        assert_eq!(pairs[0].swap_volume, 175.0);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
