//! Continuous permissionless Zcash Equihash(200, 9) / ZIP-221 V2+V3 FlyClient relayer
//! (`pd relay-zcash`).
//!
//! Fetches raw 1487-byte block headers, transactions (`authdigest`), and shielded tree roots from
//! a Zcash JSON-RPC node (`zakurad` / `zcashd` / `zebrad`), maintains an incremental `O(log N)`
//! `Zip221MmrBuilder` with persistent `postcard` leaf caching, bootstraps `pd`'s zero-FROST Zcash
//! light client at the active upgrade epoch start (`4726000` for NU8 testnet), and continuously
//! builds & submits full 80-sample work-weighted Fiat-Shamir `FlyClientProof`s to
//! `POST /bridge/zcash/flyclient`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures::stream::{self, StreamExt as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::zcash_intent_light_client::{
    auth_data_root_zip244, block_work_from_bits, compact_bits_to_target, compute_flyclient_seed,
    compute_nu5_block_commitments, flyclient_sample_target_work, hash_meets_target,
    u256_checked_add_le, u256_cmp_le, u256_shr_le, verify_equihash_200_9, FlyClientProof,
    FlyClientSampledLeaf, FlyClientTrailingCommitment, ZcashBlockHeader, Zip221MmrBuilder,
    Zip221NodeV2, DEFAULT_FLYCLIENT_SAMPLES, FLYCLIENT_DELTA_LOG2,
};

#[derive(Clone, Debug)]
pub struct RelayZcashOptions {
    pub zcash_rpc: String,
    pub pd_rpc: String,
    pub verify_live: bool,
    pub poll_secs: u64,
    pub once: bool,
    pub window_blocks: u32,
    pub min_confirmations: u32,
    pub state_file: Option<PathBuf>,
    pub epoch_start: Option<u32>,
}

impl Default for RelayZcashOptions {
    fn default() -> Self {
        Self {
            zcash_rpc: "http://127.0.0.1:18232".to_string(),
            pd_rpc: "https://pq.penumbra2.rotko.net".to_string(),
            verify_live: false,
            poll_secs: 30,
            once: false,
            window_blocks: 8,
            min_confirmations: 6,
            state_file: None,
            epoch_start: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ZcashRelayerCache {
    chain: String,
    branch_id: u32,
    epoch_start: u32,
    has_ironwood: bool,
    leaves: Vec<Zip221NodeV2>,
}

impl ZcashRelayerCache {
    fn load(path: &Path) -> Result<Option<Self>> {
        match std::fs::read(path) {
            Ok(raw) => {
                let (cache, trailing): (Self, _) = postcard::take_from_bytes(&raw)
                    .map_err(|e| anyhow!("decode cache {}: {e:?}", path.display()))?;
                if !trailing.is_empty() {
                    bail!("trailing bytes in cache {}", path.display());
                }
                Ok(Some(cache))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read cache {}", path.display())),
        }
    }

    fn save_atomic(&self, path: &Path) -> Result<()> {
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create dir {}", parent.display()))?;
        let bytes = postcard::to_allocvec(self).map_err(|e| anyhow!("encode cache: {e:?}"))?;
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = parent.join(format!(
            "{}.{}.{}.tmp",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("cache"),
            std::process::id(),
            seq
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
            .with_context(|| format!("create {}", tmp.display()))?;
        let wres = f.write_all(&bytes).and_then(|_| f.sync_all());
        drop(f);
        if let Err(e) = wres {
            let _ = std::fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("write/fsync {}", tmp.display()));
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()));
        }
        #[cfg(unix)]
        {
            let dir = std::fs::File::open(parent)
                .with_context(|| format!("open dir {} for fsync", parent.display()))?;
            dir.sync_all()
                .with_context(|| format!("fsync dir {}", parent.display()))?;
        }
        Ok(())
    }
}

struct ChainEpochMeta {
    chain: String,
    tip_height: u32,
    branch_id: u32,
    epoch_start: u32,
}

async fn zcash_rpc(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value> {
    let body = json!({
        "jsonrpc": "1.0",
        "id": "pd-relay-zcash",
        "method": method,
        "params": params,
    });
    let resp = client
        .post(url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("zcash RPC {method} request to {url}"))?;
    let status = resp.status();
    let val: Value = resp
        .json()
        .await
        .with_context(|| format!("zcash RPC {method} JSON decode"))?;
    if !status.is_success() {
        return Err(anyhow!("zcash RPC {method} HTTP {status}: {val}"));
    }
    if let Some(err) = val.get("error").filter(|v| !v.is_null()) {
        return Err(anyhow!("zcash RPC {method} error: {err}"));
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| anyhow!("zcash RPC {method} missing result field"))
}

fn decode_hex_32(s: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim()).with_context(|| format!("decode hex for {field}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow!("{field}: expected 32 bytes, got {}", v.len()))
}

fn decode_hex_32_rev(s: &str, field: &str) -> Result<[u8; 32]> {
    let mut arr = decode_hex_32(s, field)?;
    arr.reverse();
    Ok(arr)
}

fn display_hex(le_hash: &[u8; 32]) -> String {
    let mut disp = *le_hash;
    disp.reverse();
    hex::encode(disp)
}

fn count_shielded_txs(txs: &[Value]) -> (u64, u64, u64) {
    let mut sapling_tx = 0u64;
    let mut orchard_tx = 0u64;
    let mut ironwood_tx = 0u64;
    for tx in txs {
        let has_sap = tx
            .get("vShieldedSpend")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty())
            || tx
                .get("vShieldedOutput")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty());
        if has_sap {
            sapling_tx += 1;
        }
        let has_orch = tx
            .pointer("/orchard/actions")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
        if has_orch {
            orchard_tx += 1;
        }
        let has_iw = tx.get("ironwood").is_some_and(|iw| {
            iw.get("actions")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty())
                || iw
                    .get("spends")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| !a.is_empty())
                || iw
                    .get("outputs")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| !a.is_empty())
        });
        if has_iw {
            ironwood_tx += 1;
        }
    }
    (sapling_tx, orchard_tx, ironwood_tx)
}

async fn fetch_chain_epoch_meta(
    client: &reqwest::Client,
    rpc_url: &str,
    epoch_override: Option<u32>,
) -> Result<ChainEpochMeta> {
    let info = zcash_rpc(client, rpc_url, "getblockchaininfo", json!([])).await?;
    let chain = info
        .get("chain")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let tip_u64 = info
        .get("blocks")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow!("missing blocks in getblockchaininfo"))?;
    let tip_height = u32::try_from(tip_u64).context("tip overflows u32")?;
    let branch_hex = info
        .pointer("/consensus/chaintip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing /consensus/chaintip in getblockchaininfo (refusing default branch ID)"))?;
    let branch_id = u32::from_str_radix(branch_hex, 16)
        .with_context(|| format!("invalid /consensus/chaintip hex '{branch_hex}'"))?;

    let epoch_start = if let Some(h) = epoch_override {
        h
    } else {
        info.pointer(&format!("/upgrades/{branch_hex}/activationheight"))
            .and_then(|v| v.as_u64())
            .and_then(|h| u32::try_from(h).ok())
            .unwrap_or(tip_height)
    };
    Ok(ChainEpochMeta {
        chain,
        tip_height,
        branch_id,
        epoch_start,
    })
}

async fn fetch_raw_header_verified(
    client: &reqwest::Client,
    rpc_url: &str,
    height: u32,
) -> Result<(ZcashBlockHeader, [u8; 32])> {
    let hash_val = zcash_rpc(client, rpc_url, "getblockhash", json!([height])).await?;
    let hash_str = hash_val
        .as_str()
        .ok_or_else(|| anyhow!("getblockhash({height}) not a string"))?;
    let raw_hdr_val =
        zcash_rpc(client, rpc_url, "getblockheader", json!([hash_str, false])).await?;
    let raw_hdr_hex = raw_hdr_val
        .as_str()
        .ok_or_else(|| anyhow!("getblockheader({height}, false) not a string"))?;
    let raw_hdr_bytes =
        hex::decode(raw_hdr_hex.trim()).with_context(|| format!("decode header {height}"))?;
    let hdr = ZcashBlockHeader::from_raw_bytes(&raw_hdr_bytes)
        .map_err(|e| anyhow!("parse raw header {height}: {e}"))?;
    let computed_le = hdr
        .block_hash()
        .map_err(|e| anyhow!("block_hash({height}): {e}"))?;
    let got_display = display_hex(&computed_le);
    if !got_display.eq_ignore_ascii_case(hash_str.trim()) {
        return Err(anyhow!(
            "block {height} hash mismatch: computed={got_display} rpc={hash_str}"
        ));
    }
    verify_equihash_200_9(&hdr.header_140_bytes(), &hdr.solution)
        .map_err(|e| anyhow!("Equihash(200, 9) failed at block {height}: {e}"))?;
    let target = compact_bits_to_target(hdr.bits)
        .map_err(|e| anyhow!("invalid nBits at block {height}: {e}"))?;
    if !hash_meets_target(&computed_le, &target) {
        return Err(anyhow!("PoW target not met at block {height}"));
    }
    Ok((hdr, computed_le))
}

async fn fetch_zip221_leaf(
    client: &reqwest::Client,
    rpc_url: &str,
    branch_id: u32,
    height: u32,
    has_ironwood: bool,
) -> Result<(u32, [u8; 32], Zip221NodeV2)> {
    let h_str = height.to_string();
    let (blk, ts) = if has_ironwood {
        let (b_res, ts_res) = tokio::join!(
            zcash_rpc(client, rpc_url, "getblock", json!([h_str, 2])),
            zcash_rpc(client, rpc_url, "z_gettreestate", json!([h_str])),
        );
        (b_res?, Some(ts_res?))
    } else {
        (
            zcash_rpc(client, rpc_url, "getblock", json!([h_str, 2])).await?,
            None,
        )
    };

    let hash_hex = blk
        .get("hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("block {height} missing hash"))?;
    let block_hash_le = decode_hex_32_rev(hash_hex, "hash")?;
    let prev_hash_le = if height == 0 {
        [0u8; 32]
    } else {
        let prev_hex = blk
            .get("previousblockhash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("block {height} missing previousblockhash"))?;
        decode_hex_32_rev(prev_hex, "previousblockhash")?
    };
    let time_u64 = blk
        .get("time")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow!("block {height} missing time"))?;
    let time = u32::try_from(time_u64).context("time overflows u32")?;
    let bits_hex = blk
        .get("bits")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("block {height} missing bits"))?;
    let bits = u32::from_str_radix(bits_hex.trim(), 16)
        .with_context(|| format!("block {height} invalid bits '{bits_hex}'"))?;
    // Consensus-verified encoding (39/39 live NU8 blocks):
    // sapling root is LE (reversed display hex); orchard & ironwood roots are already wire order.
    let sapling_hex = blk
        .get("finalsaplingroot")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("block {height} missing finalsaplingroot"))?;
    let sapling_root_le = decode_hex_32_rev(sapling_hex, "finalsaplingroot")?;
    let orchard_hex = blk
        .get("finalorchardroot")
        .and_then(|v| v.as_str())
        .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000");
    let orchard_root_wire = decode_hex_32(orchard_hex, "finalorchardroot")?;

    let empty_txs: Vec<Value> = Vec::new();
    let txs = blk
        .get("tx")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty_txs);
    let (sapling_tx, orchard_tx, ironwood_tx) = count_shielded_txs(txs);

    let ironwood = if let Some(ref ts_val) = ts {
        let iw_hex = ts_val
            .pointer("/ironwood/commitments/finalRoot")
            .and_then(|v| v.as_str())
            .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000");
        Some((decode_hex_32(iw_hex, "ironwood.finalRoot")?, ironwood_tx))
    } else {
        None
    };

    let leaf = Zip221NodeV2::leaf_from_block_meta_v3(
        branch_id,
        height as u64,
        block_hash_le,
        time,
        bits,
        sapling_root_le,
        orchard_root_wire,
        sapling_tx,
        orchard_tx,
        ironwood,
    )
    .map_err(|e| anyhow!("leaf_from_block_meta_v3({height}): {e}"))?;
    Ok((height, prev_hash_le, leaf))
}

async fn fetch_block_auth_data_root(
    client: &reqwest::Client,
    rpc_url: &str,
    height: u32,
) -> Result<[u8; 32]> {
    let blk = zcash_rpc(client, rpc_url, "getblock", json!([height.to_string(), 2])).await?;
    let txs = blk
        .get("tx")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("block {height} missing tx array"))?;
    let mut auth_digests_le = Vec::with_capacity(txs.len());
    for tx in txs {
        let ad_hex = tx
            .get("authdigest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("block {height} tx missing authdigest"))?;
        auth_digests_le.push(decode_hex_32_rev(ad_hex, "authdigest")?);
    }
    Ok(auth_data_root_zip244(&auth_digests_le))
}

async fn verify_live_window(client: &reqwest::Client, opts: &RelayZcashOptions) -> Result<()> {
    let meta = fetch_chain_epoch_meta(client, &opts.zcash_rpc, opts.epoch_start).await?;
    let win = opts.window_blocks.max(1);
    let start = meta.tip_height.saturating_sub(win - 1);
    let mut leaves = Vec::with_capacity(win as usize);
    let mut prev_hash_le: Option<[u8; 32]> = None;
    let mut last_hash_le = [0u8; 32];
    let mut confirmed_height = start;
    let mut confirmed_anchor = [0u8; 32];

    for h in start..=meta.tip_height {
        let (hdr, block_hash_le) =
            fetch_raw_header_verified(client, &opts.zcash_rpc, h).await?;
        if let Some(prev) = prev_hash_le {
            if hdr.prev_block_hash != prev {
                return Err(anyhow!(
                    "prev_block_hash linkage broken at height {h}: expected={}, got={}",
                    display_hex(&prev),
                    display_hex(&hdr.prev_block_hash)
                ));
            }
        }
        prev_hash_le = Some(block_hash_le);
        last_hash_le = block_hash_le;
        let (_, _, leaf) =
            fetch_zip221_leaf(client, &opts.zcash_rpc, meta.branch_id, h, true).await?;
        if h + opts.min_confirmations <= meta.tip_height {
            confirmed_height = h;
            confirmed_anchor = leaf.end_orchard_root;
        }
        leaves.push(leaf);
    }

    let mmr = Zip221MmrBuilder::from_leaves(leaves).map_err(|e| anyhow!("build MMR: {e}"))?;
    let root = mmr.root().map_err(|e| anyhow!("MMR root: {e}"))?;
    println!(
        "{}",
        json!({
            "ok": true,
            "mode": "verify_live",
            "chain": meta.chain,
            "branch_id_hex": format!("{:08x}", meta.branch_id),
            "epoch_start": meta.epoch_start,
            "window_start": start,
            "window_tip": meta.tip_height,
            "verified_blocks": win,
            "tip_block_hash": display_hex(&last_hash_le),
            "mmr_root_hash": hex::encode(root.hash()),
            "window_total_work_le_hex": hex::encode(root.subtree_total_work),
            "latest_confirmed_height": confirmed_height,
            "latest_confirmed_orchard_root": hex::encode(confirmed_anchor),
        })
    );
    Ok(())
}

async fn sync_mmr_leaves(
    client: &reqwest::Client,
    rpc_url: &str,
    cache_path: Option<&Path>,
    branch_id: u32,
    epoch_start: u32,
    has_ironwood: bool,
    target_end_inclusive: u32,
    mmr: &mut Zip221MmrBuilder,
    cache: &mut ZcashRelayerCache,
) -> Result<()> {
    if target_end_inclusive < epoch_start {
        return Ok(());
    }

    // Reorg check: verify cached tip hash matches canonical chain; roll back up to 128 blocks.
    const MAX_REORG_ROLLBACK: usize = 128;
    if !cache.leaves.is_empty() {
        let mut popped = 0usize;
        let mut need_rebuild = false;
        while let Some(last) = cache.leaves.last() {
            let last_h = epoch_start.saturating_add((cache.leaves.len() - 1) as u32);
            let rpc_hash_val =
                zcash_rpc(client, rpc_url, "getblockhash", json!([last_h])).await?;
            let rpc_hash_str = rpc_hash_val
                .as_str()
                .ok_or_else(|| anyhow!("getblockhash({last_h}) not a string"))?;
            let rpc_hash_le = decode_hex_32_rev(rpc_hash_str, "getblockhash")?;
            if rpc_hash_le == last.subtree_commitment {
                break;
            }
            tracing::warn!(
                height = last_h,
                cached = %display_hex(&last.subtree_commitment),
                chain = %display_hex(&rpc_hash_le),
                "Zcash reorg detected in MMR cache; rolling back leaf"
            );
            cache.leaves.pop();
            popped += 1;
            need_rebuild = true;
            if popped >= MAX_REORG_ROLLBACK {
                tracing::warn!(
                    popped,
                    "reorg deeper than MAX_REORG_ROLLBACK; clearing MMR cache"
                );
                cache.leaves.clear();
                break;
            }
        }
        if need_rebuild {
            *mmr = if cache.leaves.is_empty() {
                Zip221MmrBuilder::new()
            } else {
                Zip221MmrBuilder::from_leaves(cache.leaves.clone())
                    .map_err(|e| anyhow!("rebuild MMR after reorg rollback: {e}"))?
            };
            if let Some(path) = cache_path {
                cache.save_atomic(path)?;
            }
        }
    }

    let next_needed = epoch_start.saturating_add(mmr.len() as u32);
    if next_needed > target_end_inclusive {
        return Ok(());
    }
    let total_missing = target_end_inclusive - next_needed + 1;
    tracing::info!(
        next_needed,
        target_end_inclusive,
        total_missing,
        "syncing ZIP-221 leaves into MMR cache"
    );

    const CHUNK: usize = 256;
    const SAVE_EVERY: usize = 5_000;
    let mut cur = next_needed;
    let mut since_save = 0usize;

    while cur <= target_end_inclusive {
        let end = cur
            .saturating_add((CHUNK as u32) - 1)
            .min(target_end_inclusive);
        let heights: Vec<u32> = (cur..=end).collect();
        let mut results: Vec<(u32, [u8; 32], Zip221NodeV2)> = stream::iter(heights)
            .map(|h| async move { fetch_zip221_leaf(client, rpc_url, branch_id, h, has_ironwood).await })
            .buffer_unordered(16)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        results.sort_by_key(|(h, _, _)| *h);
        for (h, prev_hash_le, leaf) in results {
            if h > epoch_start {
                if let Some(prev_leaf) = cache.leaves.last() {
                    if prev_hash_le != prev_leaf.subtree_commitment {
                        return Err(anyhow!(
                            "prev_block_hash discontinuity at height {h}: expected={}, got={}",
                            display_hex(&prev_leaf.subtree_commitment),
                            display_hex(&prev_hash_le)
                        ));
                    }
                }
            }
            mmr.push_leaf(leaf.clone())
                .map_err(|e| anyhow!("mmr.push_leaf: {e}"))?;
            cache.leaves.push(leaf);
            since_save += 1;
        }
        if let Some(path) = cache_path {
            if since_save >= SAVE_EVERY {
                cache.save_atomic(path)?;
                tracing::info!(cached_leaves = cache.leaves.len(), last_height = end, "saved Zcash MMR cache");
                since_save = 0;
            }
        }
        cur = end.saturating_add(1);
    }

    if let Some(path) = cache_path {
        if since_save > 0 {
            cache.save_atomic(path)?;
            tracing::info!(
                cached_leaves = cache.leaves.len(),
                last_height = target_end_inclusive,
                "saved Zcash MMR cache"
            );
        }
    }
    Ok(())
}

async fn run_one_flyclient_pass(
    client: &reqwest::Client,
    opts: &RelayZcashOptions,
    mmr_state: &mut Option<(ZcashRelayerCache, Zip221MmrBuilder)>,
) -> Result<()> {
    let meta = fetch_chain_epoch_meta(client, &opts.zcash_rpc, opts.epoch_start).await?;
    let pd_base = opts.pd_rpc.trim_end_matches('/');
    let pd_info_url = format!("{pd_base}/bridge/zcash/info");
    let pd_info: Value = client
        .get(&pd_info_url)
        .send()
        .await
        .with_context(|| format!("GET {pd_info_url}"))?
        .json()
        .await
        .context("decode /bridge/zcash/info")?;
    let pd_cp = pd_info
        .get("checkpoint_height")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let pd_tip = pd_info
        .get("tip_height")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let flyclient_samples = pd_info
        .get("flyclient_samples")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_FLYCLIENT_SAMPLES);
    let min_confirmations = pd_info
        .get("min_confirmations")
        .and_then(|v| v.as_u64())
        .map(|v| v as u32)
        .unwrap_or(opts.min_confirmations);

    // 1. Initialize or reload cached MMR matching current consensus epoch.
    let need_init = match mmr_state {
        Some((c, _)) => c.branch_id != meta.branch_id || c.epoch_start != meta.epoch_start,
        None => true,
    };
    if need_init {
        let ts0 = zcash_rpc(
            client,
            &opts.zcash_rpc,
            "z_gettreestate",
            json!([meta.epoch_start.to_string()]),
        )
        .await?;
        let has_ironwood = ts0.pointer("/ironwood/commitments/finalRoot").is_some();
        let loaded = match opts.state_file.as_deref() {
            Some(path) => ZcashRelayerCache::load(path)?,
            None => None,
        }
        .filter(|c| {
                c.chain == meta.chain
                    && c.branch_id == meta.branch_id
                    && c.epoch_start == meta.epoch_start
                    && c.has_ironwood == has_ironwood
            });
        let cache = loaded.unwrap_or_else(|| ZcashRelayerCache {
            chain: meta.chain.clone(),
            branch_id: meta.branch_id,
            epoch_start: meta.epoch_start,
            has_ironwood,
            leaves: Vec::new(),
        });
        let mmr = if cache.leaves.is_empty() {
            Zip221MmrBuilder::new()
        } else {
            Zip221MmrBuilder::from_leaves(cache.leaves.clone())
                .map_err(|e| anyhow!("rebuild MMR from cache: {e}"))?
        };
        tracing::info!(
            chain = %meta.chain,
            branch_id = %format!("{:08x}", meta.branch_id),
            epoch_start = meta.epoch_start,
            has_ironwood,
            cached_leaves = mmr.len(),
            "initialized Zcash FlyClient MMR state"
        );
        *mmr_state = Some((cache, mmr));
    }

    let Some((cache, mmr)) = mmr_state.as_mut() else {
        return Err(anyhow!("MMR state unavailable"));
    };

    // 2. Ensure pd is bootstrapped at `meta.epoch_start`.
    if pd_cp != meta.epoch_start || pd_tip == 0 {
        let (hdr0, hash0_le) =
            fetch_raw_header_verified(client, &opts.zcash_rpc, meta.epoch_start).await?;
        let (_, _, leaf0) = fetch_zip221_leaf(
            client,
            &opts.zcash_rpc,
            meta.branch_id,
            meta.epoch_start,
            cache.has_ironwood,
        )
        .await?;
        let mut raw_header = Vec::with_capacity(1487);
        raw_header.extend_from_slice(&hdr0.header_140_bytes());
        raw_header.extend_from_slice(&[0xfd, 0x40, 0x05]);
        raw_header.extend_from_slice(&hdr0.solution);
        let boot_url = format!("{pd_base}/bridge/zcash/bootstrap");
        let resp = client
            .post(&boot_url)
            .json(&json!({
                "height": meta.epoch_start,
                "header_hex": hex::encode(&raw_header),
                "orchard_anchor_hex": hex::encode(leaf0.end_orchard_root),
                "min_confirmations": min_confirmations,
            }))
            .send()
            .await
            .with_context(|| format!("POST {boot_url}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow!("bootstrap HTTP {status}: {body}"));
        }
        tracing::info!(
            checkpoint_height = meta.epoch_start,
            block_hash = %display_hex(&hash0_le),
            "bootstrapped pd Zcash checkpoint at epoch start"
        );
    }

    // 3. Check if live tip is far enough ahead to build a new FlyClient proof.
    let target_tip = meta.tip_height;
    let min_tip = meta.epoch_start.saturating_add(min_confirmations).saturating_add(2);
    if target_tip < min_tip || (pd_cp == meta.epoch_start && target_tip <= pd_tip) {
        tracing::debug!(pd_tip, target_tip, "Zcash FlyClient already up to date");
        return Ok(());
    }

    // 4. Sync all leaves [epoch_start ..= target_tip - 1].
    sync_mmr_leaves(
        client,
        &opts.zcash_rpc,
        opts.state_file.as_deref(),
        meta.branch_id,
        meta.epoch_start,
        cache.has_ironwood,
        target_tip - 1,
        mmr,
        cache,
    )
    .await?;

    let mmr_root = mmr.root().map_err(|e| anyhow!("mmr.root: {e}"))?;
    let mmr_root_hash = mmr_root.hash();

    // 5. Fetch trailing headers [target_tip - min_confirmations ..= target_tip] & tip auth_data_root.
    let trail_start = target_tip.saturating_sub(min_confirmations);
    let mut trailing_headers = Vec::with_capacity((min_confirmations as usize) + 1);
    let mut trailing_hashes = Vec::with_capacity((min_confirmations as usize) + 1);
    for h in trail_start..=target_tip {
        let (hdr, hash_le) = fetch_raw_header_verified(client, &opts.zcash_rpc, h).await?;
        trailing_headers.push(hdr);
        trailing_hashes.push(hash_le);
    }
    let tip_hdr = trailing_headers
        .last()
        .ok_or_else(|| anyhow!("missing trailing tip header"))?;
    let tip_hash = trailing_hashes[trailing_hashes.len() - 1];
    let tip_auth_data_root =
        fetch_block_auth_data_root(client, &opts.zcash_rpc, target_tip).await?;

    let computed_bc = compute_nu5_block_commitments(&mmr_root_hash, &tip_auth_data_root);
    if computed_bc != tip_hdr.block_commitments {
        return Err(anyhow!(
            "local block_commitments self-check FAILED at tip {target_tip}: computed={} header={}",
            hex::encode(computed_bc),
            hex::encode(tip_hdr.block_commitments)
        ));
    }

    // 6. Generate Fiat-Shamir work-weighted samples (caching duplicate heights & auth_data_roots),
    // scaling sample count when trailing_work requires a higher effective_delta_log2.
    let mut trailing_work = [0u8; 32];
    for hdr in trailing_headers.iter().take(trailing_headers.len().saturating_sub(1)) {
        if let Ok(hw) = block_work_from_bits(hdr.bits) {
            if let Ok(sum) = u256_checked_add_le(&trailing_work, &hw) {
                trailing_work = sum;
            }
        }
    }
    let mut effective_delta_log2 = FLYCLIENT_DELTA_LOG2;
    while effective_delta_log2 < 24
        && u256_cmp_le(
            &u256_shr_le(&mmr_root.subtree_total_work, effective_delta_log2),
            &trailing_work,
        ) == std::cmp::Ordering::Greater
    {
        effective_delta_log2 += 1;
    }
    let required_samples = if effective_delta_log2 > FLYCLIENT_DELTA_LOG2 {
        let base_rate = -(1.0 - 1.0 / (FLYCLIENT_DELTA_LOG2 as f64)).log2();
        let eff_rate = -(1.0 - 1.0 / (effective_delta_log2 as f64)).log2();
        (((flyclient_samples as f64) * (base_rate / eff_rate)).ceil() as usize)
            .max(flyclient_samples)
    } else {
        flyclient_samples
    };
    let seed = compute_flyclient_seed(&tip_hash, &mmr_root, &trailing_hashes);
    let mut hdr_cache: BTreeMap<u32, (ZcashBlockHeader, Option<[u8; 32]>)> = BTreeMap::new();
    let mut sampled_leaves = Vec::with_capacity(required_samples);
    for idx in 0..required_samples {
        let target_work = flyclient_sample_target_work(
            &seed,
            idx,
            &mmr_root.subtree_total_work,
            effective_delta_log2,
        );
        let leaf_idx = mmr
            .find_leaf_for_work(&target_work)
            .ok_or_else(|| anyhow!("no MMR leaf covers sample {idx} target work"))?;
        let leaf_h = meta.epoch_start.saturating_add(leaf_idx as u32);
        let (header, auth_data_root) = if let Some(entry) = hdr_cache.get(&leaf_h) {
            entry.clone()
        } else {
            let (h, _) = fetch_raw_header_verified(client, &opts.zcash_rpc, leaf_h).await?;
            let adr = if leaf_h > meta.epoch_start {
                Some(fetch_block_auth_data_root(client, &opts.zcash_rpc, leaf_h).await?)
            } else {
                None
            };
            hdr_cache.insert(leaf_h, (h.clone(), adr));
            (h, adr)
        };
        let (leaf, path) = mmr
            .prove_leaf(leaf_idx)
            .map_err(|e| anyhow!("prove sample leaf {leaf_idx}: {e}"))?;
        sampled_leaves.push(FlyClientSampledLeaf {
            header,
            leaf,
            path,
            auth_data_root,
        });
    }

    let (cp_leaf, cp_path) = mmr
        .prove_leaf(0)
        .map_err(|e| anyhow!("prove checkpoint leaf: {e}"))?;
    let fin_height = target_tip.saturating_sub(min_confirmations);
    let fin_idx = (fin_height - meta.epoch_start) as usize;
    let (fin_leaf, fin_path) = mmr
        .prove_leaf(fin_idx)
        .map_err(|e| anyhow!("prove finalized leaf {fin_idx}: {e}"))?;

    // Build prefix MMR commitment bindings for every inner trailing header `(trail_start + 1)..target_tip`.
    let mut trailing_commitments =
        Vec::with_capacity(target_tip.saturating_sub(trail_start + 1) as usize);
    for h in (trail_start + 1)..target_tip {
        let adr = if let Some((_, Some(cached_adr))) = hdr_cache.get(&h) {
            *cached_adr
        } else {
            fetch_block_auth_data_root(client, &opts.zcash_rpc, h).await?
        };
        let t_leaf_idx = (h - meta.epoch_start) as usize;
        let (leaf, path) = mmr
            .prove_leaf(t_leaf_idx)
            .map_err(|e| anyhow!("prove trailing leaf {t_leaf_idx}: {e}"))?;
        trailing_commitments.push(FlyClientTrailingCommitment {
            auth_data_root: adr,
            leaf,
            path,
        });
    }

    let proof = FlyClientProof {
        branch_id: meta.branch_id,
        trailing_headers,
        tip_auth_data_root,
        trailing_commitments,
        mmr_root_node: mmr_root,
        finalized_leaf: fin_leaf,
        finalized_path: fin_path,
        checkpoint_proof: Some((cp_leaf, cp_path)),
        sampled_leaves,
    };

    let submit_url = format!("{pd_base}/bridge/zcash/flyclient");
    let proof_bytes =
        postcard::to_allocvec(&proof).map_err(|e| anyhow!("encode FlyClientProof postcard: {e}"))?;
    let resp = client
        .post(&submit_url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(proof_bytes)
        .send()
        .await
        .with_context(|| format!("POST {submit_url}"))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!("flyclient submit HTTP {status}: {body}"));
    }

    println!(
        "{}",
        json!({
            "ok": true,
            "action": "flyclient_submitted",
            "epoch_start": meta.epoch_start,
            "tip_height": target_tip,
            "finalized_height": fin_height,
            "samples": required_samples,
            "unique_sampled_headers": hdr_cache.len(),
            "mmr_root_hash": hex::encode(mmr_root_hash),
            "pd_response": body,
        })
    );
    Ok(())
}

pub async fn run_relay_zcash(opts: RelayZcashOptions) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("build HTTP client")?;
    if opts.verify_live {
        return verify_live_window(&client, &opts).await;
    }
    let mut mmr_state: Option<(ZcashRelayerCache, Zip221MmrBuilder)> = None;
    loop {
        if let Err(err) = run_one_flyclient_pass(&client, &opts, &mut mmr_state).await {
            tracing::warn!(error = %err, "relay-zcash pass failed");
            if opts.once {
                return Err(err);
            }
        } else if opts.once {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(opts.poll_secs.max(5))).await;
    }
}
