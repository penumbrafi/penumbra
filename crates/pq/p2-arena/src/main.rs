//! `p2-arena`: Penumbra v2 (`penumbra2-testnet`) multi-CMM `UM/USDC` trading
//! arena & Ligerito R1CS HVZK proving/verification/TPS stress harness.
//!
//! Spins up competing autonomous CMM agents, each with its own post-quantum
//! `PqSpendKey` and real shielded `UM`/`USDC` UTXOs on `penumbra2-testnet`.
//! Every round:
//!   - Maker CMMs run 36-dim `mm_core::CmmInference` and pack multi-level
//!     `DexPositionOpen` quotes into a single Ligerito HVZK proof.
//!   - Taker / Swap CMMs execute real `PqSwapBody` + `DexSwapClaim` swaps
//!     against the competing makers' live `UM/USDC` book.
//!   - In `tps-ramp` mode, ramps concurrent independent provers to measure the
//!     exact Ligerito proving latency, finalized TPS, `pd` `last_block_ms`,
//!     ZODA/notarize/finalize overhead, and QMDB growth ceiling.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use mm_core::{CmmInference, PortableCmmWeights, TakerAction, OBS_DIM};
use penumbra_pq_pool::{
    asset_id_from_denom, blake3_hash, loan_offer_nft_asset_id, margin_position_nft_asset_id,
    vault_circuit::{
        prove_vault_solvency, vault_commitment, vault_terms_hash, VaultSolvencyPublic,
        VaultSolvencyWitness,
    },
    AssetId, ExternalValueFlow, Hash32, MerklePath, PqNote, PqSpendKey, PqSwapBody, PqTransaction,
    PqTransactionPlan, PqTxProver, SpendPlan,
};
use serde::{Deserialize, Serialize};

const DEFAULT_WEIGHTS_JSON: &str =
    include_str!("/steam/rotko/terminator/terminatord/weights/cmm_zec_600_20000.json");
const LOOP_CMM_WEIGHTS_JSON: &str =
    include_str!("/steam/rotko/terminator/terminatord/weights/loop_cmm_zec_liq.json");
const LOOP_CMM_SYM_WEIGHTS_JSON: &str =
    include_str!("/steam/rotko/terminator/terminatord/weights/loop_cmm_sym_zec_liq.json");

const UNIT: u64 = 1_000_000; // 6 decimals for UM (upenumbra) and USDC
const NOBLE_USDC_DENOM: &str = "transfer/channel-2/uusdc";
const RANGE_MIN: f64 = 0.20;
const RANGE_MAX: f64 = 2.00;
const PRICE_SCALE: f64 = 1_000_000.0;

#[derive(Clone, Debug)]
struct PairSpec {
    base_denom: String,
    base_unit: u64,
    quote_unit: u64,
    range_min: f64,
    range_max: f64,
}

impl PairSpec {
    fn um_usdc() -> Self {
        Self {
            base_denom: "upenumbra".to_string(),
            base_unit: UNIT,
            quote_unit: UNIT,
            range_min: RANGE_MIN,
            range_max: RANGE_MAX,
        }
    }

    fn raw_price(&self, display_px: f64) -> f64 {
        display_px * (self.quote_unit as f64 / self.base_unit as f64)
    }

    fn base_symbol(&self) -> &str {
        if self.base_denom == "upenumbra" {
            "UM"
        } else {
            &self.base_denom
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Parser)]
#[clap(
    name = "p2-arena",
    about = "Penumbra v2 multi-CMM UM/USDC arena & Ligerito TPS/verification harness"
)]
struct Cli {
    #[clap(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the penumbra2_ Treasury address derived from a run seed.
    TreasuryAddr {
        #[clap(long)]
        seed: String,
    },
    /// Run N competing CMM agents trading real UM/USDC on penumbra2-testnet.
    Arena {
        #[clap(long, default_value = "http://10.7.0.220:26657")]
        rpc: String,
        #[clap(long)]
        treasury_seed: String,
        #[clap(long, default_value_t = 8)]
        agents: usize,
        #[clap(long, default_value_t = 8)]
        rounds: usize,
        #[clap(long, default_value_t = 3)]
        levels: usize,
        #[clap(long)]
        weights: Option<PathBuf>,
        #[clap(long, default_value_t = 40.0)]
        base_fee_bps: f64,
        #[clap(long, default_value_t = 0.455)]
        start_mid: f64,
        /// Sleep between rounds in milliseconds (0 = no sleep).
        #[clap(long, default_value_t = 0)]
        round_sleep_ms: u64,
        /// Base asset denomination (e.g. `upenumbra` or `TAZ`).
        #[clap(long, default_value = "upenumbra")]
        base_denom: String,
        /// Base asset display decimals (6 for UM, 8 for TAZ/BTC.test).
        #[clap(long, default_value_t = 6)]
        base_decimals: u32,
        /// Minimum display price bound for quoting & CMM inventory curve.
        #[clap(long, default_value_t = 0.20)]
        range_min: f64,
        /// Maximum display price bound for quoting & CMM inventory curve.
        #[clap(long, default_value_t = 2.00)]
        range_max: f64,
    },
    /// Ramp concurrent Ligerito agent provers to measure verification & TPS limits.
    TpsRamp {
        #[clap(long, default_value = "http://10.7.0.220:26657")]
        rpc: String,
        #[clap(long)]
        treasury_seed: String,
        #[clap(long, default_value = "4,8,16,32,64")]
        levels_csv: String,
        #[clap(long, default_value_t = 15)]
        stage_secs: u64,
        #[clap(long, default_value_t = 1800.0)]
        max_block_ms: f64,
        #[clap(long, default_value_t = 0.25)]
        max_err_rate: f64,
        #[clap(long)]
        weights: Option<PathBuf>,
        /// Transaction workload kind for `tps-ramp`: `lp` (2 DEX LP opens) or `transfer` (pure shielded PQ transfer).
        #[clap(long, default_value = "lp")]
        tx_kind: String,
    },
    /// Live Binance-anchored modgrad CMM market maker with cancel-replace LP ladders.
    BinanceMm {
        #[clap(long, default_value = "http://127.0.0.1:26657")]
        rpc: String,
        #[clap(long, default_value = "ZECETH")]
        binance_symbol: String,
        #[clap(long, default_value = "TAZ")]
        base_denom: String,
        #[clap(long, default_value_t = 8)]
        base_decimals: u32,
        #[clap(long, default_value = "ETH.sep")]
        quote_denom: String,
        #[clap(long, default_value_t = 6)]
        quote_decimals: u32,
        #[clap(long, default_value_t = 5)]
        levels: usize,
        #[clap(long, default_value_t = 3)]
        agents: usize,
        #[clap(long, default_value_t = 15.0)]
        base_fee_bps: f64,
        #[clap(long, default_value_t = 6)]
        poll_secs: u64,
        #[clap(long, default_value_t = 8.0)]
        reprice_bps: f64,
        #[clap(long, default_value_t = 45)]
        max_age_secs: u64,
        #[clap(long, default_value = "penumbra2-taz-seth-mm-v1")]
        seed: String,
        #[clap(long, default_value_t = 500.0)]
        seed_base: f64,
        #[clap(long, default_value_t = 200.0)]
        seed_quote: f64,
        #[clap(long)]
        weights: Option<PathBuf>,
    },
    /// Mine Ligerito PoW proofs against faucet.penumbra.fi (or direct pd RPC) and claim testnet funds.
    FaucetMine {
        #[clap(long, default_value = "https://faucet.penumbra.fi")]
        url: String,
        #[clap(long)]
        address: String,
        #[clap(long, default_value = "UM")]
        asset: String,
        #[clap(long, default_value_t = 3)]
        proofs: u64,
    },
    /// Run continuous competing neurosymbolic + heterogeneous bot zoo, P2P margin/lending/liquidations, and JSONL telemetry across testnet pairs.
    LiveMarket {
        #[clap(long, default_value = "http://127.0.0.1:26657")]
        rpc: String,
        #[clap(long, default_value = "http://127.0.0.1:3020")]
        veil_url: String,
        #[clap(long, default_value = "/var/lib/penumbra2-live-bots/nonces.json")]
        state_file: PathBuf,
        #[clap(long, default_value = "/var/lib/penumbra2-live-bots/zoo_telemetry.jsonl")]
        telemetry_file: PathBuf,
        #[clap(long, default_value = "penumbra2-live-arena-v1")]
        seed: String,
        #[clap(long)]
        weights: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, Deserialize)]
struct PqStatusDto {
    height: u64,
    #[allow(dead_code)]
    epoch: u64,
    #[allow(dead_code)]
    anchor_root: String,
    #[allow(dead_code)]
    note_count: u64,
    last_notarize_bytes: usize,
    last_finalize_bytes: usize,
    last_block_ms: f64,
    slot_ms: u64,
    last_block_tx_count: usize,
    qmdb_log_bytes: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct PqWitnessDto {
    anchor_root: String,
    epoch: u64,
    path_hex: String,
}

#[derive(Clone, Debug, Deserialize)]
struct MigrationMintDto {
    #[allow(dead_code)]
    channel: String,
    seq: u64,
    denom: String,
    amount: String,
    receiver: String,
    position: u64,
    #[allow(dead_code)]
    height: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct MigrateInfoDto {
    #[serde(default)]
    minted: Vec<MigrationMintDto>,
}

#[derive(Clone, Debug, Serialize)]
struct PqSubmitReq {
    tx_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap_recipient_pq_addr: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct PqSubmitResp {
    ok: bool,
    height: u64,
    #[allow(dead_code)]
    epoch: u64,
    first_output_pos: u64,
    #[allow(dead_code)]
    output_count: usize,
    block_ms: f64,
    #[allow(dead_code)]
    notarize_bytes: usize,
    #[allow(dead_code)]
    finalize_bytes: usize,
    error: Option<String>,
    #[serde(default)]
    swap_output_notes: Vec<DexMmRefundedDto>,
}

#[derive(Clone, Debug, Deserialize)]
struct DevnetPqFaucetResp {
    ok: bool,
    #[allow(dead_code)]
    denom: String,
    #[allow(dead_code)]
    amount: u64,
    position: u64,
    note_hex: String,
}

#[derive(Clone, Debug, Deserialize)]
struct DexMmRefundedDto {
    denom: String,
    #[allow(dead_code)]
    amount: u64,
    position: u64,
    note_hex: String,
}

#[derive(Clone, Debug, Deserialize)]
struct DexMmCloseResp {
    ok: bool,
    closed: usize,
    #[serde(default)]
    refunded: Vec<DexMmRefundedDto>,
}

#[derive(Clone, Debug, Deserialize)]
struct BinanceBookTickerDto {
    #[serde(rename = "bidPrice")]
    bid_price: String,
    #[serde(rename = "askPrice")]
    ask_price: String,
}

#[derive(Clone)]
struct PqClient {
    http: reqwest::Client,
    rpc: String,
}

impl PqClient {
    fn new(rpc: &str) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(128)
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self {
            http,
            rpc: rpc.trim_end_matches('/').to_string(),
        })
    }

    async fn status(&self) -> Result<PqStatusDto, String> {
        let url = format!("{}/status", self.rpc);
        self.http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("GET {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("GET {url} status: {e}"))?
            .json::<PqStatusDto>()
            .await
            .map_err(|e| format!("parse status: {e}"))
    }

    async fn migrate_minted(&self) -> Result<Vec<MigrationMintDto>, String> {
        let url = format!("{}/migrate/info", self.rpc);
        let dto = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("GET {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("GET {url} status: {e}"))?
            .json::<MigrateInfoDto>()
            .await
            .map_err(|e| format!("parse migrate/info: {e}"))?;
        Ok(dto.minted)
    }

    async fn witness(&self, pos: u64) -> Result<(Hash32, u64, MerklePath), String> {
        let url = format!("{}/witness/{pos}", self.rpc);
        let dto = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("GET {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("GET {url} status: {e}"))?
            .json::<PqWitnessDto>()
            .await
            .map_err(|e| format!("parse witness {pos}: {e}"))?;
        let anchor = hex32(&dto.anchor_root)?;
        let path_bytes = hex::decode(dto.path_hex.trim()).map_err(|e| format!("path hex: {e}"))?;
        let path: MerklePath = penumbra_pq_pool::postcard_from_bytes_exact(&path_bytes)
            .map_err(|e| format!("decode MerklePath: {e:?}"))?;
        Ok((anchor, dto.epoch, path))
    }

    async fn fetch_matching_witnesses(
        &self,
        pos_a: u64,
        pos_b: u64,
    ) -> Result<(Hash32, u64, MerklePath, MerklePath), String> {
        let (anc, ep, mut paths) = self.fetch_matching_witnesses_many(&[pos_a, pos_b]).await?;
        let pb = paths.pop().unwrap();
        let pa = paths.pop().unwrap();
        Ok((anc, ep, pa, pb))
    }

    async fn fetch_matching_witnesses_many(
        &self,
        positions: &[u64],
    ) -> Result<(Hash32, u64, Vec<MerklePath>), String> {
        if positions.is_empty() {
            let st = self.status().await?;
            return Ok((hex32(&st.anchor_root)?, st.epoch, Vec::new()));
        }
        for _ in 0..6 {
            let mut anchor: Option<Hash32> = None;
            let mut epoch = 0u64;
            let mut paths = Vec::with_capacity(positions.len());
            let mut matched = true;
            for &pos in positions {
                let (anc, ep, p) = self.witness(pos).await?;
                match anchor {
                    None => anchor = Some(anc),
                    Some(prev) if prev != anc => {
                        matched = false;
                        break;
                    }
                    _ => {}
                }
                epoch = epoch.max(ep);
                paths.push(p);
            }
            if matched {
                return Ok((anchor.unwrap(), epoch, paths));
            }
        }
        Err(format!(
            "witnesses {positions:?} failed to share an anchor across retries"
        ))
    }

    async fn devnet_pq_faucet(
        &self,
        recipient_pq_addr: &str,
        denom: &str,
        amount: u64,
    ) -> Result<(PqNote, u64), String> {
        let url = format!("{}/pq/devnet_faucet", self.rpc);
        let body = serde_json::json!({
            "recipient_pq_addr": recipient_pq_addr,
            "denom": denom,
            "amount": amount,
        });
        let resp: DevnetPqFaucetResp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("POST {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("POST {url} status: {e}"))?
            .json()
            .await
            .map_err(|e| format!("parse devnet_faucet resp: {e}"))?;
        if !resp.ok {
            return Err("devnet_faucet returned ok=false".to_string());
        }
        let note_bytes = hex::decode(resp.note_hex.trim()).map_err(|e| format!("note hex: {e}"))?;
        let note: PqNote = penumbra_pq_pool::postcard_from_bytes_exact(&note_bytes)
            .map_err(|e| format!("decode PqNote: {e:?}"))?;
        Ok((note, resp.position))
    }

    async fn dex_mm_close_and_refund(
        &self,
        recipient_pq_addr: &str,
        nonces: &[Hash32],
    ) -> Result<(usize, Vec<(String, PqNote, u64)>), String> {
        if nonces.is_empty() {
            return Ok((0, Vec::new()));
        }
        let url = format!("{}/dex/mm/close_and_refund", self.rpc);
        let nonces_hex: Vec<String> = nonces.iter().map(hex::encode).collect();
        let body = serde_json::json!({
            "recipient_pq_addr": recipient_pq_addr,
            "nonces_hex": nonces_hex,
        });
        let resp: DexMmCloseResp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("POST {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("POST {url} status: {e}"))?
            .json()
            .await
            .map_err(|e| format!("parse close_and_refund resp: {e}"))?;
        if !resp.ok {
            return Err("close_and_refund returned ok=false".to_string());
        }
        let mut out = Vec::with_capacity(resp.refunded.len());
        for r in resp.refunded {
            let note_bytes = hex::decode(r.note_hex.trim()).map_err(|e| format!("refund hex: {e}"))?;
            let note: PqNote = penumbra_pq_pool::postcard_from_bytes_exact(&note_bytes)
                .map_err(|e| format!("decode refund PqNote: {e:?}"))?;
            out.push((r.denom, note, r.position));
        }
        Ok((resp.closed, out))
    }

    async fn submit_tx(&self, tx: &PqTransaction) -> Result<PqSubmitResp, String> {
        self.submit_tx_with_swap_recipient(tx, None).await
    }

    async fn submit_tx_with_swap_recipient(
        &self,
        tx: &PqTransaction,
        swap_recipient: Option<&str>,
    ) -> Result<PqSubmitResp, String> {
        let tx_bytes = postcard::to_allocvec(tx).map_err(|e| format!("encode tx: {e:?}"))?;
        let url = format!("{}/submit_tx", self.rpc);
        let req = PqSubmitReq {
            tx_hex: hex::encode(tx_bytes),
            swap_recipient_pq_addr: swap_recipient.map(|s| s.to_string()),
        };
        self.http
            .post(&url)
            .json(&req)
            .send()
            .await
            .map_err(|e| format!("POST {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("POST {url} status: {e}"))?
            .json::<PqSubmitResp>()
            .await
            .map_err(|e| format!("parse submit resp: {e}"))
    }

    async fn fetch_book_touch(
        &self,
        veil_url: &str,
        base_sym: &str,
        quote_sym: &str,
    ) -> Result<(Option<f64>, Option<f64>, Option<f64>), String> {
        let url = format!(
            "{}/api/book/v2?baseAsset={base_sym}&quoteAsset={quote_sym}&levels=1",
            veil_url.trim_end_matches('/')
        );
        let dto: serde_json::Value = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| format!("GET {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("GET {url} status: {e}"))?
            .json()
            .await
            .map_err(|e| format!("parse book/v2: {e}"))?;
        let best_bid = dto.get("bestBid").and_then(|v| v.as_f64()).filter(|&x| x > 0.0);
        let best_ask = dto.get("bestAsk").and_then(|v| v.as_f64()).filter(|&x| x > 0.0);
        let mid = dto.get("mid").and_then(|v| v.as_f64()).filter(|&x| x > 0.0);
        Ok((best_bid, best_ask, mid))
    }

    async fn get_json(&self, path: &str) -> Result<serde_json::Value, String> {
        let url = format!("{}{}", self.rpc.trim_end_matches('/'), path);
        self.http
            .get(&url)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| format!("GET {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("GET {url} status: {e}"))?
            .json::<serde_json::Value>()
            .await
            .map_err(|e| format!("parse {url}: {e}"))
    }

    async fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        let url = format!("{}{}", self.rpc.trim_end_matches('/'), path);
        let resp = self
            .http
            .post(&url)
            .timeout(Duration::from_secs(15))
            .json(body)
            .send()
            .await
            .map_err(|e| format!("POST {url}: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("POST {url} HTTP {status}: {text}"));
        }
        serde_json::from_str(&text).map_err(|e| format!("parse {url}: {e} ({text})"))
    }

    async fn get_pq_solvency(&self) -> Result<serde_json::Value, String> {
        self.get_json("/pq/solvency").await
    }

    async fn get_margin_markets(&self) -> Result<serde_json::Value, String> {
        self.get_json("/margin/markets").await
    }

    async fn post_margin_offer(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.post_json("/margin/offer", body).await
    }

    async fn post_margin_open(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.post_json("/margin/open", body).await
    }

    async fn post_margin_close(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.post_json("/margin/close", body).await
    }

    async fn post_margin_challenge(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.post_json("/margin/challenge", body).await
    }

    async fn post_margin_respond(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.post_json("/margin/respond", body).await
    }

    async fn post_margin_sweep(&self, market_id: Option<&str>) -> Result<serde_json::Value, String> {
        let body = serde_json::json!({ "market_id": market_id });
        self.post_json("/margin/sweep", &body).await
    }

    async fn post_margin_auction_bid(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.post_json("/margin/auction/bid", body).await
    }

    async fn get_perps_markets(&self) -> Result<serde_json::Value, String> {
        self.get_json("/perps/markets").await
    }

    async fn post_perps_open(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.post_json("/perps/open", body).await
    }

    async fn post_perps_close(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.post_json("/perps/close", body).await
    }
}

fn hex32(s: &str) -> Result<Hash32, String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("hex32 decode: {e}"))?;
    raw.try_into()
        .map_err(|_| "expected 32-byte hex digest".to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AgentRole {
    CmmChamp,
    CmmMut,
    CmmTaker,
    StaticMaker,
    SwapTaker,
}

impl AgentRole {
    fn label(self) -> &'static str {
        match self {
            Self::CmmChamp => "CMM-CHAMP",
            Self::CmmMut => "CMM-MUT",
            Self::CmmTaker => "CMM-TAKER",
            Self::StaticMaker => "STATIC-MM",
            Self::SwapTaker => "SWAP-TAKER",
        }
    }
}

/// Shared live `UM/USDC` arena market state observed by all competing CMMs.
#[derive(Clone, Debug)]
struct ArenaBook {
    start_mid: f64,
    mid: f64,
    best_bid: f64,
    best_ask: f64,
    range_min: f64,
    range_max: f64,
    vol_ewma_bps: f64,
    flow_hist: VecDeque<(f64, bool)>, // (notional_usdc, is_buy_um)
    total_lp_positions: u64,
    total_swaps: u64,
}

impl ArenaBook {
    fn new(start_mid: f64, range_min: f64, range_max: f64) -> Self {
        Self {
            start_mid,
            mid: start_mid,
            best_bid: start_mid * 0.996,
            best_ask: start_mid * 1.004,
            range_min,
            range_max,
            vol_ewma_bps: 18.0,
            flow_hist: VecDeque::with_capacity(64),
            total_lp_positions: 0,
            total_swaps: 0,
        }
    }

    fn record_quote(&mut self, bid: f64, ask: f64, n_positions: u64) {
        if bid > 0.0 && ask > bid {
            self.best_bid = 0.7 * self.best_bid + 0.3 * bid;
            self.best_ask = 0.7 * self.best_ask + 0.3 * ask;
            self.mid = (0.5 * (self.best_bid + self.best_ask))
                .clamp(self.range_min * 1.05, self.range_max * 0.95);
        }
        self.total_lp_positions += n_positions;
    }

    fn record_swap(&mut self, is_buy_um: bool, notional_usdc: f64, impact_bps: f64) {
        let sign = if is_buy_um { 1.0 } else { -1.0 };
        let prev = self.mid;
        self.mid = (self.mid * (1.0 + sign * impact_bps * 1e-4))
            .clamp(self.range_min * 1.05, self.range_max * 0.95);
        let ret_bps = ((self.mid - prev) / prev).abs() * 10_000.0;
        self.vol_ewma_bps = 0.8 * self.vol_ewma_bps + 0.2 * ret_bps.max(5.0);
        self.flow_hist.push_back((notional_usdc, is_buy_um));
        while self.flow_hist.len() > 32 {
            self.flow_hist.pop_front();
        }
        self.total_swaps += 1;
    }

    fn flow_imbalance(&self) -> f64 {
        let mut buy = 0.0;
        let mut sell = 0.0;
        for &(ntl, is_buy) in &self.flow_hist {
            if is_buy {
                buy += ntl;
            } else {
                sell += ntl;
            }
        }
        let tot = buy + sell;
        if tot > 0.0 {
            (buy - sell) / tot
        } else {
            0.0
        }
    }

    fn build_obs(&self, agent_w: f64, target_w: f64) -> [f32; OBS_DIM] {
        let mut obs = [0.0f32; OBS_DIM];
        let spread_bps = if self.mid > 0.0 {
            (self.best_ask - self.best_bid) / self.mid * 10_000.0
        } else {
            40.0
        };
        let log_pos = (self.mid / self.range_min).ln() / (self.range_max / self.range_min).ln();
        let ret_from_start = (self.mid / self.start_mid).ln() * 100.0;
        let imb = self.flow_imbalance();
        let vol_f = (self.vol_ewma_bps / 50.0).clamp(0.0, 5.0);
        let inv_err = ((agent_w - target_w) / 0.05).clamp(-2.0, 2.0);
        obs[0] = log_pos.clamp(-0.2, 1.2) as f32;
        obs[1] = (ret_from_start * 0.25).clamp(-5.0, 5.0) as f32;
        obs[2] = (ret_from_start * 0.5).clamp(-5.0, 5.0) as f32;
        obs[3] = ret_from_start.clamp(-5.0, 5.0) as f32;
        obs[4] = ret_from_start.clamp(-5.0, 5.0) as f32;
        obs[5] = vol_f as f32;
        obs[6] = vol_f as f32;
        obs[7] = (vol_f * 0.8) as f32;
        obs[8] = (spread_bps / 20.0).clamp(0.0, 5.0) as f32;
        obs[9] = imb as f32;
        obs[10] = (imb * 0.5) as f32;
        obs[11] = imb as f32;
        obs[12] = imb as f32;
        obs[13] = agent_w.clamp(0.0, 1.0) as f32;
        obs[14] = target_w.clamp(0.0, 1.0) as f32;
        obs[15] = inv_err as f32;
        obs[33] = (imb * 0.5) as f32;
        obs[34] = (imb * 0.5) as f32;
        obs
    }
}

fn target_um_weight(mid: f64, range_min: f64, range_max: f64) -> f64 {
    if mid <= range_min {
        return 1.0;
    }
    if mid >= range_max {
        return 0.0;
    }
    let t = ((mid - range_min) / (range_max - range_min)).clamp(0.0, 1.0);
    (1.0 - t.powf(0.85)).clamp(0.0, 1.0)
}

fn load_base_weights(path: Option<&PathBuf>) -> Result<PortableCmmWeights, String> {
    if let Some(p) = path {
        let txt = std::fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        serde_json::from_str(&txt).map_err(|e| format!("parse {}: {e}", p.display()))
    } else {
        serde_json::from_str(DEFAULT_WEIGHTS_JSON).map_err(|e| format!("parse embedded weights: {e}"))
    }
}

fn load_weights_str(label: &str, json: &str) -> Result<PortableCmmWeights, String> {
    serde_json::from_str(json).map_err(|e| format!("parse {label} weights: {e}"))
}

/// Produce a deterministically perturbed `PortableCmmWeights` variant so competing
/// CMM agents exhibit distinct spread/skew/tilt behaviors on identical flow.
fn mutate_weights(base: &PortableCmmWeights, variant_idx: usize, sigma: f32) -> PortableCmmWeights {
    let mut w = base.clone();
    w.seed = base.seed.wrapping_add((variant_idx as u64 + 1).wrapping_mul(9_973));
    if variant_idx == 0 || sigma <= 0.0 {
        return w;
    }
    let mut rng_state: u64 =
        0x9e37_79b9_7f4a_7c15 ^ ((variant_idx as u64 + 1).wrapping_mul(0xbf58_476d_1ce4_e5b9));
    let mut next_signed = || -> f32 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let u = (rng_state >> 40) as f32 / ((1u64 << 24) as f32);
        (u * 2.0 - 1.0) * sigma
    };
    for (name, vals) in &mut w.tensors {
        if name == "mm.out.w" || name == "mm.out.b" || name == "mm.nlm2.w" || name.starts_with("mm.syn.") {
            for v in vals.iter_mut() {
                *v += next_signed();
            }
        }
    }
    w
}

#[derive(Clone, Debug, Default)]
struct AgentStats {
    txs_ok: u64,
    txs_err: u64,
    lp_opens: u64,
    swaps_sent: u64,
    prove_ms: Vec<f64>,
    proof_bytes_sum: u64,
    fee_bps_sum: f64,
    fee_bps_n: u64,
    um_deployed_lp: u64,
    usdc_deployed_lp: u64,
    um_swap_delta: i128,
    usdc_swap_delta: i128,
}

struct ArenaAgent {
    id: usize,
    name: String,
    role: AgentRole,
    spend_key: PqSpendKey,
    cmm: Option<CmmInference>,
    fee_tier_bps: f64,
    um_note: Option<(PqNote, u64)>,
    usdc_note: Option<(PqNote, u64)>,
    start_um: u64,
    start_usdc: u64,
    addr_idx: u32,
    nonce_seq: u64,
    stats: AgentStats,
}

impl ArenaAgent {
    fn new(
        id: usize,
        name: String,
        role: AgentRole,
        cmm: Option<CmmInference>,
        fee_tier_bps: f64,
    ) -> Self {
        let seed = blake3_hash(b"p2-arena-agent-seed", &(id as u64).to_le_bytes());
        Self {
            id,
            name,
            role,
            spend_key: PqSpendKey::from_seed(seed),
            cmm,
            fee_tier_bps,
            um_note: None,
            usdc_note: None,
            start_um: 0,
            start_usdc: 0,
            addr_idx: 0,
            nonce_seq: 0,
            stats: AgentStats::default(),
        }
    }

    fn next_rseed(&mut self, tag: &str) -> Hash32 {
        self.nonce_seq += 1;
        let payload = format!("{}:{}:{}:{}", self.id, tag, now_ms(), self.nonce_seq);
        blake3_hash(b"p2-arena-rseed", payload.as_bytes())
    }

    fn next_addr(&mut self) -> penumbra_pq_pool::PqAddress {
        self.addr_idx = self.addr_idx.wrapping_add(1);
        self.spend_key.address(self.addr_idx)
    }

    #[cfg(test)]
    fn build_fund_plan(&mut self, um_id: AssetId, usdc_id: AssetId, epoch: u64, um_amt: u64, usdc_amt: u64, seq_base: u64) -> (PqTransactionPlan, PqNote, PqNote) {
        let r_um = self.next_rseed("fund-um");
        let r_usdc = self.next_rseed("fund-usdc");
        let n_um = PqNote::new(um_id, um_amt, self.next_addr(), r_um);
        let n_usdc = PqNote::new(usdc_id, usdc_amt, self.next_addr(), r_usdc);
        let plan = PqTransactionPlan {
            epoch,
            spends: vec![],
            outputs: vec![n_um.clone(), n_usdc.clone()],
            swaps: vec![],
            external_flows: vec![
                ExternalValueFlow::IbcV1Mint {
                    channel_id: "channel-p2-arena".to_string(),
                    packet_seq: seq_base,
                    denom: "upenumbra".to_string(),
                    asset_id: um_id,
                    amount: um_amt,
                    sender: "p2-arena-funder".to_string(),
                },
                ExternalValueFlow::IbcV1Mint {
                    channel_id: "channel-p2-arena".to_string(),
                    packet_seq: seq_base + 1,
                    denom: NOBLE_USDC_DENOM.to_string(),
                    asset_id: usdc_id,
                    amount: usdc_amt,
                    sender: "p2-arena-funder".to_string(),
                },
            ],
        };
        (plan, n_um, n_usdc)
    }

    fn build_maker_lp_plan(
        &mut self,
        pair: &PairSpec,
        um_id: AssetId,
        usdc_id: AssetId,
        epoch: u64,
        um_in: (PqNote, u64),
        usdc_in: (PqNote, u64),
        mid: f64,
        levels: usize,
        half_spread_bps: f64,
        skew_bps: f64,
        bid_mult: f64,
        ask_mult: f64,
    ) -> Result<(PqTransactionPlan, PqNote, PqNote, f64, f64, u64, u64, u64), String> {
        let lvl = levels.clamp(1, 6);
        let min_base = (pair.base_unit / 100).max(1);
        let per_lvl_um = ((um_in.0.amount / 200).max(min_base * 5)).min(um_in.0.amount / (lvl as u64 + 1));
        let per_lvl_usdc = ((usdc_in.0.amount / 200).max(2 * pair.quote_unit)).min(usdc_in.0.amount / (lvl as u64 + 1));
        if per_lvl_um == 0 || per_lvl_usdc == 0 {
            return Err(format!("insufficient {}/USDC note balance for LP ladder", pair.base_symbol()));
        }

        let fee_bps = (half_spread_bps * 2.0).round().clamp(10.0, 250.0) as u32;
        let step_bps = (0.45 * half_spread_bps).max(6.0);
        let mut flows = Vec::with_capacity(lvl * 2);
        let mut um_used = 0u64;
        let mut usdc_used = 0u64;
        let mut best_bid = 0.0f64;
        let mut best_ask = f64::INFINITY;

        for i in 0..lvl {
            let dist = half_spread_bps + i as f64 * step_bps;
            let bid_px = (mid * (1.0 + (skew_bps - dist) * 1e-4)).max(pair.range_min).min(mid * 0.999);
            let ask_px = (mid * (1.0 + (skew_bps + dist) * 1e-4)).min(pair.range_max).max(mid * 1.001);
            if bid_px > best_bid { best_bid = bid_px; }
            if ask_px < best_ask { best_ask = ask_px; }

            let bid_usdc = ((per_lvl_usdc as f64 * bid_mult).round() as u64)
                .max(pair.quote_unit)
                .min(usdc_in.0.amount - usdc_used - pair.quote_unit);
            let ask_um = ((per_lvl_um as f64 * ask_mult).round() as u64)
                .max(min_base)
                .min(um_in.0.amount - um_used - min_base);

            let p_bid = (pair.raw_price(bid_px) * PRICE_SCALE).round().max(1.0) as u64;
            let p_ask = (pair.raw_price(ask_px) * PRICE_SCALE).round().max(1.0) as u64;
            let q = PRICE_SCALE as u64;

            flows.push(ExternalValueFlow::DexPositionOpen {
                asset_1: um_id,
                asset_2: usdc_id,
                r1: 0,
                r2: bid_usdc,
                p: p_bid,
                q,
                fee_bps,
                nonce: self.next_rseed("lp-bid"),
            });
            usdc_used += bid_usdc;

            flows.push(ExternalValueFlow::DexPositionOpen {
                asset_1: um_id,
                asset_2: usdc_id,
                r1: ask_um,
                r2: 0,
                p: p_ask,
                q,
                fee_bps,
                nonce: self.next_rseed("lp-ask"),
            });
            um_used += ask_um;
        }

        let um_change = PqNote::new(um_id, um_in.0.amount - um_used, self.next_addr(), self.next_rseed("chg-um"));
        let usdc_change = PqNote::new(usdc_id, usdc_in.0.amount - usdc_used, self.next_addr(), self.next_rseed("chg-usdc"));
        let plan = PqTransactionPlan {
            epoch,
            spends: vec![
                SpendPlan { note: um_in.0, position: um_in.1 },
                SpendPlan { note: usdc_in.0, position: usdc_in.1 },
            ],
            outputs: vec![um_change.clone(), usdc_change.clone()],
            swaps: vec![],
            external_flows: flows,
        };
        Ok((plan, um_change, usdc_change, best_bid, best_ask, um_used, usdc_used, fee_bps as u64))
    }

    fn build_swap_plan(
        &mut self,
        pair: &PairSpec,
        um_id: AssetId,
        usdc_id: AssetId,
        epoch: u64,
        um_in: (PqNote, u64),
        usdc_in: (PqNote, u64),
        mid: f64,
        is_buy_um: bool,
        clip_usdc: f64,
    ) -> Result<(PqTransactionPlan, PqNote, PqNote, f64, i128, i128), String> {
        let swap_cm = self.next_rseed("swap-cm");
        let raw_mid = pair.raw_price(mid);
        let min_base = (pair.base_unit / 100).max(1);
        let (d1, d2, l1, l2, um_out_amt, usdc_out_amt, um_delta, usdc_delta) = if is_buy_um {
            let spend_usdc = ((clip_usdc * pair.quote_unit as f64).round() as u64)
                .max(pair.quote_unit)
                .min(usdc_in.0.amount / 20);
            let recv_um = ((spend_usdc as f64 / raw_mid) * 0.996).round() as u64;
            (
                0u64,
                spend_usdc,
                recv_um,
                0u64,
                um_in.0.amount + recv_um,
                usdc_in.0.amount - spend_usdc,
                recv_um as i128,
                -(spend_usdc as i128),
            )
        } else {
            let spend_um = (((clip_usdc / mid) * pair.base_unit as f64).round() as u64)
                .max(min_base)
                .min(um_in.0.amount / 20);
            let recv_usdc = ((spend_um as f64 * raw_mid) * 0.996).round() as u64;
            (
                spend_um,
                0u64,
                0u64,
                recv_usdc,
                um_in.0.amount - spend_um,
                usdc_in.0.amount + recv_usdc,
                -(spend_um as i128),
                recv_usdc as i128,
            )
        };
        let n_um = PqNote::new(um_id, um_out_amt, self.next_addr(), self.next_rseed("sw-um"));
        let n_usdc = PqNote::new(usdc_id, usdc_out_amt, self.next_addr(), self.next_rseed("sw-usdc"));
        let plan = PqTransactionPlan {
            epoch,
            spends: vec![
                SpendPlan { note: um_in.0, position: um_in.1 },
                SpendPlan { note: usdc_in.0, position: usdc_in.1 },
            ],
            outputs: vec![n_um.clone(), n_usdc.clone()],
            swaps: vec![PqSwapBody {
                asset_1: um_id,
                asset_2: usdc_id,
                delta_1_i: d1,
                delta_2_i: d2,
                swap_commitment: swap_cm,
            }],
            external_flows: vec![ExternalValueFlow::DexSwapClaim {
                swap_commitment: swap_cm,
                asset_1: um_id,
                asset_2: usdc_id,
                lambda_1_i: l1,
                lambda_2_i: l2,
            }],
        };
        Ok((plan, n_um, n_usdc, clip_usdc, um_delta, usdc_delta))
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn treasury_key(seed: &str) -> PqSpendKey {
    PqSpendKey::from_seed(blake3_hash(b"p2-arena-treasury", seed.as_bytes()))
}

async fn fund_agents_from_treasury(
    client: &PqClient,
    treasury_seed: &str,
    agents: &mut [ArenaAgent],
    base_denom: &str,
    base_unit: u64,
    um_id: AssetId,
    usdc_id: AssetId,
    um_amt: u64,
    usdc_amt: u64,
) -> Result<(), String> {
    let t_sk = treasury_key(treasury_seed);
    let t_addr = t_sk.address(0);
    let recv = t_addr.to_penumbra2_string();
    let minted = client.migrate_minted().await?;

    let find_note = |want_denom: &str| -> Result<(PqNote, u64), String> {
        let entry = minted
            .iter()
            .find(|m| m.receiver == recv && m.denom == want_denom)
            .ok_or_else(|| format!("missing migrated {want_denom} note for treasury {recv}"))?;
        let amt = entry
            .amount
            .parse::<u64>()
            .map_err(|e| format!("parse migrated {want_denom} amount: {e}"))?;
        let note = penumbra_pq_pool::pool::migration_note(entry.seq, &entry.denom, amt, t_addr);
        Ok((note, entry.position))
    };

    let mut t_um = find_note(base_denom)?;
    let mut t_usdc = find_note(NOBLE_USDC_DENOM)?;
    let mut t_seq = 0u64;
    let total_agents = agents.len();
    let um_amt = if um_amt == 0 {
        (t_um.0.amount.saturating_mul(8) / 10) / total_agents.max(1) as u64
    } else {
        um_amt
    };
    let usdc_amt = if usdc_amt == 0 {
        (t_usdc.0.amount.saturating_mul(8) / 10) / total_agents.max(1) as u64
    } else {
        usdc_amt
    };
    let chunk_size = 8usize;

    for start in (0..total_agents).step_by(chunk_size) {
        let end = (start + chunk_size).min(total_agents);
        let n_chunk = end - start;
        let need_um = um_amt.saturating_mul(n_chunk as u64);
        let need_usdc = usdc_amt.saturating_mul(n_chunk as u64);
        if t_um.0.amount < need_um || t_usdc.0.amount < need_usdc {
            return Err(format!(
                "treasury balance too low for chunk {start}..{end}: have {} UM / {} USDC, need {} / {}",
                t_um.0.amount, t_usdc.0.amount, need_um, need_usdc
            ));
        }

        let mut outputs = Vec::with_capacity(n_chunk * 2 + 2);
        let mut agent_notes = Vec::with_capacity(n_chunk);
        for ag in &mut agents[start..end] {
            let n_um = PqNote::new(um_id, um_amt, ag.next_addr(), ag.next_rseed("tr-um"));
            let n_usdc = PqNote::new(usdc_id, usdc_amt, ag.next_addr(), ag.next_rseed("tr-usdc"));
            outputs.push(n_um.clone());
            outputs.push(n_usdc.clone());
            agent_notes.push((n_um, n_usdc));
        }
        t_seq += 1;
        let chg_um = PqNote::new(
            um_id,
            t_um.0.amount - need_um,
            t_addr,
            blake3_hash(b"p2-arena-tr-chg", format!("{treasury_seed}:um:{t_seq}").as_bytes()),
        );
        let chg_usdc = PqNote::new(
            usdc_id,
            t_usdc.0.amount - need_usdc,
            t_addr,
            blake3_hash(b"p2-arena-tr-chg", format!("{treasury_seed}:usdc:{t_seq}").as_bytes()),
        );
        let chg_um_idx = outputs.len() as u64;
        outputs.push(chg_um.clone());
        let chg_usdc_idx = outputs.len() as u64;
        outputs.push(chg_usdc.clone());

        let (anchor, ep, w_um, w_usdc) = client.fetch_matching_witnesses(t_um.1, t_usdc.1).await?;
        let plan = PqTransactionPlan {
            epoch: ep,
            spends: vec![
                SpendPlan { note: t_um.0.clone(), position: t_um.1 },
                SpendPlan { note: t_usdc.0.clone(), position: t_usdc.1 },
            ],
            outputs,
            swaps: vec![],
            external_flows: vec![],
        };
        let sk_clone = t_sk.clone();
        let (tx, _pm) = tokio::task::spawn_blocking(move || {
            let prover = PqTxProver::new();
            prover.prove_tx_with_witnesses(&plan, anchor, &[w_um, w_usdc], &sk_clone)
        })
        .await
        .map_err(|e| format!("join treasury split: {e}"))?
        .map_err(|e| format!("prove treasury split: {e:?}"))?;

        let resp = client.submit_tx(&tx).await?;
        if !resp.ok {
            return Err(format!(
                "treasury split {start}..{end} rejected: {}",
                resp.error.unwrap_or_else(|| "unknown".into())
            ));
        }
        for (offset, (n_um, n_usdc)) in agent_notes.into_iter().enumerate() {
            let ag = &mut agents[start + offset];
            ag.um_note = Some((n_um, resp.first_output_pos + (offset as u64) * 2));
            ag.usdc_note = Some((n_usdc, resp.first_output_pos + (offset as u64) * 2 + 1));
            ag.start_um = um_amt;
            ag.start_usdc = usdc_amt;
        }
        t_um = (chg_um, resp.first_output_pos + chg_um_idx);
        t_usdc = (chg_usdc, resp.first_output_pos + chg_usdc_idx);
    }
    println!(
        "Funded {total_agents} PQ agents via shielded Treasury split ({:.2} {base_denom} + {} USDC each, 0 privileged mints)",
        um_amt as f64 / base_unit as f64,
        usdc_amt / UNIT
    );
    Ok(())
}

async fn run_arena(
    rpc: &str,
    treasury_seed: &str,
    n_agents: usize,
    rounds: usize,
    levels: usize,
    weights_path: Option<PathBuf>,
    base_fee_bps: f64,
    start_mid: f64,
    round_sleep_ms: u64,
    pair: PairSpec,
) -> Result<(), String> {
    let client = PqClient::new(rpc)?;
    let st0 = client.status().await?;
    let sym = pair.base_symbol().to_string();
    println!(
        "=== Penumbra v2 Multi-CMM {sym}/USDC Arena ===\nRPC: {rpc} | start height={} | slot={}ms | last_block={:.1}ms | agents={} | rounds={} | levels={} | range=[{:.2}, {:.2}]",
        st0.height, st0.slot_ms, st0.last_block_ms, n_agents, rounds, levels, pair.range_min, pair.range_max
    );

    let base_w = load_base_weights(weights_path.as_ref())?;
    let um_id = asset_id_from_denom(&pair.base_denom);
    let usdc_id = asset_id_from_denom(NOBLE_USDC_DENOM);
    let book = Arc::new(Mutex::new(ArenaBook::new(start_mid, pair.range_min, pair.range_max)));

    let mut agents = Vec::with_capacity(n_agents);
    for i in 0..n_agents {
        let fee_choices = [20.0, 35.0, 50.0, 75.0];
        let fee_pick = fee_choices[(i / 4 + i) % fee_choices.len()];
        let (role, name, cmm, fee) = if i == 0 {
            (
                AgentRole::CmmChamp,
                "cmm-champ-0".to_string(),
                Some(CmmInference::from_weights(base_w.clone())?),
                base_fee_bps,
            )
        } else if i % 4 == 1 {
            (
                AgentRole::CmmMut,
                format!("cmm-mut-{i}"),
                Some(CmmInference::from_weights(mutate_weights(&base_w, i, 0.06))?),
                fee_pick,
            )
        } else if i % 4 == 2 {
            (
                AgentRole::StaticMaker,
                format!("static-mm-{i}"),
                None,
                fee_pick,
            )
        } else if i % 4 == 3 {
            (
                AgentRole::CmmTaker,
                format!("cmm-taker-{i}"),
                Some(CmmInference::from_weights(mutate_weights(&base_w, i, 0.08))?),
                base_fee_bps,
            )
        } else {
            (
                AgentRole::SwapTaker,
                format!("swap-taker-{i}"),
                Some(CmmInference::from_weights(mutate_weights(&base_w, i, 0.12))?),
                base_fee_bps,
            )
        };
        agents.push(ArenaAgent::new(i, name, role, cmm, fee));
    }

    fund_agents_from_treasury(
        &client,
        treasury_seed,
        &mut agents,
        &pair.base_denom,
        pair.base_unit,
        um_id,
        usdc_id,
        0,
        0,
    )
    .await?;

    let mut max_block_ms = 0.0f64;
    let mut all_prove_ms = Vec::new();
    let mut all_proof_bytes = 0u64;
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut total_lp_opened = 0u64;
    let mut total_swaps_routed = 0u64;
    let mut min_mid = start_mid;
    let mut max_mid = start_mid;
    let mut global_peak_same_blk = 0usize;

    let mut r = 0usize;
    while rounds == 0 || r < rounds {
        let t_round = Instant::now();
        let (mid_now, book_snap_vol, book_imb) = {
            let b = book.lock().unwrap();
            (b.mid, b.vol_ewma_bps, b.flow_imbalance())
        };

        let mut tasks = Vec::with_capacity(agents.len());
        let mut round_meta = Vec::with_capacity(agents.len());

        for (i, ag) in agents.iter_mut().enumerate() {
            let (Some(um_n), Some(usdc_n)) = (ag.um_note.clone(), ag.usdc_note.clone()) else {
                continue;
            };
            let eq_usdc = (um_n.0.amount as f64 / pair.base_unit as f64) * mid_now
                + (usdc_n.0.amount as f64 / pair.quote_unit as f64);
            let agent_w = if eq_usdc > 0.0 {
                (um_n.0.amount as f64 / pair.base_unit as f64) * mid_now / eq_usdc
            } else {
                0.5
            };
            let tw = target_um_weight(mid_now, pair.range_min, pair.range_max);
            let obs = {
                let b = book.lock().unwrap();
                b.build_obs(agent_w, tw)
            };

            let (half_sp, skew, bid_m, ask_m, taker_act) = if let Some(ref mut cmm) = ag.cmm {
                let dec = cmm.step(&obs);
                let h = (0.5 * ag.fee_tier_bps * dec.spread_mult).clamp(5.0, 125.0);
                let sk = (dec.skew_frac * h).clamp(-h, h);
                (h, sk, dec.bid_mult, dec.ask_mult, dec.taker_action)
            } else {
                let h = (0.5 * ag.fee_tier_bps + 0.25 * book_snap_vol).clamp(5.0, 125.0);
                let sk = (-(agent_w - tw) * 180.0 + book_imb * 8.0).clamp(-h, h);
                (h, sk, 1.0, 1.0, TakerAction::Hold)
            };

            let do_swap = match ag.role {
                AgentRole::SwapTaker => true,
                AgentRole::CmmTaker => taker_act != TakerAction::Hold || (r % 2 == 1),
                _ => false,
            };

            let cli = client.clone();
            let sk = ag.spend_key.clone();
            let role = ag.role;
            let (plan, out_um, out_usdc, is_swap, swap_buy, swap_ntl, lp_bid, lp_ask, lp_um, lp_usdc, fee_bps) =
                if do_swap {
                    let is_buy = match taker_act {
                        TakerAction::TakeBuy => true,
                        TakerAction::TakeSell => false,
                        TakerAction::Hold => (r + i) % 2 == 0,
                    };
                    let clip = 50.0 + ((r * 17 + i * 29) % 100) as f64;
                    let (pl, nu, nc, ntl, _du, _dc) = ag.build_swap_plan(
                        &pair, um_id, usdc_id, 0, um_n.clone(), usdc_n.clone(), mid_now, is_buy, clip,
                    )?;
                    (pl, nu, nc, true, is_buy, ntl, 0.0, 0.0, 0, 0, 0)
                } else {
                    let (pl, nu, nc, bb, ba, lu, lc, fb) = ag.build_maker_lp_plan(
                        &pair, um_id, usdc_id, 0, um_n.clone(), usdc_n.clone(), mid_now, levels, half_sp, skew, bid_m, ask_m,
                    )?;
                    (pl, nu, nc, false, false, 0.0, bb, ba, lu, lc, fb)
                };

            let um_pos = um_n.1;
            let usdc_pos = usdc_n.1;
            round_meta.push((i, is_swap, swap_buy, swap_ntl, lp_bid, lp_ask, lp_um, lp_usdc, fee_bps, role));
            tasks.push(tokio::spawn(async move {
                let (anchor, ep, w_um, w_usdc) = cli.fetch_matching_witnesses(um_pos, usdc_pos).await?;
                let mut plan = plan;
                plan.epoch = ep;
                let (tx, pm) = tokio::task::spawn_blocking(move || {
                    let prover = PqTxProver::new();
                    prover.prove_tx_with_witnesses(&plan, anchor, &[w_um, w_usdc], &sk)
                })
                .await
                .map_err(|e| format!("join prove: {e}"))?
                .map_err(|e| format!("prove tx: {e:?}"))?;
                let resp = cli.submit_tx(&tx).await?;
                Ok::<_, String>((i, resp, out_um, out_usdc, pm.prove_ms, pm.proof_bytes))
            }));
        }

        let mut r_ok = 0u64;
        let mut r_err = 0u64;
        let mut r_lps = 0u64;
        let mut r_swaps = 0u64;
        let mut r_max_blk = 0.0f64;
        let mut r_height = 0u64;
        let mut blk_counts: BTreeMap<u64, usize> = BTreeMap::new();

        for (task, meta) in tasks.into_iter().zip(round_meta.into_iter()) {
            let (i, is_swap, swap_buy, swap_ntl, lp_bid, lp_ask, lp_um, lp_usdc, fee_bps, _role) = meta;
            match task.await {
                Ok(Ok((idx, resp, out_um, out_usdc, prove_ms, proof_bytes))) => {
                    agents[idx].stats.prove_ms.push(prove_ms);
                    agents[idx].stats.proof_bytes_sum += proof_bytes as u64;
                    if all_prove_ms.len() >= 1000 {
                        all_prove_ms.clear();
                    }
                    all_prove_ms.push(prove_ms);
                    all_proof_bytes += proof_bytes as u64;
                    if resp.ok {
                        agents[idx].um_note = Some((out_um, resp.first_output_pos));
                        agents[idx].usdc_note = Some((out_usdc, resp.first_output_pos + 1));
                        agents[idx].stats.txs_ok += 1;
                        r_ok += 1;
                        total_ok += 1;
                        *blk_counts.entry(resp.height).or_insert(0) += 1;
                        r_height = r_height.max(resp.height);
                        r_max_blk = r_max_blk.max(resp.block_ms);
                        max_block_ms = max_block_ms.max(resp.block_ms);
                        let mut b = book.lock().unwrap();
                        if is_swap {
                            agents[idx].stats.swaps_sent += 1;
                            r_swaps += 1;
                            total_swaps_routed += 1;
                            if swap_buy {
                                agents[idx].stats.um_swap_delta += ((swap_ntl / mid_now) * pair.base_unit as f64) as i128;
                                agents[idx].stats.usdc_swap_delta -= (swap_ntl * pair.quote_unit as f64) as i128;
                            } else {
                                agents[idx].stats.um_swap_delta -= ((swap_ntl / mid_now) * pair.base_unit as f64) as i128;
                                agents[idx].stats.usdc_swap_delta += (swap_ntl * pair.quote_unit as f64) as i128;
                            }
                            b.record_swap(swap_buy, swap_ntl, 12.0 + (swap_ntl * 0.25));
                        } else {
                            let lp_n = (levels.clamp(1, 6) * 2) as u64;
                            agents[idx].stats.lp_opens += lp_n;
                            r_lps += lp_n;
                            total_lp_opened += lp_n;
                            agents[idx].stats.fee_bps_sum += fee_bps as f64;
                            agents[idx].stats.fee_bps_n += 1;
                            agents[idx].stats.um_deployed_lp += lp_um;
                            agents[idx].stats.usdc_deployed_lp += lp_usdc;
                            b.record_quote(lp_bid, lp_ask, lp_n);
                        }
                    } else {
                        agents[idx].stats.txs_err += 1;
                        r_err += 1;
                        total_err += 1;
                        eprintln!("  [round {r} agent {idx}] rejected: {:?}", resp.error);
                    }
                }
                Ok(Err(e)) => {
                    agents[i].stats.txs_err += 1;
                    r_err += 1;
                    total_err += 1;
                    eprintln!("  [round {r} agent {i}] err: {e}");
                }
                Err(e) => {
                    agents[i].stats.txs_err += 1;
                    r_err += 1;
                    total_err += 1;
                    eprintln!("  [round {r} agent {i}] panic: {e}");
                }
            }
        }

        let (b_bid, b_mid, b_ask) = {
            let b = book.lock().unwrap();
            (b.best_bid, b.mid, b.best_ask)
        };
        if b_mid < min_mid { min_mid = b_mid; }
        if b_mid > max_mid { max_mid = b_mid; }
        let same_blk_max = blk_counts.values().copied().max().unwrap_or(0);
        if same_blk_max > global_peak_same_blk { global_peak_same_blk = same_blk_max; }
        let round_label = if rounds == 0 { "inf".to_string() } else { rounds.to_string() };
        println!(
            "Round {:>2}/{round_label} | h={r_height} | ok={r_ok}/{n_agents} (same_blk_max={same_blk_max}) err={r_err} | LPs={r_lps} swaps={r_swaps} | max_blk={r_max_blk:.1}ms | b/m/a=${b_bid:.4}/${b_mid:.4}/${b_ask:.4} | wall={:.2}s",
            r + 1,
            t_round.elapsed().as_secs_f64()
        );
        if agents.first().map_or(false, |ag| ag.stats.prove_ms.len() > 200) {
            for ag in &mut agents {
                ag.stats.prove_ms.clear();
            }
        }
        r = r.wrapping_add(1);
        if round_sleep_ms > 0 {
            tokio::time::sleep(Duration::from_millis(round_sleep_ms)).await;
        }
    }

    let st1 = client.status().await?;
    let end_mid = book.lock().unwrap().mid;
    all_prove_ms.sort_by(|a, b| a.total_cmp(b));
    println!("\n=== Competing CMM Leaderboard ({sym}/USDC ${start_mid:.4} -> ${end_mid:.4}) ===");
    println!(
        "{:<13} | {:<10} | {:>7} | {:>4} | {:>5} | {:>8} | {:>12} | {:>7} | {:>9}",
        "Agent", "Role", "Ok/Err", "LPs", "Swaps", "AvgFee", "Prove p50/95", "AvgKB", "LP Base/$"
    );
    println!("{}", "-".repeat(102));
    for ag in &mut agents {
        ag.stats.prove_ms.sort_by(|a, b| a.total_cmp(b));
        let p50 = percentile(&ag.stats.prove_ms, 0.50);
        let p95 = percentile(&ag.stats.prove_ms, 0.95);
        let n_p = ag.stats.prove_ms.len().max(1) as f64;
        let avg_kb = (ag.stats.proof_bytes_sum as f64 / n_p) / 1024.0;
        let avg_fee = if ag.stats.fee_bps_n > 0 {
            format!("{:.1}bp", ag.stats.fee_bps_sum / ag.stats.fee_bps_n as f64)
        } else {
            "—".into()
        };
        println!(
            "{:<13} | {:<10} | {:>3}/{:<3} | {:>4} | {:>5} | {:>8} | {:>5.1}/{:<6.1} | {:>6.1}K | {:.0}/{:.0}",
            ag.name,
            ag.role.label(),
            ag.stats.txs_ok,
            ag.stats.txs_err,
            ag.stats.lp_opens,
            ag.stats.swaps_sent,
            avg_fee,
            p50,
            p95,
            avg_kb,
            ag.stats.um_deployed_lp as f64 / pair.base_unit as f64,
            ag.stats.usdc_deployed_lp as f64 / pair.quote_unit as f64,
        );
    }

    println!(
        "\nPrice & Liquidity Summary: mid ${start_mid:.4} -> ${end_mid:.4} (min ${min_mid:.4} / max ${max_mid:.4}) | LP positions opened: {total_lp_opened} | batch swaps routed: {total_swaps_routed} | peak txs/block: {global_peak_same_blk}"
    );
    println!(
        "Totals: ok={total_ok} err={total_err} | prove p50={:.1}ms p95={:.1}ms p99={:.1}ms | avg_proof={:.1} KB | max_block={max_block_ms:.1}ms / {}ms slot",
        percentile(&all_prove_ms, 0.50),
        percentile(&all_prove_ms, 0.95),
        percentile(&all_prove_ms, 0.99),
        (all_proof_bytes as f64 / all_prove_ms.len().max(1) as f64) / 1024.0,
        st1.slot_ms
    );
    println!(
        "Node delta: height {} -> {} (+{}) | notarize={} B | finalize={} B | qmdb_log={} B",
        st0.height, st1.height, st1.height.saturating_sub(st0.height),
        st1.last_notarize_bytes, st1.last_finalize_bytes, st1.qmdb_log_bytes
    );
    Ok(())
}

async fn run_tps_ramp(
    rpc: &str,
    treasury_seed: &str,
    levels_csv: &str,
    stage_secs: u64,
    max_block_ms: f64,
    max_err_rate: f64,
    tx_kind: &str,
) -> Result<(), String> {
    let pure_transfer = match tx_kind {
        "lp" => false,
        "transfer" => true,
        other => return Err(format!("invalid --tx-kind {other:?}; expected 'lp' or 'transfer'")),
    };
    let client = PqClient::new(rpc)?;
    let stages: Vec<usize> = levels_csv
        .split(',')
        .filter_map(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .collect();
    if stages.is_empty() {
        return Err("levels-csv has no valid worker counts".into());
    }
    let st0 = client.status().await?;
    println!(
        "=== Penumbra v2 Ligerito Verification & TPS Ceiling Ramp ===\nRPC: {rpc} | start height={} | slot={}ms | tx_kind={tx_kind} | stages={stages:?} | stage={}s | safety: block<{max_block_ms:.0}ms, err<{:.0}%",
        st0.height, st0.slot_ms, stage_secs, max_err_rate * 100.0
    );
    let max_workers = *stages.iter().max().unwrap();
    let um_id = asset_id_from_denom("upenumbra");
    let usdc_id = asset_id_from_denom(NOBLE_USDC_DENOM);

    // Pre-fund enough independent PQ wallets for the max stage (each worker owns its own UTXO chain).
    let mut pool_agents: Vec<ArenaAgent> = (0..max_workers)
        .map(|i| ArenaAgent::new(i + 1000, format!("tps-{i}"), AgentRole::StaticMaker, None, 40.0))
        .collect();
    let per_um = (350_000 * UNIT) / max_workers.max(1) as u64;
    let per_usdc = (350_000 * UNIT) / max_workers.max(1) as u64;
    fund_agents_from_treasury(&client, treasury_seed, &mut pool_agents, "upenumbra", UNIT, um_id, usdc_id, per_um, per_usdc).await?;

    println!(
        "\n{:>7} | {:>6} | {:>5} | {:>7} | {:>7} | {:>9} | {:>12} | {:>6} | {:>13} | {:>8} | {:>9}",
        "Workers", "Ok", "Err", "Elapsed", "TPS", "PeakTx/Bk", "Prove p50/95", "AvgKB", "BlkMs avg/max", "SlotUtil", "QMDB_Log"
    );
    println!("{}", "-".repeat(126));

    for &workers in &stages {
        let stop_at = Instant::now() + Duration::from_secs(stage_secs);
        let t_stage = Instant::now();
        let active: Vec<ArenaAgent> = pool_agents.drain(..workers).collect();

        // Spawn a background /status sampler during the stage to capture real pd block latency & peak tx/block.
        let sample_cli = client.clone();
        let sample_stop = stop_at;
        let sampler = tokio::spawn(async move {
            let mut last_h = 0u64;
            let mut blk_ms = Vec::new();
            let mut peak_tx = 0usize;
            let mut last_notarize = 0usize;
            let mut last_qmdb = 0u64;
            while Instant::now() < sample_stop + Duration::from_secs(2) {
                if let Ok(s) = sample_cli.status().await {
                    if s.height != last_h {
                        last_h = s.height;
                        if s.last_block_tx_count > 0 {
                            blk_ms.push(s.last_block_ms);
                            peak_tx = peak_tx.max(s.last_block_tx_count);
                        }
                        last_notarize = s.last_notarize_bytes;
                        last_qmdb = s.qmdb_log_bytes;
                    }
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            (blk_ms, peak_tx, last_notarize, last_qmdb)
        });

        let mut handles = Vec::with_capacity(workers);
        for (idx, mut ag) in active.into_iter().enumerate() {
            let cli = client.clone();
            let stagger_ms = (idx as u64 * st0.slot_ms) / workers.max(1) as u64;
            handles.push(tokio::spawn(async move {
                let mut ok = 0u64;
                let mut err = 0u64;
                let mut prove_ms = Vec::new();
                let mut proof_bytes = 0u64;
                let mut max_blk = 0.0f64;

                if stagger_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(stagger_ms)).await;
                }

                while Instant::now() < stop_at {
                    let (Some(um_n), Some(usdc_n)) = (ag.um_note.clone(), ag.usdc_note.clone()) else {
                        err += 1;
                        break;
                    };
                    let plan_res = if pure_transfer {
                        let out_um = PqNote::new(
                            um_id,
                            um_n.0.amount,
                            ag.spend_key.address(0),
                            ag.next_rseed("xfer-um"),
                        );
                        let out_usdc = PqNote::new(
                            usdc_id,
                            usdc_n.0.amount,
                            ag.spend_key.address(0),
                            ag.next_rseed("xfer-usdc"),
                        );
                        Ok((
                            PqTransactionPlan {
                                epoch: 0,
                                spends: vec![
                                    SpendPlan { note: um_n.0.clone(), position: um_n.1 },
                                    SpendPlan { note: usdc_n.0.clone(), position: usdc_n.1 },
                                ],
                                outputs: vec![out_um.clone(), out_usdc.clone()],
                                swaps: vec![],
                                external_flows: vec![],
                            },
                            out_um,
                            out_usdc,
                        ))
                    } else {
                        let um_pair = PairSpec::um_usdc();
                        ag.build_maker_lp_plan(
                            &um_pair, um_id, usdc_id, 0, um_n.clone(), usdc_n.clone(), 0.455, 1, 20.0, 0.0, 1.0, 1.0,
                        )
                        .map(|(plan, out_um, out_usdc, _, _, _, _, _)| (plan, out_um, out_usdc))
                    };
                    let Ok((mut plan, out_um, out_usdc)) = plan_res else {
                        err += 1;
                        break;
                    };
                    let (anchor, ep, w_um, w_usdc) = match cli.fetch_matching_witnesses(um_n.1, usdc_n.1).await {
                        Ok(x) => x,
                        Err(_) => {
                            err += 1;
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                    };
                    plan.epoch = ep;
                    let sk = ag.spend_key.clone();
                    let prove_res = tokio::task::spawn_blocking(move || {
                        let prover = PqTxProver::new();
                        prover.prove_tx_with_witnesses(&plan, anchor, &[w_um, w_usdc], &sk)
                    })
                    .await;
                    let (tx, pm) = match prove_res {
                        Ok(Ok(x)) => x,
                        _ => {
                            err += 1;
                            continue;
                        }
                    };
                    prove_ms.push(pm.prove_ms);
                    proof_bytes += pm.proof_bytes as u64;
                    match cli.submit_tx(&tx).await {
                        Ok(resp) if resp.ok => {
                            ag.um_note = Some((out_um, resp.first_output_pos));
                            ag.usdc_note = Some((out_usdc, resp.first_output_pos + 1));
                            ok += 1;
                            max_blk = max_blk.max(resp.block_ms);
                        }
                        _ => {
                            err += 1;
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
                (ag, ok, err, prove_ms, proof_bytes, max_blk)
            }));
        }

        let mut st_ok = 0u64;
        let mut st_err = 0u64;
        let mut st_prove = Vec::new();
        let mut st_pbytes = 0u64;
        let mut st_max_blk = 0.0f64;
        let mut returned = Vec::with_capacity(workers);
        for h in handles {
            let (ag, ok, err, pms, pb, mb) = h.await.map_err(|e| format!("worker join: {e}"))?;
            returned.push(ag);
            st_ok += ok;
            st_err += err;
            st_prove.extend(pms);
            st_pbytes += pb;
            st_max_blk = st_max_blk.max(mb);
        }
        pool_agents.splice(0..0, returned);
        let elapsed = t_stage.elapsed().as_secs_f64().max(0.001);
        let (blk_ms, peak_tx, _notarize, qmdb_log) = sampler.await.unwrap_or_default();

        let blk_avg = if !blk_ms.is_empty() {
            blk_ms.iter().sum::<f64>() / blk_ms.len() as f64
        } else {
            0.0
        };
        let blk_max = blk_ms.iter().copied().fold(st_max_blk, f64::max);
        st_prove.sort_by(|a, b| a.total_cmp(b));
        let p50 = percentile(&st_prove, 0.50);
        let p95 = percentile(&st_prove, 0.95);
        let avg_kb = (st_pbytes as f64 / st_prove.len().max(1) as f64) / 1024.0;
        let tps = st_ok as f64 / elapsed;
        let slot_util = (blk_max / st0.slot_ms.max(1) as f64) * 100.0;
        let err_rate = st_err as f64 / (st_ok + st_err).max(1) as f64;

        println!(
            "{:>7} | {:>6} | {:>5} | {:>6.1}s | {:>7.2} | {:>9} | {:>5.1}/{:<6.1} | {:>5.1}K | {:>6.1}/{:<6.1} | {:>7.1}% | {:>9}",
            workers, st_ok, st_err, elapsed, tps, peak_tx, p50, p95, avg_kb, blk_avg, blk_max, slot_util, qmdb_log
        );

        if blk_max > max_block_ms {
            println!("Safety stop: block time {blk_max:.1}ms exceeded {max_block_ms:.0}ms ceiling.");
            break;
        }
        if err_rate > max_err_rate {
            println!("Safety stop: error rate {:.1}% exceeded {:.0}% ceiling.", err_rate * 100.0, max_err_rate * 100.0);
            break;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::TreasuryAddr { seed } => {
            println!("{}", treasury_key(&seed).address(0).to_penumbra2_string());
            Ok(())
        }
        Command::Arena {
            rpc,
            treasury_seed,
            agents,
            rounds,
            levels,
            weights,
            base_fee_bps,
            start_mid,
            round_sleep_ms,
            base_denom,
            base_decimals,
            range_min,
            range_max,
        } => {
            let base_unit = 10u64.checked_pow(base_decimals).ok_or_else(|| format!("invalid base_decimals: {base_decimals}"))?;
            let pair = PairSpec {
                base_denom,
                base_unit,
                quote_unit: UNIT,
                range_min,
                range_max,
            };
            run_arena(&rpc, &treasury_seed, agents, rounds, levels, weights, base_fee_bps, start_mid, round_sleep_ms, pair).await
        }
        Command::TpsRamp {
            rpc,
            treasury_seed,
            levels_csv,
            stage_secs,
            max_block_ms,
            max_err_rate,
            weights: _,
            tx_kind,
        } => run_tps_ramp(&rpc, &treasury_seed, &levels_csv, stage_secs, max_block_ms, max_err_rate, &tx_kind).await,
        Command::BinanceMm {
            rpc,
            binance_symbol,
            base_denom,
            base_decimals,
            quote_denom,
            quote_decimals,
            levels,
            agents,
            base_fee_bps,
            poll_secs,
            reprice_bps,
            max_age_secs,
            seed,
            seed_base,
            seed_quote,
            weights,
        } => {
            let base_unit = 10u64
                .checked_pow(base_decimals)
                .ok_or_else(|| format!("invalid base_decimals: {base_decimals}"))?;
            let quote_unit = 10u64
                .checked_pow(quote_decimals)
                .ok_or_else(|| format!("invalid quote_decimals: {quote_decimals}"))?;
            run_binance_mm(
                &rpc,
                &binance_symbol,
                &base_denom,
                base_unit,
                &quote_denom,
                quote_unit,
                levels,
                agents,
                base_fee_bps,
                poll_secs,
                reprice_bps,
                max_age_secs,
                &seed,
                seed_base,
                seed_quote,
                weights,
            )
            .await
        }
        Command::FaucetMine {
            url,
            address,
            asset,
            proofs,
        } => run_faucet_mine(&url, &address, &asset, proofs).await,
        Command::LiveMarket {
            rpc,
            veil_url,
            state_file,
            telemetry_file,
            seed,
            weights,
        } => {
            run_live_market(&rpc, &veil_url, &state_file, &telemetry_file, &seed, weights).await
        }
    }
}

async fn run_faucet_mine(
    url: &str,
    address: &str,
    asset: &str,
    proofs: u64,
) -> Result<(), String> {
    let base = url.trim_end_matches('/');
    let api_prefix = if base.contains(":26657") || base.contains("pq.penumbra2") {
        format!("{base}/faucet/pow")
    } else {
        format!("{base}/api/faucet")
    };
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("http client: {e}"))?;

    let challenge_url = format!("{api_prefix}/challenge");
    let ch: serde_json::Value = http
        .post(&challenge_url)
        .json(&serde_json::json!({ "address": address, "asset": asset }))
        .send()
        .await
        .map_err(|e| format!("POST {challenge_url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("POST {challenge_url} status: {e}"))?
        .json()
        .await
        .map_err(|e| format!("parse challenge: {e}"))?;

    let challenge_id = ch["challenge_id"]
        .as_str()
        .ok_or("missing challenge_id")?
        .to_string();
    let seed_hex = ch["seed_hex"].as_str().ok_or("missing seed_hex")?;
    let seed = hex32(seed_hex)?;
    let log_size = ch["log_size"].as_u64().ok_or("missing log_size")? as u32;
    let num_queries = ch["num_queries"].as_u64().ok_or("missing num_queries")? as usize;
    let grind_bits = ch["grind_bits"].as_u64().ok_or("missing grind_bits")? as u32;
    let max_proofs = ch["max_proofs"].as_u64().unwrap_or(proofs);
    let target = proofs.clamp(1, max_proofs);

    eprintln!(
        "[faucet-mine] challenge={challenge_id} asset={asset} target={target} log_size={log_size} q={num_queries} grind={grind_bits}"
    );
    let submit_url = format!("{api_prefix}/submit");
    for round in 0..target {
        let addr_owned = address.to_string();
        let t0 = Instant::now();
        let proof_bytes = tokio::task::spawn_blocking(move || {
            penumbra_pq_pool::faucet_pow::prove_faucet_pow(
                &seed,
                &addr_owned,
                round,
                log_size,
                num_queries,
                grind_bits,
            )
        })
        .await
        .map_err(|e| format!("prove join: {e}"))??;
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sub: serde_json::Value = http
            .post(&submit_url)
            .json(&serde_json::json!({
                "challenge_id": challenge_id,
                "round_index": round,
                "proof_hex": hex::encode(&proof_bytes),
            }))
            .send()
            .await
            .map_err(|e| format!("POST {submit_url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("POST {submit_url} status: {e}"))?
            .json()
            .await
            .map_err(|e| format!("parse submit: {e}"))?;
        eprintln!(
            "[faucet-mine] round={}/{target} proved={prove_ms:.1}ms verified={:.1}ms bytes={} credited={}",
            round + 1,
            sub["verify_ms"].as_f64().unwrap_or(0.0),
            proof_bytes.len(),
            sub["credited_display"].as_str().unwrap_or("")
        );
    }

    let claim_url = format!("{api_prefix}/claim");
    let receipt: serde_json::Value = http
        .post(&claim_url)
        .json(&serde_json::json!({ "challenge_id": challenge_id }))
        .send()
        .await
        .map_err(|e| format!("POST {claim_url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("POST {claim_url} status: {e}"))?
        .json()
        .await
        .map_err(|e| format!("parse claim: {e}"))?;
    println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
    Ok(())
}

const BINANCE_PRICE_SCALE: f64 = 100_000_000.0;

async fn fetch_binance_book_ticker(
    http: &reqwest::Client,
    symbol: &str,
) -> Result<(f64, f64, f64), String> {
    let urls = [
        format!("https://data-api.binance.vision/api/v3/ticker/bookTicker?symbol={symbol}"),
        format!("https://api.binance.com/api/v3/ticker/bookTicker?symbol={symbol}"),
    ];
    let mut last_err = String::new();
    for url in &urls {
        match http.get(url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<BinanceBookTickerDto>().await {
                Ok(dto) => {
                    let bid = dto.bid_price.parse::<f64>().unwrap_or(0.0);
                    let ask = dto.ask_price.parse::<f64>().unwrap_or(0.0);
                    if bid > 0.0 && ask >= bid {
                        return Ok((bid, ask, 0.5 * (bid + ask)));
                    }
                    last_err = format!("invalid prices from {url}: bid={bid} ask={ask}");
                }
                Err(e) => last_err = format!("parse {url}: {e}"),
            },
            Ok(resp) => last_err = format!("GET {url} status {}", resp.status()),
            Err(e) => last_err = format!("GET {url}: {e}"),
        }
    }
    Err(last_err)
}

struct BinanceMmAgent {
    id: usize,
    name: String,
    spend_key: PqSpendKey,
    cmm: CmmInference,
    fee_tier_bps: f64,
    species: MakerSpecies,
    base_notes: Vec<(PqNote, u64)>,
    quote_notes: Vec<(PqNote, u64)>,
    active_nonces: Vec<Hash32>,
    addr_idx: u32,
    nonce_seq: u64,
}

impl BinanceMmAgent {
    fn new(id: usize, seed: &str, name: String, cmm: CmmInference, fee_tier_bps: f64) -> Self {
        let sk_seed = blake3_hash(
            b"p2-binance-mm-agent-seed",
            format!("{seed}:{id}").as_bytes(),
        );
        Self {
            id,
            name,
            spend_key: PqSpendKey::from_seed(sk_seed),
            cmm,
            fee_tier_bps,
            species: MakerSpecies::CmmV4,
            base_notes: Vec::new(),
            quote_notes: Vec::new(),
            active_nonces: Vec::new(),
            addr_idx: 0,
            nonce_seq: 0,
        }
    }

    fn with_species(mut self, species: MakerSpecies) -> Self {
        self.species = species;
        self
    }

    fn primary_addr(&self) -> String {
        self.spend_key.address(0).to_penumbra2_string()
    }

    fn next_rseed(&mut self, tag: &str) -> Hash32 {
        self.nonce_seq += 1;
        blake3_hash(
            b"p2-binance-mm-rseed",
            format!("{}:{}:{}:{}", self.id, tag, now_ms(), self.nonce_seq).as_bytes(),
        )
    }

    fn next_addr(&mut self) -> penumbra_pq_pool::PqAddress {
        self.addr_idx = self.addr_idx.wrapping_add(1);
        self.spend_key.address(self.addr_idx)
    }

    fn total_base(&self) -> u64 {
        self.base_notes.iter().map(|(n, _)| n.amount).sum()
    }

    fn total_quote(&self) -> u64 {
        self.quote_notes.iter().map(|(n, _)| n.amount).sum()
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_binance_mm(
    rpc: &str,
    binance_symbol: &str,
    base_denom: &str,
    base_unit: u64,
    quote_denom: &str,
    quote_unit: u64,
    levels: usize,
    n_agents: usize,
    base_fee_bps: f64,
    poll_secs: u64,
    reprice_bps: f64,
    max_age_secs: u64,
    seed: &str,
    seed_base: f64,
    seed_quote: f64,
    weights_path: Option<PathBuf>,
) -> Result<(), String> {
    assert_no_unbacked_taz(base_denom)?;
    assert_no_unbacked_taz(quote_denom)?;
    let client = PqClient::new(rpc)?;
    let binance_http = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| format!("binance http client: {e}"))?;

    let (init_bid, init_ask, init_mid) = loop {
        match fetch_binance_book_ticker(&binance_http, binance_symbol).await {
            Ok(v) => break v,
            Err(e) => {
                eprintln!("[binance-mm] waiting for initial Binance {binance_symbol} ticker: {e}");
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    };
    let pair = PairSpec {
        base_denom: base_denom.to_string(),
        base_unit,
        quote_unit,
        range_min: init_mid * 0.55,
        range_max: init_mid * 1.65,
    };
    let base_id = asset_id_from_denom(base_denom);
    let quote_id = asset_id_from_denom(quote_denom);
    let seed_base_units = (seed_base * base_unit as f64).round().max(1.0) as u64;
    let seed_quote_units = (seed_quote * quote_unit as f64).round().max(1.0) as u64;
    let lvl = levels.clamp(1, 6);
    let n_agents = n_agents.clamp(1, 6);
    let base_w = load_base_weights(weights_path.as_ref())?;
    let mut book = ArenaBook::new(init_mid, pair.range_min, pair.range_max);
    book.best_bid = init_bid;
    book.best_ask = init_ask;

    println!(
        "[binance-mm] starting {base_denom}/{quote_denom} anchored to Binance {binance_symbol} \
         (init bid={init_bid:.6} ask={init_ask:.6} mid={init_mid:.6}) agents={n_agents} levels={lvl} \
         poll={poll_secs}s reprice={reprice_bps}bps max_age={max_age_secs}s"
    );

    let fee_mults = [1.0, 1.4, 2.0, 2.6, 3.2, 4.0];
    let mut agents = Vec::with_capacity(n_agents);
    for i in 0..n_agents {
        let sigma = if i == 0 { 0.0 } else { 0.04 * i as f32 };
        let cmm = CmmInference::from_weights(mutate_weights(&base_w, i, sigma))?;
        let fee_tier = base_fee_bps * fee_mults[i % fee_mults.len()];
        let name = if i == 0 {
            "cmm-champ-0".to_string()
        } else {
            format!("cmm-mut-{i}")
        };
        let mut ag = BinanceMmAgent::new(i, seed, name, cmm, fee_tier);
        let addr = ag.primary_addr();
        let (bn, bp) = client.devnet_pq_faucet(&addr, base_denom, seed_base_units).await?;
        let (qn, qp) = client.devnet_pq_faucet(&addr, quote_denom, seed_quote_units).await?;
        ag.base_notes.push((bn, bp));
        ag.quote_notes.push((qn, qp));
        println!(
            "[binance-mm] funded {} with {:.2} {base_denom} (pos {bp}) + {:.2} {quote_denom} (pos {qp})",
            ag.name,
            seed_base_units as f64 / base_unit as f64,
            seed_quote_units as f64 / quote_unit as f64,
        );
        agents.push(ag);
    }

    let mut last_quoted_mid: Option<f64> = None;
    let mut last_quote_at: Option<Instant> = None;
    let mut live_bid = init_bid;
    let mut live_ask = init_ask;
    let mut live_mid = init_mid;
    let mut cycle = 0u64;

    loop {
        if cycle > 0 {
            tokio::time::sleep(Duration::from_secs(poll_secs.max(2))).await;
            match fetch_binance_book_ticker(&binance_http, binance_symbol).await {
                Ok((b, a, m)) => {
                    let ret_bps = ((m - live_mid) / live_mid).abs() * 10_000.0;
                    book.best_bid = b;
                    book.best_ask = a;
                    book.mid = m;
                    book.vol_ewma_bps = 0.8 * book.vol_ewma_bps + 0.2 * ret_bps.max(3.0);
                    live_bid = b;
                    live_ask = a;
                    live_mid = m;
                }
                Err(e) => {
                    eprintln!("[binance-mm] transient Binance fetch warning: {e}");
                }
            }
        }

        let need_reprice = match (last_quoted_mid, last_quote_at) {
            (None, _) | (_, None) => true,
            (Some(prev_mid), Some(at)) => {
                let drift_bps = ((live_mid - prev_mid) / prev_mid).abs() * 10_000.0;
                drift_bps >= reprice_bps || at.elapsed().as_secs() >= max_age_secs
            }
        };

        if !need_reprice {
            cycle += 1;
            continue;
        }

        cycle += 1;
        let tw = target_um_weight(live_mid, pair.range_min, pair.range_max);

        for ag in &mut agents {
            let addr = ag.primary_addr();
            if !ag.active_nonces.is_empty() {
                let prev_base = ag.total_base();
                let prev_quote = ag.total_quote();
                match client.dex_mm_close_and_refund(&addr, &ag.active_nonces).await {
                    Ok((closed, refunded)) => {
                        ag.active_nonces.clear();
                        let mut ref_base = 0u64;
                        let mut ref_quote = 0u64;
                        for (denom, note, pos) in refunded {
                            if denom.eq_ignore_ascii_case(base_denom) {
                                ref_base += note.amount;
                                ag.base_notes.push((note, pos));
                            } else if denom.eq_ignore_ascii_case(quote_denom) {
                                ref_quote += note.amount;
                                ag.quote_notes.push((note, pos));
                            }
                        }
                        if ref_base > 0 || ref_quote > 0 {
                            let _ = (prev_base, prev_quote, closed);
                        }
                    }
                    Err(e) => {
                        eprintln!("[binance-mm] {} close_and_refund warning: {e}", ag.name);
                        continue;
                    }
                }
            }

            // Testnet auto-topup if either side drops below 10% of initial seed due to fills.
            if ag.total_base() < seed_base_units / 10 {
                match client.devnet_pq_faucet(&addr, base_denom, seed_base_units).await {
                    Ok((n, p)) => {
                        println!("[binance-mm] topped up {} +{:.2} {base_denom}", ag.name, n.amount as f64 / base_unit as f64);
                        ag.base_notes.push((n, p));
                    }
                    Err(e) => eprintln!("[binance-mm] topup base warning: {e}"),
                }
            }
            if ag.total_quote() < seed_quote_units / 10 {
                match client.devnet_pq_faucet(&addr, quote_denom, seed_quote_units).await {
                    Ok((n, p)) => {
                        println!("[binance-mm] topped up {} +{:.2} {quote_denom}", ag.name, n.amount as f64 / quote_unit as f64);
                        ag.quote_notes.push((n, p));
                    }
                    Err(e) => eprintln!("[binance-mm] topup quote warning: {e}"),
                }
            }

            let total_base = ag.total_base();
            let total_quote = ag.total_quote();
            if total_base < base_unit / 10 || total_quote < quote_unit / 10 {
                eprintln!("[binance-mm] {} balance too low to quote (base={total_base} quote={total_quote})", ag.name);
                continue;
            }

            let base_val_in_quote = (total_base as f64 / base_unit as f64) * live_mid;
            let quote_val = total_quote as f64 / quote_unit as f64;
            let eq = base_val_in_quote + quote_val;
            let agent_w = if eq > 0.0 { base_val_in_quote / eq } else { 0.5 };
            let obs = book.build_obs(agent_w, tw);
            let dec = ag.cmm.step(&obs);

            let half_sp = (0.5 * ag.fee_tier_bps * dec.spread_mult).clamp(8.0, 80.0);
            let skew = (dec.skew_frac * half_sp * 0.4).clamp(-half_sp * 0.5, half_sp * 0.5);
            let fee_bps = (half_sp * 0.5).round().clamp(5.0, 100.0) as u32;
            let gamma = (10_000.0 - fee_bps as f64) / 10_000.0;
            let step_bps = (0.65 * half_sp).max(8.0);

            let deploy_base = total_base.saturating_mul(7) / 10;
            let deploy_quote = total_quote.saturating_mul(7) / 10;
            let per_lvl_base = (deploy_base / lvl as u64).max(1);
            let per_lvl_quote = (deploy_quote / lvl as u64).max(1);

            let mut flows = Vec::with_capacity(lvl * 2);
            let mut new_nonces = Vec::with_capacity(lvl * 2);
            let mut base_used = 0u64;
            let mut quote_used = 0u64;
            let mut best_eff_bid = 0.0f64;
            let mut best_eff_ask = f64::INFINITY;
            let min_eff_gap = (fee_bps as f64 + 2.0) * 1e-4;

            for i in 0..lvl {
                let dist_bps = half_sp + i as f64 * step_bps;
                let eff_bid = (live_bid * (1.0 + (skew - dist_bps) * 1e-4))
                    .min(live_mid * (1.0 - min_eff_gap))
                    .max(pair.range_min * 0.25);
                let eff_ask = (live_ask * (1.0 + (skew + dist_bps) * 1e-4))
                    .max(live_mid * (1.0 + min_eff_gap))
                    .min(pair.range_max * 2.5);
                if eff_bid > best_eff_bid {
                    best_eff_bid = eff_bid;
                }
                if eff_ask < best_eff_ask {
                    best_eff_ask = eff_ask;
                }

                // Compensate for Penumbra DEX fee gamma so displayed effective price equals eff_bid / eff_ask.
                let raw_p_bid = pair.raw_price(eff_bid / gamma);
                let raw_p_ask = pair.raw_price(eff_ask * gamma);
                let p_bid = (raw_p_bid * BINANCE_PRICE_SCALE).round().max(1.0) as u64;
                let p_ask = (raw_p_ask * BINANCE_PRICE_SCALE).round().max(1.0) as u64;
                let q = BINANCE_PRICE_SCALE as u64;

                let bid_q_amt = ((per_lvl_quote as f64 * dec.bid_mult.clamp(0.5, 1.4)).round() as u64)
                    .min(deploy_quote.saturating_sub(quote_used));
                if bid_q_amt > 0 {
                    let nonce = ag.next_rseed("bmm-bid");
                    new_nonces.push(nonce);
                    flows.push(ExternalValueFlow::DexPositionOpen {
                        asset_1: base_id,
                        asset_2: quote_id,
                        r1: 0,
                        r2: bid_q_amt,
                        p: p_bid,
                        q,
                        fee_bps,
                        nonce,
                    });
                    quote_used += bid_q_amt;
                }

                let ask_b_amt = ((per_lvl_base as f64 * dec.ask_mult.clamp(0.5, 1.4)).round() as u64)
                    .min(deploy_base.saturating_sub(base_used));
                if ask_b_amt > 0 {
                    let nonce = ag.next_rseed("bmm-ask");
                    new_nonces.push(nonce);
                    flows.push(ExternalValueFlow::DexPositionOpen {
                        asset_1: base_id,
                        asset_2: quote_id,
                        r1: ask_b_amt,
                        r2: 0,
                        p: p_ask,
                        q,
                        fee_bps,
                        nonce,
                    });
                    base_used += ask_b_amt;
                }
            }
            if flows.is_empty() {
                continue;
            }

            let mut spends = Vec::with_capacity(ag.base_notes.len() + ag.quote_notes.len());
            let mut positions = Vec::with_capacity(ag.base_notes.len() + ag.quote_notes.len());
            for (n, p) in &ag.base_notes {
                spends.push(SpendPlan { note: n.clone(), position: *p });
                positions.push(*p);
            }
            for (n, p) in &ag.quote_notes {
                spends.push(SpendPlan { note: n.clone(), position: *p });
                positions.push(*p);
            }

            let chg_base = PqNote::new(
                base_id,
                total_base.saturating_sub(base_used),
                ag.next_addr(),
                ag.next_rseed("bmm-chg-b"),
            );
            let chg_quote = PqNote::new(
                quote_id,
                total_quote.saturating_sub(quote_used),
                ag.next_addr(),
                ag.next_rseed("bmm-chg-q"),
            );
            let (anchor, epoch, witnesses) = match client.fetch_matching_witnesses_many(&positions).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[binance-mm] {} witness warning: {e}", ag.name);
                    continue;
                }
            };
            let plan = PqTransactionPlan {
                epoch,
                spends,
                outputs: vec![chg_base.clone(), chg_quote.clone()],
                swaps: vec![],
                external_flows: flows,
            };
            let sk_clone = ag.spend_key.clone();
            let t0 = Instant::now();
            let proved = tokio::task::spawn_blocking(move || {
                let prover = PqTxProver::new();
                prover.prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk_clone)
            })
            .await;
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let (tx, _pm) = match proved {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    eprintln!("[binance-mm] {} prove error: {e:?}", ag.name);
                    continue;
                }
                Err(e) => {
                    eprintln!("[binance-mm] {} prove join error: {e}", ag.name);
                    continue;
                }
            };
            match client.submit_tx(&tx).await {
                Ok(resp) if resp.ok => {
                    ag.base_notes.clear();
                    ag.quote_notes.clear();
                    ag.base_notes.push((chg_base, resp.first_output_pos));
                    ag.quote_notes.push((chg_quote, resp.first_output_pos + 1));
                    ag.active_nonces = new_nonces;
                    let spread_bps = (best_eff_ask - best_eff_bid) / live_mid * 10_000.0;
                    println!(
                        "[binance-mm] cycle={cycle} {} binance={live_bid:.6}/{live_ask:.6} (mid={live_mid:.6}) \
                         quote={best_eff_bid:.6}/{best_eff_ask:.6} spread={spread_bps:.1}bps fee={fee_bps}bps \
                         lps={} prove={prove_ms:.0}ms h={} inv={:.2}/{:.2}",
                        ag.name,
                        ag.active_nonces.len(),
                        resp.height,
                        total_base as f64 / base_unit as f64,
                        total_quote as f64 / quote_unit as f64,
                    );
                }
                Ok(resp) => {
                    eprintln!(
                        "[binance-mm] {} submit rejected: {}",
                        ag.name,
                        resp.error.unwrap_or_else(|| "unknown".into())
                    );
                }
                Err(e) => {
                    eprintln!("[binance-mm] {} submit error: {e}", ag.name);
                }
            }
        }

        last_quoted_mid = Some(live_mid);
        last_quote_at = Some(Instant::now());
    }
}

// ============================================================================
// Live Competing Multi-Strategy Trading & Market-Making Arena (`live-market`)
// ============================================================================

#[derive(Clone, Debug)]
struct Rng64(u64);

impl Rng64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }

    fn next_range(&mut self, lo: f64, hi: f64) -> f64 {
        lo + (hi - lo) * self.next_f64()
    }

    fn next_range_u64(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        lo + (self.next_u64() % (hi - lo + 1))
    }

    /// Irwin-Hall approx standard normal (mean 0, var 1) from 12 uniforms.
    fn next_normal(&mut self) -> f64 {
        let mut s = 0.0;
        for _ in 0..12 {
            s += self.next_f64();
        }
        s - 6.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MarketRegime {
    TrendingUp,
    TrendingDown,
    ChoppyMeanRevert,
    VolBurst,
}

impl MarketRegime {
    fn label(self) -> &'static str {
        match self {
            Self::TrendingUp => "TREND_UP",
            Self::TrendingDown => "TREND_DN",
            Self::ChoppyMeanRevert => "CHOP",
            Self::VolBurst => "VOL_BURST",
        }
    }
}

struct UmFairValueEngine {
    fair: f64,
    macro_anchor: f64,
    regime: MarketRegime,
    regime_ticks_left: u32,
    tick_count: u64,
    last_eth_mid: Option<f64>,
    last_zec_mid: Option<f64>,
    rng: Rng64,
}

impl UmFairValueEngine {
    fn new(start_fair: f64, rng_seed: u64) -> Self {
        let clamped = start_fair.clamp(0.42, 0.62);
        let mut rng = Rng64::new(rng_seed);
        let ticks = rng.next_range_u64(12, 36) as u32;
        Self {
            fair: clamped,
            macro_anchor: clamped.clamp(0.42, 0.62),
            regime: MarketRegime::ChoppyMeanRevert,
            regime_ticks_left: ticks,
            tick_count: 0,
            last_eth_mid: None,
            last_zec_mid: None,
            rng,
        }
    }

    fn pick_next_regime(&mut self) {
        let r = self.rng.next_f64();
        self.regime = if r < 0.28 {
            MarketRegime::TrendingUp
        } else if r < 0.56 {
            MarketRegime::TrendingDown
        } else if r < 0.78 {
            MarketRegime::ChoppyMeanRevert
        } else {
            MarketRegime::VolBurst
        };
        self.regime_ticks_left = if self.regime == MarketRegime::VolBurst {
            self.rng.next_range_u64(8, 20) as u32
        } else {
            self.rng.next_range_u64(12, 36) as u32
        };
    }

    fn step(&mut self, eth_mid: Option<f64>, zec_mid: Option<f64>) -> (f64, f64) {
        let prev = self.fair;
        self.tick_count = self.tick_count.wrapping_add(1);
        if self.regime_ticks_left == 0 {
            self.pick_next_regime();
        } else {
            self.regime_ticks_left -= 1;
        }

        // Live crypto beta component from Binance ETHUSDT + ZECUSDT.
        let mut beta_ret = 0.0;
        if let Some(em) = eth_mid.filter(|&v| v > 0.0) {
            if let Some(prev_e) = self.last_eth_mid {
                beta_ret += 0.35 * ((em - prev_e) / prev_e);
            }
            self.last_eth_mid = Some(em);
        }
        if let Some(zm) = zec_mid.filter(|&v| v > 0.0) {
            if let Some(prev_z) = self.last_zec_mid {
                beta_ret += 0.25 * ((zm - prev_z) / prev_z);
            }
            self.last_zec_mid = Some(zm);
        }
        beta_ret = beta_ret.clamp(-0.025, 0.025);

        // Energetic regime drift & volatility in bps (visible swings on 500ms blocks / 2s ticks).
        let (drift_bps, vol_bps, revert_gain) = match self.regime {
            MarketRegime::TrendingUp => (self.rng.next_range(10.0, 28.0), 32.0, 0.008),
            MarketRegime::TrendingDown => (self.rng.next_range(-28.0, -10.0), 32.0, 0.008),
            MarketRegime::ChoppyMeanRevert => (0.0, 42.0, 0.022),
            MarketRegime::VolBurst => {
                let sign = if self.tick_count % 2 == 0 { 1.0 } else { -1.0 };
                (sign * 24.0, 75.0, 0.010)
            }
        };

        // Slowly drift macro_anchor within [0.42, 0.62].
        let anchor_step = self.rng.next_normal() * 0.0012;
        self.macro_anchor = (self.macro_anchor * (1.0 + anchor_step)).clamp(0.42, 0.62);

        let ou_pull = -revert_gain * (self.fair / self.macro_anchor).ln();
        let noise = self.rng.next_normal() * (vol_bps * 1e-4);
        let log_ret = (drift_bps * 1e-4) + noise + ou_pull + beta_ret;
        self.fair = (self.fair * log_ret.clamp(-0.045, 0.045).exp()).clamp(0.35, 0.72);
        let ret_bps = (self.fair - prev) / prev * 10_000.0;
        (self.fair, ret_bps)
    }

    fn buy_bias(&self, last_ret_bps: f64) -> f64 {
        let base = match self.regime {
            MarketRegime::TrendingUp => 0.68,
            MarketRegime::TrendingDown => 0.32,
            MarketRegime::ChoppyMeanRevert => 0.50,
            MarketRegime::VolBurst => 0.50,
        };
        let momentum_adj = (last_ret_bps / 150.0).clamp(-0.15, 0.15);
        (base + momentum_adj).clamp(0.22, 0.78)
    }
}

/// Mean-reverting local volatility overlay for Binance-anchored pairs so markets stay
/// tethered near live spot (`mult ∈ [0.92, 1.08]`) while producing lively intraday candles.
struct LocalVolOverlay {
    mult: f64,
    scale: f64,
    regime: MarketRegime,
    regime_ticks_left: u32,
    tick_count: u64,
    rng: Rng64,
}

impl LocalVolOverlay {
    fn new(scale: f64, rng_seed: u64) -> Self {
        let mut rng = Rng64::new(rng_seed);
        let ticks = rng.next_range_u64(10, 28) as u32;
        Self {
            mult: 1.0,
            scale: scale.max(0.0),
            regime: MarketRegime::ChoppyMeanRevert,
            regime_ticks_left: ticks,
            tick_count: 0,
            rng,
        }
    }

    fn pick_next_regime(&mut self) {
        let r = self.rng.next_f64();
        self.regime = if r < 0.27 {
            MarketRegime::TrendingUp
        } else if r < 0.54 {
            MarketRegime::TrendingDown
        } else if r < 0.77 {
            MarketRegime::ChoppyMeanRevert
        } else {
            MarketRegime::VolBurst
        };
        self.regime_ticks_left = if self.regime == MarketRegime::VolBurst {
            self.rng.next_range_u64(6, 16) as u32
        } else {
            self.rng.next_range_u64(10, 28) as u32
        };
    }

    fn step(&mut self) -> (f64, f64) {
        let prev = self.mult;
        self.tick_count = self.tick_count.wrapping_add(1);
        if self.regime_ticks_left == 0 {
            self.pick_next_regime();
        } else {
            self.regime_ticks_left -= 1;
        }
        let (drift_bps, vol_bps, revert_gain) = match self.regime {
            MarketRegime::TrendingUp => (self.rng.next_range(8.0, 22.0), 22.0, 0.035),
            MarketRegime::TrendingDown => (self.rng.next_range(-22.0, -8.0), 22.0, 0.035),
            MarketRegime::ChoppyMeanRevert => (0.0, 30.0, 0.055),
            MarketRegime::VolBurst => {
                let sign = if self.tick_count % 2 == 0 { 1.0 } else { -1.0 };
                (sign * 18.0, 55.0, 0.040)
            }
        };
        let ou_pull = -revert_gain * self.mult.ln();
        let noise = self.rng.next_normal() * (vol_bps * self.scale * 1e-4);
        let drift = drift_bps * self.scale * 1e-4;
        let log_ret = (drift + noise + ou_pull).clamp(-0.035, 0.035);
        self.mult = (self.mult * log_ret.exp()).clamp(0.92, 1.08);
        let ret_bps = (self.mult - prev) / prev * 10_000.0;
        (self.mult, ret_bps)
    }

    fn buy_bias(&self, combined_ret_bps: f64) -> f64 {
        let base = match self.regime {
            MarketRegime::TrendingUp => 0.66,
            MarketRegime::TrendingDown => 0.34,
            MarketRegime::ChoppyMeanRevert => 0.50,
            MarketRegime::VolBurst => 0.50,
        };
        let momentum_adj = (combined_ret_bps / 140.0).clamp(-0.15, 0.15);
        (base + momentum_adj).clamp(0.24, 0.76)
    }
}

#[derive(Clone, Debug)]
struct VaultProbeSpec {
    rpc_url: &'static str,
    vault_address: &'static str,
    target_balance: f64,
    floor_balance: f64,
}

async fn fetch_evm_vault_balance(
    http: &reqwest::Client,
    probe: &VaultProbeSpec,
) -> Result<f64, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getBalance",
        "params": [probe.vault_address, "latest"],
    });
    let resp = http
        .post(probe.rpc_url)
        .header("User-Agent", "penumbra2-scarcity-bot/1.0")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("rpc send {}: {e}", probe.rpc_url))?;
    if !resp.status().is_success() {
        return Err(format!("rpc status {}: {}", probe.rpc_url, resp.status()));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("rpc json {}: {e}", probe.rpc_url))?;
    let hex_str = val
        .get("result")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("rpc missing result from {}: {val}", probe.rpc_url))?;
    let trimmed = hex_str.trim().trim_start_matches("0x").trim_start_matches("0X");
    let wei = if trimmed.is_empty() {
        0u128
    } else {
        u128::from_str_radix(trimmed, 16)
            .map_err(|e| format!("bad hex balance '{hex_str}': {e}"))?
    };
    Ok(wei as f64 / 1e18)
}

/// Real testnet-scarcity pricing engine driven by live EVM bridge vault availability
/// (`(target / actual).powf(0.18)` clamped to `[0.55, 2.25]`) plus energetic multi-regime swings.
struct TestnetScarcityEngine {
    base_price: f64,
    min_price: f64,
    max_price: f64,
    scarcity_mult: f64,
    fair: f64,
    macro_anchor: f64,
    regime: MarketRegime,
    regime_ticks_left: u32,
    tick_count: u64,
    vol_scale: f64,
    rng: Rng64,
}

impl TestnetScarcityEngine {
    fn new(
        base_price: f64,
        min_price: f64,
        max_price: f64,
        vol_scale: f64,
        rng_seed: u64,
    ) -> Self {
        let mut rng = Rng64::new(rng_seed);
        let init = base_price.clamp(min_price, max_price);
        let ticks = rng.next_range_u64(10, 28) as u32;
        Self {
            base_price,
            min_price,
            max_price,
            scarcity_mult: 1.0,
            fair: init,
            macro_anchor: init,
            regime: MarketRegime::ChoppyMeanRevert,
            regime_ticks_left: ticks,
            tick_count: 0,
            vol_scale: vol_scale.max(0.1),
            rng,
        }
    }

    fn apply_vault_balance(&mut self, actual_balance: f64, probe: &VaultProbeSpec) -> f64 {
        let mult = (probe.target_balance / actual_balance.max(probe.floor_balance))
            .powf(0.18)
            .clamp(0.55, 2.25);
        self.scarcity_mult = mult;
        let target_anchor = (self.base_price * mult).clamp(self.min_price, self.max_price);
        // Smoothly pull fair & macro_anchor toward the updated scarcity target without jarring jumps.
        if self.tick_count == 0 {
            self.macro_anchor = target_anchor;
            self.fair = target_anchor;
        } else {
            self.macro_anchor = (self.macro_anchor * 0.7 + target_anchor * 0.3)
                .clamp(self.min_price, self.max_price);
        }
        mult
    }

    fn pick_next_regime(&mut self) {
        let r = self.rng.next_f64();
        self.regime = if r < 0.28 {
            MarketRegime::TrendingUp
        } else if r < 0.56 {
            MarketRegime::TrendingDown
        } else if r < 0.78 {
            MarketRegime::ChoppyMeanRevert
        } else {
            MarketRegime::VolBurst
        };
        self.regime_ticks_left = if self.regime == MarketRegime::VolBurst {
            self.rng.next_range_u64(8, 18) as u32
        } else {
            self.rng.next_range_u64(12, 32) as u32
        };
    }

    fn step(&mut self) -> (f64, f64) {
        let prev = self.fair;
        self.tick_count = self.tick_count.wrapping_add(1);
        if self.regime_ticks_left == 0 {
            self.pick_next_regime();
        } else {
            self.regime_ticks_left -= 1;
        }

        let target_anchor =
            (self.base_price * self.scarcity_mult).clamp(self.min_price, self.max_price);
        let lo_anchor = (target_anchor * 0.75).max(self.min_price);
        let hi_anchor = (target_anchor * 1.35).min(self.max_price);
        let anchor_step = self.rng.next_normal() * (0.0014 * self.vol_scale);
        let anchor_pull = -0.006 * (self.macro_anchor / target_anchor).ln();
        self.macro_anchor =
            (self.macro_anchor * (anchor_step + anchor_pull).exp()).clamp(lo_anchor, hi_anchor);

        let (drift_bps, vol_bps, revert_gain) = match self.regime {
            MarketRegime::TrendingUp => (self.rng.next_range(12.0, 30.0), 32.0, 0.008),
            MarketRegime::TrendingDown => (self.rng.next_range(-30.0, -12.0), 32.0, 0.008),
            MarketRegime::ChoppyMeanRevert => (0.0, 44.0, 0.022),
            MarketRegime::VolBurst => {
                let sign = if self.tick_count % 2 == 0 { 1.0 } else { -1.0 };
                (sign * 28.0, 80.0, 0.010)
            }
        };

        let ou_pull = -revert_gain * (self.fair / self.macro_anchor).ln();
        let noise = self.rng.next_normal() * (vol_bps * self.vol_scale * 1e-4);
        let drift = drift_bps * self.vol_scale * 1e-4;
        let log_ret = (drift + noise + ou_pull).clamp(-0.045, 0.045);
        self.fair = (self.fair * log_ret.exp()).clamp(self.min_price, self.max_price);
        let ret_bps = (self.fair - prev) / prev.max(1e-9) * 10_000.0;
        (self.fair, ret_bps)
    }

    fn buy_bias(&self, last_ret_bps: f64) -> f64 {
        let base = match self.regime {
            MarketRegime::TrendingUp => 0.68,
            MarketRegime::TrendingDown => 0.32,
            MarketRegime::ChoppyMeanRevert => 0.50,
            MarketRegime::VolBurst => 0.50,
        };
        let momentum_adj = (last_ret_bps / 150.0).clamp(-0.15, 0.15);
        (base + momentum_adj).clamp(0.22, 0.78)
    }
}

#[derive(Clone)]
struct NonceStore {
    path: PathBuf,
    map: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
}

impl NonceStore {
    fn load(path: &PathBuf) -> Self {
        let map = std::fs::read_to_string(path)
            .ok()
            .and_then(|txt| serde_json::from_str::<BTreeMap<String, Vec<String>>>(&txt).ok())
            .unwrap_or_default();
        Self {
            path: path.clone(),
            map: Arc::new(Mutex::new(map)),
        }
    }

    fn save_locked(&self, map: &BTreeMap<String, Vec<String>>) {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = self.path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec_pretty(map) {
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }

    fn set(&self, addr: &str, nonces: &[Hash32]) {
        if let Ok(mut g) = self.map.lock() {
            if nonces.is_empty() {
                g.remove(addr);
            } else {
                g.insert(addr.to_string(), nonces.iter().map(hex::encode).collect());
            }
            self.save_locked(&g);
        }
    }

    fn remove(&self, addr: &str) {
        if let Ok(mut g) = self.map.lock() {
            g.remove(addr);
            self.save_locked(&g);
        }
    }

    fn clear_all(&self) {
        if let Ok(mut g) = self.map.lock() {
            g.clear();
            self.save_locked(&g);
        }
    }

    fn drain_all_entries(&self) -> Vec<(String, Vec<Hash32>)> {
        let entries: Vec<(String, Vec<String>)> = match self.map.lock() {
            Ok(g) => g.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            Err(_) => Vec::new(),
        };
        entries
            .into_iter()
            .filter_map(|(addr, hexes)| {
                let nonces: Vec<Hash32> = hexes
                    .into_iter()
                    .filter_map(|h| hex32(&h).ok())
                    .collect();
                if nonces.is_empty() {
                    None
                } else {
                    Some((addr, nonces))
                }
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
struct FairState {
    fair: f64,
    bid: f64,
    ask: f64,
    ret_bps: f64,
    vol_ewma_bps: f64,
    buy_bias: f64,
    lagged_mid_30s: f64,
    ma_slow: f64,
    std_slow: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MakerSpecies {
    CmmV4,
    LoopCmm,
    NeuroSymbolicLoopSym,
    StaticLagged,
}

impl MakerSpecies {
    fn slug(self) -> &'static str {
        match self {
            MakerSpecies::CmmV4 => "cmm-v4",
            MakerSpecies::LoopCmm => "loop-cmm",
            MakerSpecies::NeuroSymbolicLoopSym => "ns-loop-sym",
            MakerSpecies::StaticLagged => "static-lag",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum TakerKind {
    NeuroSymbolicAlpha { poll_ms: u64, clip_min: f64, clip_max: f64 },
    ArbOnly { poll_ms: u64, clip_min: f64, clip_max: f64 },
    FomoMomentum { min_ms: u64, max_ms: u64, clip_min: f64, clip_max: f64 },
    Contrarian { min_ms: u64, max_ms: u64, clip_min: f64, clip_max: f64 },
    StaleRetail { min_ms: u64, max_ms: u64, clip_min: f64, clip_max: f64, lag_secs: u64 },
    BiasedBelief { min_ms: u64, max_ms: u64, clip_min: f64, clip_max: f64, max_bias_pct: f64 },
    Whale { min_ms: u64, max_ms: u64, clip_min: f64, clip_max: f64 },
}

impl TakerKind {
    fn species(self) -> &'static str {
        match self {
            TakerKind::NeuroSymbolicAlpha { .. } => "ns-alpha",
            TakerKind::ArbOnly { .. } => "arb",
            TakerKind::FomoMomentum { .. } => "fomo-mom",
            TakerKind::Contrarian { .. } => "contrarian",
            TakerKind::StaleRetail { .. } => "stale-retail",
            TakerKind::BiasedBelief { .. } => "biased-belief",
            TakerKind::Whale { .. } => "whale",
        }
    }
}

#[derive(Clone, Debug, Default)]
struct LiqPairIntel {
    nearest_long_liq_bps: Option<f64>,
    nearest_short_liq_bps: Option<f64>,
    open_positions: usize,
    active_challenges: usize,
    liquidations_count: u64,
}

#[derive(Clone, Debug, Default)]
struct SpeciesStats {
    initial_equity_usd: f64,
    last_equity_by_agent: BTreeMap<String, f64>,
    init_equity_by_agent: BTreeMap<String, f64>,
    faucet_inflow_usd_by_agent: BTreeMap<String, f64>,
    trades: u64,
    volume_usd: f64,
    quotes: u64,
    margin_opens: u64,
    challenges: u64,
    solvency_proofs: u64,
    liquidations: u64,
    perp_opens: u64,
    intent_submits: u64,
    intent_fills: u64,
    ticks_sum: u64,
    ticks_cnt: u64,
}

#[derive(Clone, Default)]
struct Scoreboard {
    inner: Arc<Mutex<BTreeMap<String, SpeciesStats>>>,
}

impl Scoreboard {
    fn record_equity(&self, species: &str, agent: &str, equity_usd: f64) {
        if !equity_usd.is_finite() || equity_usd <= 0.0 {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            let st = g.entry(species.to_string()).or_default();
            st.init_equity_by_agent
                .entry(agent.to_string())
                .or_insert(equity_usd);
            st.last_equity_by_agent.insert(agent.to_string(), equity_usd);
            st.initial_equity_usd = st.init_equity_by_agent.values().sum();
        }
    }

    fn record_trade(&self, species: &str, notional_usd: f64, ticks: usize) {
        if let Ok(mut g) = self.inner.lock() {
            let st = g.entry(species.to_string()).or_default();
            st.trades += 1;
            st.volume_usd += notional_usd.max(0.0);
            if ticks > 0 {
                st.ticks_sum += ticks as u64;
                st.ticks_cnt += 1;
            }
        }
    }

    fn record_quote(&self, species: &str, ticks: usize) {
        if let Ok(mut g) = self.inner.lock() {
            let st = g.entry(species.to_string()).or_default();
            st.quotes += 1;
            if ticks > 0 {
                st.ticks_sum += ticks as u64;
                st.ticks_cnt += 1;
            }
        }
    }

    fn record_faucet_refill(&self, species: &str, agent: &str, usd_value: f64) {
        if !usd_value.is_finite() || usd_value <= 0.0 {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            let st = g.entry(species.to_string()).or_default();
            // Only count top-ups after the agent's baseline equity is recorded.
            if st.init_equity_by_agent.contains_key(agent) {
                *st.faucet_inflow_usd_by_agent
                    .entry(agent.to_string())
                    .or_default() += usd_value;
            }
        }
    }

    fn bump(&self, species: &str, field: &str, delta: u64) {
        if let Ok(mut g) = self.inner.lock() {
            let st = g.entry(species.to_string()).or_default();
            match field {
                "margin_opens" => st.margin_opens += delta,
                "challenges" => st.challenges += delta,
                "solvency_proofs" => st.solvency_proofs += delta,
                "liquidations" => st.liquidations += delta,
                "perp_opens" => st.perp_opens += delta,
                "intent_submits" => st.intent_submits += delta,
                "intent_fills" => st.intent_fills += delta,
                _ => {}
            }
        }
    }

    fn snapshot_rows(&self) -> Vec<serde_json::Value> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        let mut rows: Vec<(f64, serde_json::Value)> = Vec::with_capacity(g.len());
        for (species, st) in g.iter() {
            let init_eq: f64 = st.init_equity_by_agent.values().sum();
            let last_eq: f64 = st.last_equity_by_agent.values().sum();
            let faucet_in: f64 = st.faucet_inflow_usd_by_agent.values().sum();
            let pnl = last_eq - init_eq - faucet_in;
            let avg_ticks = if st.ticks_cnt > 0 {
                st.ticks_sum as f64 / st.ticks_cnt as f64
            } else {
                0.0
            };
            rows.push((
                st.volume_usd + st.quotes as f64 * 10.0 + (st.intent_fills + st.intent_submits) as f64 * 25.0,
                serde_json::json!({
                    "species": species,
                    "agents": st.last_equity_by_agent.len(),
                    "quotes": st.quotes,
                    "trades": st.trades,
                    "volume_usd": (st.volume_usd * 100.0).round() / 100.0,
                    "margin_opens": st.margin_opens,
                    "challenges": st.challenges,
                    "solvency_proofs": st.solvency_proofs,
                    "liquidations": st.liquidations,
                    "perp_opens": st.perp_opens,
                    "intent_submits": st.intent_submits,
                    "intent_fills": st.intent_fills,
                    "avg_ticks": (avg_ticks * 100.0).round() / 100.0,
                    "faucet_inflow_usd": (faucet_in * 100.0).round() / 100.0,
                    "pnl_usd": (pnl * 100.0).round() / 100.0,
                }),
            ));
        }
        rows.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        rows.into_iter().map(|(_, v)| v).collect()
    }
}

#[derive(Clone)]
struct TelemetryLogger {
    tx: tokio::sync::mpsc::Sender<String>,
}

impl TelemetryLogger {
    fn spawn(path: PathBuf) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(4096);
        tokio::spawn(async move {
            const MAX_BYTES: u64 = 256 * 1024 * 1024;
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let open_writer = |p: &PathBuf| -> Option<(std::io::BufWriter<std::fs::File>, u64)> {
                let f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .ok()?;
                let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                Some((std::io::BufWriter::new(f), len))
            };
            let mut state = open_writer(&path);
            let mut written_since_flush = 0usize;
            while let Some(line) = rx.recv().await {
                if let Some((ref mut w, ref mut len)) = state {
                    if *len >= MAX_BYTES {
                        let _ = w.flush();
                        let mut rot = path.clone();
                        rot.set_extension("jsonl.1");
                        let _ = std::fs::rename(&path, &rot);
                        state = open_writer(&path);
                    }
                }
                if state.is_none() {
                    state = open_writer(&path);
                }
                if let Some((ref mut w, ref mut len)) = state {
                    if w.write_all(line.as_bytes()).is_ok() && w.write_all(b"\n").is_ok() {
                        *len += line.len() as u64 + 1;
                        written_since_flush += 1;
                        if written_since_flush >= 16 || rx.is_empty() {
                            let _ = w.flush();
                            written_since_flush = 0;
                        }
                    }
                }
            }
            if let Some((ref mut w, _)) = state {
                let _ = w.flush();
            }
        });
        Self { tx }
    }

    fn log(&self, val: serde_json::Value) {
        if let Ok(line) = serde_json::to_string(&val) {
            let _ = self.tx.try_send(line);
        }
    }
}

#[derive(Clone)]
struct ZooShared {
    telemetry: TelemetryLogger,
    scoreboard: Scoreboard,
    liq_rx: tokio::sync::watch::Receiver<BTreeMap<String, LiqPairIntel>>,
}

#[derive(Clone, Debug)]
struct LiveMarketConfig {
    label: &'static str,
    base_denom: &'static str,
    quote_denom: &'static str,
    base_symbol: &'static str,
    quote_symbol: &'static str,
    base_decimals: u32,
    quote_decimals: u32,
    base_scarcity_price: f64,
    min_price: f64,
    max_price: f64,
    vault_probe: Option<VaultProbeSpec>,
    local_vol_scale: f64,
    maker_fees_bps: Vec<f64>,
    maker_species: Vec<MakerSpecies>,
    levels: usize,
    maker_seed_base: f64,
    maker_seed_quote: f64,
    reprice_bps: f64,
    max_age_secs: u64,
    taker_seed_base: f64,
    taker_seed_quote: f64,
    taker_names: Vec<&'static str>,
    taker_kinds: Vec<TakerKind>,
    arb_edge_bps: f64,
    poll_secs: u64,
    start_delay_secs: u64,
    short_margin_enabled: bool,
}

fn assert_no_unbacked_taz(denom: &str) -> Result<(), String> {
    if denom.eq_ignore_ascii_case("TAZ")
        || denom.eq_ignore_ascii_case("ZEC")
        || denom.eq_ignore_ascii_case("opZEC")
        || denom.eq_ignore_ascii_case("pZEC")
    {
        return Err(format!("refusing to mint unbacked {denom} via devnet faucet"));
    }
    Ok(())
}

fn build_real_swap_plan(
    taker: &mut BinanceMmAgent,
    base_id: AssetId,
    quote_id: AssetId,
    epoch: u64,
    is_buy: bool,
    spend_units: u64,
) -> Result<(PqTransactionPlan, Vec<usize>, Option<PqNote>, bool), String> {
    if spend_units == 0 {
        return Err("swap spend_units must be > 0".into());
    }
    let notes_ref = if is_buy {
        &taker.quote_notes
    } else {
        &taker.base_notes
    };
    let mut picked_indices = Vec::new();
    let mut picked_sum = 0u64;
    // Pick largest notes first (up to 6 inputs) to keep proofs small & fast.
    let mut order: Vec<usize> = (0..notes_ref.len()).collect();
    order.sort_by(|&a, &b| notes_ref[b].0.amount.cmp(&notes_ref[a].0.amount));
    for idx in order.into_iter().take(6) {
        picked_sum = picked_sum.saturating_add(notes_ref[idx].0.amount);
        picked_indices.push(idx);
        if picked_sum >= spend_units {
            break;
        }
    }
    if picked_sum < spend_units || picked_indices.is_empty() {
        return Err(format!(
            "insufficient {} notes for swap: have {picked_sum}, need {spend_units}",
            if is_buy { "quote" } else { "base" }
        ));
    }

    let mut spends = Vec::with_capacity(picked_indices.len());
    for &idx in &picked_indices {
        let (n, p) = &notes_ref[idx];
        spends.push(SpendPlan {
            note: n.clone(),
            position: *p,
        });
    }
    let change_amt = picked_sum - spend_units;
    let change_asset = if is_buy { quote_id } else { base_id };
    let change_note = if change_amt > 0 {
        Some(PqNote::new(
            change_asset,
            change_amt,
            taker.next_addr(),
            taker.next_rseed(if is_buy { "sw-chg-q" } else { "sw-chg-b" }),
        ))
    } else {
        None
    };
    let outputs: Vec<PqNote> = change_note.iter().cloned().collect();
    let (delta_1_i, delta_2_i) = if is_buy {
        (0u64, spend_units)
    } else {
        (spend_units, 0u64)
    };
    let swap_cm = taker.next_rseed(if is_buy { "real-sw-buy" } else { "real-sw-sell" });
    let plan = PqTransactionPlan {
        epoch,
        spends,
        outputs,
        swaps: vec![PqSwapBody {
            asset_1: base_id,
            asset_2: quote_id,
            delta_1_i,
            delta_2_i,
            swap_commitment: swap_cm,
        }],
        external_flows: vec![],
    };
    Ok((plan, picked_indices, change_note, is_buy))
}

#[allow(clippy::too_many_arguments)]
async fn execute_real_swap(
    client: &PqClient,
    cfg: &LiveMarketConfig,
    base_id: AssetId,
    quote_id: AssetId,
    base_unit: u64,
    quote_unit: u64,
    taker: &mut BinanceMmAgent,
    is_buy: bool,
    notional_quote: f64,
    ref_price: f64,
    reason: &str,
    zoo: &ZooShared,
    species: &str,
) -> Result<Option<(u64, f64)>, String> {
    assert_no_unbacked_taz(cfg.base_denom)?;
    assert_no_unbacked_taz(cfg.quote_denom)?;

    let seed_base_units = (cfg.taker_seed_base * base_unit as f64).round().max(1.0) as u64;
    let seed_quote_units = (cfg.taker_seed_quote * quote_unit as f64).round().max(1.0) as u64;
    let addr = taker.primary_addr();

    if taker.total_base() < seed_base_units * 15 / 100 {
        if let Ok((n, p)) = client.devnet_pq_faucet(&addr, cfg.base_denom, seed_base_units).await {
            zoo.scoreboard.record_faucet_refill(
                species,
                &taker.name,
                (seed_base_units as f64 / base_unit as f64) * ref_price,
            );
            taker.base_notes.push((n, p));
        }
    }
    if taker.total_quote() < seed_quote_units * 15 / 100 {
        if let Ok((n, p)) = client.devnet_pq_faucet(&addr, cfg.quote_denom, seed_quote_units).await {
            zoo.scoreboard.record_faucet_refill(
                species,
                &taker.name,
                seed_quote_units as f64 / quote_unit as f64,
            );
            taker.quote_notes.push((n, p));
        }
    }

    let spend_units = if is_buy {
        ((notional_quote * quote_unit as f64).round() as u64)
            .max(quote_unit / 2)
            .min(taker.total_quote() / 4)
    } else {
        let base_qty = notional_quote / ref_price.max(1e-9);
        ((base_qty * base_unit as f64).round() as u64)
            .max((base_unit / 1000).max(1))
            .min(taker.total_base() / 4)
    };
    if spend_units == 0 {
        return Ok(None);
    }

    let (mut plan, picked_indices, change_note, _) =
        build_real_swap_plan(taker, base_id, quote_id, 0, is_buy, spend_units)?;
    let positions: Vec<u64> = plan.spends.iter().map(|s| s.position).collect();
    let (anchor, epoch, witnesses) = client.fetch_matching_witnesses_many(&positions).await?;
    plan.epoch = epoch;

    let sk_clone = taker.spend_key.clone();
    let t0 = Instant::now();
    let (tx, _pm) = tokio::task::spawn_blocking(move || {
        let prover = PqTxProver::new();
        prover.prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk_clone)
    })
    .await
    .map_err(|e| format!("swap prove join: {e}"))?
    .map_err(|e| format!("swap prove: {e:?}"))?;
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let resp = client.submit_tx_with_swap_recipient(&tx, Some(&addr)).await?;
    if !resp.ok {
        eprintln!(
            "[live-bots][{}] {} swap rejected: {}",
            cfg.label,
            taker.name,
            resp.error.unwrap_or_else(|| "unknown".into())
        );
        return Ok(None);
    }

    // Remove spent notes (descending index order to keep indices valid).
    let mut desc = picked_indices;
    desc.sort_unstable_by(|a, b| b.cmp(a));
    if is_buy {
        for idx in desc {
            taker.quote_notes.remove(idx);
        }
        if let Some(chg) = change_note {
            taker.quote_notes.push((chg, resp.first_output_pos));
        }
    } else {
        for idx in desc {
            taker.base_notes.remove(idx);
        }
        if let Some(chg) = change_note {
            taker.base_notes.push((chg, resp.first_output_pos));
        }
    }

    let mut settled_summary = Vec::new();
    for out_dto in resp.swap_output_notes {
        if let Ok(raw) = hex::decode(out_dto.note_hex.trim()) {
            if let Ok(note) = penumbra_pq_pool::postcard_from_bytes_exact::<PqNote>(&raw) {
                if out_dto.denom.eq_ignore_ascii_case(cfg.base_denom) {
                    settled_summary.push(format!("{:.4} {}", note.amount as f64 / base_unit as f64, cfg.base_symbol));
                    taker.base_notes.push((note, out_dto.position));
                } else if out_dto.denom.eq_ignore_ascii_case(cfg.quote_denom) {
                    settled_summary.push(format!("{:.2} {}", note.amount as f64 / quote_unit as f64, cfg.quote_symbol));
                    taker.quote_notes.push((note, out_dto.position));
                }
            }
        }
    }

    let actual_notional_usd = if is_buy {
        spend_units as f64 / quote_unit as f64
    } else {
        (spend_units as f64 / base_unit as f64) * ref_price
    };
    let side = if is_buy { "BUY" } else { "SELL" };
    let spend_disp = if is_buy {
        format!("{:.2} {}", spend_units as f64 / quote_unit as f64, cfg.quote_symbol)
    } else {
        format!("{:.4} {}", spend_units as f64 / base_unit as f64, cfg.base_symbol)
    };
    println!(
        "[live-bots][{}] {} {side} {spend_disp} -> [{}] ({reason}) ref={ref_price:.6} prove={prove_ms:.0}ms h={}",
        cfg.label,
        taker.name,
        settled_summary.join(", "),
        resp.height
    );
    Ok(Some((resp.height, actual_notional_usd)))
}

#[allow(clippy::too_many_arguments)]
async fn run_taker_task(
    client: PqClient,
    cfg: LiveMarketConfig,
    veil_url: String,
    base_id: AssetId,
    quote_id: AssetId,
    base_unit: u64,
    quote_unit: u64,
    mut taker: BinanceMmAgent,
    kind: TakerKind,
    fair_rx: tokio::sync::watch::Receiver<FairState>,
    zoo: ZooShared,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    rng_seed: u64,
) {
    let mut rng = Rng64::new(rng_seed);
    let species = kind.species();
    let market_id = format!("{}-{}", cfg.base_symbol, cfg.quote_symbol);
    let mut price_hist: VecDeque<f64> = VecDeque::with_capacity(128);
    let mut ema_fast: Option<f64> = None;
    let mut ema_slow: Option<f64> = None;
    let mut ou_bias = rng.next_range(-0.04, 0.04);

    let jitter_ms = rng.next_range_u64(300, 2200);
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_millis(jitter_ms)) => {}
        _ = shutdown.changed() => return,
    }

    loop {
        if *shutdown.borrow() {
            break;
        }
        let sleep_ms = match kind {
            TakerKind::NeuroSymbolicAlpha { poll_ms, .. }
            | TakerKind::ArbOnly { poll_ms, .. } => poll_ms,
            TakerKind::FomoMomentum { min_ms, max_ms, .. }
            | TakerKind::Contrarian { min_ms, max_ms, .. }
            | TakerKind::StaleRetail { min_ms, max_ms, .. }
            | TakerKind::BiasedBelief { min_ms, max_ms, .. }
            | TakerKind::Whale { min_ms, max_ms, .. } => rng.next_range_u64(min_ms, max_ms),
        };
        let state = fair_rx.borrow().clone();
        price_hist.push_back(state.fair);
        while price_hist.len() > 96 {
            price_hist.pop_front();
        }
        ema_fast = Some(match ema_fast {
            None => state.fair,
            Some(e) => 0.25 * state.fair + 0.75 * e,
        });
        ema_slow = Some(match ema_slow {
            None => state.fair,
            Some(e) => 0.06 * state.fair + 0.94 * e,
        });

        let eq_usd = (taker.total_base() as f64 / base_unit as f64) * state.fair
            + (taker.total_quote() as f64 / quote_unit as f64);
        zoo.scoreboard.record_equity(species, &taker.name, eq_usd);
        let inv_w = if eq_usd > 0.0 {
            ((taker.total_base() as f64 / base_unit as f64) * state.fair) / eq_usd
        } else {
            0.5
        };

        let mut belief_fair = state.fair;
        let mut ticks_used = 0usize;
        let mut book_bb = None;
        let mut book_ba = None;
        let mut book_mid = state.fair;

        let action: Option<(bool, f64, &str)> = match kind {
            TakerKind::NeuroSymbolicAlpha { clip_min, clip_max, .. } => {
                let touch = client
                    .fetch_book_touch(&veil_url, cfg.base_symbol, cfg.quote_symbol)
                    .await
                    .ok();
                if let Some((bb, ba, m)) = touch {
                    book_bb = bb;
                    book_ba = ba;
                    if let Some(mv) = m {
                        book_mid = mv;
                    }
                }
                let mut book = ArenaBook::new(book_mid, cfg.min_price * 0.4, cfg.max_price * 1.8);
                book.best_bid = book_bb.unwrap_or(book_mid * 0.998);
                book.best_ask = book_ba.unwrap_or(book_mid * 1.002);
                book.vol_ewma_bps = state.vol_ewma_bps.max(15.0);
                let obs = book.build_obs(inv_w, 0.5);
                let dec = taker.cmm.step(&obs);
                ticks_used = dec.ticks_used;

                // Symbolic signals: EMA trend, Bollinger z-score, and liquidation-magnet hunting!
                let z_score = if state.std_slow > 1e-9 {
                    (book_mid - state.ma_slow) / state.std_slow
                } else {
                    0.0
                };
                let ema_sig = (ema_fast.unwrap_or(book_mid) - ema_slow.unwrap_or(book_mid))
                    / ema_slow.unwrap_or(book_mid).max(1e-9);
                let liq_intel = zoo.liq_rx.borrow().get(&market_id).cloned().unwrap_or_default();
                let mut score = match dec.taker_action {
                    TakerAction::TakeBuy => 0.7,
                    TakerAction::TakeSell => -0.7,
                    TakerAction::Hold => 0.0,
                };
                score += (ema_sig * 40.0).clamp(-0.6, 0.6);
                score -= (z_score * 0.35).clamp(-0.6, 0.6);
                if let Some(d_long) = liq_intel.nearest_long_liq_bps {
                    if d_long > 0.0 && d_long < 260.0 {
                        score -= 0.75; // push toward nearby long liq cluster
                    }
                }
                if let Some(d_short) = liq_intel.nearest_short_liq_bps {
                    if d_short > 0.0 && d_short < 260.0 {
                        score += 0.75; // push toward nearby short liq cluster
                    }
                }
                belief_fair = state.fair * (1.0 + (score * 0.008).clamp(-0.02, 0.02));
                if score > 0.45 {
                    Some((true, rng.next_range(clip_min, clip_max), "ns-alpha-buy"))
                } else if score < -0.45 {
                    Some((false, rng.next_range(clip_min, clip_max), "ns-alpha-sell"))
                } else {
                    None
                }
            }
            TakerKind::ArbOnly { clip_min, clip_max, .. } => {
                let touch = client
                    .fetch_book_touch(&veil_url, cfg.base_symbol, cfg.quote_symbol)
                    .await
                    .ok();
                let arb_edge = cfg.arb_edge_bps * 1e-4;
                touch.and_then(|(bb, ba, m)| {
                    book_bb = bb;
                    book_ba = ba;
                    if let Some(mv) = m {
                        book_mid = mv;
                    }
                    if let Some(ask) = ba {
                        if ask < state.fair * (1.0 - arb_edge) {
                            return Some((true, rng.next_range(clip_min, clip_max), "arb-ask"));
                        }
                    }
                    if let Some(bid) = bb {
                        if bid > state.fair * (1.0 + arb_edge) {
                            return Some((false, rng.next_range(clip_min, clip_max), "arb-bid"));
                        }
                    }
                    None
                })
            }
            TakerKind::FomoMomentum { clip_min, clip_max, .. } => {
                // Overreacts 2.5x to short-term return -> creates overshoots & candlesticks!
                belief_fair = state.fair * (1.0 + 2.5 * state.ret_bps * 1e-4).clamp(0.85, 1.15);
                let p_buy = if state.ret_bps > 4.0 {
                    0.82
                } else if state.ret_bps < -4.0 {
                    0.18
                } else {
                    state.buy_bias
                };
                let is_buy = rng.next_f64() < p_buy;
                let u = rng.next_f64();
                let clip = clip_min + (clip_max - clip_min) * (u * u);
                Some((is_buy, clip, if is_buy { "fomo-buy" } else { "fomo-sell" }))
            }
            TakerKind::Contrarian { clip_min, clip_max, .. } => {
                let dev = (state.fair - state.ma_slow) / state.ma_slow.max(1e-9);
                belief_fair = state.ma_slow;
                let p_buy = if dev < -0.012 {
                    0.85
                } else if dev > 0.012 {
                    0.15
                } else {
                    1.0 - state.buy_bias
                };
                let is_buy = rng.next_f64() < p_buy;
                let clip = rng.next_range(clip_min, clip_max);
                Some((is_buy, clip, if is_buy { "contra-buy" } else { "contra-sell" }))
            }
            TakerKind::StaleRetail { clip_min, clip_max, lag_secs, .. } => {
                let steps_back = ((lag_secs / 3).max(2) as usize).min(price_hist.len().saturating_sub(1));
                let idx = price_hist.len().saturating_sub(1 + steps_back);
                belief_fair = price_hist.get(idx).copied().unwrap_or(state.lagged_mid_30s);
                let diff = (belief_fair - state.fair) / state.fair.max(1e-9);
                let p_buy = (0.5 + diff * 18.0).clamp(0.15, 0.85);
                let is_buy = rng.next_f64() < p_buy;
                let clip = rng.next_range(clip_min, clip_max);
                Some((is_buy, clip, if is_buy { "stale-buy" } else { "stale-sell" }))
            }
            TakerKind::BiasedBelief { clip_min, clip_max, max_bias_pct, .. } => {
                // Slow Ornstein-Uhlenbeck wrong private valuation bounded by ±max_bias_pct.
                let shock = (rng.next_f64() * 2.0 - 1.0) * 0.018;
                ou_bias = (ou_bias * 0.94 + shock).clamp(-max_bias_pct, max_bias_pct);
                belief_fair = state.fair * (1.0 + ou_bias);
                let p_buy = (0.5 + ou_bias * 6.0).clamp(0.1, 0.9);
                let is_buy = rng.next_f64() < p_buy;
                let clip = rng.next_range(clip_min, clip_max);
                Some((is_buy, clip, if is_buy { "bias-buy" } else { "bias-sell" }))
            }
            TakerKind::Whale { clip_min, clip_max, .. } => {
                let is_buy = rng.next_f64() < state.buy_bias;
                let clip = rng.next_range(clip_min, clip_max);
                belief_fair = state.fair * if is_buy { 1.03 } else { 0.97 };
                Some((is_buy, clip, if is_buy { "whale-buy" } else { "whale-sell" }))
            }
        };

        if let Some((is_buy, clip, reason)) = action {
            match execute_real_swap(
                &client,
                &cfg,
                base_id,
                quote_id,
                base_unit,
                quote_unit,
                &mut taker,
                is_buy,
                clip,
                state.fair,
                reason,
                &zoo,
                species,
            )
            .await
            {
                Ok(Some((height, notional_usd))) => {
                    zoo.scoreboard.record_trade(species, notional_usd, ticks_used);
                    zoo.telemetry.log(serde_json::json!({
                        "event": "swap",
                        "ts_ms": now_ms(),
                        "height": height,
                        "pair": cfg.label,
                        "agent": taker.name,
                        "species": species,
                        "mid": state.fair,
                        "belief_fair": belief_fair,
                        "best_bid": book_bb,
                        "best_ask": book_ba,
                        "vol_ewma_bps": state.vol_ewma_bps,
                        "inv_weight": inv_w,
                        "ticks_used": ticks_used,
                        "side": if is_buy { "buy" } else { "sell" },
                        "notional_usd": (notional_usd * 100.0).round() / 100.0,
                        "equity_usd": (eq_usd * 100.0).round() / 100.0,
                        "reason": reason,
                    }));
                }
                Ok(None) => {}
                Err(e) => {
                    eprintln!("[live-bots][{}] {} swap err: {e}", cfg.label, taker.name);
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(sleep_ms.max(1000))) => {}
            _ = shutdown.changed() => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn requote_maker_once(
    client: PqClient,
    cfg: LiveMarketConfig,
    pair: PairSpec,
    book: ArenaBook,
    base_id: AssetId,
    quote_id: AssetId,
    base_unit: u64,
    quote_unit: u64,
    seed_base_units: u64,
    seed_quote_units: u64,
    live_bid: f64,
    live_ask: f64,
    live_mid: f64,
    lagged_mid: f64,
    ofi: f64,
    regime_tag: String,
    nonce_store: NonceStore,
    zoo: ZooShared,
    mut ag: BinanceMmAgent,
) -> BinanceMmAgent {
    let addr = ag.primary_addr();
    let species = ag.species.slug();
    let market_id = format!("{}-{}", cfg.base_symbol, cfg.quote_symbol);
    if !ag.active_nonces.is_empty() {
        match client.dex_mm_close_and_refund(&addr, &ag.active_nonces).await {
            Ok((_closed, refunded)) => {
                ag.active_nonces.clear();
                nonce_store.remove(&addr);
                for (denom, note, pos) in refunded {
                    if denom.eq_ignore_ascii_case(cfg.base_denom) {
                        ag.base_notes.push((note, pos));
                    } else if denom.eq_ignore_ascii_case(cfg.quote_denom) {
                        ag.quote_notes.push((note, pos));
                    }
                }
            }
            Err(e) => {
                eprintln!("[live-bots][{}] {} close warn: {e}", cfg.label, ag.name);
                return ag;
            }
        }
    }

    if ag.total_base() < seed_base_units * 15 / 100 {
        if let Ok((n, p)) = client.devnet_pq_faucet(&addr, cfg.base_denom, seed_base_units).await {
            zoo.scoreboard.record_faucet_refill(
                species,
                &ag.name,
                (seed_base_units as f64 / base_unit as f64) * live_mid,
            );
            ag.base_notes.push((n, p));
        }
    }
    if ag.total_quote() < seed_quote_units * 15 / 100 {
        if let Ok((n, p)) = client.devnet_pq_faucet(&addr, cfg.quote_denom, seed_quote_units).await {
            zoo.scoreboard.record_faucet_refill(
                species,
                &ag.name,
                seed_quote_units as f64 / quote_unit as f64,
            );
            ag.quote_notes.push((n, p));
        }
    }

    let total_base = ag.total_base();
    let total_quote = ag.total_quote();
    if total_base < base_unit / 10 || total_quote < quote_unit / 10 {
        return ag;
    }

    let lvl = cfg.levels.clamp(1, 6);
    let tw = target_um_weight(live_mid, pair.range_min, pair.range_max);
    let base_val = (total_base as f64 / base_unit as f64) * live_mid;
    let quote_val = total_quote as f64 / quote_unit as f64;
    let eq = base_val + quote_val;
    zoo.scoreboard.record_equity(species, &ag.name, eq);
    let agent_w = if eq > 0.0 { base_val / eq } else { 0.5 };
    let obs = book.build_obs(agent_w, tw);

    let (quote_center, half_sp, skew, bid_mult, ask_mult, ticks_used) = match ag.species {
        MakerSpecies::CmmV4 | MakerSpecies::LoopCmm => {
            let dec = ag.cmm.step(&obs);
            let hs = (0.5 * ag.fee_tier_bps * dec.spread_mult).clamp(6.0, 95.0);
            let sk = (dec.skew_frac * hs * 0.4).clamp(-hs * 0.5, hs * 0.5);
            (
                live_mid,
                hs,
                sk,
                dec.bid_mult.clamp(0.5, 1.4),
                dec.ask_mult.clamp(0.5, 1.4),
                dec.ticks_used,
            )
        }
        MakerSpecies::NeuroSymbolicLoopSym => {
            let dec = ag.cmm.step(&obs);
            // Symbolic rule 1: Volatility & OFI regime guard.
            let vol_guard = 1.0 + ((book.vol_ewma_bps - 25.0).max(0.0) / 80.0).min(1.5);
            let mut hs = (0.5 * ag.fee_tier_bps * dec.spread_mult * vol_guard).clamp(7.0, 120.0);
            let mut sk = dec.skew_frac * hs * 0.35 - (ofi * hs * 0.35);
            let mut bm = dec.bid_mult;
            let mut am = dec.ask_mult;
            // Symbolic rule 2: Margin liquidation-magnet awareness.
            let liq = zoo.liq_rx.borrow().get(&market_id).cloned().unwrap_or_default();
            if let Some(d_long) = liq.nearest_long_liq_bps {
                if d_long > 0.0 && d_long < 300.0 {
                    hs *= 1.18;
                    sk -= 8.0; // shade bids down against cascade
                    bm *= 0.78;
                    am *= 1.15;
                }
            }
            if let Some(d_short) = liq.nearest_short_liq_bps {
                if d_short > 0.0 && d_short < 300.0 {
                    hs *= 1.18;
                    sk += 8.0;
                    am *= 0.78;
                    bm *= 1.15;
                }
            }
            // Symbolic rule 3: Hard two-sided uptime invariant (never drop a side!).
            sk = sk.clamp(-hs * 0.45, hs * 0.45);
            (
                live_mid,
                hs.clamp(7.0, 130.0),
                sk,
                bm.clamp(0.65, 1.45),
                am.clamp(0.65, 1.45),
                dec.ticks_used,
            )
        }
        MakerSpecies::StaticLagged => {
            // Naive fixed-spread quoter anchored to a 30s stale mid (gets picked off!).
            (
                lagged_mid.max(pair.range_min * 0.5),
                (ag.fee_tier_bps * 0.85).clamp(8.0, 35.0),
                0.0,
                1.0,
                1.0,
                0,
            )
        }
    };

    let eff_center_bid = if ag.species == MakerSpecies::StaticLagged {
        quote_center * 0.9994
    } else {
        live_bid
    };
    let eff_center_ask = if ag.species == MakerSpecies::StaticLagged {
        quote_center * 1.0006
    } else {
        live_ask
    };
    let fee_bps = (half_sp * 0.5).round().clamp(5.0, 100.0) as u32;
    let gamma = (10_000.0 - fee_bps as f64) / 10_000.0;
    let step_bps = (0.7 * half_sp).max(8.0);

    let deploy_base = total_base.saturating_mul(65) / 100;
    let deploy_quote = total_quote.saturating_mul(65) / 100;
    let per_lvl_base = (deploy_base / lvl as u64).max(1);
    let per_lvl_quote = (deploy_quote / lvl as u64).max(1);

    let mut flows = Vec::with_capacity(lvl * 2);
    let mut new_nonces = Vec::with_capacity(lvl * 2);
    let mut base_used = 0u64;
    let mut quote_used = 0u64;
    let mut best_eff_bid = 0.0f64;
    let mut best_eff_ask = f64::INFINITY;
    let min_eff_gap = (fee_bps as f64 + 2.0) * 1e-4;

    for i in 0..lvl {
        let dist_bps = half_sp + i as f64 * step_bps;
        let eff_bid = (eff_center_bid * (1.0 + (skew - dist_bps) * 1e-4))
            .min(quote_center * (1.0 - min_eff_gap))
            .max(pair.range_min * 0.25);
        let eff_ask = (eff_center_ask * (1.0 + (skew + dist_bps) * 1e-4))
            .max(quote_center * (1.0 + min_eff_gap))
            .min(pair.range_max * 2.5);
        if eff_bid > best_eff_bid {
            best_eff_bid = eff_bid;
        }
        if eff_ask < best_eff_ask {
            best_eff_ask = eff_ask;
        }

        let raw_p_bid = pair.raw_price(eff_bid / gamma);
        let raw_p_ask = pair.raw_price(eff_ask * gamma);
        let p_bid = (raw_p_bid * BINANCE_PRICE_SCALE).round().max(1.0) as u64;
        let p_ask = (raw_p_ask * BINANCE_PRICE_SCALE).round().max(1.0) as u64;
        let q = BINANCE_PRICE_SCALE as u64;

        let bid_q_amt = ((per_lvl_quote as f64 * bid_mult).round() as u64)
            .min(deploy_quote.saturating_sub(quote_used));
        if bid_q_amt > 0 {
            let nonce = ag.next_rseed("lm-bid");
            new_nonces.push(nonce);
            flows.push(ExternalValueFlow::DexPositionOpen {
                asset_1: base_id,
                asset_2: quote_id,
                r1: 0,
                r2: bid_q_amt,
                p: p_bid,
                q,
                fee_bps,
                nonce,
            });
            quote_used += bid_q_amt;
        }

        let ask_b_amt = ((per_lvl_base as f64 * ask_mult).round() as u64)
            .min(deploy_base.saturating_sub(base_used));
        if ask_b_amt > 0 {
            let nonce = ag.next_rseed("lm-ask");
            new_nonces.push(nonce);
            flows.push(ExternalValueFlow::DexPositionOpen {
                asset_1: base_id,
                asset_2: quote_id,
                r1: ask_b_amt,
                r2: 0,
                p: p_ask,
                q,
                fee_bps,
                nonce,
            });
            base_used += ask_b_amt;
        }
    }
    if flows.is_empty() {
        return ag;
    }

    let mut spends = Vec::new();
    let mut positions = Vec::new();
    for (n, p) in ag.base_notes.iter().take(12) {
        spends.push(SpendPlan { note: n.clone(), position: *p });
        positions.push(*p);
    }
    let spent_base_sum: u64 = ag.base_notes.iter().take(12).map(|(n, _)| n.amount).sum();
    let spent_quote_sum: u64 = ag.quote_notes.iter().take(12).map(|(n, _)| n.amount).sum();
    let use_all = spent_base_sum < base_used || spent_quote_sum < quote_used;
    if use_all {
        spends.clear();
        positions.clear();
        for (n, p) in &ag.base_notes {
            spends.push(SpendPlan { note: n.clone(), position: *p });
            positions.push(*p);
        }
        for (n, p) in &ag.quote_notes {
            spends.push(SpendPlan { note: n.clone(), position: *p });
            positions.push(*p);
        }
    } else {
        for (n, p) in ag.quote_notes.iter().take(12) {
            spends.push(SpendPlan { note: n.clone(), position: *p });
            positions.push(*p);
        }
    }
    let sb = if use_all { total_base } else { spent_base_sum };
    let sq = if use_all { total_quote } else { spent_quote_sum };

    let chg_base = PqNote::new(
        base_id,
        sb.saturating_sub(base_used),
        ag.next_addr(),
        ag.next_rseed("lm-chg-b"),
    );
    let chg_quote = PqNote::new(
        quote_id,
        sq.saturating_sub(quote_used),
        ag.next_addr(),
        ag.next_rseed("lm-chg-q"),
    );
    let (anchor, epoch, witnesses) = match client.fetch_matching_witnesses_many(&positions).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[live-bots][{}] {} witness warn: {e}", cfg.label, ag.name);
            return ag;
        }
    };
    let plan = PqTransactionPlan {
        epoch,
        spends,
        outputs: vec![chg_base.clone(), chg_quote.clone()],
        swaps: vec![],
        external_flows: flows,
    };
    let sk_clone = ag.spend_key.clone();
    let t0 = Instant::now();
    let proved = tokio::task::spawn_blocking(move || {
        let prover = PqTxProver::new();
        prover.prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk_clone)
    })
    .await;
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (tx, _pm) = match proved {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            eprintln!("[live-bots][{}] {} prove err: {e:?}", cfg.label, ag.name);
            return ag;
        }
        Err(e) => {
            eprintln!("[live-bots][{}] {} prove join err: {e}", cfg.label, ag.name);
            return ag;
        }
    };
    match client.submit_tx(&tx).await {
        Ok(resp) if resp.ok => {
            if use_all {
                ag.base_notes.clear();
                ag.quote_notes.clear();
            } else {
                let b_take = ag.base_notes.len().min(12);
                ag.base_notes.drain(0..b_take);
                let q_take = ag.quote_notes.len().min(12);
                ag.quote_notes.drain(0..q_take);
            }
            ag.base_notes.push((chg_base, resp.first_output_pos));
            ag.quote_notes.push((chg_quote, resp.first_output_pos + 1));
            ag.active_nonces = new_nonces;
            nonce_store.set(&addr, &ag.active_nonces);
            let spread_bps = (best_eff_ask - best_eff_bid) / live_mid * 10_000.0;
            zoo.scoreboard.record_quote(species, ticks_used);
            zoo.telemetry.log(serde_json::json!({
                "event": "quote",
                "ts_ms": now_ms(),
                "height": resp.height,
                "pair": cfg.label,
                "agent": ag.name,
                "species": species,
                "mid": live_mid,
                "belief_fair": quote_center,
                "best_bid": best_eff_bid,
                "best_ask": best_eff_ask,
                "spread_bps": (spread_bps * 10.0).round() / 10.0,
                "vol_ewma_bps": book.vol_ewma_bps,
                "ofi": ofi,
                "inv_weight": agent_w,
                "ticks_used": ticks_used,
                "equity_usd": (eq * 100.0).round() / 100.0,
                "prove_ms": (prove_ms * 10.0).round() / 10.0,
            }));
            println!(
                "[live-bots][{}] {} ({species}) quote={best_eff_bid:.6}/{best_eff_ask:.6} (fair={live_mid:.6}{regime_tag}) spread={spread_bps:.1}bps ticks={ticks_used} lps={} h={}",
                cfg.label,
                ag.name,
                ag.active_nonces.len(),
                resp.height
            );
        }
        Ok(resp) => {
            eprintln!(
                "[live-bots][{}] {} rejected: {}",
                cfg.label,
                ag.name,
                resp.error.unwrap_or_else(|| "unknown".into())
            );
        }
        Err(e) => {
            eprintln!("[live-bots][{}] {} submit err: {e}", cfg.label, ag.name);
        }
    }
    ag
}

#[allow(clippy::too_many_arguments)]
async fn execute_loan_offer_open(
    client: &PqClient,
    agent: &mut BinanceMmAgent,
    is_quote: bool,
    market_id: &str,
    lend_symbol: &str,
    lend_denom: &str,
    asset_id: AssetId,
    amount_micro: u64,
    apr_bps: u32,
    max_leverage_x: f64,
    zoo: &ZooShared,
) -> Result<bool, String> {
    assert_no_unbacked_taz(lend_denom)?;
    let addr = agent.primary_addr();
    let notes_ref = if is_quote {
        &mut agent.quote_notes
    } else {
        &mut agent.base_notes
    };
    let total: u64 = notes_ref.iter().map(|(n, _)| n.amount).sum();
    if total < amount_micro {
        let topup = amount_micro.saturating_mul(3);
        let (n, p) = client.devnet_pq_faucet(&addr, lend_denom, topup).await?;
        notes_ref.push((n, p));
    }

    let mut order: Vec<usize> = (0..notes_ref.len()).collect();
    order.sort_by(|&a, &b| notes_ref[b].0.amount.cmp(&notes_ref[a].0.amount));
    let mut picked = Vec::new();
    let mut picked_sum = 0u64;
    for idx in order.into_iter().take(6) {
        picked_sum = picked_sum.saturating_add(notes_ref[idx].0.amount);
        picked.push(idx);
        if picked_sum >= amount_micro {
            break;
        }
    }
    if picked_sum < amount_micro {
        return Err(format!("insufficient {lend_symbol} notes for LoanOfferOpen"));
    }
    let spends: Vec<SpendPlan> = picked
        .iter()
        .map(|&idx| SpendPlan {
            note: notes_ref[idx].0.clone(),
            position: notes_ref[idx].1,
        })
        .collect();
    let positions: Vec<u64> = spends.iter().map(|s| s.position).collect();

    let offer_id = agent.next_rseed("loan-offer");
    let offer_nft_id = loan_offer_nft_asset_id(&offer_id);
    let offer_nft = PqNote::new(offer_nft_id, 1, agent.next_addr(), agent.next_rseed("loan-nft"));
    let change_amt = picked_sum - amount_micro;
    let mut outputs = vec![offer_nft];
    let change_note = if change_amt > 0 {
        let chg = PqNote::new(asset_id, change_amt, agent.next_addr(), agent.next_rseed("loan-chg"));
        outputs.push(chg.clone());
        Some(chg)
    } else {
        None
    };

    let (anchor, epoch, witnesses) = client.fetch_matching_witnesses_many(&positions).await?;
    let plan = PqTransactionPlan {
        epoch,
        spends,
        outputs,
        swaps: vec![],
        external_flows: vec![ExternalValueFlow::LoanOfferOpen {
            offer_id,
            asset_id,
            amount: amount_micro,
            apr_bps,
            max_leverage_bps: (max_leverage_x * 10_000.0).round() as u32,
            loan_offer_nft_id: offer_nft_id,
        }],
    };
    let sk_clone = agent.spend_key.clone();
    let (tx, _pm) = tokio::task::spawn_blocking(move || {
        let prover = PqTxProver::new();
        prover.prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk_clone)
    })
    .await
    .map_err(|e| format!("loan prove join: {e}"))?
    .map_err(|e| format!("loan prove: {e:?}"))?;

    let resp = client.submit_tx(&tx).await?;
    if !resp.ok {
        return Err(resp.error.unwrap_or_else(|| "loan submit rejected".into()));
    }
    let notes_mut = if is_quote {
        &mut agent.quote_notes
    } else {
        &mut agent.base_notes
    };
    let mut desc = picked;
    desc.sort_unstable_by(|a, b| b.cmp(a));
    for idx in desc {
        notes_mut.remove(idx);
    }
    if let Some(chg) = change_note {
        notes_mut.push((chg, resp.first_output_pos + 1));
    }

    let offer_hex = hex::encode(offer_id);
    let link_body = serde_json::json!({
        "market_id": market_id,
        "lender_label": agent.name,
        "lend_asset": lend_symbol,
        "amount_micro": amount_micro,
        "min_apr_bps": apr_bps,
        "max_leverage_x": max_leverage_x,
        "term_days": 0,
        "offer_id_hex": offer_hex,
    });
    client.post_margin_offer(&link_body).await?;
    zoo.telemetry.log(serde_json::json!({
        "event": "loan_open",
        "ts_ms": now_ms(),
        "height": resp.height,
        "pair": market_id,
        "agent": agent.name,
        "species": "lender",
        "asset": lend_symbol,
        "notional_usd": (amount_micro as f64 / 1e6 * 100.0).round() / 100.0,
        "apr_bps": apr_bps,
        "max_leverage_x": max_leverage_x,
    }));
    println!(
        "[live-bots][margin] {} posted LoanOffer {:.2} {lend_symbol} on {market_id} @ {:.2}% APR (max {:.1}x) h={}",
        agent.name,
        amount_micro as f64 / 1e6,
        apr_bps as f64 / 100.0,
        max_leverage_x,
        resp.height
    );
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn run_lender_task(
    client: PqClient,
    cfg: LiveMarketConfig,
    base_id: AssetId,
    quote_id: AssetId,
    seed: String,
    fair_rx: tokio::sync::watch::Receiver<FairState>,
    zoo: ZooShared,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    rng_seed: u64,
) {
    let mut rng = Rng64::new(rng_seed);
    let market_id = format!("{}-{}", cfg.base_symbol, cfg.quote_symbol);
    let lender_seed = format!("{seed}:{}:lender", cfg.label);
    let cmm = match CmmInference::from_weights(load_base_weights(None).unwrap()) {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut ag = BinanceMmAgent::new(
        0,
        &lender_seed,
        format!("{}-lender", cfg.base_symbol.to_lowercase()),
        cmm,
        10.0,
    );
    let mut last_challenged_at: BTreeMap<u64, f64> = BTreeMap::new();

    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(4 + cfg.start_delay_secs)) => {}
        _ = shutdown.changed() => return,
    }

    loop {
        if *shutdown.borrow() {
            break;
        }
        let fair = fair_rx.borrow().fair;
        if let Ok(snap) = client.get_margin_markets().await {
            // Check available USDC & base lending depth on this market.
            let mut usdc_avail = 0u64;
            let mut base_avail = 0u64;
            if let Some(offers) = snap.get("offers").and_then(|v| v.as_array()) {
                for o in offers {
                    if o.get("market_id").and_then(|v| v.as_str()) != Some(market_id.as_str()) {
                        continue;
                    }
                    let av = o.get("available_micro").and_then(|v| v.as_u64()).unwrap_or(0);
                    let la = o.get("lend_asset").and_then(|v| v.as_str()).unwrap_or("");
                    if la.eq_ignore_ascii_case("USDC") {
                        usdc_avail = usdc_avail.saturating_add(av);
                    } else if la.eq_ignore_ascii_case(cfg.base_symbol) {
                        base_avail = base_avail.saturating_add(av);
                    }
                }
            }
            if usdc_avail < 12_000_000_000 {
                let apr = rng.next_range_u64(600, 1_450) as u32;
                let _ = execute_loan_offer_open(
                    &client,
                    &mut ag,
                    true,
                    &market_id,
                    "USDC",
                    cfg.quote_denom,
                    quote_id,
                    25_000_000_000,
                    apr,
                    3.0,
                    &zoo,
                )
                .await;
            }
            if cfg.short_margin_enabled && base_avail < 200_000_000 && fair > 0.05 {
                let base_micro = ((18_000.0 / fair).clamp(50.0, 25_000.0) * 1_000_000.0).round() as u64;
                let apr = rng.next_range_u64(700, 1_650) as u32;
                let _ = execute_loan_offer_open(
                    &client,
                    &mut ag,
                    false,
                    &market_id,
                    cfg.base_symbol,
                    cfg.base_denom,
                    base_id,
                    base_micro,
                    apr,
                    3.0,
                    &zoo,
                )
                .await;
            }

            // Actively margin-call open vaults when mark moves >= 1.5% since last check!
            if let Some(positions) = snap.get("positions").and_then(|v| v.as_array()) {
                for p in positions {
                    if p.get("market_id").and_then(|v| v.as_str()) != Some(market_id.as_str()) {
                        continue;
                    }
                    if p.get("status").and_then(|v| v.as_str()) != Some("open") {
                        continue;
                    }
                    if !p.get("active_challenge").map(|v| v.is_null()).unwrap_or(true) {
                        continue;
                    }
                    let Some(pid) = p.get("id").and_then(|v| v.as_u64()) else {
                        continue;
                    };
                    let entry = p
                        .get("entry_price_micro")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as f64
                        / 1e6;
                    let matched_offer_id = p
                        .get("matched_loans")
                        .and_then(|v| v.as_array())
                        .and_then(|arr| {
                            arr.iter().find(|l| {
                                l.get("lender_label").and_then(|s| s.as_str()) == Some(ag.name.as_str())
                            })
                        })
                        .and_then(|l| l.get("offer_id").and_then(|v| v.as_u64()));
                    if matched_offer_id.is_none() {
                        continue;
                    }
                    let ref_p = last_challenged_at.get(&pid).copied().unwrap_or(entry);
                    if ref_p > 0.0 && ((fair - ref_p) / ref_p).abs() >= 0.015 {
                        let body = serde_json::json!({
                            "position_id": pid,
                            "challenger_label": ag.name,
                            "lender_offer_id": matched_offer_id,
                            "window_blocks": 24,
                        });
                        if client.post_margin_challenge(&body).await.is_ok() {
                            last_challenged_at.insert(pid, fair);
                            zoo.scoreboard.bump("lender", "challenges", 1);
                            zoo.telemetry.log(serde_json::json!({
                                "event": "margin_challenge",
                                "ts_ms": now_ms(),
                                "pair": market_id,
                                "agent": ag.name,
                                "species": "lender",
                                "position_id": pid,
                                "mid": fair,
                            }));
                            println!(
                                "[live-bots][margin] {} challenged vault #{pid} on {market_id} @ ${fair:.4}",
                                ag.name
                            );
                        }
                    }
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(rng.next_range_u64(8, 13))) => {}
            _ = shutdown.changed() => break,
        }
    }
}

#[derive(Clone, Debug)]
struct TrackedMarginPos {
    onchain_pos_id: Hash32,
    pos_nft_note: PqNote,
    pos_nft_pos: u64,
    margin_micro: u64,
    engine_pos_id: Option<u64>,
    is_long: bool,
    entry_price: f64,
    leverage_x: f64,
    r1cs_wit: Option<VaultSolvencyWitness>,
    r1cs_cm: [u8; 32],
    r1cs_th: [u8; 32],
    opened_height: u64,
}

#[allow(clippy::too_many_arguments)]
async fn run_margin_trader_task(
    client: PqClient,
    cfg: LiveMarketConfig,
    quote_id: AssetId,
    seed: String,
    is_fomo_style: bool,
    fair_rx: tokio::sync::watch::Receiver<FairState>,
    zoo: ZooShared,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    rng_seed: u64,
) {
    let mut rng = Rng64::new(rng_seed);
    let market_id = format!("{}-{}", cfg.base_symbol, cfg.quote_symbol);
    let species = if is_fomo_style { "margin-fomo" } else { "margin-rev" };
    let name = format!("{}-{species}", cfg.base_symbol.to_lowercase());
    let m_seed = format!("{seed}:{}:{species}", cfg.label);
    let cmm = match CmmInference::from_weights(load_base_weights(None).unwrap()) {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut ag = BinanceMmAgent::new(0, &m_seed, name.clone(), cmm, 10.0);
    let addr = ag.primary_addr();
    let mut active_vault: Option<TrackedMarginPos> = None;
    let mut active_perp_id: Option<(u64, bool, f64, f64)> = None; // (id, is_long, entry, margin_usd)
    let mut cycle = 0u64;

    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(10 + cfg.start_delay_secs * 2)) => {}
        _ = shutdown.changed() => return,
    }

    loop {
        if *shutdown.borrow() {
            break;
        }
        cycle = cycle.wrapping_add(1);
        let state = fair_rx.borrow().clone();

        // 1. Sync & manage any active on-chain isolated margin vault.
        if let Ok(snap) = client.get_margin_markets().await {
            if let Some(ref mut tracked) = active_vault {
                let mut found_open = false;
                let mut found_status = String::new();
                let mut has_challenge = false;
                let mut engine_id_opt = tracked.engine_pos_id;
                let mut mark_micro_cur = (state.fair * 1e6).round().max(1.0) as u64;
                if let Some(mkts) = snap.get("markets").and_then(|v| v.as_array()) {
                    for m in mkts {
                        if m.get("market_id").and_then(|v| v.as_str()) == Some(market_id.as_str()) {
                            mark_micro_cur = m
                                .get("mark_price_micro")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(mark_micro_cur);
                            break;
                        }
                    }
                }
                if let Some(positions) = snap.get("positions").and_then(|v| v.as_array()) {
                    for p in positions {
                        let owner_ok = p.get("owner_label").and_then(|v| v.as_str()) == Some(ag.name.as_str());
                        let mkt_ok = p.get("market_id").and_then(|v| v.as_str()) == Some(market_id.as_str());
                        let pid_val = p.get("id").and_then(|v| v.as_u64());
                        if (engine_id_opt.is_some() && pid_val == engine_id_opt) || (engine_id_opt.is_none() && owner_ok && mkt_ok) {
                            let st = p.get("status").and_then(|v| v.as_str()).unwrap_or("");
                            found_status = st.to_string();
                            engine_id_opt = pid_val;
                            if let Some(oh) = p.get("opened_height").and_then(|v| v.as_u64()) {
                                tracked.opened_height = oh;
                            }
                            if st == "open" {
                                found_open = true;
                                has_challenge = !p.get("active_challenge").map(|v| v.is_null()).unwrap_or(true);
                            }
                            break;
                        }
                    }
                }
                tracked.engine_pos_id = engine_id_opt;

                if !found_open {
                    if found_status == "liquidated" {
                        zoo.scoreboard.bump(species, "liquidations", 1);
                        zoo.telemetry.log(serde_json::json!({
                            "event": "liquidation",
                            "ts_ms": now_ms(),
                            "pair": market_id,
                            "agent": ag.name,
                            "species": species,
                            "position_id": tracked.engine_pos_id,
                            "side": if tracked.is_long { "long" } else { "short" },
                            "leverage_x": tracked.leverage_x,
                            "mid": state.fair,
                        }));
                        println!("[live-bots][margin] {name} vault {:?} LIQUIDATED @ ${:.4}", tracked.engine_pos_id, state.fair);
                    }
                    active_vault = None;
                } else {
                    // Answer ZK margin-call challenge (margin-fomo skips 18% to stress-test timeout liquidations!)
                    if has_challenge {
                        if let Some(eid) = tracked.engine_pos_id {
                            let skip_it = is_fomo_style && rng.next_f64() < 0.18;
                            if !skip_it {
                                // Prove 1-bit half-space solvency CLIENT-SIDE via Ligerito R1CS!
                                let cur_h = client.status().await.map(|s| s.height).unwrap_or(tracked.opened_height + 5);
                                let mut body = serde_json::json!({ "position_id": eid });
                                let mut proved_client = false;
                                if let Some(ref wit) = tracked.r1cs_wit {
                                    let pub_in = VaultSolvencyPublic {
                                        vault_cm: tracked.r1cs_cm,
                                        terms_hash: tracked.r1cs_th,
                                        mark_price_micro: mark_micro_cur,
                                        blocks_elapsed: cur_h.saturating_sub(tracked.opened_height).max(1),
                                        is_long: tracked.is_long,
                                    };
                                    let wit_c = wit.clone();
                                    if let Ok(Ok(proof)) = tokio::task::spawn_blocking(move || {
                                        prove_vault_solvency(&pub_in, &wit_c)
                                    })
                                    .await
                                    {
                                        if let Ok(raw) = postcard::to_allocvec(&proof) {
                                            body["r1cs_proof_hex"] = serde_json::json!(hex::encode(raw));
                                            proved_client = true;
                                        }
                                    }
                                }
                                match client.post_margin_respond(&body).await {
                                    Ok(_) => {
                                        zoo.scoreboard.bump(species, "solvency_proofs", 1);
                                        zoo.telemetry.log(serde_json::json!({
                                            "event": "margin_respond",
                                            "ts_ms": now_ms(),
                                            "pair": market_id,
                                            "agent": ag.name,
                                            "species": species,
                                            "position_id": eid,
                                            "client_r1cs": proved_client,
                                            "mid": state.fair,
                                        }));
                                    }
                                    Err(e) => {
                                        eprintln!("[live-bots][margin] {name} respond #{eid}: {e}");
                                    }
                                }
                            } else {
                                println!("[live-bots][margin] {name} intentionally ignoring challenge #{eid} (timeout test)");
                            }
                        }
                    }

                    // TP/SL check: margin-fomo holds with NO stop-loss so real crashes liquidate it!
                    let dir = if tracked.is_long { 1.0 } else { -1.0 };
                    let move_pct = dir * (state.fair - tracked.entry_price) / tracked.entry_price.max(1e-9);
                    let lev_pnl_pct = move_pct * tracked.leverage_x;
                    let should_close = if is_fomo_style {
                        lev_pnl_pct >= 0.12
                    } else {
                        lev_pnl_pct >= 0.06 || lev_pnl_pct <= -0.15
                    };
                    if should_close {
                        if let Some(eid) = tracked.engine_pos_id {
                            let close_pos_id = tracked.onchain_pos_id;
                            let nft_id = margin_position_nft_asset_id(&close_pos_id);
                            let payout_note = PqNote::new(
                                quote_id,
                                tracked.margin_micro,
                                ag.next_addr(),
                                ag.next_rseed("m-close-out"),
                            );
                            if let Ok((anchor, epoch, witnesses)) =
                                client.fetch_matching_witnesses_many(&[tracked.pos_nft_pos]).await
                            {
                                let plan = PqTransactionPlan {
                                    epoch,
                                    spends: vec![SpendPlan {
                                        note: tracked.pos_nft_note.clone(),
                                        position: tracked.pos_nft_pos,
                                    }],
                                    outputs: vec![payout_note.clone()],
                                    swaps: vec![],
                                    external_flows: vec![ExternalValueFlow::MarginPositionClose {
                                        position_id: close_pos_id,
                                        position_nft_id: nft_id,
                                        payout_asset_id: quote_id,
                                        payout_amount: tracked.margin_micro,
                                    }],
                                };
                                let sk_clone = ag.spend_key.clone();
                                if let Ok(Ok((tx, _))) = tokio::task::spawn_blocking(move || {
                                    PqTxProver::new().prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk_clone)
                                })
                                .await
                                {
                                    if let Ok(resp) = client.submit_tx(&tx).await {
                                        if resp.ok {
                                            ag.quote_notes.push((payout_note, resp.first_output_pos));
                                            let _ = client
                                                .post_margin_close(&serde_json::json!({
                                                    "position_id": eid,
                                                    "position_id_hex": hex::encode(close_pos_id),
                                                }))
                                                .await;
                                            zoo.telemetry.log(serde_json::json!({
                                                "event": "margin_close",
                                                "ts_ms": now_ms(),
                                                "height": resp.height,
                                                "pair": market_id,
                                                "agent": ag.name,
                                                "species": species,
                                                "position_id": eid,
                                                "pnl_pct": (lev_pnl_pct * 10000.0).round() / 100.0,
                                                "mid": state.fair,
                                            }));
                                            active_vault = None;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2. Open a new real on-chain shielded margin vault if idle!
            if active_vault.is_none() {
                if let Ok(solv) = client.get_pq_solvency().await {
                    let quote_asset_hex = hex::encode(quote_id);
                    let mut matching_offer: Option<(Hash32, u64)> = None;
                    if let Some(offers) = solv.get("active_loan_offers").and_then(|v| v.as_array()) {
                        for o in offers {
                            let asset_ok = o.get("asset_id").and_then(|v| v.as_str()) == Some(quote_asset_hex.as_str());
                            let avail = o.get("available").and_then(|v| v.as_u64()).unwrap_or(0);
                            if asset_ok && avail >= 500_000_000 {
                                if let Some(oh) = o.get("offer_id_hex").and_then(|v| v.as_str()) {
                                    if let Ok(oid) = hex32(oh) {
                                        matching_offer = Some((oid, avail));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if let Some((offer_id, avail)) = matching_offer {
                        let margin_usd = rng.next_range(120.0, 420.0);
                        let margin_micro = (margin_usd * 1_000_000.0).round() as u64;
                        let lev = if is_fomo_style {
                            rng.next_range(2.6, 3.0)
                        } else {
                            rng.next_range(2.0, 2.8)
                        };
                        let borrow_micro = ((margin_micro as f64) * (lev - 1.0)).round() as u64;
                        let is_long = if cfg.short_margin_enabled {
                            if is_fomo_style {
                                state.ret_bps >= 0.0 || rng.next_f64() < 0.6
                            } else {
                                state.fair <= state.ma_slow
                            }
                        } else {
                            true
                        };
                        if borrow_micro <= avail && margin_micro > 0 {
                            if ag.total_quote() < margin_micro {
                                if let Ok((n, p)) = client
                                    .devnet_pq_faucet(&addr, cfg.quote_denom, 5_000_000_000)
                                    .await
                                {
                                    ag.quote_notes.push((n, p));
                                }
                            }
                            let mut order: Vec<usize> = (0..ag.quote_notes.len()).collect();
                            order.sort_by(|&a, &b| ag.quote_notes[b].0.amount.cmp(&ag.quote_notes[a].0.amount));
                            let mut picked = Vec::new();
                            let mut psum = 0u64;
                            for idx in order.into_iter().take(6) {
                                psum = psum.saturating_add(ag.quote_notes[idx].0.amount);
                                picked.push(idx);
                                if psum >= margin_micro {
                                    break;
                                }
                            }
                            if psum >= margin_micro {
                                let spends: Vec<SpendPlan> = picked
                                    .iter()
                                    .map(|&idx| SpendPlan {
                                        note: ag.quote_notes[idx].0.clone(),
                                        position: ag.quote_notes[idx].1,
                                    })
                                    .collect();
                                let positions: Vec<u64> = spends.iter().map(|s| s.position).collect();
                                let onchain_pos_id = agent_rseed(&mut ag, "m-pos-id");
                                let nft_id = margin_position_nft_asset_id(&onchain_pos_id);
                                let pos_nft = PqNote::new(nft_id, 1, ag.next_addr(), ag.next_rseed("m-pos-nft"));
                                let mut outputs = vec![pos_nft.clone()];
                                let chg_amt = psum - margin_micro;
                                let chg_note = if chg_amt > 0 {
                                    let c = PqNote::new(quote_id, chg_amt, ag.next_addr(), ag.next_rseed("m-pos-chg"));
                                    outputs.push(c.clone());
                                    Some(c)
                                } else {
                                    None
                                };
                                if let Ok((anchor, epoch, witnesses)) =
                                    client.fetch_matching_witnesses_many(&positions).await
                                {
                                    let plan = PqTransactionPlan {
                                        epoch,
                                        spends,
                                        outputs,
                                        swaps: vec![],
                                        external_flows: vec![ExternalValueFlow::MarginPositionOpen {
                                            position_id: onchain_pos_id,
                                            offer_id,
                                            collateral_asset_id: quote_id,
                                            collateral_amount: margin_micro,
                                            borrow_asset_id: quote_id,
                                            borrow_amount: borrow_micro,
                                            position_nft_id: nft_id,
                                        }],
                                    };
                                    let sk_clone = ag.spend_key.clone();
                                    if let Ok(Ok((tx, _))) = tokio::task::spawn_blocking(move || {
                                        PqTxProver::new().prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk_clone)
                                    })
                                    .await
                                    {
                                        if let Ok(resp) = client.submit_tx(&tx).await {
                                            if resp.ok {
                                                let mut desc = picked;
                                                desc.sort_unstable_by(|a, b| b.cmp(a));
                                                for idx in desc {
                                                    ag.quote_notes.remove(idx);
                                                }
                                                if let Some(c) = chg_note {
                                                    ag.quote_notes.push((c, resp.first_output_pos + 1));
                                                }
                                                // Fetch live TWAP mark + best lender APR to compute exact private-blinding Vision-4 R1CS commitment!
                                                let pre_ms = client.get_margin_markets().await.ok();
                                                let pre_mark = pre_ms
                                                    .as_ref()
                                                    .and_then(|ms| {
                                                        ms.get("markets")?.as_array()?.iter().find(|m| {
                                                            m.get("market_id").and_then(|v| v.as_str()) == Some(market_id.as_str())
                                                        }).and_then(|m| m.get("mark_price_micro").and_then(|v| v.as_u64()))
                                                    })
                                                    .unwrap_or((state.fair * 1e6).round().max(1.0) as u64);
                                                let pre_apr = pre_ms
                                                    .as_ref()
                                                    .and_then(|ms| {
                                                        ms.get("liquidity")?.as_array()?.iter().find(|l| {
                                                            l.get("market_id").and_then(|v| v.as_str()) == Some(market_id.as_str())
                                                        }).and_then(|l| {
                                                            let key = if is_long { "long_best_apr_bps" } else { "short_best_apr_bps" };
                                                            l.get(key).and_then(|v| v.as_u64())
                                                        })
                                                    })
                                                    .unwrap_or(800) as u32;
                                                let lev_bps = (lev * 10_000.0).floor() as u128;
                                                let notional_m = ((margin_micro as u128) * lev_bps / 10_000) as u64;
                                                let (exp_col, exp_debt) = if is_long {
                                                    (
                                                        ((notional_m as u128) * 1_000_000 / pre_mark.max(1) as u128) as u64,
                                                        notional_m.saturating_sub(margin_micro),
                                                    )
                                                } else {
                                                    (
                                                        margin_micro.saturating_add(notional_m),
                                                        ((notional_m as u128) * 1_000_000 / pre_mark.max(1) as u128) as u64,
                                                    )
                                                };
                                                let r_vault = agent_rseed(&mut ag, "r1cs-vault-r");
                                                let pre_maint_bps: u32 = pre_ms
                                                    .as_ref()
                                                    .and_then(|ms| {
                                                        ms.get("markets")?.as_array()?.iter().find(|m| {
                                                            m.get("market_id").and_then(|v| v.as_str()) == Some(market_id.as_str())
                                                        })?.get("maintenance_ratio_bps")?.as_u64()
                                                    })
                                                    .unwrap_or(10_800) as u32;
                                                let pre_wit = VaultSolvencyWitness {
                                                    collateral_micro: exp_col,
                                                    debt_principal_micro: exp_debt,
                                                    apr_bps: pre_apr,
                                                    maint_bps: pre_maint_bps,
                                                    window_blocks: 24,
                                                    r_vault,
                                                };
                                                let pre_cm = vault_commitment(&pre_wit, is_long);
                                                let pre_th = vault_terms_hash(pre_wit.apr_bps, pre_wit.maint_bps, pre_wit.window_blocks);
                                                // Pass r_vault_hex + window_blocks so pd computes and binds the canonical
                                                // Vision-4 commitment from the actual fee-netted matched vault parameters.
                                                let link_body = serde_json::json!({
                                                    "market_id": market_id,
                                                    "is_long": is_long,
                                                    "margin_micro": margin_micro,
                                                    "leverage_x": lev,
                                                    "max_apr_bps": 2_500,
                                                    "owner_label": ag.name,
                                                    "position_id_hex": hex::encode(onchain_pos_id),
                                                    "r_vault_hex": hex::encode(r_vault),
                                                    "window_blocks": pre_wit.window_blocks,
                                                });
                                                if let Ok(msnap) = client.post_margin_open(&link_body).await {
                                                    let matched_p = msnap
                                                        .get("positions")
                                                        .and_then(|v| v.as_array())
                                                        .and_then(|arr| {
                                                            arr.iter().find(|p| {
                                                                p.get("owner_label").and_then(|v| v.as_str()) == Some(ag.name.as_str())
                                                                    && p.get("market_id").and_then(|v| v.as_str()) == Some(market_id.as_str())
                                                                    && p.get("status").and_then(|v| v.as_str()) == Some("open")
                                                            })
                                                        });
                                                    let eid = matched_p.and_then(|p| p.get("id").and_then(|v| v.as_u64()));
                                                    let (r1cs_wit, r1cs_cm, r1cs_th, opened_h) = if let Some(mp) = matched_p {
                                                        let col = mp.get("collateral_amount_micro").and_then(|v| v.as_u64()).unwrap_or(exp_col);
                                                        let debt = mp.get("debt_principal_micro").and_then(|v| v.as_u64()).unwrap_or(exp_debt);
                                                        let apr = mp.get("blended_apr_bps").and_then(|v| v.as_u64()).unwrap_or(800) as u32;
                                                        let oh = mp.get("opened_height").and_then(|v| v.as_u64()).unwrap_or(resp.height);
                                                        let maint_bps = msnap
                                                            .get("markets")
                                                            .and_then(|v| v.as_array())
                                                            .and_then(|arr| {
                                                                arr.iter().find(|m| {
                                                                    m.get("market_id").and_then(|v| v.as_str()) == Some(market_id.as_str())
                                                                })?.get("maintenance_ratio_bps")?.as_u64()
                                                            })
                                                            .unwrap_or(pre_maint_bps as u64) as u32;
                                                        let wit = VaultSolvencyWitness {
                                                            collateral_micro: col,
                                                            debt_principal_micro: debt,
                                                            apr_bps: apr,
                                                            maint_bps,
                                                            window_blocks: pre_wit.window_blocks,
                                                            r_vault,
                                                        };
                                                        let cm = vault_commitment(&wit, is_long);
                                                        let th = vault_terms_hash(wit.apr_bps, wit.maint_bps, wit.window_blocks);
                                                        let bound_matches = mp
                                                            .get("r1cs_vault_cm")
                                                            .and_then(|v| v.as_str())
                                                            .is_some_and(|s| s.eq_ignore_ascii_case(&hex::encode(cm)));
                                                        if bound_matches {
                                                            (Some(wit), cm, th, oh)
                                                        } else {
                                                            (None, cm, th, oh)
                                                        }
                                                    } else {
                                                        (None, pre_cm, pre_th, resp.height)
                                                    };
                                                    active_vault = Some(TrackedMarginPos {
                                                        onchain_pos_id,
                                                        pos_nft_note: pos_nft,
                                                        pos_nft_pos: resp.first_output_pos,
                                                        margin_micro,
                                                        engine_pos_id: eid,
                                                        is_long,
                                                        entry_price: state.fair,
                                                        leverage_x: lev,
                                                        r1cs_wit,
                                                        r1cs_cm,
                                                        r1cs_th,
                                                        opened_height: opened_h,
                                                    });
                                                    zoo.scoreboard.bump(species, "margin_opens", 1);
                                                    zoo.telemetry.log(serde_json::json!({
                                                        "event": "margin_open",
                                                        "ts_ms": now_ms(),
                                                        "height": resp.height,
                                                        "pair": market_id,
                                                        "agent": ag.name,
                                                        "species": species,
                                                        "position_id": eid,
                                                        "side": if is_long { "long" } else { "short" },
                                                        "notional_usd": (margin_usd * lev * 100.0).round() / 100.0,
                                                        "leverage_x": (lev * 100.0).round() / 100.0,
                                                        "mid": state.fair,
                                                    }));
                                                    println!(
                                                        "[live-bots][margin] {name} OPEN {:.2}x {} #{:?} on {market_id} (${margin_usd:.0} margin) h={}",
                                                        lev,
                                                        if is_long { "LONG" } else { "SHORT" },
                                                        eid,
                                                        resp.height
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Also run high-frequency shielded Perps (5x-10x) for rapid anonymous-bucket liquidations!
        if cycle % 2 == 0 {
            if let Some((pid, is_long, entry, _m_usd)) = active_perp_id {
                let dir = if is_long { 1.0 } else { -1.0 };
                let move_pct = dir * (state.fair - entry) / entry.max(1e-9);
                if move_pct >= 0.03 {
                    let _ = client.post_perps_close(&serde_json::json!({ "position_id": pid })).await;
                    active_perp_id = None;
                } else if let Ok(ps) = client.get_perps_markets().await {
                    let still_open = ps
                        .get("positions")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter().any(|p| {
                                p.get("id").and_then(|v| v.as_u64()) == Some(pid)
                                    && p.get("status").and_then(|v| v.as_str()) == Some("open")
                            })
                        })
                        .unwrap_or(false);
                    if !still_open {
                        active_perp_id = None;
                    }
                }
            } else {
                let lev = rng.next_range(5.0, 8.0);
                let is_long = rng.next_f64() < 0.5;
                let margin_usd = rng.next_range(40.0, 140.0);
                let body = serde_json::json!({
                    "market_id": market_id,
                    "is_long": is_long,
                    "margin_micro": (margin_usd * 1_000_000.0).round() as u64,
                    "leverage_x": lev,
                });
                if let Ok(ps) = client.post_perps_open(&body).await {
                    if let Some(pid) = ps
                        .get("positions")
                        .and_then(|v| v.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|p| p.get("id").and_then(|v| v.as_u64()))
                    {
                        active_perp_id = Some((pid, is_long, state.fair, margin_usd));
                        zoo.scoreboard.bump(species, "perp_opens", 1);
                        zoo.telemetry.log(serde_json::json!({
                            "event": "perp_open",
                            "ts_ms": now_ms(),
                            "pair": market_id,
                            "agent": ag.name,
                            "species": species,
                            "position_id": pid,
                            "side": if is_long { "long" } else { "short" },
                            "leverage_x": (lev * 100.0).round() / 100.0,
                            "notional_usd": (margin_usd * lev * 100.0).round() / 100.0,
                            "mid": state.fair,
                        }));
                    }
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(rng.next_range_u64(6, 11))) => {}
            _ = shutdown.changed() => break,
        }
    }
}

fn agent_rseed(ag: &mut BinanceMmAgent, tag: &str) -> Hash32 {
    ag.next_rseed(tag)
}

#[allow(clippy::too_many_arguments)]
async fn run_liquidator_and_scoreboard_task(
    client: PqClient,
    liq_tx: tokio::sync::watch::Sender<BTreeMap<String, LiqPairIntel>>,
    zoo: ZooShared,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut last_board = Instant::now();
    loop {
        if *shutdown.borrow() {
            break;
        }
        if let Ok(snap) = client.get_margin_markets().await {
            let mut mark_map: BTreeMap<String, f64> = BTreeMap::new();
            let mut intel_map: BTreeMap<String, LiqPairIntel> = BTreeMap::new();
            if let Some(mkts) = snap.get("markets").and_then(|v| v.as_array()) {
                for m in mkts {
                    if let Some(mid) = m.get("market_id").and_then(|v| v.as_str()) {
                        let px = m.get("mark_price_micro").and_then(|v| v.as_u64()).unwrap_or(0) as f64 / 1e6;
                        mark_map.insert(mid.to_string(), px);
                        let e = intel_map.entry(mid.to_string()).or_default();
                        e.liquidations_count = m.get("liquidations_count").and_then(|v| v.as_u64()).unwrap_or(0);
                    }
                }
            }
            let mut should_sweep = false;
            let mut auction_bids: Vec<(u64, u64, String)> = Vec::new();
            let cur_height = client.status().await.map(|s| s.height).unwrap_or(0);
            if let Some(positions) = snap.get("positions").and_then(|v| v.as_array()) {
                for p in positions {
                    let st = p.get("status").and_then(|v| v.as_str()).unwrap_or("");
                    if st == "auction" {
                        should_sweep = true;
                        if let (Some(pid), Some(auc)) = (p.get("id").and_then(|v| v.as_u64()), p.get("auction")) {
                            let start_h = auc.get("start_height").and_then(|v| v.as_u64()).unwrap_or(cur_height);
                            let dur = auc.get("duration_blocks").and_then(|v| v.as_u64()).unwrap_or(40).max(1);
                            let max_d = auc.get("max_discount_bps").and_then(|v| v.as_u64()).unwrap_or(1_200);
                            let rem_d = auc.get("debt_remaining_micro").and_then(|v| v.as_u64()).unwrap_or(0);
                            let elapsed = cur_height.saturating_sub(start_h).min(dur);
                            let disc_bps = max_d * elapsed / dur;
                            // Competing Dutch-auction keepers: keeper-fast @ >=250bps (partial 55%), keeper-arb @ >=400bps (full).
                            if disc_bps >= 400 && rem_d > 0 {
                                auction_bids.push((pid, rem_d, "keeper-arb".to_string()));
                            } else if disc_bps >= 250 && rem_d > 0 {
                                auction_bids.push((pid, (rem_d * 55) / 100, "keeper-fast".to_string()));
                            }
                        }
                        continue;
                    }
                    if st != "open" {
                        continue;
                    }
                    let Some(mid) = p.get("market_id").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let mark = mark_map.get(mid).copied().unwrap_or(0.0);
                    let liq = p.get("liq_price_micro").and_then(|v| v.as_u64()).unwrap_or(0) as f64 / 1e6;
                    let is_long = p.get("is_long").and_then(|v| v.as_bool()).unwrap_or(true);
                    let has_ch = !p.get("active_challenge").map(|v| v.is_null()).unwrap_or(true);
                    let e = intel_map.entry(mid.to_string()).or_default();
                    e.open_positions += 1;
                    if has_ch {
                        e.active_challenges += 1;
                        should_sweep = true;
                    }
                    if mark > 0.0 && liq > 0.0 {
                        let dist_bps = if is_long {
                            (mark - liq) / mark * 10_000.0
                        } else {
                            (liq - mark) / mark * 10_000.0
                        };
                        if dist_bps <= 150.0 {
                            should_sweep = true;
                        }
                        if is_long {
                            e.nearest_long_liq_bps = Some(
                                e.nearest_long_liq_bps.map_or(dist_bps, |cur| cur.min(dist_bps)),
                            );
                        } else {
                            e.nearest_short_liq_bps = Some(
                                e.nearest_short_liq_bps.map_or(dist_bps, |cur| cur.min(dist_bps)),
                            );
                        }
                    }
                }
            }
            let _ = liq_tx.send(intel_map);
            for (pid, repay, keeper) in auction_bids {
                let body = serde_json::json!({
                    "position_id": pid,
                    "keeper_label": keeper,
                    "repay_debt_micro": repay,
                });
                if let Ok(res) = client.post_margin_auction_bid(&body).await {
                    let fill = &res["fill"];
                    zoo.scoreboard.bump("keeper", "liquidations", 1);
                    zoo.telemetry.log(serde_json::json!({
                        "event": "auction_bid",
                        "ts_ms": now_ms(),
                        "agent": keeper,
                        "species": "keeper",
                        "position_id": pid,
                        "discount_bps": fill["discount_bps"],
                        "repaid_usd": fill["repaid_debt_micro"].as_u64().unwrap_or(0) as f64 / 1e6,
                        "restored_open": fill["restored_open"],
                    }));
                    println!(
                        "[live-bots][keeper] {keeper} filled auction vault #{pid} repay=${:.2} disc={}bps restored={}",
                        fill["repaid_debt_micro"].as_u64().unwrap_or(0) as f64 / 1e6,
                        fill["discount_bps"].as_u64().unwrap_or(0),
                        fill["restored_open"].as_bool().unwrap_or(false),
                    );
                }
            }
            if should_sweep {
                if let Ok(sw) = client.post_margin_sweep(None).await {
                    if let Some(arr) = sw.get("liquidated").and_then(|v| v.as_array()) {
                        if !arr.is_empty() {
                            zoo.scoreboard.bump("liquidator", "liquidations", arr.len() as u64);
                            for l in arr {
                                zoo.telemetry.log(serde_json::json!({
                                    "event": "sweep_liquidation",
                                    "ts_ms": now_ms(),
                                    "pair": l.get("market_id"),
                                    "agent": "zoo-liquidator",
                                    "species": "liquidator",
                                    "position_id": l.get("id"),
                                    "pnl_usd": l.get("realized_pnl_micro").and_then(|v| v.as_i64()).unwrap_or(0) as f64 / 1e6,
                                }));
                            }
                            println!("[live-bots][liquidator] SWEPT {} underwater/expired vault(s)!", arr.len());
                        }
                    }
                }
            }
        }

        if last_board.elapsed().as_secs() >= 60 {
            last_board = Instant::now();
            let rows = zoo.scoreboard.snapshot_rows();
            println!("[live-bots][scoreboard] ===== 60s LIVE SPECIES LEADERBOARD =====");
            for r in &rows {
                println!(
                    "  {:<15} agents={:<2} quotes={:<4} trades={:<4} vol=${:<10.0} margin={} ch={} zk_ok={} liq={} perp={} int={}/{} ticks={:.2} pnl=${:+.0} (faucet=${:.0})",
                    r["species"].as_str().unwrap_or(""),
                    r["agents"].as_u64().unwrap_or(0),
                    r["quotes"].as_u64().unwrap_or(0),
                    r["trades"].as_u64().unwrap_or(0),
                    r["volume_usd"].as_f64().unwrap_or(0.0),
                    r["margin_opens"].as_u64().unwrap_or(0),
                    r["challenges"].as_u64().unwrap_or(0),
                    r["solvency_proofs"].as_u64().unwrap_or(0),
                    r["liquidations"].as_u64().unwrap_or(0),
                    r["perp_opens"].as_u64().unwrap_or(0),
                    r["intent_submits"].as_u64().unwrap_or(0),
                    r["intent_fills"].as_u64().unwrap_or(0),
                    r["avg_ticks"].as_f64().unwrap_or(0.0),
                    r["pnl_usd"].as_f64().unwrap_or(0.0),
                    r["faucet_inflow_usd"].as_f64().unwrap_or(0.0),
                );
            }
            zoo.telemetry.log(serde_json::json!({
                "event": "scoreboard",
                "ts_ms": now_ms(),
                "rows": rows,
            }));
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            _ = shutdown.changed() => break,
        }
    }
}

async fn prove_intent_transfer_tx(
    client: &PqClient,
    sk: &PqSpendKey,
    in_notes: &mut Vec<(PqNote, u64)>,
    asset_id: AssetId,
    send_amount: u64,
    recipient: penumbra_pq_pool::PqAddress,
    rseed_tag: &[u8],
) -> Result<(PqTransaction, PqNote, usize, Option<PqNote>), String> {
    let mut picked = Vec::new();
    let mut picked_sum = 0u64;
    let mut rem = Vec::new();
    for (n, p) in in_notes.drain(..) {
        if picked_sum < send_amount && n.asset_id == asset_id {
            picked_sum = picked_sum.saturating_add(n.amount);
            picked.push((n, p));
        } else {
            rem.push((n, p));
        }
    }
    if picked_sum < send_amount {
        *in_notes = picked.into_iter().chain(rem).collect();
        return Err("insufficient balance for intent transfer".to_string());
    }
    let out_note = PqNote::new(
        asset_id,
        send_amount,
        recipient,
        blake3_hash(b"penumbra2-intent-bot-out", rseed_tag),
    );
    let change_amt = picked_sum - send_amount;
    let mut outputs = vec![out_note.clone()];
    let change_note = if change_amt > 0 {
        let cn = PqNote::new(
            asset_id,
            change_amt,
            sk.address(0),
            blake3_hash(b"penumbra2-intent-bot-chg", rseed_tag),
        );
        outputs.push(cn.clone());
        Some(cn)
    } else {
        None
    };
    let positions: Vec<u64> = picked.iter().map(|(_, p)| *p).collect();
    let spends: Vec<SpendPlan> = picked
        .iter()
        .map(|(n, p)| SpendPlan {
            note: n.clone(),
            position: *p,
        })
        .collect();
    let (anchor, epoch, witnesses) = match client.fetch_matching_witnesses_many(&positions).await {
        Ok(v) => v,
        Err(e) => {
            *in_notes = picked.into_iter().chain(rem).collect();
            return Err(e);
        }
    };
    let plan = PqTransactionPlan {
        epoch,
        spends,
        outputs,
        swaps: vec![],
        external_flows: vec![],
    };
    let sk_c = sk.clone();
    let tx_res = tokio::task::spawn_blocking(move || {
        let prover = PqTxProver::with_profile(penumbra_pq_pool::SecurityProfile::Classical100);
        let fvk = sk_c.full_viewing_key();
        let (unsigned, r_auths, _) = prover
            .prove_tx_hot_unsigned(&plan, anchor, &witnesses, &[], &fvk)
            .map_err(|e| format!("intent hot prove: {e}"))?;
        let (tx, _, _) = prover
            .sign_spend_auth_cold(unsigned, &plan, &r_auths, &sk_c)
            .map_err(|e| format!("intent cold sign: {e}"))?;
        Ok::<_, String>(tx)
    })
    .await
    .map_err(|e| format!("join: {e}"))?;
    match tx_res {
        Ok(tx) => {
            *in_notes = rem;
            Ok((tx, out_note, 0, change_note))
        }
        Err(e) => {
            *in_notes = picked.into_iter().chain(rem).collect();
            Err(e)
        }
    }
}

async fn run_dex_intent_arena_task(
    client: PqClient,
    seed: String,
    zoo: ZooShared,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(6)) => {}
        _ = shutdown.changed() => return,
    }
    let um_id = asset_id_from_denom("upenumbra");
    let usdc_id = asset_id_from_denom("USDC");
    let maker_sk = PqSpendKey::from_seed(blake3_hash(b"p2-intent-maker", seed.as_bytes()));
    let maker_addr = maker_sk.address(0).to_penumbra2_string();
    let mut maker_um: Vec<(PqNote, u64)> = Vec::new();
    let mut maker_usdc: Vec<(PqNote, u64)> = Vec::new();

    let solver_specs: [(&str, u64, u64); 2] = [
        ("jit-solver-fast", 8, 10),
        ("jit-solver-tight", 16, 13),
    ];
    let mut solvers: Vec<(&str, u64, u64, PqSpendKey, String, Vec<(PqNote, u64)>, Vec<(PqNote, u64)>)> =
        Vec::new();
    for (name, imp_bps, _cadence) in solver_specs {
        let sk = PqSpendKey::from_seed(blake3_hash(name.as_bytes(), seed.as_bytes()));
        let addr = sk.address(0).to_penumbra2_string();
        solvers.push((name, imp_bps, _cadence, sk, addr, Vec::new(), Vec::new()));
    }

    let mut seq = 0u64;
    loop {
        if *shutdown.borrow() {
            break;
        }
        seq += 1;

        // Top up maker and solvers if low (strictly UM/USDC only, zero unbacked TAZ).
        let maker_um_bal: u64 = maker_um.iter().map(|(n, _)| n.amount).sum();
        if maker_um_bal < 500_000_000 {
            if let Ok((n, p)) = client.devnet_pq_faucet(&maker_addr, "upenumbra", 2_000_000_000).await {
                maker_um.push((n, p));
            }
        }
        let maker_usdc_bal: u64 = maker_usdc.iter().map(|(n, _)| n.amount).sum();
        if maker_usdc_bal < 500_000_000 {
            if let Ok((n, p)) = client.devnet_pq_faucet(&maker_addr, "USDC", 2_000_000_000).await {
                maker_usdc.push((n, p));
            }
        }
        for (_, _, _, _, addr, s_um, s_usdc) in &mut solvers {
            if s_um.iter().map(|(n, _)| n.amount).sum::<u64>() < 500_000_000 {
                if let Ok((n, p)) = client.devnet_pq_faucet(addr, "upenumbra", 2_000_000_000).await {
                    s_um.push((n, p));
                }
            }
            if s_usdc.iter().map(|(n, _)| n.amount).sum::<u64>() < 500_000_000 {
                if let Ok((n, p)) = client.devnet_pq_faucet(addr, "USDC", 2_000_000_000).await {
                    s_usdc.push((n, p));
                }
            }
        }

        let Ok(snap) = client.get_json("/dex/intents").await else {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(6)) => {}
                _ = shutdown.changed() => break,
            }
            continue;
        };
        let Some(escrow_addr_str) = snap.get("escrow_pq_addr").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(escrow_addr) = penumbra_pq_pool::PqAddress::from_penumbra2_string(escrow_addr_str) else {
            continue;
        };

        // 1. Submit a fresh shielded UM -> USDC or USDC -> UM intent if fewer than 2 open.
        let open_arr = snap
            .get("open_intents")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if open_arr.len() < 2 {
            let live_mid = client
                .get_json("/margin/markets")
                .await
                .ok()
                .and_then(|m| {
                    m.get("markets")
                        .and_then(|v| v.as_array())
                        .and_then(|arr| {
                            arr.iter()
                                .find(|x| x.get("market_id").and_then(|v| v.as_str()) == Some("UM-USDC"))
                        })
                        .and_then(|x| x.get("mark_price_micro").and_then(|v| v.as_u64()))
                })
                .unwrap_or(1_000_000) as f64
                / 1e6;

            let sell_um = seq % 2 == 1;
            let (in_denom, out_denom, in_asset, in_amt, min_out, notes_mut) = if sell_um {
                let in_amt = 120_000_000u64; // 120 UM
                let min_out = ((120.0 * live_mid * 0.9970) * 1e6).round().max(1.0) as u64; // 30 bps room for JIT competition
                ("upenumbra", "USDC", um_id, in_amt, min_out, &mut maker_um)
            } else {
                let in_amt = 120_000_000u64; // 120 USDC
                let min_out = ((120.0 / live_mid.max(0.1) * 0.9970) * 1e6).round().max(1.0) as u64;
                ("USDC", "upenumbra", usdc_id, in_amt, min_out, &mut maker_usdc)
            };
            let nonce_hex = format!("intent-{seq}-{}", now_ms());
            if let Ok((tx, escrow_note, idx, chg)) = prove_intent_transfer_tx(
                &client,
                &maker_sk,
                notes_mut,
                in_asset,
                in_amt,
                escrow_addr,
                nonce_hex.as_bytes(),
            )
            .await
            {
                let tx_hex = hex::encode(postcard::to_allocvec(&tx).unwrap_or_default());
                let note_hex = hex::encode(postcard::to_allocvec(&escrow_note).unwrap_or_default());
                let body = serde_json::json!({
                    "maker_pq_addr": maker_addr,
                    "input_denom": in_denom,
                    "output_denom": out_denom,
                    "input_amount": in_amt,
                    "min_output_amount": min_out,
                    "ttl_blocks": 120,
                    "nonce_hex": nonce_hex,
                    "escrow_note_hex": note_hex,
                    "escrow_output_index": idx,
                    "escrow_tx_hex": tx_hex,
                });
                if let Ok(resp) = client.post_json("/dex/intents/submit", &body).await {
                    if let (Some(cn), Some(_h)) = (chg, resp.get("block_height").and_then(|v| v.as_u64())) {
                        // Track change note conservatively by refreshing witness only when needed; skip guessing pos here.
                        let _ = cn;
                    }
                    zoo.scoreboard.bump("intent-maker", "intent_submits", 1);
                    zoo.telemetry.log(serde_json::json!({
                        "event": "intent_submit",
                        "ts_ms": now_ms(),
                        "pair": format!("{in_denom}/{out_denom}"),
                        "agent": "intent-maker",
                        "species": "intent-maker",
                        "input_amount": in_amt,
                        "min_output_amount": min_out,
                    }));
                }
            }
        }

        // 2. Competing JIT solvers race to fill open intents with price improvement over min_output_amount.
        if let Ok(snap2) = client.get_json("/dex/intents").await {
            if let Some(open) = snap2.get("open_intents").and_then(|v| v.as_array()) {
                for (oi, it) in open.iter().enumerate() {
                    let Some(intent_id) = it.get("intent_id").and_then(|v| v.as_str()) else { continue };
                    let Some(maker_pq_str) = it.get("maker_pq_addr").and_then(|v| v.as_str()) else { continue };
                    let Some(maker_pq) = penumbra_pq_pool::PqAddress::from_penumbra2_string(maker_pq_str) else { continue };
                    let Some(in_denom) = it.get("input_denom").and_then(|v| v.as_str()) else { continue };
                    let Some(out_denom) = it.get("output_denom").and_then(|v| v.as_str()) else { continue };
                    let min_out = it.get("min_output_amount").and_then(|v| v.as_u64()).unwrap_or(0);
                    if min_out == 0 {
                        continue;
                    }
                    // Alternate priority so both solvers compete and appear on leaderboard.
                    let pick_idx = ((seq as usize) + oi) % solvers.len();
                    let (s_name, imp_bps, _, ref s_sk, ref s_addr, ref mut s_um, ref mut s_usdc) =
                        solvers[pick_idx];
                    let fill_out = min_out.saturating_add((min_out as u128 * imp_bps as u128 / 10_000) as u64);
                    let out_asset = asset_id_from_denom(out_denom);
                    let (notes_in, notes_recv) = if out_denom == "USDC" {
                        (s_usdc, s_um)
                    } else {
                        (s_um, s_usdc)
                    };
                    let tag = format!("fill:{intent_id}:{s_name}:{seq}");
                    if let Ok((fill_tx, maker_out_note, out_idx, _chg)) = prove_intent_transfer_tx(
                        &client,
                        s_sk,
                        notes_in,
                        out_asset,
                        fill_out,
                        maker_pq,
                        tag.as_bytes(),
                    )
                    .await
                    {
                        let body = serde_json::json!({
                            "intent_id": intent_id,
                            "solver_pq_addr": s_addr,
                            "solver_label": s_name,
                            "fill_output_amount": fill_out,
                            "maker_output_note_hex": hex::encode(postcard::to_allocvec(&maker_out_note).unwrap_or_default()),
                            "maker_output_index": out_idx,
                            "fill_tx_hex": hex::encode(postcard::to_allocvec(&fill_tx).unwrap_or_default()),
                        });
                        if let Ok(resp) = client.post_json("/dex/intents/fill", &body).await {
                            if let (Some(pn_hex), Some(pos)) = (
                                resp.get("solver_payout_note_hex").and_then(|v| v.as_str()),
                                resp.get("solver_payout_position").and_then(|v| v.as_u64()),
                            ) {
                                if let Ok(raw) = hex::decode(pn_hex) {
                                    if let Ok(pn) = penumbra_pq_pool::postcard_from_bytes_exact::<PqNote>(&raw) {
                                        notes_recv.push((pn, pos));
                                    }
                                }
                            }
                            zoo.scoreboard.bump(s_name, "intent_fills", 1);
                            zoo.telemetry.log(serde_json::json!({
                                "event": "intent_fill",
                                "ts_ms": now_ms(),
                                "pair": format!("{in_denom}/{out_denom}"),
                                "agent": s_name,
                                "species": s_name,
                                "intent_id": intent_id,
                                "fill_output_amount": fill_out,
                                "improvement_bps": imp_bps,
                            }));
                            println!(
                                "[live-bots][intent] {s_name} JIT-filled #{} ({in_denom}->{out_denom}, +{imp_bps}bps vs min)",
                                &intent_id[..8.min(intent_id.len())]
                            );
                        }
                    }
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(12)) => {}
            _ = shutdown.changed() => break,
        }
    }
}

async fn run_l2_parity_arb_task(
    client: PqClient,
    seed: String,
    nonce_store: NonceStore,
    zoo: ZooShared,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let pairs: &[(&str, &str)] = &[
        ("ETH.base-sep", "ETH.sep"),
        ("ETH.arb-sep", "ETH.sep"),
    ];
    let cmm = match CmmInference::from_weights(load_base_weights(None).unwrap()) {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut ag = BinanceMmAgent::new(0, &format!("{seed}:eth-l2-arb"), "eth-l2-arb".to_string(), cmm, 10.0);
    let addr = ag.primary_addr();
    let quote_id = asset_id_from_denom("ETH.sep");
    let mut active_nonces: Vec<Hash32> = Vec::new();

    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(7)) => {}
        _ = shutdown.changed() => return,
    }

    loop {
        if *shutdown.borrow() {
            break;
        }
        if !active_nonces.is_empty() {
            if client.dex_mm_close_and_refund(&addr, &active_nonces).await.is_ok() {
                active_nonces.clear();
                nonce_store.remove(&addr);
            }
        }
        let seed_amt = 120_000_000u64;
        let Ok((eth_note, eth_pos)) = client.devnet_pq_faucet(&addr, "ETH.sep", seed_amt * 2).await else {
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        };
        let mut spends = vec![SpendPlan { note: eth_note, position: eth_pos }];
        let mut positions = vec![eth_pos];
        let mut flows = Vec::new();
        let mut new_nonces = Vec::new();
        let q = BINANCE_PRICE_SCALE as u64;
        let p_bid = (0.9985 * BINANCE_PRICE_SCALE).round() as u64;
        let p_ask = (1.0015 * BINANCE_PRICE_SCALE).round() as u64;
        let mut ok_all = true;

        for &(l2_denom, _) in pairs {
            let Ok((l2_note, l2_pos)) = client.devnet_pq_faucet(&addr, l2_denom, seed_amt).await else {
                ok_all = false;
                break;
            };
            let base_id = asset_id_from_denom(l2_denom);
            spends.push(SpendPlan { note: l2_note, position: l2_pos });
            positions.push(l2_pos);
            let nb = ag.next_rseed("l2-bid");
            let na = ag.next_rseed("l2-ask");
            new_nonces.push(nb);
            new_nonces.push(na);
            flows.push(ExternalValueFlow::DexPositionOpen {
                asset_1: base_id,
                asset_2: quote_id,
                r1: 0,
                r2: seed_amt,
                p: p_bid,
                q,
                fee_bps: 10,
                nonce: nb,
            });
            flows.push(ExternalValueFlow::DexPositionOpen {
                asset_1: base_id,
                asset_2: quote_id,
                r1: seed_amt,
                r2: 0,
                p: p_ask,
                q,
                fee_bps: 10,
                nonce: na,
            });
        }

        if ok_all {
            if let Ok((anchor, epoch, witnesses)) = client.fetch_matching_witnesses_many(&positions).await {
                let plan = PqTransactionPlan {
                    epoch,
                    spends,
                    outputs: vec![],
                    swaps: vec![],
                    external_flows: flows,
                };
                let sk_clone = ag.spend_key.clone();
                if let Ok(Ok((tx, _))) = tokio::task::spawn_blocking(move || {
                    PqTxProver::new().prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk_clone)
                })
                .await
                {
                    if let Ok(resp) = client.submit_tx(&tx).await {
                        if resp.ok {
                            active_nonces = new_nonces;
                            nonce_store.set(&addr, &active_nonces);
                            zoo.scoreboard.record_quote("eth-l2-arb", 0);
                            println!(
                                "[live-bots][eth-l2-arb] quoted two-sided 0.9985/1.0015 on ETH.base-sep/ETH.sep & ETH.arb-sep/ETH.sep h={}",
                                resp.height
                            );
                        }
                    }
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(45)) => {}
            _ = shutdown.changed() => break,
        }
    }
    if !active_nonces.is_empty() {
        let _ = client.dex_mm_close_and_refund(&addr, &active_nonces).await;
        nonce_store.remove(&addr);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_live_market_loop(
    cfg: LiveMarketConfig,
    rpc: String,
    veil_url: String,
    seed: String,
    base_w: PortableCmmWeights,
    loop_w: PortableCmmWeights,
    loop_sym_w: PortableCmmWeights,
    nonce_store: NonceStore,
    zoo: ZooShared,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    assert_no_unbacked_taz(cfg.base_denom)?;
    assert_no_unbacked_taz(cfg.quote_denom)?;

    if cfg.start_delay_secs > 0 {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(cfg.start_delay_secs)) => {}
            _ = shutdown.changed() => return Ok(()),
        }
    }

    let client = PqClient::new(&rpc)?;
    let binance_http = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| format!("binance http: {e}"))?;

    let base_unit = 10u64
        .checked_pow(cfg.base_decimals)
        .ok_or_else(|| format!("bad base_decimals {}", cfg.base_decimals))?;
    let quote_unit = 10u64
        .checked_pow(cfg.quote_decimals)
        .ok_or_else(|| format!("bad quote_decimals {}", cfg.quote_decimals))?;
    let base_id = asset_id_from_denom(cfg.base_denom);
    let quote_id = asset_id_from_denom(cfg.quote_denom);
    let seed_base_units = (cfg.maker_seed_base * base_unit as f64).round().max(1.0) as u64;
    let seed_quote_units = (cfg.maker_seed_quote * quote_unit as f64).round().max(1.0) as u64;
    let taker_seed_base_units = (cfg.taker_seed_base * base_unit as f64).round().max(1.0) as u64;
    let taker_seed_quote_units = (cfg.taker_seed_quote * quote_unit as f64).round().max(1.0) as u64;

    let seed_hash = blake3_hash(b"p2-arena-scarcity-seed", cfg.label.as_bytes());
    let seed_u64 = u64::from_le_bytes(seed_hash[..8].try_into().unwrap());
    let mut scarcity_eng = TestnetScarcityEngine::new(
        cfg.base_scarcity_price,
        cfg.min_price,
        cfg.max_price,
        cfg.local_vol_scale,
        now_ms() ^ seed_u64,
    );

    if let Some(ref probe) = cfg.vault_probe {
        match fetch_evm_vault_balance(&binance_http, probe).await {
            Ok(bal) => {
                let mult = scarcity_eng.apply_vault_balance(bal, probe);
                println!(
                    "[live-bots][{}] live vault={bal:.6} {} -> scarcity_mult={mult:.2}x anchor=${:.2}",
                    cfg.label, cfg.base_symbol, scarcity_eng.macro_anchor
                );
            }
            Err(e) => {
                eprintln!(
                    "[live-bots][{}] initial vault probe warn (defaulting 1.00x): {e}",
                    cfg.label
                );
            }
        }
    }

    let mut live_mid = scarcity_eng.fair;
    let mut live_bid = live_mid * 0.999;
    let mut live_ask = live_mid * 1.001;
    let mut last_vault_probe_at = Instant::now();
    let mut mid_hist: VecDeque<f64> = VecDeque::with_capacity(64);
    mid_hist.push_back(live_mid);

    let pair = PairSpec {
        base_denom: cfg.base_denom.to_string(),
        base_unit,
        quote_unit,
        range_min: cfg.min_price * 0.5,
        range_max: cfg.max_price * 1.5,
    };
    let mut book = ArenaBook::new(live_mid, pair.range_min, pair.range_max);
    book.best_bid = live_bid;
    book.best_ask = live_ask;

    // Create & fund 4 distinct maker species (CmmV4, LoopCmm, NeuroSymbolicLoopSym, StaticLagged).
    let mut makers = Vec::with_capacity(cfg.maker_fees_bps.len());
    for (i, &fee_tier) in cfg.maker_fees_bps.iter().enumerate() {
        let species = cfg.maker_species.get(i).copied().unwrap_or(MakerSpecies::CmmV4);
        let weights = match species {
            MakerSpecies::CmmV4 | MakerSpecies::StaticLagged => {
                mutate_weights(&base_w, i, if i == 0 { 0.0 } else { 0.025 })
            }
            MakerSpecies::LoopCmm => loop_w.clone(),
            MakerSpecies::NeuroSymbolicLoopSym => loop_sym_w.clone(),
        };
        let cmm = CmmInference::from_weights(weights)?;
        let name = format!("{}-{}", cfg.base_symbol.to_lowercase(), species.slug());
        let maker_seed = format!("{seed}:{}:maker", cfg.label);
        let mut ag = BinanceMmAgent::new(i, &maker_seed, name, cmm, fee_tier).with_species(species);
        let addr = ag.primary_addr();
        let (bn, bp) = client.devnet_pq_faucet(&addr, cfg.base_denom, seed_base_units).await?;
        let (qn, qp) = client.devnet_pq_faucet(&addr, cfg.quote_denom, seed_quote_units).await?;
        ag.base_notes.push((bn, bp));
        ag.quote_notes.push((qn, qp));
        makers.push(ag);
    }

    let (fair_tx, fair_rx) = tokio::sync::watch::channel(FairState {
        fair: live_mid,
        bid: live_bid,
        ask: live_ask,
        ret_bps: 0.0,
        vol_ewma_bps: 20.0,
        buy_bias: 0.5,
        lagged_mid_30s: live_mid,
        ma_slow: live_mid,
        std_slow: live_mid * 0.01,
    });

    // Spawn 7 divergent-belief & neurosymbolic spot trader species!
    let mut aux_handles = Vec::with_capacity(cfg.taker_names.len() + 3);
    for (i, &name) in cfg.taker_names.iter().enumerate() {
        let kind = cfg.taker_kinds[i];
        let tw = match kind {
            TakerKind::NeuroSymbolicAlpha { .. } => loop_w.clone(),
            _ => mutate_weights(&base_w, i + 10, 0.08),
        };
        let cmm = CmmInference::from_weights(tw)?;
        let taker_seed = format!("{seed}:{}:taker", cfg.label);
        let mut ag = BinanceMmAgent::new(i, &taker_seed, name.to_string(), cmm, 10.0);
        let addr = ag.primary_addr();
        let (bn, bp) = client.devnet_pq_faucet(&addr, cfg.base_denom, taker_seed_base_units).await?;
        let (qn, qp) = client.devnet_pq_faucet(&addr, cfg.quote_denom, taker_seed_quote_units).await?;
        ag.base_notes.push((bn, bp));
        ag.quote_notes.push((qn, qp));
        aux_handles.push(tokio::spawn(run_taker_task(
            client.clone(),
            cfg.clone(),
            veil_url.clone(),
            base_id,
            quote_id,
            base_unit,
            quote_unit,
            ag,
            kind,
            fair_rx.clone(),
            zoo.clone(),
            shutdown.clone(),
            now_ms() ^ ((i as u64 + 1).wrapping_mul(0xbf58_476d_1ce4_e5b9)) ^ cfg.start_delay_secs,
        )));
    }

    // Spawn real on-chain P2P Lender + Margin-Caller task & 2 Leveraged Margin/Perps bots for this pair!
    aux_handles.push(tokio::spawn(run_lender_task(
        client.clone(),
        cfg.clone(),
        base_id,
        quote_id,
        seed.clone(),
        fair_rx.clone(),
        zoo.clone(),
        shutdown.clone(),
        now_ms() ^ seed_u64 ^ 0x1111,
    )));
    aux_handles.push(tokio::spawn(run_margin_trader_task(
        client.clone(),
        cfg.clone(),
        quote_id,
        seed.clone(),
        true,
        fair_rx.clone(),
        zoo.clone(),
        shutdown.clone(),
        now_ms() ^ seed_u64 ^ 0x2222,
    )));
    aux_handles.push(tokio::spawn(run_margin_trader_task(
        client.clone(),
        cfg.clone(),
        quote_id,
        seed.clone(),
        false,
        fair_rx.clone(),
        zoo.clone(),
        shutdown.clone(),
        now_ms() ^ seed_u64 ^ 0x3333,
    )));

    println!(
        "[live-bots][{}] zoo online: makers={} spot_traders={} + 1 lender + 2 margin/perp bots init_mid={live_mid:.6}",
        cfg.label,
        makers.len(),
        cfg.taker_names.len(),
    );

    let mut last_quoted_mid: Option<f64> = None;
    let mut last_quote_at: Option<Instant> = None;
    let mut cycle = 0u64;

    loop {
        if *shutdown.borrow() {
            break;
        }
        if cycle > 0 {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(cfg.poll_secs.max(2))) => {}
                _ = shutdown.changed() => break,
            }
        }
        cycle = cycle.wrapping_add(1);

        if let Some(ref probe) = cfg.vault_probe {
            if last_vault_probe_at.elapsed().as_secs() >= 60 {
                last_vault_probe_at = Instant::now();
                match fetch_evm_vault_balance(&binance_http, probe).await {
                    Ok(bal) => {
                        let prev_mult = scarcity_eng.scarcity_mult;
                        let mult = scarcity_eng.apply_vault_balance(bal, probe);
                        if (mult - prev_mult).abs() >= 0.01 {
                            println!(
                                "[live-bots][{}] live vault={bal:.6} {} -> scarcity_mult={mult:.2}x anchor=${:.2}",
                                cfg.label, cfg.base_symbol, scarcity_eng.macro_anchor
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("[live-bots][{}] vault probe warn: {e}", cfg.label);
                    }
                }
            }
        }

        let (fair, ret) = scarcity_eng.step();
        live_mid = fair;
        live_bid = fair * 0.9992;
        live_ask = fair * 1.0008;
        mid_hist.push_back(fair);
        while mid_hist.len() > 60 {
            mid_hist.pop_front();
        }
        let n_h = mid_hist.len().max(1) as f64;
        let ma_slow = mid_hist.iter().sum::<f64>() / n_h;
        let var = mid_hist.iter().map(|x| (x - ma_slow) * (x - ma_slow)).sum::<f64>() / n_h;
        let std_slow = var.sqrt().max(fair * 0.002);
        let lagged_mid_30s = mid_hist
            .get(mid_hist.len().saturating_sub(15))
            .copied()
            .unwrap_or(fair);
        let ofi = (ret / 50.0).clamp(-1.0, 1.0);

        book.best_bid = live_bid;
        book.best_ask = live_ask;
        book.mid = fair;
        book.vol_ewma_bps = 0.75 * book.vol_ewma_bps + 0.25 * ret.abs().max(12.0);

        let buy_bias = scarcity_eng.buy_bias(ret);
        let _ = fair_tx.send(FairState {
            fair: live_mid,
            bid: live_bid,
            ask: live_ask,
            ret_bps: ret,
            vol_ewma_bps: book.vol_ewma_bps,
            buy_bias,
            lagged_mid_30s,
            ma_slow,
            std_slow,
        });

        let need_reprice = match (last_quoted_mid, last_quote_at) {
            (None, _) | (_, None) => true,
            (Some(prev_mid), Some(at)) => {
                let drift_bps = ((live_mid - prev_mid) / prev_mid).abs() * 10_000.0;
                drift_bps >= cfg.reprice_bps || at.elapsed().as_secs() >= cfg.max_age_secs
            }
        };

        if need_reprice {
            let regime_tag = format!(" {} {:.2}x", scarcity_eng.regime.label(), scarcity_eng.scarcity_mult);
            let prev_makers = std::mem::take(&mut makers);
            let mut m_handles = Vec::with_capacity(prev_makers.len());
            for ag in prev_makers {
                m_handles.push(tokio::spawn(requote_maker_once(
                    client.clone(),
                    cfg.clone(),
                    pair.clone(),
                    book.clone(),
                    base_id,
                    quote_id,
                    base_unit,
                    quote_unit,
                    seed_base_units,
                    seed_quote_units,
                    live_bid,
                    live_ask,
                    live_mid,
                    lagged_mid_30s,
                    ofi,
                    regime_tag.clone(),
                    nonce_store.clone(),
                    zoo.clone(),
                    ag,
                )));
            }
            for h in m_handles {
                if let Ok(ag) = h.await {
                    makers.push(ag);
                }
            }
            last_quoted_mid = Some(live_mid);
            last_quote_at = Some(Instant::now());
        }
    }

    println!("[live-bots][{}] shutting down — stopping zoo & closing maker ladders", cfg.label);
    for h in aux_handles {
        let _ = tokio::time::timeout(Duration::from_secs(10), h).await;
    }
    for ag in &mut makers {
        if !ag.active_nonces.is_empty() {
            let addr = ag.primary_addr();
            if let Err(e) = client.dex_mm_close_and_refund(&addr, &ag.active_nonces).await {
                eprintln!("[live-bots][{}] {} shutdown close warn: {e}", cfg.label, ag.name);
            } else {
                ag.active_nonces.clear();
                nonce_store.remove(&addr);
            }
        }
    }
    Ok(())
}

fn zoo_taker_names(prefix: &'static str) -> Vec<&'static str> {
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    vec![
        leak(format!("{prefix}-ns-alpha")),
        leak(format!("{prefix}-arb")),
        leak(format!("{prefix}-fomo")),
        leak(format!("{prefix}-contra")),
        leak(format!("{prefix}-stale")),
        leak(format!("{prefix}-biased")),
        leak(format!("{prefix}-whale")),
    ]
}

fn zoo_taker_kinds(base_ms: u64, min_clip: f64, max_clip: f64) -> Vec<TakerKind> {
    vec![
        TakerKind::NeuroSymbolicAlpha { poll_ms: base_ms, clip_min: min_clip * 1.1, clip_max: max_clip * 1.1 },
        TakerKind::ArbOnly { poll_ms: base_ms + 200, clip_min: min_clip, clip_max: max_clip },
        TakerKind::FomoMomentum { min_ms: base_ms, max_ms: base_ms * 2 + 800, clip_min: min_clip, clip_max: max_clip * 1.3 },
        TakerKind::Contrarian { min_ms: base_ms + 300, max_ms: base_ms * 2 + 1200, clip_min: min_clip, clip_max: max_clip },
        TakerKind::StaleRetail { min_ms: base_ms + 600, max_ms: base_ms * 3, clip_min: min_clip * 0.7, clip_max: max_clip * 0.9, lag_secs: 45 },
        TakerKind::BiasedBelief { min_ms: base_ms + 500, max_ms: base_ms * 2 + 1500, clip_min: min_clip * 0.8, clip_max: max_clip * 1.1, max_bias_pct: 0.12 },
        TakerKind::Whale { min_ms: base_ms * 2 + 1200, max_ms: base_ms * 4 + 2500, clip_min: max_clip * 0.5, clip_max: max_clip * 2.4 },
    ]
}

async fn run_live_market(
    rpc: &str,
    veil_url: &str,
    state_file: &PathBuf,
    telemetry_file: &PathBuf,
    seed: &str,
    weights_path: Option<PathBuf>,
) -> Result<(), String> {
    let base_w = load_base_weights(weights_path.as_ref())?;
    let loop_w = load_weights_str("loop-cmm", LOOP_CMM_WEIGHTS_JSON)?;
    let loop_sym_w = load_weights_str("loop-cmm-sym", LOOP_CMM_SYM_WEIGHTS_JSON)?;
    let nonce_store = NonceStore::load(state_file);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Wait for pd RPC BEFORE draining stale LP nonces so failed cleanup never drops nonces!
    {
        let client = PqClient::new(rpc)?;
        let mut ok = false;
        for attempt in 1..=30 {
            if *shutdown_rx.borrow() {
                return Ok(());
            }
            if client.status().await.is_ok() {
                ok = true;
                break;
            }
            eprintln!("[live-bots] waiting for pd RPC at {rpc} (attempt {attempt}/30)...");
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !ok {
            return Err(format!("pd RPC at {rpc} did not become ready after 60s"));
        }
    }

    let stale = nonce_store.drain_all_entries();
    if !stale.is_empty() {
        let client = PqClient::new(rpc)?;
        println!("[live-bots] cleaning up {} stale maker ladders from {}", stale.len(), state_file.display());
        for (addr, nonces) in stale {
            match client.dex_mm_close_and_refund(&addr, &nonces).await {
                Ok((closed, _)) => {
                    println!("[live-bots] closed {closed} stale LPs for {addr}");
                }
                Err(e) => {
                    eprintln!("[live-bots] stale cleanup warn for {addr} (retaining nonces): {e}");
                    nonce_store.set(&addr, &nonces);
                }
            }
        }
    }

    let telemetry = TelemetryLogger::spawn(telemetry_file.clone());
    let scoreboard = Scoreboard::default();
    let (liq_tx, liq_rx) = tokio::sync::watch::channel(BTreeMap::new());
    let zoo = ZooShared {
        telemetry,
        scoreboard,
        liq_rx,
    };
    println!(
        "[live-bots] starting massive neurosymbolic bot zoo (~86 bots) -> telemetry={}",
        telemetry_file.display()
    );

    let standard_species = vec![
        MakerSpecies::CmmV4,
        MakerSpecies::LoopCmm,
        MakerSpecies::NeuroSymbolicLoopSym,
        MakerSpecies::StaticLagged,
    ];

    let configs = vec![
        LiveMarketConfig {
            label: "BNB.test/USDC",
            base_denom: "BNB.test",
            quote_denom: "USDC",
            base_symbol: "BNB.test",
            quote_symbol: "USDC",
            base_decimals: 6,
            quote_decimals: 6,
            base_scarcity_price: 180.0,
            min_price: 60.0,
            max_price: 780.0,
            vault_probe: Some(VaultProbeSpec {
                rpc_url: "https://bsc-testnet-rpc.publicnode.com",
                vault_address: "0xe22b4d203b36729ab58686bcd648b85ded3e141b",
                target_balance: 0.25,
                floor_balance: 0.001,
            }),
            local_vol_scale: 1.65,
            maker_fees_bps: vec![8.0, 12.0, 16.0, 14.0],
            maker_species: standard_species.clone(),
            levels: 5,
            maker_seed_base: 500.0,
            maker_seed_quote: 200_000.0,
            reprice_bps: 5.0,
            max_age_secs: 17,
            taker_seed_base: 180.0,
            taker_seed_quote: 70_000.0,
            taker_names: zoo_taker_names("bnb"),
            taker_kinds: zoo_taker_kinds(1800, 150.0, 1900.0),
            arb_edge_bps: 12.0,
            poll_secs: 2,
            start_delay_secs: 0,
            short_margin_enabled: true,
        },
        LiveMarketConfig {
            label: "ETH.sep/USDC",
            base_denom: "ETH.sep",
            quote_denom: "USDC",
            base_symbol: "ETH.sep",
            quote_symbol: "USDC",
            base_decimals: 6,
            quote_decimals: 6,
            base_scarcity_price: 60.0,
            min_price: 18.0,
            max_price: 260.0,
            vault_probe: Some(VaultProbeSpec {
                rpc_url: "https://ethereum-sepolia-rpc.publicnode.com",
                vault_address: "0x982494c173b3482821d8b2e845f044704d24fb57",
                target_balance: 0.50,
                floor_balance: 0.005,
            }),
            local_vol_scale: 1.55,
            maker_fees_bps: vec![8.0, 12.0, 16.0, 14.0],
            maker_species: standard_species.clone(),
            levels: 5,
            maker_seed_base: 1_800.0,
            maker_seed_quote: 200_000.0,
            reprice_bps: 5.0,
            max_age_secs: 19,
            taker_seed_base: 650.0,
            taker_seed_quote: 75_000.0,
            taker_names: zoo_taker_names("eth"),
            taker_kinds: zoo_taker_kinds(1900, 180.0, 2000.0),
            arb_edge_bps: 12.0,
            poll_secs: 2,
            start_delay_secs: 1,
            short_margin_enabled: true,
        },
        LiveMarketConfig {
            label: "BTC.test/USDC",
            base_denom: "BTC.test",
            quote_denom: "USDC",
            base_symbol: "BTC.test",
            quote_symbol: "USDC",
            base_decimals: 8,
            quote_decimals: 6,
            base_scarcity_price: 35.0,
            min_price: 10.0,
            max_price: 135.0,
            vault_probe: None,
            local_vol_scale: 1.50,
            maker_fees_bps: vec![8.0, 12.0, 16.0, 14.0],
            maker_species: standard_species.clone(),
            levels: 5,
            maker_seed_base: 5_000.0,
            maker_seed_quote: 180_000.0,
            reprice_bps: 5.0,
            max_age_secs: 21,
            taker_seed_base: 1_800.0,
            taker_seed_quote: 65_000.0,
            taker_names: zoo_taker_names("btc"),
            taker_kinds: zoo_taker_kinds(2100, 180.0, 2000.0),
            arb_edge_bps: 12.0,
            poll_secs: 2,
            start_delay_secs: 2,
            short_margin_enabled: false, // 8-dec BTC.test: Long spot margin + Long/Short perps
        },
        LiveMarketConfig {
            label: "INJ.test/USDC",
            base_denom: "INJ.test",
            quote_denom: "USDC",
            base_symbol: "INJ.test",
            quote_symbol: "USDC",
            base_decimals: 6,
            quote_decimals: 6,
            base_scarcity_price: 8.0,
            min_price: 2.2,
            max_price: 36.0,
            vault_probe: Some(VaultProbeSpec {
                rpc_url: "https://injectiveevm-testnet-rpc.polkachu.com",
                vault_address: "0xe22b4d203b36729ab58686bcd648b85ded3e141b",
                target_balance: 0.50,
                floor_balance: 0.001,
            }),
            local_vol_scale: 1.75,
            maker_fees_bps: vec![10.0, 14.0, 18.0, 15.0],
            maker_species: standard_species.clone(),
            levels: 5,
            maker_seed_base: 10_000.0,
            maker_seed_quote: 150_000.0,
            reprice_bps: 5.0,
            max_age_secs: 23,
            taker_seed_base: 3_500.0,
            taker_seed_quote: 55_000.0,
            taker_names: zoo_taker_names("inj"),
            taker_kinds: zoo_taker_kinds(2300, 120.0, 1400.0),
            arb_edge_bps: 14.0,
            poll_secs: 2,
            start_delay_secs: 3,
            short_margin_enabled: true,
        },
        LiveMarketConfig {
            label: "UM/USDC",
            base_denom: "upenumbra",
            quote_denom: "USDC",
            base_symbol: "UM",
            quote_symbol: "USDC",
            base_decimals: 6,
            quote_decimals: 6,
            base_scarcity_price: 1.00,
            min_price: 0.30,
            max_price: 3.60,
            vault_probe: None,
            local_vol_scale: 1.70,
            maker_fees_bps: vec![8.0, 12.0, 16.0, 14.0],
            maker_species: standard_species.clone(),
            levels: 5,
            maker_seed_base: 200_000.0,
            maker_seed_quote: 200_000.0,
            reprice_bps: 4.0,
            max_age_secs: 15,
            taker_seed_base: 75_000.0,
            taker_seed_quote: 75_000.0,
            taker_names: zoo_taker_names("um"),
            taker_kinds: zoo_taker_kinds(1600, 120.0, 1500.0),
            arb_edge_bps: 10.0,
            poll_secs: 2,
            start_delay_secs: 4,
            short_margin_enabled: true,
        },
        LiveMarketConfig {
            label: "PAS/USDC",
            base_denom: "PAS",
            quote_denom: "USDC",
            base_symbol: "PAS",
            quote_symbol: "USDC",
            base_decimals: 6,
            quote_decimals: 6,
            base_scarcity_price: 0.25,
            min_price: 0.06,
            max_price: 1.25,
            vault_probe: Some(VaultProbeSpec {
                rpc_url: "https://eth-rpc-testnet.polkadot.io/",
                vault_address: "0x982494c173b3482821d8b2e845f044704d24fb57",
                target_balance: 2.0,
                floor_balance: 0.01,
            }),
            local_vol_scale: 1.85,
            maker_fees_bps: vec![12.0, 16.0, 20.0, 16.0],
            maker_species: standard_species,
            levels: 5,
            maker_seed_base: 250_000.0,
            maker_seed_quote: 125_000.0,
            reprice_bps: 6.0,
            max_age_secs: 25,
            taker_seed_base: 90_000.0,
            taker_seed_quote: 45_000.0,
            taker_names: zoo_taker_names("pas"),
            taker_kinds: zoo_taker_kinds(2400, 100.0, 1200.0),
            arb_edge_bps: 15.0,
            poll_secs: 2,
            start_delay_secs: 5,
            short_margin_enabled: true,
        },
    ];

    let mut handles = Vec::with_capacity(configs.len() + 2);
    // Global liquidator keeper + 60s live species scoreboard.
    if let Ok(liq_client) = PqClient::new(rpc) {
        handles.push(tokio::spawn(run_liquidator_and_scoreboard_task(
            liq_client,
            liq_tx,
            zoo.clone(),
            shutdown_rx.clone(),
        )));
    }
    // L2 ETH parity arb (ETH.base-sep/ETH.sep & ETH.arb-sep/ETH.sep).
    if let Ok(l2_client) = PqClient::new(rpc) {
        handles.push(tokio::spawn(run_l2_parity_arb_task(
            l2_client,
            seed.to_string(),
            nonce_store.clone(),
            zoo.clone(),
            shutdown_rx.clone(),
        )));
    }
    // Shielded DEX intent maker + 2 competing JIT solvers (fast vs tight price improvement).
    if let Ok(int_client) = PqClient::new(rpc) {
        handles.push(tokio::spawn(run_dex_intent_arena_task(
            int_client,
            seed.to_string(),
            zoo.clone(),
            shutdown_rx.clone(),
        )));
    }

    for cfg in configs {
        let rpc_c = rpc.to_string();
        let veil_c = veil_url.to_string();
        let seed_c = seed.to_string();
        let w_c = base_w.clone();
        let lw_c = loop_w.clone();
        let lsw_c = loop_sym_w.clone();
        let ns_c = nonce_store.clone();
        let zoo_c = zoo.clone();
        let mut rx_c = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if *rx_c.borrow() {
                    break;
                }
                match run_live_market_loop(
                    cfg.clone(),
                    rpc_c.clone(),
                    veil_c.clone(),
                    seed_c.clone(),
                    w_c.clone(),
                    lw_c.clone(),
                    lsw_c.clone(),
                    ns_c.clone(),
                    zoo_c.clone(),
                    rx_c.clone(),
                )
                .await
                {
                    Ok(()) => break,
                    Err(e) => {
                        eprintln!("[live-bots][{}] loop error: {e} — retrying in 5s", cfg.label);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                            _ = rx_c.changed() => break,
                        }
                    }
                }
            }
        }));
    }

    // Wait for SIGTERM or SIGINT.
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| format!("sigterm handler: {e}"))?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => println!("[live-bots] received SIGINT"),
            _ = sigterm.recv() => println!("[live-bots] received SIGTERM"),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        println!("[live-bots] received SIGINT");
    }

    let _ = shutdown_tx.send(true);
    for h in handles {
        let _ = tokio::time::timeout(Duration::from_secs(20), h).await;
    }
    nonce_store.clear_all();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use penumbra_pq_pool::{PqShieldedPool, TxApplyPolicy};

    #[test]
    fn cmm_variant_perturbation_changes_weights_and_runs_inference() {
        let base = load_base_weights(None).unwrap();
        let mut0 = mutate_weights(&base, 0, 0.05);
        let mut1 = mutate_weights(&base, 1, 0.05);
        assert_eq!(base.tensors["mm.out.w"], mut0.tensors["mm.out.w"]);
        assert_ne!(base.tensors["mm.out.w"], mut1.tensors["mm.out.w"]);
        let mut inf = CmmInference::from_weights(mut1).unwrap();
        let book = ArenaBook::new(0.455, RANGE_MIN, RANGE_MAX);
        let obs = book.build_obs(0.5, 0.5);
        let dec = inf.step(&obs);
        assert!(dec.logits.iter().all(|v| v.is_finite()));
    }

    #[test]
    fn dex_lp_and_swap_plans_prove_and_verify_locally() {
        let um = asset_id_from_denom("upenumbra");
        let usdc = asset_id_from_denom(NOBLE_USDC_DENOM);
        let mut pool = PqShieldedPool::new();
        let prover = PqTxProver::new();
        let mut ag = ArenaAgent::new(0, "test".into(), AgentRole::CmmChamp, None, 40.0);

        // 1. Fund via devnet IbcV1Mint (simulates consensus migration mint)
        let (fplan, n_um, n_usdc) =
            ag.build_fund_plan(um, usdc, 0, 10_000 * UNIT, 5_000 * UNIT, 100);
        let (ftx, _) = prover
            .prove_tx_with_witnesses(&fplan, pool.state_tree.root(), &[], &ag.spend_key)
            .unwrap();
        pool.apply_tx_with_policy(&ftx, TxApplyPolicy::devnet()).unwrap();
        let pos_um = pool.state_tree.len() - 2;
        let pos_usdc = pool.state_tree.len() - 1;

        // 1b. Pure shielded Treasury split tx must pass strict TxApplyPolicy::mainnet()!
        let mut peer = ArenaAgent::new(1, "peer".into(), AgentRole::CmmMut, None, 40.0);
        let split_plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![
                SpendPlan { note: n_um.clone(), position: pos_um },
                SpendPlan { note: n_usdc.clone(), position: pos_usdc },
            ],
            outputs: vec![
                PqNote::new(um, 2_000 * UNIT, peer.next_addr(), peer.next_rseed("p-um")),
                PqNote::new(usdc, 1_000 * UNIT, peer.next_addr(), peer.next_rseed("p-usdc")),
                PqNote::new(um, 8_000 * UNIT, ag.next_addr(), ag.next_rseed("c-um")),
                PqNote::new(usdc, 4_000 * UNIT, ag.next_addr(), ag.next_rseed("c-usdc")),
            ],
            swaps: vec![],
            external_flows: vec![],
        };
        let sw1 = pool.state_tree.witness(pos_um).unwrap();
        let sw2 = pool.state_tree.witness(pos_usdc).unwrap();
        let (split_tx, _) = prover
            .prove_tx_with_witnesses(&split_plan, pool.state_tree.root(), &[sw1, sw2], &ag.spend_key)
            .unwrap();
        pool.apply_tx_with_policy(&split_tx, TxApplyPolicy::mainnet()).unwrap();
        let n_um = split_plan.outputs[2].clone();
        let n_usdc = split_plan.outputs[3].clone();
        let pos_um = pool.state_tree.len() - 2;
        let pos_usdc = pool.state_tree.len() - 1;

        // 2. Multi-level DexPositionOpen (3 bids + 3 asks = 6 LP positions in 1 proof!)
        let um_pair = PairSpec::um_usdc();
        let (lplan, um2, usdc2, bb, ba, _, _, _) = ag
            .build_maker_lp_plan(
                &um_pair, um, usdc, 0, (n_um, pos_um), (n_usdc, pos_usdc), 0.455, 3, 20.0, 0.0, 1.0, 1.0,
            )
            .unwrap();
        assert!(bb < ba);
        let w1 = pool.state_tree.witness(pos_um).unwrap();
        let w2 = pool.state_tree.witness(pos_usdc).unwrap();
        let (ltx, lm) = prover
            .prove_tx_with_witnesses(&lplan, pool.state_tree.root(), &[w1, w2], &ag.spend_key)
            .unwrap();
        assert!(lm.proof_bytes > 0);
        pool.apply_tx_with_policy(&ltx, TxApplyPolicy::devnet()).unwrap();
        let pos_um2 = pool.state_tree.len() - 2;
        let pos_usdc2 = pool.state_tree.len() - 1;

        // 3. Swap + DexSwapClaim
        let (splan, _, _, _, _, _) = ag
            .build_swap_plan(&um_pair, um, usdc, 0, (um2, pos_um2), (usdc2, pos_usdc2), 0.455, true, 50.0)
            .unwrap();
        let w3 = pool.state_tree.witness(pos_um2).unwrap();
        let w4 = pool.state_tree.witness(pos_usdc2).unwrap();
        let (stx, _) = prover
            .prove_tx_with_witnesses(&splan, pool.state_tree.root(), &[w3, w4], &ag.spend_key)
            .unwrap();
        pool.apply_tx_with_policy(&stx, TxApplyPolicy::devnet()).unwrap();
    }

    #[test]
    fn um_fair_value_engine_stays_bounded_and_produces_volatility() {
        let mut eng = UmFairValueEngine::new(0.52, 42);
        let mut min_p = f64::INFINITY;
        let mut max_p = 0.0f64;
        let mut regimes_seen = std::collections::BTreeSet::new();
        for i in 0..200 {
            let eth = 1600.0 + (i as f64 * 0.1).sin() * 15.0;
            let zec = 800.0 + (i as f64 * 0.07).cos() * 10.0;
            let (p, _ret) = eng.step(Some(eth), Some(zec));
            assert!(p >= 0.35 && p <= 0.72, "fair value out of bounds: {p}");
            min_p = min_p.min(p);
            max_p = max_p.max(p);
            regimes_seen.insert(eng.regime.label());
        }
        assert!(max_p > min_p * 1.03, "expected energetic volatility: min={min_p} max={max_p}");
        assert!(regimes_seen.len() >= 2, "expected regime transitions: {regimes_seen:?}");
    }

    #[test]
    fn local_vol_overlay_stays_anchored_and_produces_swings() {
        let mut ov = LocalVolOverlay::new(1.1, 1337);
        let mut min_m = f64::INFINITY;
        let mut max_m = 0.0f64;
        for _ in 0..200 {
            let (m, _ret) = ov.step();
            assert!((0.92..=1.08).contains(&m), "overlay mult out of bounds: {m}");
            min_m = min_m.min(m);
            max_m = max_m.max(m);
        }
        assert!(max_m > min_m * 1.015, "expected overlay volatility: min={min_m} max={max_m}");
    }

    #[test]
    fn scarcity_engine_scales_price_with_vault_availability_and_keeps_tbnb_highest() {
        let bnb_probe = VaultProbeSpec {
            rpc_url: "unused",
            vault_address: "0x0",
            target_balance: 0.25,
            floor_balance: 0.001,
        };
        let mut bnb = TestnetScarcityEngine::new(180.0, 80.0, 650.0, 1.15, 7);
        let scarce_mult = bnb.apply_vault_balance(0.002, &bnb_probe);
        assert!((scarce_mult - 2.25).abs() < 1e-6, "expected max scarcity mult at 0.002 tBNB, got {scarce_mult}");
        let scarce_anchor = bnb.macro_anchor;
        assert!(scarce_anchor > 350.0, "expected tBNB > $350 when scarce, got {scarce_anchor}");

        let mut bnb_plentiful = TestnetScarcityEngine::new(180.0, 80.0, 650.0, 1.15, 7);
        let plenty_mult = bnb_plentiful.apply_vault_balance(5.0, &bnb_probe);
        assert!(plenty_mult < 0.7, "expected discount when vault is plentiful, got {plenty_mult}");
        assert!(bnb_plentiful.macro_anchor < scarce_anchor);

        // Verify live scarcity price ordering: tBNB > Sepolia ETH > pBTC > INJ > UM > PAS
        let eth_probe = VaultProbeSpec {
            rpc_url: "unused",
            vault_address: "0x0",
            target_balance: 0.50,
            floor_balance: 0.005,
        };
        let mut eth = TestnetScarcityEngine::new(60.0, 25.0, 220.0, 1.05, 8);
        eth.apply_vault_balance(0.021, &eth_probe);

        let inj_probe = VaultProbeSpec {
            rpc_url: "unused",
            vault_address: "0x0",
            target_balance: 0.50,
            floor_balance: 0.001,
        };
        let mut inj = TestnetScarcityEngine::new(8.0, 3.0, 30.0, 1.2, 9);
        inj.apply_vault_balance(0.001, &inj_probe);

        let pas_probe = VaultProbeSpec {
            rpc_url: "unused",
            vault_address: "0x0",
            target_balance: 2.0,
            floor_balance: 0.01,
        };
        let mut pas = TestnetScarcityEngine::new(0.25, 0.08, 1.0, 1.25, 10);
        pas.apply_vault_balance(0.01, &pas_probe);

        let pbtc = TestnetScarcityEngine::new(35.0, 14.0, 110.0, 1.0, 11);
        let um = TestnetScarcityEngine::new(1.0, 0.4, 3.0, 1.15, 12);

        assert!(bnb.macro_anchor > eth.macro_anchor);
        assert!(eth.macro_anchor > pbtc.macro_anchor);
        assert!(pbtc.macro_anchor > inj.macro_anchor);
        assert!(inj.macro_anchor > um.macro_anchor);
        assert!(um.macro_anchor > pas.macro_anchor);

        for _ in 0..100 {
            let (p, _) = bnb.step();
            assert!((80.0..=650.0).contains(&p), "bnb out of bounds: {p}");
        }
    }

    #[test]
    fn real_swap_without_claim_proves_and_passes_mainnet_policy() {
        let um = asset_id_from_denom("upenumbra");
        let usdc = asset_id_from_denom("USDC");
        let mut pool = PqShieldedPool::new();
        let prover = PqTxProver::new();
        let base = load_base_weights(None).unwrap();
        let cmm = CmmInference::from_weights(base).unwrap();
        let mut taker = BinanceMmAgent::new(0, "test-swap", "t".into(), cmm, 10.0);

        let n_usdc = PqNote::new(usdc, 5_000 * UNIT, taker.next_addr(), taker.next_rseed("f-usdc"));
        let pos_usdc = pool.insert_bridge_note_commitment(n_usdc.commitment()).unwrap();
        taker.quote_notes.push((n_usdc, pos_usdc));

        let (plan, _, chg, is_buy) = build_real_swap_plan(&mut taker, um, usdc, 0, true, 100 * UNIT).unwrap();
        assert!(is_buy);
        assert!(chg.is_some());
        assert!(plan.external_flows.is_empty());
        assert_eq!(plan.swaps.len(), 1);
        let w = pool.state_tree.witness(pos_usdc).unwrap();
        let (tx, _) = prover
            .prove_tx_with_witnesses(&plan, pool.state_tree.root(), &[w], &taker.spend_key)
            .unwrap();
        pool.apply_tx_with_policy(&tx, TxApplyPolicy::mainnet()).unwrap();
    }
}
