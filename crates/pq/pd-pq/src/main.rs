//! `pd-pq`: Single unified Rust binary for `penumbra-2` — ZERO Go CometBFT sidecar!
//!
//! Subcommands:
//! - `pd-pq devnet`         — Live 7-validator Commonware-style Simplex BFT + ZODA DA + penumbra-2 PQ pool RPC node
//! - `pd-pq custody-signer` — Isolated FROST custody subcommand (`pZEC` Pallas + `pBTC` Taproot BIP-340, DKG/reshare/sign)
//! - `pd-pq pcli`           — Wallet CLI (`init`, `address`, `balance`, `migrate`, `frost-mint`, `send`, `swap`, `withdraw`, `status`)

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use clap::{Parser, Subcommand};
use penumbra_consensus_simplex::{
    reconstruct_and_verify, run_simplex_block_round, BitcoinTaprootCommittee, CustodyChain,
    CustodyEpochInfo, FrostCustodySignature, PqPoolApp, SimplexValidatorNode, ValidatorIdentity,
    ZcashFrostCommittee, ZodaConfig, ZodaEncodedBlock,
};
use penumbra_pq_pool::{
    asset_id_from_denom, hex_decode_32, ExternalValueFlow, Hash32, MerklePath, PqAddress, PqNote,
    PqShieldedPool, PqSwapBody, PqTransaction, PqTransactionPlan, PqTxProver, PqWalletFile,
    SecurityProfile,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(
    name = "pd-pq",
    version,
    about = "penumbra-2 unified single binary: Simplex+ZODA PQ node + FROST custody-signer + pcli"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start a live local N-validator Simplex BFT + ZODA DA + penumbra-2 PQ pool RPC node.
    Devnet {
        #[arg(long, default_value_t = 7)]
        validators: usize,
        #[arg(long, default_value_t = 3)]
        zoda_k: usize,
        #[arg(long, default_value_t = 4)]
        blocks_per_epoch: u64,
        #[arg(long, default_value = "127.0.0.1:26657")]
        rpc: String,
    },
    /// Validator FROST custody-signer (`pZEC` Orchard Pallas & `pBTC` Taproot BIP-340) in the same binary.
    CustodySigner {
        #[command(subcommand)]
        cmd: CustodyCmd,
    },
    /// penumbra-2 wallet CLI (`pcli`) talking live to `pd-pq devnet` over HTTP JSON-RPC.
    Pcli {
        #[arg(long, default_value = ".penumbra2-wallet.json")]
        wallet: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:26657")]
        rpc: String,
        /// Use QROM-hardened q=220 Ligerito HVZK proofs instead of classical q=148.
        #[arg(long, default_value_t = false)]
        qrom: bool,
        #[command(subcommand)]
        cmd: PcliCmd,
    },
}

#[derive(Subcommand)]
enum CustodyCmd {
    /// Run a full t-of-n DKG + dealerless reshare drill (`5-of-7 -> 6-of-11`) for Zcash & Bitcoin.
    Drill {
        #[arg(long, default_value_t = 5)]
        threshold: u32,
        #[arg(long, default_value_t = 7)]
        validators: u32,
        #[arg(long, default_value_t = 6)]
        reshare_threshold: u32,
        #[arg(long, default_value_t = 11)]
        reshare_validators: u32,
    },
    /// Fetch a finalized `PendingFrostWithdrawal` from `pd-pq devnet` and threshold-sign it.
    SignWithdrawal {
        #[arg(long, default_value = "http://127.0.0.1:26657")]
        rpc: String,
        #[arg(long, default_value_t = 0)]
        index: usize,
    },
}

#[derive(Subcommand)]
enum PcliCmd {
    /// Generate a fresh `penumbra-2` PQ wallet (32 B seed -> WOTS+C spend seed + nk).
    Init {
        #[arg(long)]
        seed_hex: Option<String>,
    },
    /// Display default `penumbra-2` shielded address (hex encoded diversifier || spend_tag).
    Address,
    /// Show local shielded note balances.
    Balance,
    /// Query live Simplex BFT + ZODA + Tachyon node status.
    Status,
    /// Migrate value from frozen `penumbra-1` into `penumbra-2` via audited `PoolMigrate` turnstile.
    Migrate {
        #[arg(long, default_value = "upenumbra")]
        asset: String,
        #[arg(long)]
        amount: u64,
    },
    /// Credit a finalized `pZEC` (Orchard) or `pBTC` (Taproot) FROST bridge deposit into `penumbra-2`.
    FrostMint {
        #[arg(long, default_value = "zcash-orchard")]
        chain: String,
        #[arg(long, default_value = "pZEC")]
        asset: String,
        #[arg(long)]
        amount: u64,
    },
    /// Send a shielded `penumbra-2` transaction (ONE Ligerito HVZK proof + per-note 272 B WOTS+C).
    Send {
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "upenumbra")]
        asset: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value_t = 10)]
        fee: u64,
    },
    /// Submit a shielded `penumbra-2` DEX swap (`delta_1_i` -> `asset_2`).
    Swap {
        #[arg(long, default_value = "upenumbra")]
        from: String,
        #[arg(long, default_value = "pZEC")]
        to_asset: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value_t = 10)]
        fee: u64,
    },
    /// Burn `pZEC` or `pBTC` in `penumbra-2` to trigger a validator 5-of-7 FROST withdrawal.
    Withdraw {
        #[arg(long, default_value = "zcash-orchard")]
        chain: String,
        #[arg(long, default_value = "pZEC")]
        asset: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        dest_hex: String,
        #[arg(long, default_value_t = 0)]
        fee: u64,
    },
}

// ============================================================================
// Wire RPC DTOs
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StatusResponse {
    height: u64,
    view: u64,
    epoch: u64,
    validators: usize,
    frost_threshold: usize,
    zoda_k: usize,
    zoda_n: usize,
    anchor_root: String,
    state_root: String,
    last_zoda_root: String,
    note_count: u64,
    active_nullifiers: usize,
    pruned_nullifiers: u64,
    last_notarize_bytes: usize,
    last_finalize_bytes: usize,
    last_block_ms: f64,
    pending_withdrawals: Vec<WithdrawalDto>,
    zcash_escrow_pk: String,
    bitcoin_escrow_pk: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WithdrawalDto {
    index: usize,
    chain_tag: String,
    asset_id: String,
    amount: u64,
    destination_addr_hash: String,
    tx_effect_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SubmitTxRequest {
    tx_b64_hex: String, // hex-encoded postcard(PqTransaction)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SubmitTxResponse {
    ok: bool,
    height: u64,
    view: u64,
    epoch: u64,
    first_output_pos: u64,
    output_count: usize,
    block_ms: f64,
    zoda_root: String,
    notarize_bytes: usize,
    finalize_bytes: usize,
    error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WitnessResponse {
    anchor_root: String,
    epoch: u64,
    path_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SignWithdrawalRequest {
    index: usize,
}

// ============================================================================
// Live Devnet Node State (Simplex BFT + ZODA + penumbra-2 + FROST Custody)
// ============================================================================

struct DevnetNode {
    app: PqPoolApp,
    nodes: Vec<SimplexValidatorNode>,
    identities: Vec<ValidatorIdentity>,
    custody_info: CustodyEpochInfo,
    zoda_cfg: ZodaConfig,
    zcash_frost: ZcashFrostCommittee,
    bitcoin_frost: BitcoinTaprootCommittee,
    height: u64,
    view: u64,
    last_header_digest: Hash32,
    last_zoda_root: Hash32,
    last_notarize_bytes: usize,
    last_finalize_bytes: usize,
    last_block_ms: f64,
    da_blocks: Vec<ZodaEncodedBlock>,
}

impl DevnetNode {
    fn new(n_validators: usize, zoda_k: usize, blocks_per_epoch: u64) -> Self {
        let mut pool = PqShieldedPool::new();
        pool.set_turnstile_cap(asset_id_from_denom("upenumbra"), 100_000_000_000);

        let nodes: Vec<SimplexValidatorNode> = (0..n_validators)
            .map(|i| SimplexValidatorNode::new(i, [0x40u8 + i as u8; 32], 0, 3))
            .collect();
        let identities: Vec<ValidatorIdentity> = nodes.iter().map(|n| n.public_identity()).collect();
        let custody_info = CustodyEpochInfo::for_validators(
            0,
            identities.iter().map(|v| v.validator_id).collect(),
        );
        let t = custody_info.frost_threshold as u32;
        let n = n_validators as u32;
        eprintln!("[pd-pq] running {t}-of-{n} frostito DKG for Zcash Orchard (pZEC) & Bitcoin Taproot (pBTC)...");
        let zcash_frost = ZcashFrostCommittee::run_dkg(0, t, n).expect("zcash FROST DKG");
        let bitcoin_frost = BitcoinTaprootCommittee::run_dkg(0, t, n).expect("bitcoin FROST DKG");
        eprintln!(
            "[pd-pq] pZEC Orchard escrow PK  : {}",
            hex::encode(zcash_frost.group_key_bytes())
        );
        eprintln!(
            "[pd-pq] pBTC Taproot escrow PK  : {}",
            hex::encode(bitcoin_frost.group_key_bytes())
        );

        Self {
            app: PqPoolApp::new(pool, blocks_per_epoch),
            nodes,
            identities,
            custody_info,
            zoda_cfg: ZodaConfig {
                k: zoda_k,
                n: n_validators,
            },
            zcash_frost,
            bitcoin_frost,
            height: 0,
            view: 0,
            last_header_digest: [0u8; 32],
            last_zoda_root: [0u8; 32],
            last_notarize_bytes: 0,
            last_finalize_bytes: 0,
            last_block_ms: 0.0,
            da_blocks: Vec::new(),
        }
    }

    fn status(&self) -> StatusResponse {
        StatusResponse {
            height: self.height,
            view: self.view,
            epoch: self.app.pool.nullifiers.current_epoch,
            validators: self.nodes.len(),
            frost_threshold: self.custody_info.frost_threshold,
            zoda_k: self.zoda_cfg.k,
            zoda_n: self.zoda_cfg.n,
            anchor_root: hex::encode(self.app.pool.state_tree.root()),
            state_root: hex::encode(self.app.pool.state_root()),
            last_zoda_root: hex::encode(self.last_zoda_root),
            note_count: self.app.pool.state_tree.len(),
            active_nullifiers: self.app.pool.nullifiers.active_len(),
            pruned_nullifiers: self.app.pool.nullifiers.total_pruned_nullifiers,
            last_notarize_bytes: self.last_notarize_bytes,
            last_finalize_bytes: self.last_finalize_bytes,
            last_block_ms: self.last_block_ms,
            pending_withdrawals: self
                .app
                .pool
                .pending_frost_withdrawals
                .iter()
                .enumerate()
                .map(|(index, w)| WithdrawalDto {
                    index,
                    chain_tag: w.chain_tag.clone(),
                    asset_id: hex::encode(w.asset_id),
                    amount: w.amount,
                    destination_addr_hash: hex::encode(w.destination_addr_hash),
                    tx_effect_hash: hex::encode(w.tx_effect_hash),
                })
                .collect(),
            zcash_escrow_pk: hex::encode(self.zcash_frost.group_key_bytes()),
            bitcoin_escrow_pk: hex::encode(self.bitcoin_frost.group_key_bytes()),
        }
    }

    fn submit_tx(&mut self, tx_bytes: Vec<u8>) -> SubmitTxResponse {
        let first_output_pos = self.app.pool.state_tree.len();
        let out_count = postcard::from_bytes::<PqTransaction>(&tx_bytes)
            .map(|t| t.body.output_commitments.len())
            .unwrap_or(0);
        let next_h = self.height + 1;
        let next_v = self.view;
        let t0 = Instant::now();
        match run_simplex_block_round(
            &mut self.app,
            &mut self.nodes,
            &self.identities,
            next_h,
            next_v,
            self.last_header_digest,
            &[tx_bytes],
            self.zoda_cfg,
        ) {
            Ok((cert, da)) => {
                let block_ms = t0.elapsed().as_secs_f64() * 1000.0;
                self.height = next_h;
                self.view += 1;
                self.last_header_digest = cert.header.digest();
                self.last_zoda_root = cert.header.zoda_root;
                self.last_notarize_bytes = cert.notarize_wire_bytes();
                self.last_finalize_bytes = cert.finalize_wire_bytes();
                self.last_block_ms = block_ms;
                // Keep only last 16 DA blocks in RAM (ephemeral DA pruning!)
                self.da_blocks.push(da);
                if self.da_blocks.len() > 16 {
                    self.da_blocks.remove(0);
                }
                eprintln!(
                    "[simplex] height={} view={} epoch={} block={:.2}ms zoda={}.. notarize={}B finalize={}B active_nf={} pruned_nf={}",
                    self.height,
                    next_v,
                    self.app.pool.nullifiers.current_epoch,
                    block_ms,
                    &hex::encode(self.last_zoda_root)[..16],
                    self.last_notarize_bytes,
                    self.last_finalize_bytes,
                    self.app.pool.nullifiers.active_len(),
                    self.app.pool.nullifiers.total_pruned_nullifiers,
                );
                SubmitTxResponse {
                    ok: true,
                    height: self.height,
                    view: next_v,
                    epoch: self.app.pool.nullifiers.current_epoch,
                    first_output_pos,
                    output_count: out_count,
                    block_ms,
                    zoda_root: hex::encode(self.last_zoda_root),
                    notarize_bytes: self.last_notarize_bytes,
                    finalize_bytes: self.last_finalize_bytes,
                    error: None,
                }
            }
            Err(e) => SubmitTxResponse {
                ok: false,
                height: self.height,
                view: self.view,
                epoch: self.app.pool.nullifiers.current_epoch,
                first_output_pos,
                output_count: 0,
                block_ms: t0.elapsed().as_secs_f64() * 1000.0,
                zoda_root: String::new(),
                notarize_bytes: 0,
                finalize_bytes: 0,
                error: Some(e.to_string()),
            },
        }
    }

    fn sign_withdrawal(&self, index: usize) -> Result<FrostCustodySignature, String> {
        let w = self
            .app
            .pool
            .pending_frost_withdrawals
            .get(index)
            .ok_or_else(|| format!("withdrawal #{index} not found"))?;
        let signers: Vec<u32> = (1..=self.custody_info.frost_threshold as u32).collect();
        let mut msg = Vec::with_capacity(72);
        msg.extend_from_slice(&w.tx_effect_hash);
        msg.extend_from_slice(&w.destination_addr_hash);
        msg.extend_from_slice(&w.amount.to_le_bytes());

        if w.chain_tag == CustodyChain::BitcoinTaproot.tag() {
            self.bitcoin_frost
                .sign_withdrawal(&signers, &msg)
                .map_err(|e| e.to_string())
        } else {
            self.zcash_frost
                .sign_withdrawal(&signers, &msg)
                .map_err(|e| e.to_string())
        }
    }
}

fn run_devnet(validators: usize, zoda_k: usize, blocks_per_epoch: u64, rpc_addr: &str) {
    let state = Arc::new(Mutex::new(DevnetNode::new(validators, zoda_k, blocks_per_epoch)));
    let server = tiny_http::Server::http(rpc_addr).expect("bind RPC server");
    eprintln!(
        "[pd-pq] LIVE {validators}-validator PQ Simplex BFT + ZODA (k={zoda_k}, n={validators}) + penumbra-2 RPC on http://{rpc_addr}"
    );

    for mut req in server.incoming_requests() {
        let url = req.url().to_string();
        let method = req.method().as_str().to_string();
        let mut body_str = String::new();
        let _ = req.as_reader().read_to_string(&mut body_str);

        let (status_code, resp_json) = if method == "GET" && url == "/status" {
            let st = state.lock().unwrap().status();
            (200, serde_json::to_string_pretty(&st).unwrap())
        } else if method == "GET" && url.starts_with("/witness/") {
            let pos: u64 = url["/witness/".len()..].parse().unwrap_or(u64::MAX);
            let guard = state.lock().unwrap();
            match guard.app.pool.state_tree.witness(pos) {
                Some(path) => {
                    let resp = WitnessResponse {
                        anchor_root: hex::encode(guard.app.pool.state_tree.root()),
                        epoch: guard.app.pool.nullifiers.current_epoch,
                        path_hex: hex::encode(postcard::to_allocvec(&path).unwrap()),
                    };
                    (200, serde_json::to_string(&resp).unwrap())
                }
                None => (404, format!(r#"{{"error":"no note at position {pos}"}}"#)),
            }
        } else if method == "POST" && url == "/submit_tx" {
            match serde_json::from_str::<SubmitTxRequest>(&body_str)
                .ok()
                .and_then(|r| hex::decode(r.tx_b64_hex).ok())
            {
                Some(bytes) => {
                    let resp = state.lock().unwrap().submit_tx(bytes);
                    let code = if resp.ok { 200 } else { 400 };
                    (code, serde_json::to_string(&resp).unwrap())
                }
                None => (400, r#"{"error":"invalid submit_tx payload"}"#.to_string()),
            }
        } else if method == "POST" && url == "/sign_withdrawal" {
            match serde_json::from_str::<SignWithdrawalRequest>(&body_str) {
                Ok(r) => match state.lock().unwrap().sign_withdrawal(r.index) {
                    Ok(sig) => (200, serde_json::to_string_pretty(&sig).unwrap()),
                    Err(e) => (400, format!(r#"{{"error":{:?}}}"#, e)),
                },
                Err(e) => (400, format!(r#"{{"error":{:?}}}"#, e.to_string())),
            }
        } else if method == "GET" && url == "/zoda_verify_latest" {
            let guard = state.lock().unwrap();
            match guard.da_blocks.last() {
                Some(da) => {
                    let subset: Vec<_> = da.shards.iter().step_by(2).take(da.config.k).cloned().collect();
                    let ok = reconstruct_and_verify(&da.zoda_root, &subset).is_ok();
                    (
                        200,
                        format!(
                            r#"{{"zoda_root":"{}","reconstructed_from_k":{},"ok":{}}}"#,
                            hex::encode(da.zoda_root),
                            subset.len(),
                            ok
                        ),
                    )
                }
                None => (404, r#"{"error":"no DA blocks yet"}"#.to_string()),
            }
        } else {
            (404, r#"{"error":"unknown endpoint"}"#.to_string())
        };

        let response = tiny_http::Response::from_string(resp_json)
            .with_status_code(status_code)
            .with_header(
                tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap(),
            );
        let _ = req.respond(response);
    }
}

// ============================================================================
// pcli Helpers
// ============================================================================

fn encode_address(a: &PqAddress) -> String {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&a.diversifier);
    b[16..32].copy_from_slice(&a.spend_tag);
    format!("penumbra2_{}", hex::encode(b))
}

fn decode_address(s: &str) -> Result<PqAddress, String> {
    let raw = s.strip_prefix("penumbra2_").unwrap_or(s);
    let b = hex_decode_32(raw)?;
    let mut diversifier = [0u8; 16];
    let mut spend_tag = [0u8; 16];
    diversifier.copy_from_slice(&b[..16]);
    spend_tag.copy_from_slice(&b[16..32]);
    Ok(PqAddress {
        diversifier,
        spend_tag,
    })
}

fn rpc_status(rpc: &str) -> StatusResponse {
    ureq::get(&format!("{rpc}/status"))
        .call()
        .expect("GET /status")
        .into_json()
        .expect("parse status JSON")
}

fn rpc_witness(rpc: &str, pos: u64) -> (Hash32, u64, MerklePath) {
    let w: WitnessResponse = ureq::get(&format!("{rpc}/witness/{pos}"))
        .call()
        .expect("GET /witness")
        .into_json()
        .expect("parse witness JSON");
    let anchor = hex_decode_32(&w.anchor_root).expect("anchor hex");
    let path: MerklePath = postcard::from_bytes(&hex::decode(&w.path_hex).expect("path hex"))
        .expect("decode merkle path");
    (anchor, w.epoch, path)
}

fn rpc_submit(rpc: &str, tx: &PqTransaction) -> SubmitTxResponse {
    let req = SubmitTxRequest {
        tx_b64_hex: hex::encode(postcard::to_allocvec(tx).expect("encode tx")),
    };
    ureq::post(&format!("{rpc}/submit_tx"))
        .send_json(serde_json::to_value(req).unwrap())
        .expect("POST /submit_tx")
        .into_json()
        .expect("parse submit response")
}

fn random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut out);
    out
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Devnet {
            validators,
            zoda_k,
            blocks_per_epoch,
            rpc,
        } => run_devnet(validators, zoda_k, blocks_per_epoch, &rpc),

        Commands::CustodySigner { cmd } => match cmd {
            CustodyCmd::Drill {
                threshold,
                validators,
                reshare_threshold,
                reshare_validators,
            } => {
                let t0 = Instant::now();
                let zec0 = ZcashFrostCommittee::run_dkg(0, threshold, validators).expect("zec dkg");
                let zec_dkg_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let signers0: Vec<u32> = (1..=threshold).collect();
                let zsig0 = zec0
                    .sign_withdrawal(&signers0, b"pZEC-orchard-withdrawal-drill-0")
                    .expect("zec sign0");
                let t1 = Instant::now();
                let zec1 = zec0
                    .reshare(1, reshare_threshold, reshare_validators)
                    .expect("zec reshare");
                let zec_reshare_ms = t1.elapsed().as_secs_f64() * 1000.0;
                let signers1: Vec<u32> = (1..=reshare_threshold).collect();
                let zsig1 = zec1
                    .sign_withdrawal(&signers1, b"pZEC-orchard-withdrawal-drill-1")
                    .expect("zec sign1");

                let t2 = Instant::now();
                let btc0 =
                    BitcoinTaprootCommittee::run_dkg(0, threshold, validators).expect("btc dkg");
                let btc_dkg_ms = t2.elapsed().as_secs_f64() * 1000.0;
                let bsig0 = btc0
                    .sign_withdrawal(&signers0, b"pBTC-taproot-bip340-sighash-32b!")
                    .expect("btc sign0");

                println!(
                    "[custody-signer] pZEC Orchard ({threshold}-of-{validators} -> {reshare_threshold}-of-{reshare_validators}): dkg={zec_dkg_ms:.1}ms reshare={zec_reshare_ms:.1}ms group_key_invariant={} sig0_ok={} sig1_ok={}",
                    zec0.group_key_bytes() == zec1.group_key_bytes(),
                    zsig0.verified,
                    zsig1.verified
                );
                println!(
                    "[custody-signer] pBTC Taproot ({threshold}-of-{validators} BIP-340): dkg={btc_dkg_ms:.1}ms pk={} sig_ok={}",
                    hex::encode(&bsig0.group_key_bytes),
                    bsig0.verified
                );
            }
            CustodyCmd::SignWithdrawal { rpc, index } => {
                let sig: FrostCustodySignature = ureq::post(&format!("{rpc}/sign_withdrawal"))
                    .send_json(serde_json::json!({ "index": index }))
                    .expect("POST /sign_withdrawal")
                    .into_json()
                    .expect("parse FrostCustodySignature");
                println!("{}", serde_json::to_string_pretty(&sig).unwrap());
            }
        },

        Commands::Pcli {
            wallet: wallet_path,
            rpc,
            qrom,
            cmd,
        } => {
            let profile = if qrom {
                SecurityProfile::Qrom128
            } else {
                SecurityProfile::Classical100
            };
            match cmd {
                PcliCmd::Init { seed_hex } => {
                    let seed = match seed_hex {
                        Some(h) => hex_decode_32(&h).expect("valid 64-char hex seed"),
                        None => random_32(),
                    };
                    let wf = PqWalletFile::generate_new(seed);
                    let addr = wf.default_address().unwrap();
                    wf.save(&wallet_path).expect("save wallet");
                    println!(
                        "initialized penumbra-2 PQ wallet at {}\naddress: {}",
                        wallet_path.display(),
                        encode_address(&addr)
                    );
                }
                PcliCmd::Address => {
                    let wf = PqWalletFile::load(&wallet_path).expect("load wallet");
                    println!("{}", encode_address(&wf.default_address().unwrap()));
                }
                PcliCmd::Balance => {
                    let wf = PqWalletFile::load(&wallet_path).expect("load wallet");
                    println!("{}", serde_json::to_string_pretty(&wf.balances()).unwrap());
                }
                PcliCmd::Status => {
                    println!("{}", serde_json::to_string_pretty(&rpc_status(&rpc)).unwrap());
                }
                PcliCmd::Migrate { asset, amount } => {
                    let mut wf = PqWalletFile::load(&wallet_path).expect("load wallet");
                    let st = rpc_status(&rpc);
                    let anchor = hex_decode_32(&st.anchor_root).unwrap();
                    let sk = wf.spend_key().unwrap();
                    let addr = wf.next_address().unwrap();
                    let note = PqNote::new(asset_id_from_denom(&asset), amount, addr, random_32());
                    let plan = PqTransactionPlan {
                        epoch: st.epoch,
                        spends: vec![],
                        outputs: vec![note.clone()],
                        swaps: vec![],
                        external_flows: vec![ExternalValueFlow::PoolMigrateIn {
                            asset_id: asset_id_from_denom(&asset),
                            amount,
                            penumbra1_nullifier: random_32(),
                        }],
                    };
                    let prover = PqTxProver::with_profile(profile);
                    let (tx, pm) = prover
                        .prove_tx_with_witnesses(&plan, anchor, &[], &sk)
                        .expect("prove migrate");
                    let res = rpc_submit(&rpc, &tx);
                    assert!(res.ok, "migrate rejected: {:?}", res.error);
                    wf.record_note(&asset, note, res.first_output_pos);
                    wf.save(&wallet_path).unwrap();
                    println!(
                        "[pcli migrate] OK height={} epoch={} +{amount} {asset} pos={} prove={:.1}ms block={:.1}ms proof={:.1}KB ({profile:?})",
                        res.height, res.epoch, res.first_output_pos, pm.prove_ms, res.block_ms, pm.proof_bytes as f64 / 1024.0
                    );
                }
                PcliCmd::FrostMint {
                    chain,
                    asset,
                    amount,
                } => {
                    let mut wf = PqWalletFile::load(&wallet_path).expect("load wallet");
                    let st = rpc_status(&rpc);
                    let anchor = hex_decode_32(&st.anchor_root).unwrap();
                    let sk = wf.spend_key().unwrap();
                    let addr = wf.next_address().unwrap();
                    let note = PqNote::new(asset_id_from_denom(&asset), amount, addr, random_32());
                    let plan = PqTransactionPlan {
                        epoch: st.epoch,
                        spends: vec![],
                        outputs: vec![note.clone()],
                        swaps: vec![],
                        external_flows: vec![ExternalValueFlow::FrostBridgeMint {
                            chain_tag: chain.clone(),
                            asset_id: asset_id_from_denom(&asset),
                            amount,
                            source_txid: random_32(),
                        }],
                    };
                    let prover = PqTxProver::with_profile(profile);
                    let (tx, pm) = prover
                        .prove_tx_with_witnesses(&plan, anchor, &[], &sk)
                        .expect("prove frost-mint");
                    let res = rpc_submit(&rpc, &tx);
                    assert!(res.ok, "frost-mint rejected: {:?}", res.error);
                    wf.record_note(&asset, note, res.first_output_pos);
                    wf.save(&wallet_path).unwrap();
                    println!(
                        "[pcli frost-mint] OK chain={chain} height={} +{amount} {asset} pos={} prove={:.1}ms block={:.1}ms",
                        res.height, res.first_output_pos, pm.prove_ms, res.block_ms
                    );
                }
                PcliCmd::Send {
                    to,
                    asset,
                    amount,
                    fee,
                } => {
                    let mut wf = PqWalletFile::load(&wallet_path).expect("load wallet");
                    let sk = wf.spend_key().unwrap();
                    let dest = decode_address(&to).expect("invalid destination address");
                    let needed = amount + fee;
                    let (spends, spent_idxs, total_in) =
                        wf.select_notes(&asset, needed).expect("select notes");

                    let mut anchor = [0u8; 32];
                    let mut epoch = 0u64;
                    let mut witnesses = Vec::with_capacity(spends.len());
                    for sp in &spends {
                        let (a, ep, path) = rpc_witness(&rpc, sp.position);
                        anchor = a;
                        epoch = ep;
                        witnesses.push(path);
                    }

                    let aid = asset_id_from_denom(&asset);
                    let mut outputs = vec![PqNote::new(aid, amount, dest, random_32())];
                    let change = total_in - needed;
                    let change_note = if change > 0 {
                        let cn = PqNote::new(aid, change, wf.next_address().unwrap(), random_32());
                        outputs.push(cn.clone());
                        Some(cn)
                    } else {
                        None
                    };
                    let external_flows = if fee > 0 {
                        vec![ExternalValueFlow::Fee {
                            asset_id: aid,
                            amount: fee,
                        }]
                    } else {
                        vec![]
                    };

                    let plan = PqTransactionPlan {
                        epoch,
                        spends,
                        outputs,
                        swaps: vec![],
                        external_flows,
                    };
                    let prover = PqTxProver::with_profile(profile);
                    let (tx, pm) = prover
                        .prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk)
                        .expect("prove send");
                    let res = rpc_submit(&rpc, &tx);
                    assert!(res.ok, "send rejected: {:?}", res.error);
                    wf.mark_spent(&spent_idxs);
                    if let Some(cn) = change_note {
                        wf.record_note(&asset, cn, res.first_output_pos + 1);
                    }
                    wf.save(&wallet_path).unwrap();
                    println!(
                        "[pcli send] OK height={} epoch={} sent={amount} {asset} fee={fee} change={change} prove={:.1}ms wots={:.3}ms block={:.1}ms zoda={}..",
                        res.height, res.epoch, pm.prove_ms, pm.wots_ms, res.block_ms, &res.zoda_root[..16]
                    );
                }
                PcliCmd::Swap {
                    from,
                    to_asset,
                    amount,
                    fee,
                } => {
                    let mut wf = PqWalletFile::load(&wallet_path).expect("load wallet");
                    let sk = wf.spend_key().unwrap();
                    let needed = amount + fee;
                    let (spends, spent_idxs, total_in) =
                        wf.select_notes(&from, needed).expect("select notes");
                    let mut anchor = [0u8; 32];
                    let mut epoch = 0u64;
                    let mut witnesses = Vec::with_capacity(spends.len());
                    for sp in &spends {
                        let (a, ep, path) = rpc_witness(&rpc, sp.position);
                        anchor = a;
                        epoch = ep;
                        witnesses.push(path);
                    }
                    let a1 = asset_id_from_denom(&from);
                    let a2 = asset_id_from_denom(&to_asset);
                    let change = total_in - needed;
                    let mut outputs = Vec::new();
                    let change_note = if change > 0 {
                        let cn = PqNote::new(a1, change, wf.next_address().unwrap(), random_32());
                        outputs.push(cn.clone());
                        Some(cn)
                    } else {
                        None
                    };
                    let plan = PqTransactionPlan {
                        epoch,
                        spends,
                        outputs,
                        swaps: vec![PqSwapBody {
                            asset_1: a1,
                            asset_2: a2,
                            delta_1_i: amount,
                            delta_2_i: 0,
                            swap_commitment: random_32(),
                        }],
                        external_flows: if fee > 0 {
                            vec![ExternalValueFlow::Fee {
                                asset_id: a1,
                                amount: fee,
                            }]
                        } else {
                            vec![]
                        },
                    };
                    let prover = PqTxProver::with_profile(profile);
                    let (tx, pm) = prover
                        .prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk)
                        .expect("prove swap");
                    let res = rpc_submit(&rpc, &tx);
                    assert!(res.ok, "swap rejected: {:?}", res.error);
                    wf.mark_spent(&spent_idxs);
                    if let Some(cn) = change_note {
                        wf.record_note(&from, cn, res.first_output_pos);
                    }
                    wf.save(&wallet_path).unwrap();
                    println!(
                        "[pcli swap] OK height={} epoch={} swapped={amount} {from} -> {to_asset} prove={:.1}ms block={:.1}ms",
                        res.height, res.epoch, pm.prove_ms, res.block_ms
                    );
                }
                PcliCmd::Withdraw {
                    chain,
                    asset,
                    amount,
                    dest_hex,
                    fee,
                } => {
                    let mut wf = PqWalletFile::load(&wallet_path).expect("load wallet");
                    let sk = wf.spend_key().unwrap();
                    let dest_hash = hex_decode_32(&dest_hex).expect("64-char dest_hex");
                    let needed = amount + fee;
                    let (spends, spent_idxs, total_in) =
                        wf.select_notes(&asset, needed).expect("select notes");
                    let mut anchor = [0u8; 32];
                    let mut epoch = 0u64;
                    let mut witnesses = Vec::with_capacity(spends.len());
                    for sp in &spends {
                        let (a, ep, path) = rpc_witness(&rpc, sp.position);
                        anchor = a;
                        epoch = ep;
                        witnesses.push(path);
                    }
                    let aid = asset_id_from_denom(&asset);
                    let change = total_in - needed;
                    let mut outputs = Vec::new();
                    let change_note = if change > 0 {
                        let cn = PqNote::new(aid, change, wf.next_address().unwrap(), random_32());
                        outputs.push(cn.clone());
                        Some(cn)
                    } else {
                        None
                    };
                    let mut external_flows = vec![ExternalValueFlow::FrostBridgeBurn {
                        chain_tag: chain.clone(),
                        asset_id: aid,
                        amount,
                        destination_addr_hash: dest_hash,
                    }];
                    if fee > 0 {
                        external_flows.push(ExternalValueFlow::Fee {
                            asset_id: aid,
                            amount: fee,
                        });
                    }
                    let plan = PqTransactionPlan {
                        epoch,
                        spends,
                        outputs,
                        swaps: vec![],
                        external_flows,
                    };
                    let prover = PqTxProver::with_profile(profile);
                    let (tx, pm) = prover
                        .prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk)
                        .expect("prove withdraw");
                    let res = rpc_submit(&rpc, &tx);
                    assert!(res.ok, "withdraw rejected: {:?}", res.error);
                    wf.mark_spent(&spent_idxs);
                    if let Some(cn) = change_note {
                        wf.record_note(&asset, cn, res.first_output_pos);
                    }
                    wf.save(&wallet_path).unwrap();
                    println!(
                        "[pcli withdraw] OK height={} burned={amount} {asset} for {chain} FROST custody signing! prove={:.1}ms block={:.1}ms",
                        res.height, pm.prove_ms, res.block_ms
                    );
                }
            }
        }
    }
}
