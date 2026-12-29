//! `penumbra-voc-rollup-sdk`: Reusable starting point for building sovereign VOC rollups
//! with Polkadot-style multi-sequencer Aura rotation, pure-BLAKE3 PQ-WOTS+C collator
//! signatures, independent watcher fraud proofs, and self-sovereign governance upgrades.
//!
//! To build a new VOC rollup, implement [`VocStateMachine`] for your business logic:
//! - See `examples/embroidery_rsi.rs` (RSI digitizing guild with champion royalties & self-sovereign upgrades)
//! - See `examples/compute_market.rs` (Compute Market DAO with GPU hosts, PayWord settlement, & local drift auditing)

use std::fmt::Display;
use std::time::Duration;

use penumbra_consensus_simplex::voc_rollup::{
    compute_rollup_header_hash, CollatorEntry, CollatorWotsKeypair, RollupBlockHeader,
    SettlementDelta,
};
use penumbra_pq_pool::blake3_hash;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub mod mpp;
pub mod zk;

pub use penumbra_consensus_simplex::voc_rollup::{
    RollupChallengeRecord, VocRollupError, VocRollupRecord, VocRollupStore,
};

/// Result returned by [`VocStateMachine::apply_batch`] for a rollup block.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BatchOutcome {
    /// Bounded net payouts released from the VOC's escrowed Penumbra treasury on finalization.
    pub settlement_deltas: Vec<SettlementDelta>,
    /// Optional self-sovereign program/policy upgrade (activated strictly on L1 finalization).
    pub next_program_id_hex: Option<String>,
    /// Optional self-sovereign collator rotation (activated strictly on L1 finalization).
    pub next_collators: Option<Vec<CollatorEntry>>,
}

/// Implement this trait to define a sovereign VOC rollup's business logic.
/// Everything outside Penumbra L1's minimal financial kernel lives right here.
pub trait VocStateMachine: Clone + Serialize + DeserializeOwned + Send + Sync {
    type Tx: Clone + Serialize + DeserializeOwned + Send + Sync;
    type Error: Display;

    fn rollup_id(&self) -> &str;
    fn slug(&self) -> &str;
    fn voc_token_id(&self) -> &str;
    fn program_id_hex(&self) -> String;
    fn treasury_escrow_cap_micro(&self) -> u64;

    fn min_collator_bond_micro(&self) -> u64 {
        5_000_000
    }

    fn challenge_window_blocks(&self) -> u64 {
        6
    }

    /// Deterministic state transition function (STF) re-executed by every collator & watcher.
    fn apply_batch(&mut self, txs: &[Self::Tx]) -> Result<BatchOutcome, Self::Error>;

    /// Deterministic 32-byte Merkle/hash commitment of the rollup's state.
    fn state_root_hex(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("canonical state JSON");
        hex::encode(blake3_hash(b"penumbra2-voc-stf-state-v1", &bytes))
    }
}

/// Compute the deterministic DA blob hash for a batch of rollup transactions.
pub fn compute_da_blob_hash<T: Serialize>(txs: &[T]) -> String {
    let bytes = serde_json::to_vec(txs).expect("canonical batch JSON");
    hex::encode(blake3_hash(b"penumbra2-voc-da-blob-v1", &bytes))
}

/// Independently verify a candidate block header by re-executing `txs` on `base_state`.
/// Returns `Ok(())` if the recomputed `new_state_root_hex` matches, or `Err(expected_root_hex)`.
pub fn verify_batch_against_header<S: VocStateMachine>(
    base_state: &S,
    prev_l1_root: &str,
    txs: &[S::Tx],
    header: &RollupBlockHeader,
) -> Result<(), String> {
    let mut replay = base_state.clone();
    replay
        .apply_batch(txs)
        .map_err(|e| format!("stf replay failed: {e}"))?;
    let da_hash = compute_da_blob_hash(txs);
    if da_hash != header.da_blob_hash_hex {
        return Err(replay.state_root_hex());
    }
    let expected = hex::encode(blake3_hash(
        b"penumbra2-voc-chained-root-v1",
        format!("{prev_l1_root}:{da_hash}:{}", replay.state_root_hex()).as_bytes(),
    ));
    if expected != header.new_state_root_hex {
        return Err(expected);
    }
    Ok(())
}

/// Configuration for one bonded PQ-WOTS+C collator inside [`MultiCollatorCluster`].
#[derive(Clone, Debug)]
pub struct CollatorSpec {
    pub collator_id: String,
    pub entity_id: u32,
    pub seed: [u8; 32],
    pub pq_payout_addr: String,
    pub bond_micro: u64,
}

impl CollatorSpec {
    pub fn demo_set(prefix: &str, entity_base: u32, count: u32, bond_micro: u64) -> Vec<Self> {
        (0..count)
            .map(|i| Self {
                collator_id: format!("{prefix}-col-{i}"),
                entity_id: entity_base + i,
                seed: blake3_hash(format!("{prefix}-collator-seed").as_bytes(), &i.to_le_bytes()),
                pq_payout_addr: format!("penumbra2_{prefix}_col_{i}"),
                bond_micro,
            })
            .collect()
    }
}

/// Manages `N` independent PQ-WOTS+C collators rotating in Polkadot-style Aura slots
/// against a live Penumbra v2 node's `/voc/rollups/*` endpoints.
pub struct MultiCollatorCluster<S: VocStateMachine> {
    pub state: S,
    pub rpc_url: String,
    http: reqwest::Client,
    collators: Vec<(CollatorEntry, CollatorWotsKeypair)>,
    next_slot_by_collator: Vec<u32>,
    last_l1_height: u64,
}

impl<S: VocStateMachine> MultiCollatorCluster<S> {
    pub fn new(state: S, rpc_url: &str, specs: Vec<CollatorSpec>) -> Self {
        let mut collators = Vec::with_capacity(specs.len());
        for sp in specs {
            let kp = CollatorWotsKeypair::derive(&sp.seed, sp.entity_id, 0);
            let entry = CollatorEntry {
                collator_id: sp.collator_id,
                entity_id: sp.entity_id,
                wots_epoch: 0,
                wots_root_hex: kp.root_hex(),
                pq_payout_addr: sp.pq_payout_addr,
                bond_micro: sp.bond_micro,
                active: true,
                slashed: false,
                blocks_authored: 0,
                bond_note_hex: None,
                bond_position: None,
                bond_tx_hash: None,
            };
            collators.push((entry, kp));
        }
        let n = collators.len();
        Self {
            state,
            rpc_url: rpc_url.trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .expect("reqwest client"),
            collators,
            next_slot_by_collator: vec![0; n],
            last_l1_height: 0,
        }
    }

    pub fn collator_entries(&self) -> Vec<CollatorEntry> {
        self.collators.iter().map(|(e, _)| e.clone()).collect()
    }

    /// Idempotently register the VOC rollup on Penumbra v2.
    pub async fn register_if_needed(&self) -> Result<(), String> {
        let body = serde_json::json!({
            "rollup_id": self.state.rollup_id(),
            "slug": self.state.slug(),
            "voc_token_id": self.state.voc_token_id(),
            "program_id_hex": self.state.program_id_hex(),
            "genesis_state_root_hex": self.state.state_root_hex(),
            "challenge_window_blocks": self.state.challenge_window_blocks(),
            "min_collator_bond_micro": self.state.min_collator_bond_micro(),
            "treasury_escrow_cap_micro": self.state.treasury_escrow_cap_micro(),
            "initial_collators": self.collator_entries(),
        });
        let resp = self
            .http
            .post(format!("{}/voc/rollups/register", self.rpc_url))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("register HTTP: {e}"))?;
        if resp.status().is_success() {
            println!(
                "[voc-sdk] registered '{}' ({} bonded PQ-WOTS collators, cap=${:.2})",
                self.state.rollup_id(),
                self.collators.len(),
                self.state.treasury_escrow_cap_micro() as f64 / 1e6
            );
        }
        Ok(())
    }

    /// Fetch live L1 view of the rollup (also triggers `finalize_due_blocks` on `pd`).
    pub async fn fetch_status(&self) -> Result<serde_json::Value, String> {
        let resp = self
            .http
            .get(format!(
                "{}/voc/rollups/{}",
                self.rpc_url,
                self.state.rollup_id()
            ))
            .send()
            .await
            .map_err(|e| format!("status HTTP: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("status HTTP {}", resp.status()));
        }
        resp.json().await.map_err(|e| format!("status JSON: {e}"))
    }

    /// Submit one batch signed by the active Aura collator, optionally waiting for a new
    /// L1 block so distinct collators take turns authoring. Non-leader collators replay the
    /// DA batch independently to verify `new_state_root_hex`.
    pub async fn submit_next_block(
        &mut self,
        txs: &[S::Tx],
        wait_for_new_l1_slot: bool,
    ) -> Result<RollupBlockHeader, String> {
        let mut info = self.fetch_status().await?;
        let mut l1_height = info["l1_height"].as_u64().unwrap_or(0);
        if wait_for_new_l1_slot && self.last_l1_height > 0 {
            let mut tries = 0u32;
            while l1_height <= self.last_l1_height && tries < 40 {
                tokio::time::sleep(Duration::from_millis(350)).await;
                info = self.fetch_status().await?;
                l1_height = info["l1_height"].as_u64().unwrap_or(0);
                tries += 1;
            }
        }
        let primary = info["aura_primary_collator"]
            .as_str()
            .ok_or("missing aura_primary_collator")?
            .to_string();
        let prev_root = info["rollup"]["state_root_hex"]
            .as_str()
            .ok_or("missing state_root_hex")?
            .to_string();
        let next_h = info["rollup"]["rollup_height"].as_u64().unwrap_or(0) + 1;
        let prog_id = info["rollup"]["program_id_hex"]
            .as_str()
            .unwrap_or(&self.state.program_id_hex())
            .to_string();

        let col_idx = self
            .collators
            .iter()
            .position(|(e, _)| e.collator_id == primary)
            .ok_or_else(|| format!("active Aura collator '{primary}' not in local cluster"))?;

        let prev_state = self.state.clone();
        let mut next_state = self.state.clone();
        let outcome = next_state
            .apply_batch(txs)
            .map_err(|e| format!("apply_batch: {e}"))?;

        let da_hash = compute_da_blob_hash(txs);
        let new_root = hex::encode(blake3_hash(
            b"penumbra2-voc-chained-root-v1",
            format!("{prev_root}:{da_hash}:{}", next_state.state_root_hex()).as_bytes(),
        ));
        let col_id = self.collators[col_idx].0.collator_id.clone();
        let hh = compute_rollup_header_hash(
            self.state.rollup_id(),
            next_h,
            l1_height,
            &prev_root,
            &new_root,
            &da_hash,
            &prog_id,
            &col_id,
            &outcome.settlement_deltas,
            outcome.next_program_id_hex.as_deref(),
            outcome.next_collators.as_deref(),
            0,
        );
        let slot = self.next_slot_by_collator[col_idx];
        self.next_slot_by_collator[col_idx] = (slot + 1) % 256;
        let sig = self.collators[col_idx]
            .1
            .sign_header(slot, &hh)
            .map_err(|e| e.to_string())?;

        let body = serde_json::json!({
            "rollup_id": self.state.rollup_id(),
            "rollup_height": next_h,
            "l1_height": l1_height,
            "prev_state_root_hex": prev_root,
            "new_state_root_hex": new_root,
            "da_blob_hash_hex": da_hash,
            "program_id_hex": prog_id,
            "collator_id": col_id,
            "settlement_deltas": outcome.settlement_deltas,
            "sig": sig,
            "zk_proof_verified": false,
            "next_program_id_hex": outcome.next_program_id_hex,
            "next_collators": outcome.next_collators,
        });
        let resp = self
            .http
            .post(format!("{}/voc/rollups/submit-block", self.rpc_url))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("submit-block HTTP: {e}"))?;
        let val: serde_json::Value = resp.json().await.map_err(|e| format!("submit JSON: {e}"))?;
        if val["ok"].as_bool() != Some(true) {
            return Err(format!("submit-block rejected: {val}"));
        }
        let header: RollupBlockHeader =
            serde_json::from_value(val["header"].clone()).map_err(|e| e.to_string())?;

        // Independent watcher check by non-leader collator.
        let watcher_idx = (col_idx + 1) % self.collators.len();
        let watcher_id = self.collators[watcher_idx].0.collator_id.clone();
        self.verify_or_challenge(&prev_state, &prev_root, txs, &header, &watcher_id)
            .await?;

        self.state = next_state;
        self.last_l1_height = l1_height;
        Ok(header)
    }

    /// Re-execute `txs` against `header`; automatically submits `/voc/rollups/challenge`
    /// if the authored state root diverges from deterministic STF replay.
    pub async fn verify_or_challenge(
        &self,
        base_state: &S,
        prev_l1_root: &str,
        txs: &[S::Tx],
        header: &RollupBlockHeader,
        watcher_id: &str,
    ) -> Result<(), String> {
        match verify_batch_against_header(base_state, prev_l1_root, txs, header) {
            Ok(()) => Ok(()),
            Err(expected_root) => {
                let body = serde_json::json!({
                    "rollup_id": header.rollup_id,
                    "rollup_height": header.rollup_height,
                    "challenger_id": watcher_id,
                    "expected_state_root_hex": expected_root,
                    "evidence_hex": header.da_blob_hash_hex,
                });
                let _ = self
                    .http
                    .post(format!("{}/voc/rollups/challenge", self.rpc_url))
                    .json(&body)
                    .send()
                    .await;
                Err(format!(
                    "watcher '{watcher_id}' challenged invalid root at #{}",
                    header.rollup_height
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use penumbra_consensus_simplex::voc_rollup::{RegisterRollupInput, SubmitRollupBlockInput};

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct CounterState {
        id: String,
        program_id: String,
        count: u64,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    enum CounterTx {
        Inc { by: u64 },
        Upgrade { new_prog: String },
    }

    impl VocStateMachine for CounterState {
        type Tx = CounterTx;
        type Error = &'static str;

        fn rollup_id(&self) -> &str {
            &self.id
        }
        fn slug(&self) -> &str {
            "counter"
        }
        fn voc_token_id(&self) -> &str {
            "CNT"
        }
        fn program_id_hex(&self) -> String {
            self.program_id.clone()
        }
        fn treasury_escrow_cap_micro(&self) -> u64 {
            100_000_000
        }
        fn apply_batch(&mut self, txs: &[CounterTx]) -> Result<BatchOutcome, &'static str> {
            let mut out = BatchOutcome::default();
            for tx in txs {
                match tx {
                    CounterTx::Inc { by } => self.count += by,
                    CounterTx::Upgrade { new_prog } => {
                        self.program_id = new_prog.clone();
                        out.next_program_id_hex = Some(new_prog.clone());
                    }
                }
            }
            Ok(out)
        }
    }

    #[test]
    fn sdk_determinism_sovereign_upgrade_and_fraud_detection() {
        let specs = CollatorSpec::demo_set("cnt", 900, 3, 10_000_000);
        let kps: Vec<_> = specs
            .iter()
            .map(|s| {
                let kp = CollatorWotsKeypair::derive(&s.seed, s.entity_id, 0);
                let e = CollatorEntry {
                    collator_id: s.collator_id.clone(),
                    entity_id: s.entity_id,
                    wots_epoch: 0,
                    wots_root_hex: kp.root_hex(),
                    pq_payout_addr: s.pq_payout_addr.clone(),
                    bond_micro: s.bond_micro,
                    active: true,
                    slashed: false,
                    blocks_authored: 0,
                    bond_note_hex: None,
                    bond_position: None,
                    bond_tx_hash: None,
                };
                (e, kp)
            })
            .collect();

        let prog_v1 = hex::encode([0x11u8; 32]);
        let prog_v2 = hex::encode([0x22u8; 32]);
        let s0 = CounterState {
            id: "counter-test".into(),
            program_id: prog_v1.clone(),
            count: 0,
        };
        let gen = s0.state_root_hex();

        let mut store = VocRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "counter-test".into(),
                slug: "counter".into(),
                voc_token_id: "CNT".into(),
                program_id_hex: prog_v1.clone(),
                genesis_state_root_hex: gen.clone(),
                challenge_window_blocks: 4,
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                zk_required: false,
                require_funded_vault: false,
                escape_hatch_delay_blocks: 0,
                permissionless_fallback_blocks: 0,
                initial_collators: kps.iter().map(|(e, _)| e.clone()).collect(),
                l1_height: 99,
            })
            .unwrap();

        let txs = vec![
            CounterTx::Inc { by: 7 },
            CounterTx::Upgrade {
                new_prog: prog_v2.clone(),
            },
        ];
        let mut s1 = s0.clone();
        let outcome = s1.apply_batch(&txs).unwrap();
        let da = compute_da_blob_hash(&txs);
        let new_root = hex::encode(blake3_hash(
            b"penumbra2-voc-chained-root-v1",
            format!("{gen}:{da}:{}", s1.state_root_hex()).as_bytes(),
        ));
        // At l1_height = 100 -> 100 % 3 == 1 (kps[1] primary).
        let hh = compute_rollup_header_hash(
            "counter-test",
            1,
            100,
            &gen,
            &new_root,
            &da,
            &prog_v1,
            &kps[1].0.collator_id,
            &outcome.settlement_deltas,
            outcome.next_program_id_hex.as_deref(),
            None,
            0,
        );
        let sig = kps[1].1.sign_header(0, &hh).unwrap();
        let hdr = store
            .submit_block(SubmitRollupBlockInput {
                rollup_id: "counter-test".into(),
                rollup_height: 1,
                l1_height: 100,
                prev_state_root_hex: gen.clone(),
                new_state_root_hex: new_root,
                da_blob_hash_hex: da,
                program_id_hex: prog_v1.clone(),
                collator_id: kps[1].0.collator_id.clone(),
                settlement_deltas: outcome.settlement_deltas,
                sig,
                zk_proof_verified: false,
                zk_proof_mode: None,
                zk_proof_bytes: None,
                next_program_id_hex: outcome.next_program_id_hex,
                next_collators: None,
                consumed_inbox_seq: 0,
                permissionless_fallback: false,
            })
            .unwrap();

        // Honest replay passes; tampered header caught by watcher!
        assert!(verify_batch_against_header(&s0, &gen, &txs, &hdr).is_ok());
        let mut evil = hdr.clone();
        evil.new_state_root_hex = hex::encode([0xFFu8; 32]);
        assert!(verify_batch_against_header(&s0, &gen, &txs, &evil).is_err());

        // Self-sovereign upgrade activates ONLY after challenge window elapses.
        assert_eq!(store.rollups["counter-test"].program_id_hex, prog_v1);
        assert_eq!(store.finalize_due_blocks(104), 1);
        assert_eq!(store.rollups["counter-test"].program_id_hex, prog_v2);
    }
}
