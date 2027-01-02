//! `penumbra-rollup-sdk`: SDK for building **Simplex-consensus post-quantum ZK
//! Syndicate Rollups** settling on Penumbra v2.
//!
//! Every rollup block is proved in `ligerito-vm` (RV32I + HVZK + `AdmissionPolicy::Release128`),
//! verified inside Penumbra v2 Simplex BFT consensus (`P2RL`), anchored in ZODA erasure-coded DA,
//! settled from a keyless shielded vault with monotonic L1→Rollup inbox & timeout `ForceExit`,
//! and kept live via JAM-style permissionless ZK fallback.
//!
//! Modules:
//! - [`zk`]: `ligerito-vm` RV32I assembler, ELF32 registration, reference programs
//!   (`embroidery_rsi_zk_program`, `compute_market_zk_program`, `inbox_vault_zk_program`),
//!   bonded & permissionless block provers, DA fetch, inbox deposit, and `ForceExit` helpers.
//! - [`mpp`]: Machine Payments Protocol (MPP / HTTP `402`) `method="penumbra"` (charge &
//!   PayWord sessions) plus multi-rail `method="tempo"` support.

use penumbra_pq_pool::blake3_hash;

pub mod mpp;
pub mod zk;
pub mod pacer;

pub use pacer::*;

pub use penumbra_consensus_simplex::syndicate_rollup::{
    compute_rollup_header_hash, rollup_vault_address, CollatorBlockSig, CollatorEntry,
    CollatorWotsKeypair, DisbursedSettlement, EquivocationSlashRecord, RegisterRollupInput,
    RollupBlockHeader, RollupConsensusTx, RollupInboxEntry, SettlementDelta,
    SubmitRollupBlockInput, SyndicateRollupError, SyndicateRollupRecord, SyndicateRollupStore,
    DEFAULT_ESCAPE_HATCH_DELAY_BLOCKS, DEFAULT_PERMISSIONLESS_FALLBACK_BLOCKS,
    ROLLUP_CONSENSUS_TX_MAGIC,
};
pub use zk::*;

/// Configuration helper for deriving deterministic bonded PQ-WOTS+C collator identities.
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
