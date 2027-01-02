//! Async post-finality Ligerito block proof worker (`LigeritoPqBatchV1`).
//!
//! # Proof Coverage
//! [`LigeritoPqBatchV1Backend`] proves under `ligerito::AdmissionPolicy::Release128`
//! (`log_inv_rate = 3`, `grind_bits = 0`):
//! - A Vision-4 hash-chain batch commitment (`batch_vision_root`) initialized from the block's
//!   `statement_digest`, `zoda_root`, `prev_app_hash`, `post_app_hash`, and `pq_txs_root`, and
//!   folded over every PQ transaction slot `0..stmt.pq_tx_count` (capped at `MAX_BLOCK_PQ_TXS`).
//! - Per-transaction 64-bit balance accounting (`outflow + fee == inflow` with explicit 65-bit
//!   carry-checked addition so wraparound is impossible).
//! - Total block fee summation (`fee_sum == total_fees` with a 72-bit accumulator).
//! - Cryptographic binding of the Fiat-Shamir transcript to
//!   `blake3_hash(b"penumbra2-block-proof-ctx-v1", &(stmt_digest, batch_vision_root, total_fees))`.
//!
//! It does **NOT** recursively verify individual transaction R1CS proofs, v1 Groth16 proofs,
//! DEX batch clearing, or QMDB state transitions inside the circuit.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use ligerito::AdmissionPolicy;
use penumbra_pq_pool::gadgets::{self, DigestLc};
use penumbra_pq_pool::r1cs::{Cs, Lc};
use penumbra_pq_pool::r1cs_proof::{self, R1csProof};
use penumbra_pq_pool::vision::{self, fe};
use penumbra_pq_pool::{blake3_hash, ExternalValueFlow, Hash32, PqTransaction};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::block_proof::{
    tx_list_root, BlockProofBackend, BlockProofEnvelope, BlockProofError, BlockProofKind,
    BlockProofStatement, BlockProofWitness, MAX_BLOCK_PROOF_BYTES, PQ_TX_LIST_ROOT_DOMAIN,
};
use crate::replicated::{tx_dedup_key, MAX_BLOCK_PQ_TXS};
use crate::syndicate_rollup::decode_rollup_consensus_tx;

/// Fiat-Shamir domain tag for `LigeritoPqBatchV1` block batch proofs.
pub const LIGERITO_PQ_BATCH_V1_DOMAIN: &[u8] = b"penumbra2-block-proof-pq-batch-v1";

/// Distinct Vision-4 domain tag for batch accumulator initialization (`"p2binit1"`).
pub const D_BATCH_INIT: u128 = 0x7032_6269_6e69_7431_0000_0000_0000_0001;
/// Distinct Vision-4 domain tag for per-transaction batch leaf hashing (`"p2btx1"`).
pub const D_BATCH_TX: u128 = 0x7032_6274_7831_0000_0000_0000_0000_0002;

/// Reed-Solomon inverse-rate exponent used for `LigeritoPqBatchV1` proofs (`1/8`).
pub const BLOCK_PROOF_LOG_INV_RATE: u8 = 3;
/// Per-phase Fiat-Shamir grinding bits used for `LigeritoPqBatchV1` proofs.
pub const BLOCK_PROOF_GRIND_BITS: u32 = 0;

/// Maximum serialized `LigeritoPqBatchV1Proof` bytes (hard cap enforced before decoding).
pub const MAX_LIGERITO_PQ_BATCH_V1_BYTES: usize = MAX_BLOCK_PROOF_BYTES;

/// Default maximum number of finalized block proofs retained in [`BlockProofStore`].
pub const DEFAULT_RETAIN_BLOCKS: usize = 256;

/// Serialized proof payload stored inside `BlockProofEnvelope::proof_bytes` when
/// `kind == BlockProofKind::LigeritoPqBatchV1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LigeritoPqBatchV1Proof {
    pub batch_vision_root: [u128; 2],
    pub total_fees: u64,
    pub r1cs_proof: R1csProof,
}

#[derive(Clone, Debug)]
pub(crate) struct TxBatchWitnessRow {
    pub(crate) tx_key: Hash32,
    pub(crate) effect_hash: Hash32,
    pub(crate) anchor_root: Hash32,
    pub(crate) nf_root: Hash32,
    pub(crate) cm_root: Hash32,
    pub(crate) inflow: u64,
    pub(crate) outflow: u64,
    pub(crate) fee: u64,
}

impl TxBatchWitnessRow {
    pub(crate) fn zero() -> Self {
        Self {
            tx_key: [0u8; 32],
            effect_hash: [0u8; 32],
            anchor_root: [0u8; 32],
            nf_root: [0u8; 32],
            cm_root: [0u8; 32],
            inflow: 0,
            outflow: 0,
            fee: 0,
        }
    }
}

fn hash_list_of_hashes(domain: &[u8], items: &[Hash32]) -> Hash32 {
    let mut buf = Vec::with_capacity(8 + items.len() * 32);
    buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for item in items {
        buf.extend_from_slice(item);
    }
    blake3_hash(domain, &buf)
}

fn extract_tx_flows(tx: &PqTransaction) -> Result<(u64, u64, u64), BlockProofError> {
    let mut fee_by_asset: BTreeMap<[u8; 32], u128> = BTreeMap::new();
    let mut fee_total: u128 = 0;

    for flow in &tx.body.external_flows {
        if let ExternalValueFlow::Fee { asset_id, amount } = flow {
            let amt = *amount as u128;
            fee_total = fee_total
                .checked_add(amt)
                .ok_or_else(|| BlockProofError::ProvingFailed("tx fee overflow".into()))?;
            let entry = fee_by_asset.entry(*asset_id).or_default();
            *entry = entry
                .checked_add(amt)
                .ok_or_else(|| BlockProofError::ProvingFailed("tx asset fee overflow".into()))?;
        }
    }

    let mut ext_in: u128 = 0;
    let mut ext_out: u128 = 0;

    // `tx.body.visible_balance` already subtracts `ExternalValueFlow::Fee`; add fee back per
    // asset before splitting non-fee positive vs negative flows so fees are never double-counted.
    for (asset_id, delta) in &tx.body.visible_balance {
        let fee_for_asset = fee_by_asset.remove(asset_id).unwrap_or(0) as i128;
        let non_fee = delta
            .checked_add(fee_for_asset)
            .ok_or_else(|| BlockProofError::ProvingFailed("visible_balance overflow".into()))?;
        if non_fee > 0 {
            ext_in = ext_in
                .checked_add(non_fee as u128)
                .ok_or_else(|| BlockProofError::ProvingFailed("ext_in overflow".into()))?;
        } else if non_fee < 0 {
            ext_out = ext_out
                .checked_add(non_fee.unsigned_abs())
                .ok_or_else(|| BlockProofError::ProvingFailed("ext_out overflow".into()))?;
        }
    }
    for remaining_fee in fee_by_asset.into_values() {
        ext_in = ext_in
            .checked_add(remaining_fee)
            .ok_or_else(|| BlockProofError::ProvingFailed("ext_in overflow".into()))?;
    }

    let out_plus_fee = ext_out
        .checked_add(fee_total)
        .ok_or_else(|| BlockProofError::ProvingFailed("out_plus_fee overflow".into()))?;
    let shielded_net_in = out_plus_fee.saturating_sub(ext_in);
    let shielded_net_out = ext_in.saturating_sub(out_plus_fee);

    let inflow = ext_in
        .checked_add(shielded_net_in)
        .ok_or_else(|| BlockProofError::ProvingFailed("inflow overflow".into()))?;
    let outflow = ext_out
        .checked_add(shielded_net_out)
        .ok_or_else(|| BlockProofError::ProvingFailed("outflow overflow".into()))?;

    let inflow_u64 = u64::try_from(inflow)
        .map_err(|_| BlockProofError::ProvingFailed("tx inflow exceeds u64".into()))?;
    let outflow_u64 = u64::try_from(outflow)
        .map_err(|_| BlockProofError::ProvingFailed("tx outflow exceeds u64".into()))?;
    let fee_u64 = u64::try_from(fee_total)
        .map_err(|_| BlockProofError::ProvingFailed("tx fee exceeds u64".into()))?;

    debug_assert_eq!(
        (outflow_u64 as u128) + (fee_u64 as u128),
        inflow_u64 as u128
    );

    Ok((inflow_u64, outflow_u64, fee_u64))
}

pub(crate) fn extract_witness_row(tx_bytes: &[u8]) -> Result<TxBatchWitnessRow, BlockProofError> {
    let tx_key = tx_dedup_key(2, tx_bytes);
    if decode_rollup_consensus_tx(tx_bytes).is_some() {
        return Ok(TxBatchWitnessRow {
            tx_key,
            effect_hash: blake3_hash(b"penumbra2-block-proof-rollup-tx-v1", tx_bytes),
            anchor_root: [0u8; 32],
            nf_root: [0u8; 32],
            cm_root: [0u8; 32],
            inflow: 0,
            outflow: 0,
            fee: 0,
        });
    }

    // Hard pre-decode bound matching block PQ byte budget so adversarial witness payloads cannot OOM.
    if tx_bytes.len() > crate::replicated::MAX_BLOCK_PQ_BYTES {
        return Err(BlockProofError::ProofTooLarge {
            got: tx_bytes.len(),
            max: crate::replicated::MAX_BLOCK_PQ_BYTES,
        });
    }

    let tx: PqTransaction = penumbra_pq_pool::postcard_from_bytes_exact(tx_bytes)
        .map_err(|e| BlockProofError::Codec(format!("decode PqTransaction: {e:?}")))?;
    let (inflow, outflow, fee) = extract_tx_flows(&tx)?;
    let nf_root = hash_list_of_hashes(b"penumbra2-block-proof-nfs-v1", &tx.body.nullifiers);
    let cm_root = hash_list_of_hashes(b"penumbra2-block-proof-cms-v1", &tx.body.output_commitments);

    Ok(TxBatchWitnessRow {
        tx_key,
        effect_hash: tx.body.effect_hash(),
        anchor_root: tx.body.anchor_root,
        nf_root,
        cm_root,
        inflow,
        outflow,
        fee,
    })
}

pub(crate) fn compute_native_batch_from_init(
    init_elems: &[ligerito_binary_fields::BinaryElem128; 10],
    rows: &[TxBatchWitnessRow],
) -> Result<([u128; 2], u64), BlockProofError> {
    let mut acc = vision::hash_elems(D_BATCH_INIT, init_elems);
    let mut total_fees: u64 = 0;

    for row in rows {
        total_fees = total_fees
            .checked_add(row.fee)
            .ok_or_else(|| BlockProofError::ProvingFailed("block total_fees overflow".into()))?;
        let tk = vision::digest_from_bytes(&row.tx_key);
        let eh = vision::digest_from_bytes(&row.effect_hash);
        let ar = vision::digest_from_bytes(&row.anchor_root);
        let nr = vision::digest_from_bytes(&row.nf_root);
        let cr = vision::digest_from_bytes(&row.cm_root);
        let leaf = vision::hash_elems(
            D_BATCH_TX,
            &[
                tk[0],
                tk[1],
                eh[0],
                eh[1],
                ar[0],
                ar[1],
                nr[0],
                nr[1],
                cr[0],
                cr[1],
                fe(row.inflow as u128),
                fe(row.outflow as u128),
                fe(row.fee as u128),
            ],
        );
        acc = vision::compress(acc, leaf);
    }

    Ok(([vision::val(acc[0]), vision::val(acc[1])], total_fees))
}

fn compute_native_batch(
    stmt: &BlockProofStatement,
    rows: &[TxBatchWitnessRow],
) -> Result<([u128; 2], u64), BlockProofError> {
    let sd = vision::digest_from_bytes(&stmt.statement_digest());
    let zr = vision::digest_from_bytes(&stmt.zoda_root);
    let prev = vision::digest_from_bytes(&stmt.prev_app_hash);
    let post = vision::digest_from_bytes(&stmt.post_app_hash);
    let pqr = vision::digest_from_bytes(&stmt.pq_txs_root);
    let init = [
        sd[0], sd[1], zr[0], zr[1], prev[0], prev[1], post[0], post[1], pqr[0], pqr[1],
    ];
    compute_native_batch_from_init(&init, rows)
}

fn proof_context(stmt_digest: &Hash32, batch_vision_root: &[u128; 2], total_fees: u64) -> Hash32 {
    let mut buf = [0u8; 32 + 32 + 8];
    buf[..32].copy_from_slice(stmt_digest);
    buf[32..48].copy_from_slice(&batch_vision_root[0].to_le_bytes());
    buf[48..64].copy_from_slice(&batch_vision_root[1].to_le_bytes());
    buf[64..72].copy_from_slice(&total_fees.to_le_bytes());
    blake3_hash(b"penumbra2-block-proof-ctx-v1", &buf)
}

fn alloc_wit_digest(cs: &mut Cs, bytes: &Hash32) -> DigestLc {
    let d = vision::digest_from_bytes(bytes);
    [
        Lc::var(cs.witness(|| d[0])),
        Lc::var(cs.witness(|| d[1])),
    ]
}

fn batch_pub_values(
    stmt: &BlockProofStatement,
    batch_vision_root: [u128; 2],
    total_fees: u64,
) -> [ligerito_binary_fields::BinaryElem128; 14] {
    let sd = vision::digest_from_bytes(&stmt.statement_digest());
    let zr = vision::digest_from_bytes(&stmt.zoda_root);
    let pa = vision::digest_from_bytes(&stmt.prev_app_hash);
    let po = vision::digest_from_bytes(&stmt.post_app_hash);
    let pq = vision::digest_from_bytes(&stmt.pq_txs_root);
    [
        sd[0],
        sd[1],
        zr[0],
        zr[1],
        pa[0],
        pa[1],
        po[0],
        po[1],
        pq[0],
        pq[1],
        fe(stmt.pq_tx_count as u128),
        fe(batch_vision_root[0]),
        fe(batch_vision_root[1]),
        fe(total_fees as u128),
    ]
}

pub(crate) fn synthesize_pq_batch_rows(
    cs: &mut Cs,
    init_elems: &[Lc; 10],
    pq_tx_count: usize,
    rows: Option<&[TxBatchWitnessRow]>,
) -> (DigestLc, Vec<Lc>) {
    let mut acc = gadgets::hash_elems(cs, D_BATCH_INIT, init_elems);

    // Running 72-bit fee accumulator (64 * u64::MAX < 2^70 < 2^72).
    let mut fee_sum_bits: Vec<Lc> = gadgets::const_bits(0, 72);
    let fallback_zero = TxBatchWitnessRow::zero();

    for i in 0..pq_tx_count {
        let row = rows
            .and_then(|rs| rs.get(i))
            .unwrap_or(&fallback_zero);

        let tx_key = alloc_wit_digest(cs, &row.tx_key);
        let effect_hash = alloc_wit_digest(cs, &row.effect_hash);
        let anchor_root = alloc_wit_digest(cs, &row.anchor_root);
        let nf_root = alloc_wit_digest(cs, &row.nf_root);
        let cm_root = alloc_wit_digest(cs, &row.cm_root);

        let (inflow_bits, inflow_packed) = gadgets::alloc_bits(cs, row.inflow as u128, 64);
        let (outflow_bits, outflow_packed) = gadgets::alloc_bits(cs, row.outflow as u128, 64);
        let (fee_bits, fee_packed) = gadgets::alloc_bits(cs, row.fee as u128, 64);

        // Enforce 64-bit `outflow + fee == inflow` with 65-bit carry check (prevents wraparound).
        let out_plus_fee = gadgets::add_bits(cs, &outflow_bits, &fee_bits);
        let inflow_ext = gadgets::extend(&inflow_bits, 65);
        gadgets::enforce_bits_eq(cs, &out_plus_fee, &inflow_ext);

        // Accumulate 72-bit fee sum (carry out bit 72 is guaranteed 0 for count <= MAX_BLOCK_PQ_TXS).
        let fee_ext = gadgets::extend(&fee_bits, 72);
        let next_sum = gadgets::add_bits(cs, &fee_sum_bits, &fee_ext);
        cs.enforce_eq(next_sum[72].clone(), Lc::zero());
        fee_sum_bits = next_sum[..72].to_vec();

        // Compute Vision-4 tx leaf and fold into chain accumulator.
        let tx_leaf = gadgets::hash_elems(
            cs,
            D_BATCH_TX,
            &[
                tx_key[0].clone(),
                tx_key[1].clone(),
                effect_hash[0].clone(),
                effect_hash[1].clone(),
                anchor_root[0].clone(),
                anchor_root[1].clone(),
                nf_root[0].clone(),
                nf_root[1].clone(),
                cm_root[0].clone(),
                cm_root[1].clone(),
                inflow_packed,
                outflow_packed,
                fee_packed,
            ],
        );
        acc = gadgets::compress(cs, &acc, &tx_leaf);
    }

    (acc, fee_sum_bits)
}

fn synthesize_batch_prefix(
    cs: &mut Cs,
    pq_tx_count: usize,
    pub_vals: [ligerito_binary_fields::BinaryElem128; 14],
    rows: Option<&[TxBatchWitnessRow]>,
) -> (Vec<Lc>, Lc) {
    // 1. Public inputs ONLY (all allocated before any witness variable!).
    let pubs: [Lc; 14] = core::array::from_fn(|i| Lc::var(cs.public_input(pub_vals[i])));
    let init_elems: [Lc; 10] = core::array::from_fn(|i| pubs[i].clone());
    let batch_root_pub: DigestLc = [pubs[11].clone(), pubs[12].clone()];
    let total_fees_pub = pubs[13].clone();

    let (acc, fee_sum_bits) = synthesize_pq_batch_rows(cs, &init_elems, pq_tx_count, rows);

    // 4. Enforce accumulator matches public `batch_vision_root`.
    cs.enforce_eq(acc[0].clone(), batch_root_pub[0].clone());
    cs.enforce_eq(acc[1].clone(), batch_root_pub[1].clone());

    (fee_sum_bits, total_fees_pub)
}

pub(crate) fn finish_batch_circuit(cs: &mut Cs, fee_sum_bits: &[Lc], total_fees_pub: Lc, total_fees: u64) {
    // 5. Enforce 72-bit `fee_sum` matches public `total_fees` bitwise and as packed field element.
    // Note: pack from the integer-adder output bits (never XOR field elements directly in GF(2^128)).
    let total_fees_bits = gadgets::const_bits(total_fees as u128, 72);
    gadgets::enforce_bits_eq(cs, fee_sum_bits, &total_fees_bits);
    let fee_sum_packed = fee_sum_bits
        .iter()
        .enumerate()
        .take(64)
        .fold(Lc::zero(), |acc, (i, b)| acc.add(&b.clone().scale(gadgets::bit_weight(i))));
    cs.enforce_eq(fee_sum_packed, total_fees_pub);
}

/// Maximum number of cached verifier `Cs` skeletons (bounded by valid `0..=MAX_BLOCK_PQ_TXS`).
pub const MAX_VERIFIER_SKELETON_CACHE_ENTRIES: usize = MAX_BLOCK_PQ_TXS + 1;
/// Maximum number of cached `(pq_count, total_fees) -> shape_digest` entries (prevents cache DoS).
pub const MAX_SHAPE_CACHE_ENTRIES: usize = 256;

fn cached_verifier_cs_and_shape(
    pq_count: usize,
    pub_vals: [ligerito_binary_fields::BinaryElem128; 14],
    total_fees: u64,
) -> (Cs, [u8; 32]) {
    type Skeleton = (Cs, Vec<Lc>, Lc);
    static SKEL_CACHE: OnceLock<RwLock<HashMap<usize, Arc<Skeleton>>>> = OnceLock::new();
    static SHAPE_CACHE: OnceLock<RwLock<HashMap<(usize, u64), [u8; 32]>>> = OnceLock::new();
    let skel_cache = SKEL_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let skel = if let Some(hit) = skel_cache.read().ok().and_then(|g| g.get(&pq_count).cloned()) {
        hit
    } else {
        let mut skel_cs = Cs::new_verifier();
        let (fee_bits, fee_pub) =
            synthesize_batch_prefix(&mut skel_cs, pq_count, [fe(0); 14], None);
        let built = Arc::new((skel_cs, fee_bits, fee_pub));
        if let Ok(mut g) = skel_cache.write() {
            if g.len() < MAX_VERIFIER_SKELETON_CACHE_ENTRIES {
                g.insert(pq_count, built.clone());
            }
        }
        built
    };
    let mut vcs = skel.0.clone();
    assert_eq!(vcs.public.len(), 14);
    vcs.public.copy_from_slice(&pub_vals);
    finish_batch_circuit(&mut vcs, &skel.1, skel.2.clone(), total_fees);

    let shape_cache = SHAPE_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let shape = if let Some(sd) = shape_cache
        .read()
        .ok()
        .and_then(|g| g.get(&(pq_count, total_fees)).copied())
    {
        sd
    } else {
        let sd = vcs.shape_digest();
        if let Ok(mut g) = shape_cache.write() {
            if g.len() < MAX_SHAPE_CACHE_ENTRIES {
                g.insert((pq_count, total_fees), sd);
            }
        }
        sd
    };
    (vcs, shape)
}

fn cached_shape_digest_for_prover(pq_count: usize, total_fees: u64, pcs: &Cs) -> [u8; 32] {
    static SHAPE_CACHE: OnceLock<RwLock<HashMap<(usize, u64), [u8; 32]>>> = OnceLock::new();
    let shape_cache = SHAPE_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(sd) = shape_cache
        .read()
        .ok()
        .and_then(|g| g.get(&(pq_count, total_fees)).copied())
    {
        return sd;
    }
    let sd = pcs.shape_digest();
    if let Ok(mut g) = shape_cache.write() {
        if g.len() < MAX_SHAPE_CACHE_ENTRIES {
            g.insert((pq_count, total_fees), sd);
        }
    }
    sd
}

/// Synthesize the `LigeritoPqBatchV1` R1CS circuit identically in both prover and verifier modes.
///
/// Critical invariant: ALL `cs.public_input(...)` calls are allocated BEFORE any `cs.witness(...)`
/// calls (`stmt_digest`, `zoda_root`, `prev_app_hash`, `post_app_hash`, `pq_txs_root`,
/// `pq_tx_count`, `batch_vision_root`, `total_fees`).
fn synthesize_batch_circuit(
    cs: &mut Cs,
    stmt: &BlockProofStatement,
    batch_vision_root: [u128; 2],
    total_fees: u64,
    rows: Option<&[TxBatchWitnessRow]>,
) {
    let pub_vals = batch_pub_values(stmt, batch_vision_root, total_fees);
    let (fee_sum_bits, total_fees_pub) =
        synthesize_batch_prefix(cs, stmt.pq_tx_count as usize, pub_vals, rows);
    finish_batch_circuit(cs, &fee_sum_bits, total_fees_pub, total_fees);
}

/// Post-finality Ligerito R1CS batch prover/verifier running strictly under
/// [`AdmissionPolicy::Release128`].
///
/// Coverage:
/// - Proves Vision-4 PQ batch commitment (`batch_vision_root`) bound to
///   `BlockProofStatement::statement_digest()`.
/// - Proves per-transaction 64-bit balance accounting (`outflow + fee == inflow`).
/// - Proves block `total_fees` equals the exact sum of transaction fees.
/// - Does NOT recursively verify individual tx R1CS proofs, v1 Groth16 proofs, DEX batch
///   clearing, or QMDB updates inside the circuit.
#[derive(Clone, Copy, Debug, Default)]
pub struct LigeritoPqBatchV1Backend;

impl LigeritoPqBatchV1Backend {
    /// Return the exact query count required by `Release128` at `log_inv_rate = 3, grind_bits = 0`.
    pub fn release128_queries() -> Result<usize, BlockProofError> {
        r1cs_proof::queries_for_policy_and_rate(
            AdmissionPolicy::Release128,
            BLOCK_PROOF_GRIND_BITS,
            BLOCK_PROOF_LOG_INV_RATE,
        )
        .ok_or_else(|| {
            BlockProofError::ProvingFailed(
                "no admissible Release128 query count for rate 1/8".into(),
            )
        })
    }

    /// Synthesize and return `(constraints, witness_vars)` for a given `tx_count` (useful for
    /// diagnostics and benchmarking).
    pub fn circuit_shape(tx_count: usize) -> (usize, usize) {
        let stmt = BlockProofStatement {
            chain_id_hash: [0u8; 32],
            height: 0,
            view: 0,
            parent_hash: [0u8; 32],
            header_digest: [0u8; 32],
            zoda_root: [0u8; 32],
            slot_time_ms: 0,
            prev_app_hash: [0u8; 32],
            post_app_hash: [0u8; 32],
            v1_tx_count: 0,
            pq_tx_count: tx_count as u32,
            v1_txs_root: [0u8; 32],
            pq_txs_root: [0u8; 32],
            proof_kind: BlockProofKind::LigeritoPqBatchV1,
        };
        let mut cs = Cs::new_verifier();
        synthesize_batch_circuit(&mut cs, &stmt, [0, 0], 0, None);
        (cs.constraints.len(), cs.n_wit)
    }
}

impl BlockProofBackend for LigeritoPqBatchV1Backend {
    fn prove(
        &self,
        stmt: &BlockProofStatement,
        witness: &BlockProofWitness,
    ) -> Result<Vec<u8>, BlockProofError> {
        if stmt.proof_kind != BlockProofKind::LigeritoPqBatchV1 {
            return Err(BlockProofError::UnsupportedProofKind(stmt.proof_kind));
        }
        let pq_count = stmt.pq_tx_count as usize;
        if pq_count > MAX_BLOCK_PQ_TXS {
            return Err(BlockProofError::ProvingFailed(format!(
                "pq_tx_count {pq_count} exceeds MAX_BLOCK_PQ_TXS ({MAX_BLOCK_PQ_TXS})"
            )));
        }
        if witness.pq_txs.len() != pq_count {
            return Err(BlockProofError::ProvingFailed(format!(
                "witness pq_txs len {} != stmt.pq_tx_count {pq_count}",
                witness.pq_txs.len()
            )));
        }
        let computed_pq_root = tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &witness.pq_txs);
        if computed_pq_root != stmt.pq_txs_root {
            return Err(BlockProofError::ProvingFailed(
                "witness pq_txs_root mismatch".into(),
            ));
        }

        let mut rows = Vec::with_capacity(pq_count);
        for tx_bytes in &witness.pq_txs {
            rows.push(extract_witness_row(tx_bytes)?);
        }

        let (batch_vision_root, total_fees) = compute_native_batch(stmt, &rows)?;
        let stmt_digest = stmt.statement_digest();
        let ctx = proof_context(&stmt_digest, &batch_vision_root, total_fees);

        let mut pcs = Cs::new_prover();
        synthesize_batch_circuit(&mut pcs, stmt, batch_vision_root, total_fees, Some(&rows));

        let queries = Self::release128_queries()?;
        let shape = cached_shape_digest_for_prover(pq_count, total_fees, &pcs);
        let r1cs = r1cs_proof::prove_grinded_with_rate_and_shape(
            &pcs,
            LIGERITO_PQ_BATCH_V1_DOMAIN,
            &ctx,
            queries,
            BLOCK_PROOF_GRIND_BITS,
            BLOCK_PROOF_LOG_INV_RATE,
            shape,
        )
        .map_err(|e| BlockProofError::ProvingFailed(format!("{e:?}")))?;

        let payload = LigeritoPqBatchV1Proof {
            batch_vision_root,
            total_fees,
            r1cs_proof: r1cs,
        };
        let proof_bytes = postcard::to_allocvec(&payload)
            .map_err(|e| BlockProofError::Codec(format!("{e:?}")))?;
        let max_bytes = MAX_BLOCK_PROOF_BYTES.min(MAX_LIGERITO_PQ_BATCH_V1_BYTES);
        if proof_bytes.len() > max_bytes {
            return Err(BlockProofError::ProofTooLarge {
                max: max_bytes,
                got: proof_bytes.len(),
            });
        }
        Ok(proof_bytes)
    }

    fn verify(&self, env: &BlockProofEnvelope) -> Result<(), BlockProofError> {
        env.validate_bounds()?;
        if env.statement.proof_kind != BlockProofKind::LigeritoPqBatchV1 {
            return Err(BlockProofError::UnsupportedProofKind(env.statement.proof_kind));
        }
        if env.proof_bytes.len() > MAX_LIGERITO_PQ_BATCH_V1_BYTES {
            return Err(BlockProofError::ProofTooLarge {
                got: env.proof_bytes.len(),
                max: MAX_LIGERITO_PQ_BATCH_V1_BYTES,
            });
        }
        let pq_count = env.statement.pq_tx_count as usize;
        if pq_count > MAX_BLOCK_PQ_TXS {
            return Err(BlockProofError::VerificationFailed(format!(
                "pq_tx_count {pq_count} exceeds MAX_BLOCK_PQ_TXS ({MAX_BLOCK_PQ_TXS})"
            )));
        }

        // Pre-decode bound is already validated above before calling postcard_from_bytes_exact.
        let payload: LigeritoPqBatchV1Proof =
            penumbra_pq_pool::postcard_from_bytes_exact(&env.proof_bytes).map_err(|e| {
                BlockProofError::Codec(format!("decode LigeritoPqBatchV1Proof: {e:?}"))
            })?;

        if payload.r1cs_proof.grind_bits != BLOCK_PROOF_GRIND_BITS
            || payload.r1cs_proof.log_inv_rate != BLOCK_PROOF_LOG_INV_RATE
        {
            return Err(BlockProofError::VerificationFailed(
                "unexpected proof grind_bits or log_inv_rate".into(),
            ));
        }

        let stmt_digest = env.statement.statement_digest();
        let ctx = proof_context(
            &stmt_digest,
            &payload.batch_vision_root,
            payload.total_fees,
        );

        let pub_vals = batch_pub_values(&env.statement, payload.batch_vision_root, payload.total_fees);
        let (vcs, shape) = cached_verifier_cs_and_shape(pq_count, pub_vals, payload.total_fees);

        if !r1cs_proof::verify_with_policy_and_shape(
            &vcs,
            LIGERITO_PQ_BATCH_V1_DOMAIN,
            &ctx,
            &payload.r1cs_proof,
            AdmissionPolicy::Release128,
            shape,
        ) {
            return Err(BlockProofError::VerificationFailed(
                "LigeritoPqBatchV1 Release128 verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// Thread-safe bounded in-memory store for verified post-finality block proofs.
pub struct BlockProofStore {
    retain_blocks: usize,
    entries: RwLock<BTreeMap<u64, BlockProofEnvelope>>,
}

impl Default for BlockProofStore {
    fn default() -> Self {
        Self::new(DEFAULT_RETAIN_BLOCKS)
    }
}

impl BlockProofStore {
    pub fn new(retain_blocks: usize) -> Self {
        Self {
            retain_blocks: retain_blocks.max(1),
            entries: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn retain_blocks(&self) -> usize {
        self.retain_blocks
    }

    pub fn insert(&self, env: BlockProofEnvelope) {
        let mut map = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        map.insert(env.statement.height, env);
        while map.len() > self.retain_blocks {
            if let Some(&oldest) = map.keys().next() {
                map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    pub fn get(&self, height: u64) -> Option<BlockProofEnvelope> {
        let map = match self.entries.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        map.get(&height).cloned()
    }

    pub fn latest(&self) -> Option<BlockProofEnvelope> {
        let map = match self.entries.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        map.values().next_back().cloned()
    }

    pub fn len(&self) -> usize {
        let map = match self.entries.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

struct ProverJob {
    stmt: BlockProofStatement,
    witness: BlockProofWitness,
}

/// Non-blocking 1-slot coalescing async post-finality block proof worker.
///
/// Calling [`AsyncBlockProver::submit`] never blocks consensus or `app.commit()`. If the worker
/// is busy when newer heights arrive, newer heights overwrite the single pending slot and
/// increment [`AsyncBlockProver::dropped_coalesced`].
pub struct AsyncBlockProver {
    pending: Arc<Mutex<Option<ProverJob>>>,
    notify: Arc<Notify>,
    dropped_coalesced: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
}

impl AsyncBlockProver {
    pub fn spawn(backend: Arc<dyn BlockProofBackend>, store: Arc<BlockProofStore>) -> Self {
        let pending = Arc::new(Mutex::new(None::<ProverJob>));
        let notify = Arc::new(Notify::new());
        let dropped_coalesced = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));

        let pending_w = Arc::clone(&pending);
        let notify_w = Arc::clone(&notify);
        let shutdown_w = Arc::clone(&shutdown);

        tokio::spawn(async move {
            loop {
                let job_opt = {
                    let mut slot = match pending_w.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    slot.take()
                };

                if let Some(job) = job_opt {
                    let height = job.stmt.height;
                    let backend_c = Arc::clone(&backend);
                    let res = tokio::task::spawn_blocking(move || {
                        let proof_bytes = backend_c.prove(&job.stmt, &job.witness)?;
                        let env = BlockProofEnvelope {
                            statement: job.stmt,
                            proof_bytes,
                        };
                        backend_c.verify(&env)?;
                        Ok::<BlockProofEnvelope, BlockProofError>(env)
                    })
                    .await;

                    match res {
                        Ok(Ok(env)) => {
                            store.insert(env);
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(height, error = %e, "async block proof failed");
                        }
                        Err(e) => {
                            tracing::warn!(height, error = %e, "async block proof task panicked");
                        }
                    }
                    continue;
                }

                if shutdown_w.load(Ordering::Acquire) {
                    break;
                }
                notify_w.notified().await;
            }
        });

        Self {
            pending,
            notify,
            dropped_coalesced,
            shutdown,
        }
    }

    /// Enqueue a finalized block for asynchronous proving without blocking the caller.
    ///
    /// A newer (or equal) height overwrites any pending unstarted job and increments
    /// [`Self::dropped_coalesced`]. An older height than the already-pending job is dropped
    /// and also increments [`Self::dropped_coalesced`].
    pub fn submit(&self, stmt: BlockProofStatement, witness: BlockProofWitness) {
        let mut slot = match self.pending.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(existing) = slot.as_ref() {
            self.dropped_coalesced.fetch_add(1, Ordering::Relaxed);
            if stmt.height < existing.stmt.height {
                return;
            }
        }
        *slot = Some(ProverJob { stmt, witness });
        drop(slot);
        self.notify.notify_one();
    }

    /// Total number of jobs evicted/coalesced before proving started.
    pub fn dropped_coalesced(&self) -> u64 {
        self.dropped_coalesced.load(Ordering::Relaxed)
    }
}

impl Drop for AsyncBlockProver {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_proof::V1_TX_LIST_ROOT_DOMAIN;
    use penumbra_pq_pool::{
        asset_id_from_denom, ExternalValueFlow, PqNote, PqShieldedPool, PqSpendKey,
        PqTransactionPlan, PqTxProver, SpendPlan,
    };
    use std::time::{Duration, Instant};

    fn make_real_pq_tx(seed: u8) -> Vec<u8> {
        let um = asset_id_from_denom("upenumbra");
        let alice = PqSpendKey::from_seed([seed; 32]);
        let prover = PqTxProver::new();
        let mut pool = PqShieldedPool::new();
        pool.set_turnstile_cap(um, 10_000_000);

        let note = PqNote::new(um, 1000, alice.address(0), [seed.wrapping_add(1); 32]);
        let pos = pool.state_tree.insert(note.commitment());
        pool.valid_anchors.insert(pool.state_tree.root());

        let plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![SpendPlan {
                note,
                position: pos,
            }],
            outputs: vec![PqNote::new(
                um,
                990,
                alice.address(1),
                [seed.wrapping_add(2); 32],
            )],
            swaps: vec![],
            external_flows: vec![ExternalValueFlow::Fee {
                asset_id: um,
                amount: 10,
            }],
        };
        let (tx, _) = prover.prove_tx(&plan, &pool.state_tree, &alice).unwrap();
        postcard::to_allocvec(&tx).unwrap()
    }

    fn make_stmt_and_witness(
        height: u64,
        pq_txs: Vec<Vec<u8>>,
    ) -> (BlockProofStatement, BlockProofWitness) {
        let v1_txs = vec![b"v1-dummy-tx".to_vec()];
        let stmt = BlockProofStatement {
            chain_id_hash: [0x01; 32],
            height,
            view: height + 3,
            parent_hash: [0x11; 32],
            header_digest: [0x22; 32],
            zoda_root: [0x33; 32],
            slot_time_ms: 1_700_000_000_000 + height * 1000,
            prev_app_hash: [0x44; 32],
            post_app_hash: [0x55; 32],
            v1_tx_count: v1_txs.len() as u32,
            pq_tx_count: pq_txs.len() as u32,
            v1_txs_root: tx_list_root(V1_TX_LIST_ROOT_DOMAIN, 1, &v1_txs),
            pq_txs_root: tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &pq_txs),
            proof_kind: BlockProofKind::LigeritoPqBatchV1,
        };
        let witness = BlockProofWitness { v1_txs, pq_txs };
        (stmt, witness)
    }

    #[test]
    fn real_pq_tx_prove_verify_and_all_14_statement_mutations_fail() {
        let tx_bytes = make_real_pq_tx(0xA1);
        let (stmt, witness) = make_stmt_and_witness(7, vec![tx_bytes]);

        let backend = LigeritoPqBatchV1Backend;
        let proof_bytes = backend.prove(&stmt, &witness).expect("prove must succeed");
        let env = BlockProofEnvelope {
            statement: stmt.clone(),
            proof_bytes,
        };
        backend.verify(&env).expect("honest proof must verify under Release128");

        // Mutate EVERY single one of the 14 fields of BlockProofStatement and assert failure!
        let mut mutations: Vec<(&str, BlockProofStatement)> = Vec::with_capacity(14);
        let mut m = stmt.clone();
        m.chain_id_hash[0] ^= 1;
        mutations.push(("chain_id_hash", m));

        let mut m = stmt.clone();
        m.height ^= 1;
        mutations.push(("height", m));

        let mut m = stmt.clone();
        m.view ^= 1;
        mutations.push(("view", m));

        let mut m = stmt.clone();
        m.parent_hash[0] ^= 1;
        mutations.push(("parent_hash", m));

        let mut m = stmt.clone();
        m.header_digest[0] ^= 1;
        mutations.push(("header_digest", m));

        let mut m = stmt.clone();
        m.zoda_root[0] ^= 1;
        mutations.push(("zoda_root", m));

        let mut m = stmt.clone();
        m.slot_time_ms ^= 1;
        mutations.push(("slot_time_ms", m));

        let mut m = stmt.clone();
        m.prev_app_hash[0] ^= 1;
        mutations.push(("prev_app_hash", m));

        let mut m = stmt.clone();
        m.post_app_hash[0] ^= 1;
        mutations.push(("post_app_hash", m));

        let mut m = stmt.clone();
        m.v1_tx_count ^= 1;
        mutations.push(("v1_tx_count", m));

        let mut m = stmt.clone();
        m.pq_tx_count += 1;
        mutations.push(("pq_tx_count", m));

        let mut m = stmt.clone();
        m.v1_txs_root[0] ^= 1;
        mutations.push(("v1_txs_root", m));

        let mut m = stmt.clone();
        m.pq_txs_root[0] ^= 1;
        mutations.push(("pq_txs_root", m));

        let mut m = stmt.clone();
        m.proof_kind = BlockProofKind::LigeritoFullBlockV1;
        mutations.push(("proof_kind", m));

        assert_eq!(mutations.len(), 14);
        for (field, mutated_stmt) in mutations {
            let mut bad_env = env.clone();
            bad_env.statement = mutated_stmt;
            assert!(
                backend.verify(&bad_env).is_err(),
                "mutating statement field `{field}` MUST fail Release128 verification"
            );
        }
    }

    #[test]
    fn empty_block_prove_and_verify_succeeds() {
        let (stmt, witness) = make_stmt_and_witness(1, vec![]);
        let backend = LigeritoPqBatchV1Backend;
        let proof_bytes = backend.prove(&stmt, &witness).expect("empty block prove");
        let env = BlockProofEnvelope {
            statement: stmt,
            proof_bytes,
        };
        backend.verify(&env).expect("empty block verify");
    }

    #[test]
    fn multi_tx_fee_sum_proves_and_verifies() {
        let txs: Vec<Vec<u8>> = (0..4u8).map(|i| make_real_pq_tx(0xB0 + i * 3)).collect();
        let (stmt, witness) = make_stmt_and_witness(42, txs);
        let backend = LigeritoPqBatchV1Backend;
        let proof_bytes = backend.prove(&stmt, &witness).expect("4-tx prove must succeed");
        let decoded: LigeritoPqBatchV1Proof = postcard::from_bytes(&proof_bytes).unwrap();
        assert_eq!(decoded.total_fees, 40);
        let env = BlockProofEnvelope {
            statement: stmt,
            proof_bytes,
        };
        backend.verify(&env).expect("4-tx verify must succeed");
    }

    #[test]
    fn malformed_and_oversized_proof_bytes_rejected_without_panic() {
        let (stmt, _) = make_stmt_and_witness(1, vec![]);
        let backend = LigeritoPqBatchV1Backend;

        // Oversized proof bytes rejected before decoding.
        let huge = BlockProofEnvelope {
            statement: stmt.clone(),
            proof_bytes: vec![0xAA; MAX_BLOCK_PROOF_BYTES + 1],
        };
        assert!(matches!(
            backend.verify(&huge),
            Err(BlockProofError::ProofTooLarge { .. })
        ));

        // Oversized raw envelope bytes rejected before decoding.
        let huge_wire = vec![0xBB; MAX_BLOCK_PROOF_BYTES + 4097];
        assert!(matches!(
            BlockProofEnvelope::from_bytes_bounded(&huge_wire),
            Err(BlockProofError::EnvelopeTooLarge { .. })
        ));

        // Malformed garbage proof bytes rejected cleanly.
        for bad in [vec![], vec![0xff; 17], b"not a postcard proof".to_vec()] {
            let env = BlockProofEnvelope {
                statement: stmt.clone(),
                proof_bytes: bad,
            };
            assert!(backend.verify(&env).is_err());
        }

        // Wrong proof kind rejected.
        let mut wrong_stmt = stmt;
        wrong_stmt.proof_kind = BlockProofKind::None;
        let wrong_kind = BlockProofEnvelope {
            statement: wrong_stmt,
            proof_bytes: vec![],
        };
        assert!(matches!(
            backend.verify(&wrong_kind),
            Err(BlockProofError::UnsupportedProofKind(BlockProofKind::None))
        ));
    }

    #[test]
    fn circuit_shape_diagnostics_up_to_64_txs() {
        for n in [1usize, 4, 16, 64] {
            let (constraints, wit) = LigeritoPqBatchV1Backend::circuit_shape(n);
            eprintln!("LigeritoPqBatchV1 shape n={n}: {constraints} constraints, {wit} witness vars");
            assert!(constraints > 0);
            assert!(wit > 0);
        }
    }

    struct SlowMockBackend;

    impl BlockProofBackend for SlowMockBackend {
        fn prove(
            &self,
            stmt: &BlockProofStatement,
            _witness: &BlockProofWitness,
        ) -> Result<Vec<u8>, BlockProofError> {
            std::thread::sleep(Duration::from_millis(250));
            Ok(stmt.height.to_le_bytes().to_vec())
        }

        fn verify(&self, env: &BlockProofEnvelope) -> Result<(), BlockProofError> {
            env.validate_bounds()?;
            if env.proof_bytes != env.statement.height.to_le_bytes() {
                return Err(BlockProofError::VerificationFailed("bad mock".into()));
            }
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_backend_coalesces_rapid_submissions_and_stores_latest() {
        let store = Arc::new(BlockProofStore::new(4));
        let prover = AsyncBlockProver::spawn(Arc::new(SlowMockBackend), Arc::clone(&store));

        // Submit 5 heights rapidly; each submit() must return in < 5 ms.
        for h in 1..=5u64 {
            let (stmt, witness) = make_stmt_and_witness(h, vec![]);
            let t0 = Instant::now();
            prover.submit(stmt, witness);
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_millis(5),
                "submit({h}) blocked for {elapsed:?}"
            );
            // Tiny pause on height 1 so worker picks up height 1 and enters sleep while 2..=5 coalesce.
            if h == 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        // Wait for worker to finish height 1 and coalesced height 5.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if store.get(5).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(
            prover.dropped_coalesced() >= 3,
            "expected >= 3 coalesced drops, got {}",
            prover.dropped_coalesced()
        );
        let latest = store.latest().expect("latest proof must be stored");
        assert_eq!(latest.statement.height, 5);
    }

    #[test]
    fn block_proof_store_enforces_retention_bound() {
        let store = BlockProofStore::new(2);
        for h in 1..=5u64 {
            let (stmt, _) = make_stmt_and_witness(h, vec![]);
            store.insert(BlockProofEnvelope {
                statement: stmt,
                proof_bytes: Vec::new(),
            });
        }
        assert_eq!(store.len(), 2);
        assert!(store.get(3).is_none());
        assert!(store.get(4).is_some());
        assert!(store.get(5).is_some());
        assert_eq!(store.latest().unwrap().statement.height, 5);
    }

    #[test]
    fn cached_verifier_skeleton_matches_fresh_synthesis() {
        let (stmt, _) = make_stmt_and_witness(7, vec![vec![0x01; 4], vec![0x02; 4]]);
        let batch_root = [0x1111_2222_3333_4444u128, 0x5555_6666_7777_8888u128];
        let total_fees = 12_345u64;

        let mut fresh = Cs::new_verifier();
        synthesize_batch_circuit(&mut fresh, &stmt, batch_root, total_fees, None);

        let pub_vals = batch_pub_values(&stmt, batch_root, total_fees);
        let (cached_cold, sd_cold) =
            cached_verifier_cs_and_shape(stmt.pq_tx_count as usize, pub_vals, total_fees);
        let (cached_warm, sd_warm) =
            cached_verifier_cs_and_shape(stmt.pq_tx_count as usize, pub_vals, total_fees);
        let fresh_sd = fresh.shape_digest();

        for (cached, sd) in [(cached_cold, sd_cold), (cached_warm, sd_warm)] {
            assert_eq!(cached.n_pub, fresh.n_pub);
            assert_eq!(cached.n_wit, fresh.n_wit);
            assert_eq!(cached.public, fresh.public);
            assert_eq!(cached.constraints.len(), fresh.constraints.len());
            assert_eq!(sd, fresh_sd);
        }
    }

    #[test]
    fn shape_cache_bounds_are_explicit_and_finite() {
        assert_eq!(MAX_VERIFIER_SKELETON_CACHE_ENTRIES, MAX_BLOCK_PQ_TXS + 1);
        assert!(MAX_SHAPE_CACHE_ENTRIES > 0 && MAX_SHAPE_CACHE_ENTRIES <= 256);
    }
}
