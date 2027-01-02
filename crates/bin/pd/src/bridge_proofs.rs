//! Zero-guardian `#![no_std]` `BridgePacketProof` builder & self-verifier.
//!
//! Exports authenticated outbound bridge packet proofs (`ibcv2/packets/<chain_id>/<seq>`) and
//! chained Simplex epoch-rotation proofs (`consensus/epochs/<next_epoch>`) committed directly into
//! `SimplexBlockHeader.app_state_root` via `evm_qmdb`.
//!
//! Every exported proof is self-verified with `penumbra_pq_bridge_verifier::verify_bridge_packet_bytes`
//! before leaving the node, guaranteeing wire-level compatibility with Arbitrum Stylus (WASM) and
//! Polkadot Hub Paseo (`pallet-revive` PolkaVM). Zero `.unwrap()` in non-test code.

use std::collections::BTreeSet;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use penumbra_consensus_simplex::{
    epoch_seed_for_chain, QmdbInclusionProof as HostQmdbProof, SimplexValidatorNode,
};
use penumbra_pq_bridge_verifier::{
    verify_bridge_packet_bytes, BridgePacketProof, QmdbInclusionProof as BridgeQmdbProof,
    SimplexFinalityProof, SimplexHeader, ValidatorEntry,
};
use penumbra_pq_pool::Hash32;

use crate::pq::ValidatorPublicEntry;
use crate::simplex_join::ArchivedBlockDto;

/// Convert `pd`'s public validator registry entries into `no_std` verifier `ValidatorEntry` values.
pub fn validator_entries_from_public(entries: &[ValidatorPublicEntry]) -> Result<Vec<ValidatorEntry>> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let vid_raw = hex::decode(e.validator_id_hex.trim())
            .with_context(|| format!("decode validator_id_hex for v[{}]", e.index))?;
        let validator_id: [u8; 16] = vid_raw
            .try_into()
            .map_err(|_| anyhow!("validator_id_hex must be 16 bytes for v[{}]", e.index))?;
        let root_raw = hex::decode(e.epoch_root_hex.trim())
            .with_context(|| format!("decode epoch_root_hex for v[{}]", e.index))?;
        let epoch_root: [u8; 16] = root_raw
            .try_into()
            .map_err(|_| anyhow!("epoch_root_hex must be 16 bytes for v[{}]", e.index))?;
        out.push(ValidatorEntry {
            validator_id,
            base_view: e.base_view,
            upper_depth: e.upper_depth,
            epoch_root,
            voting_power: e.voting_power,
        });
    }
    Ok(out)
}

/// Convert host `QmdbInclusionProof` into wire-compatible `#![no_std]` `BridgeQmdbProof`.
pub fn convert_qmdb_proof(p: &HostQmdbProof) -> BridgeQmdbProof {
    BridgeQmdbProof {
        location: p.location,
        leaf_count: p.leaf_count,
        peak_height: p.peak_height,
        siblings: p.siblings.clone(),
        peaks_asc: p.peaks_asc.clone(),
        bitmap_root: p.bitmap_root,
        bitmap_word: p.bitmap_word,
        bitmap_word_count: p.bitmap_word_count,
        bitmap_active_count: p.bitmap_active_count,
        bitmap_siblings: p.bitmap_siblings.clone(),
    }
}

/// Deterministically compute the rotated devnet validator set for `next_epoch_idx`, bound to
/// `chain_id_hash` via `epoch_seed_for_chain`.
pub fn next_devnet_epoch_validators(
    next_epoch_idx: u64,
    n_validators: usize,
    next_base_view: u64,
    upper_depth: u8,
    chain_id_hash: &Hash32,
) -> Vec<ValidatorEntry> {
    let mut out = Vec::with_capacity(n_validators);
    for i in 0..n_validators {
        let base_seed = [0x10u8.wrapping_add(i as u8); 32];
        let seed = epoch_seed_for_chain(&base_seed, next_epoch_idx, chain_id_hash);
        let node = SimplexValidatorNode::new(i, seed, next_base_view, upper_depth as usize);
        let id = node.public_identity();
        out.push(ValidatorEntry {
            validator_id: id.validator_id,
            base_view: id.registration.base_view,
            upper_depth: id.registration.upper_depth,
            epoch_root: id.epoch_root,
            voting_power: id.voting_power,
        });
    }
    out
}

/// Serialize a `BridgePacketProof` for `(blk, qmdb_proof, key, value)` and fail-closed
/// self-verify it with the exact `#![no_std]` PolkaVM/Stylus verifier before returning.
pub fn build_and_verify_bridge_packet_proof(
    blk: &ArchivedBlockDto,
    qmdb_proof: &HostQmdbProof,
    key: Vec<u8>,
    value: Vec<u8>,
    validators: &[ValidatorEntry],
    chain_id_hash: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32])> {
    let total_power: u128 = validators.iter().map(|v| v.voting_power as u128).sum();
    if total_power == 0 {
        bail!("validator set has zero total voting power");
    }
    let quorum_power: u128 = (total_power * 2) / 3 + 1;

    let b64 = base64::engine::general_purpose::STANDARD;
    // Trim to the minimal >2/3 quorum (e.g. 5 of 7 votes = ~3.7 KB instead of ~5.1 KB)
    // so proofs fit comfortably inside Paseo PolkaVM's single-call ref_time limit.
    let mut notarizations = Vec::new();
    let mut seen_not = BTreeSet::new();
    let mut not_power: u128 = 0;
    for (idx, s) in &blk.notarize_votes_b64 {
        if not_power >= quorum_power {
            break;
        }
        let Some(v) = validators.get(*idx) else {
            continue;
        };
        if !seen_not.insert(*idx) {
            continue;
        }
        let bytes = b64
            .decode(s.trim())
            .with_context(|| format!("decode notarize vote b64 for v[{idx}]"))?;
        notarizations.push((*idx as u32, bytes));
        not_power = not_power.saturating_add(v.voting_power as u128);
    }

    let mut finalizations = Vec::new();
    let mut seen_fin = BTreeSet::new();
    let mut fin_power: u128 = 0;
    for (idx, s) in &blk.finalize_votes_b64 {
        if fin_power >= quorum_power {
            break;
        }
        let Some(v) = validators.get(*idx) else {
            continue;
        };
        if !seen_fin.insert(*idx) {
            continue;
        }
        let bytes = b64
            .decode(s.trim())
            .with_context(|| format!("decode finalize vote b64 for v[{idx}]"))?;
        finalizations.push((*idx as u32, bytes));
        fin_power = fin_power.saturating_add(v.voting_power as u128);
    }

    let header = SimplexHeader {
        height: blk.header.height,
        view: blk.header.view,
        parent_hash: blk.header.parent_hash,
        app_state_root: blk.header.app_state_root,
        zoda_root: blk.header.zoda_root,
        da_payload_bytes: blk.header.da_payload_bytes,
        tx_count: blk.header.tx_count,
    };
    let packet = BridgePacketProof {
        finality: SimplexFinalityProof {
            header,
            notarizations,
            finalizations,
        },
        qmdb_proof: convert_qmdb_proof(qmdb_proof),
        key,
        value,
    };
    let bytes = postcard::to_allocvec(&packet).map_err(|e| anyhow!("encode BridgePacketProof: {e:?}"))?;

    // Fail-closed self-verification using the exact no_std verifier running on PolkaVM & Stylus.
    if let Err(e) = verify_bridge_packet_bytes(&bytes, validators, chain_id_hash) {
        bail!("BridgePacketProof self-verification failed: {e}");
    }
    Ok((bytes, blk.header.app_state_root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    use penumbra_consensus_simplex::{QmdbStore, SimplexBlockHeader};
    use penumbra_pq_bridge_contract::{call_settle_packet_bytes, BridgeVaultState};
    use penumbra_pq_pool::blake3_hash;

    #[test]
    fn bridge_packet_proof_settles_in_no_std_contract() {
        let tmp = std::env::temp_dir().join(format!(
            "penumbra2-pd-bridge-proof-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let mut qmdb = QmdbStore::open(&tmp).expect("open qmdb");
        let pkt_key = b"ibcv2/packets/420420417/1".to_vec();
        let pkt_val = b"420420417:UM:1000000:0x1111111111111111111111111111111111111111".to_vec();
        qmdb.put(b"consensus/jmt_app_hash".to_vec(), vec![0xab; 32])
            .expect("put jmt");
        qmdb.put(pkt_key.clone(), pkt_val.clone()).expect("put pkt");
        let qmdb_root = qmdb.commit().expect("commit");
        let host_proof = qmdb.prove_inclusion(&pkt_key).expect("prove pkt");

        let mut nodes: Vec<SimplexValidatorNode> = (0..7)
            .map(|i| {
                let seed = blake3_hash(b"test-val-seed", format!("{i}").as_bytes());
                SimplexValidatorNode::new(i, seed, 0, 4)
            })
            .collect();
        let header = SimplexBlockHeader {
            height: 42,
            view: 7,
            parent_hash: [0x11; 32],
            app_state_root: qmdb_root,
            zoda_root: [0x22; 32],
            da_payload_bytes: 0,
            tx_count: 0,
        };
        let chain_id_hash = blake3_hash(b"penumbra2-chain-id-v1", b"penumbra-test-chain");
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut notarizations = Vec::new();
        let mut finalizations = Vec::new();
        let mut pub_entries = Vec::new();
        for (i, n) in nodes.iter_mut().enumerate() {
            let d = header.digest_for_chain(&chain_id_hash);
            let nv = n.sign_notarize_digest(header.view, &d);
            let (fv, _) = n.sign_finalize_digest(header.view, &d);
            notarizations.push((i, b64.encode(nv.to_bytes())));
            finalizations.push((i, b64.encode(fv.to_bytes())));
            pub_entries.push(ValidatorPublicEntry::from_identity(&n.public_identity()));
        }
        let dto = ArchivedBlockDto {
            header,
            slot_time_ms: 1_700_000_000_000,
            da_mode: "single_host".to_string(),
            v1_txs_b64: vec![],
            pq_txs_b64: vec![],
            notarize_votes_b64: notarizations,
            finalize_votes_b64: finalizations,
            post_app_hash_hex: hex::encode([0xab; 32]),
            executed_rollup_tx_hashes: None,
            executed_rollup_tx_proof: None,
        };

        let validators = validator_entries_from_public(&pub_entries).expect("entries");
        let (proof_bytes, app_root) = build_and_verify_bridge_packet_proof(
            &dto,
            &host_proof,
            pkt_key,
            pkt_val,
            &validators,
            &chain_id_hash,
        )
        .expect("build and self-verify");
        assert_eq!(app_root, qmdb_root);

        let decoded: BridgePacketProof =
            postcard::from_bytes(&proof_bytes).expect("decode BridgePacketProof");
        assert_eq!(decoded.finality.notarizations.len(), 5);
        assert_eq!(decoded.finality.finalizations.len(), 5);
        verify_bridge_packet_bytes(&proof_bytes, &validators, &chain_id_hash)
            .expect("verify minimal quorum");

        // End-to-end verification in the exact #![no_std] contract running on PolkaVM & Stylus!
        let state = BridgeVaultState {
            chain_id: 420_420_417,
            chain_id_hash,
            epoch: 0,
            validators,
            processed_packets: BTreeSet::new(),
            paused: false,
        };
        let state_bytes = postcard::to_allocvec(&state).expect("encode state");
        let (_next_state, settled) =
            call_settle_packet_bytes(&state_bytes, &proof_bytes).expect("settle in contract");
        assert_eq!(settled.chain_id, 420_420_417);
        assert_eq!(settled.sequence, 1);
        assert_eq!(settled.height, 42);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
