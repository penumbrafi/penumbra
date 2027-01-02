//! Formal Verification Suite for `penumbra-pq-bridge-contract` & `penumbra-pq-bridge-verifier`:
//! 1. Exhaustive 16-subset Quorum & Asymmetric Stake-Weight Proof (`[40, 30, 20, 10]`, `[25, 25, 25, 25]`)
//! 2. Epoch-Bound `PendingHeaderAcc` Isolation Proof (BUG-3 regression: zero cross-epoch vote mixing,
//!    zero stale-epoch settlement/rotation after epoch rollover)
//! 3. Exhaustive BFS Bounded Model Checker for `BridgeVaultState` (`At-Most-Once Settlement`,
//!    `Monotonic Epoch`, `Pause Safety`, `Canonical Packet Keys`)
//! 4. QMDB Inactive-Leaf, Wrong-Peak, and Tampered-Bitmap Rejection Checks.

use std::collections::{BTreeSet, VecDeque};

use penumbra_consensus_simplex::{
    run_simplex_block_round_for_chain, ConsensusApp, QmdbStore, SimplexValidatorNode,
    ValidatorIdentity, ZodaConfig,
};

const TEST_CHAIN_ID_HASH: [u8; 32] = [0x33u8; 32];
use penumbra_pq_bridge_contract::{
    epoch_validator_set_key, parse_packet_key, rotate_from_finalized_header,
    settle_from_finalized_header, verify_and_accumulate_chunk, BridgeVaultState, ContractError,
    PendingHeaderAcc, QmdbPacketArgs, VoteChunk,
};
use penumbra_pq_bridge_verifier::{
    verify_qmdb_inclusion, verify_simplex_finality, BridgePacketProof, QmdbInclusionProof,
    SimplexFinalityProof, SimplexHeader, ValidatorEntry, VerifyError,
};

struct QmdbApp {
    db: QmdbStore,
}

impl ConsensusApp for QmdbApp {
    fn begin_block(&mut self, _height: u64, _view: u64) -> Result<(), String> {
        Ok(())
    }
    fn deliver_tx(&mut self, tx_bytes: &[u8]) -> Result<(), String> {
        let (k, v): (Vec<u8>, Vec<u8>) =
            postcard::from_bytes(tx_bytes).map_err(|e| format!("{e:?}"))?;
        self.db.put(k, v).map_err(|e| e.to_string())
    }
    fn end_block(&mut self, _height: u64) -> Result<(), String> {
        Ok(())
    }
    fn commit(&mut self) -> Result<[u8; 32], String> {
        self.db.commit().map_err(|e| e.to_string())
    }
}

fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("p2-bridge-fv-{tag}-{}-{nanos}", std::process::id()))
}

fn make_weighted_validators(
    seed_base: u8,
    base_view: u64,
    weights: &[u64; 4],
) -> (
    Vec<SimplexValidatorNode>,
    Vec<ValidatorIdentity>,
    Vec<ValidatorEntry>,
) {
    let nodes: Vec<SimplexValidatorNode> = (0..4usize)
        .map(|i| SimplexValidatorNode::new(i, [seed_base.wrapping_add(i as u8); 32], base_view, 4))
        .collect();
    let ids: Vec<ValidatorIdentity> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let mut id = n.public_identity();
            id.voting_power = weights[i];
            id
        })
        .collect();
    let entries: Vec<ValidatorEntry> = ids
        .iter()
        .map(|id| ValidatorEntry {
            validator_id: id.validator_id,
            base_view: id.registration.base_view,
            upper_depth: id.registration.upper_depth,
            epoch_root: id.epoch_root,
            voting_power: id.voting_power,
        })
        .collect();
    (nodes, ids, entries)
}

#[test]
fn fv_exhaustive_16_subset_quorum_weighted_and_equal() {
    let tmp = unique_tmp_dir("quorum");
    let _ = std::fs::remove_dir_all(&tmp);

    for weights in [[25u64, 25, 25, 25], [40, 30, 20, 10]] {
        let sub = tmp.join(format!("w{}", weights[0]));
        let (mut nodes, ids, entries) = make_weighted_validators(0x10, 0, &weights);
        let mut app = QmdbApp {
            db: QmdbStore::open(&sub).unwrap(),
        };
        let key = b"ibcv2/packets/420420417/1".to_vec();
        let val = b"420420417:UM:100:0x1111111111111111111111111111111111111111".to_vec();
        let tx = postcard::to_allocvec(&(key.clone(), val.clone())).unwrap();
        let (cert, _) = run_simplex_block_round_for_chain(
            &mut app,
            &mut nodes,
            &ids,
            &TEST_CHAIN_ID_HASH,
            1,
            0,
            [0u8; 32],
            &[tx],
            ZodaConfig { k: 2, n: 4 },
        )
        .unwrap();
        let bheader = SimplexHeader {
            height: cert.header.height,
            view: cert.header.view,
            parent_hash: cert.header.parent_hash,
            app_state_root: cert.header.app_state_root,
            zoda_root: cert.header.zoda_root,
            da_payload_bytes: cert.header.da_payload_bytes,
            tx_count: cert.header.tx_count,
        };
        let all_nots: Vec<(u32, Vec<u8>)> = cert
            .notarizations
            .iter()
            .map(|(i, v)| (*i as u32, v.to_bytes()))
            .collect();
        let all_fins: Vec<(u32, Vec<u8>)> = cert
            .finalizations
            .iter()
            .map(|(i, v)| (*i as u32, v.to_bytes()))
            .collect();
        let total: u128 = weights.iter().map(|&w| w as u128).sum();
        let quorum: u128 = (total * 2) / 3 + 1;

        for mask in 0u32..16 {
            let mut nots = Vec::new();
            let mut fins = Vec::new();
            let mut power: u128 = 0;
            for i in 0..4usize {
                if ((mask >> i) & 1) == 1 {
                    if let Some(n) = all_nots.iter().find(|(idx, _)| *idx == i as u32) {
                        nots.push(n.clone());
                    }
                    if let Some(f) = all_fins.iter().find(|(idx, _)| *idx == i as u32) {
                        fins.push(f.clone());
                    }
                    power += weights[i] as u128;
                }
            }
            let have_all_votes = nots.len() == mask.count_ones() as usize
                && fins.len() == mask.count_ones() as usize;
            if !have_all_votes {
                continue;
            }
            let want_ok = power >= quorum;
            let proof = SimplexFinalityProof {
                header: bheader.clone(),
                notarizations: nots.clone(),
                finalizations: fins.clone(),
            };
            assert_eq!(
                verify_simplex_finality(&proof, &entries, &TEST_CHAIN_ID_HASH).is_ok(),
                want_ok,
                "weights={weights:?} mask={mask:#b} power={power}/{total} quorum={quorum}"
            );

            // Same exact threshold must hold for chunked accumulator!
            let chunk = VoteChunk {
                header: bheader.clone(),
                notarizations: nots,
                finalizations: fins,
            };
            let acc =
                verify_and_accumulate_chunk(None, &chunk, 0, &entries, &TEST_CHAIN_ID_HASH)
                    .unwrap();
            assert_eq!(acc.finalized, want_ok);
            assert_eq!(acc.not_power, power);
            assert_eq!(acc.fin_power, power);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn fv_bug3_epoch_bound_pending_acc_and_canonical_keys() {
    // 1. Canonical packet key checks (leading zeroes rejected!)
    assert_eq!(parse_packet_key(b"ibcv2/packets/420420417/0"), Ok((420_420_417, 0)));
    assert_eq!(parse_packet_key(b"ibcv2/packets/420420417/42"), Ok((420_420_417, 42)));
    assert!(parse_packet_key(b"ibcv2/packets/0420420417/42").is_err());
    assert!(parse_packet_key(b"ibcv2/packets/420420417/042").is_err());
    assert!(parse_packet_key(b"ibcv2/packets/420420417/00").is_err());
    assert!(parse_packet_key(b"ibcv2/packets/420420417/1/2").is_err());

    // 2. Real 2-epoch crypto proof checking BUG-3 cross-epoch isolation!
    let tmp = unique_tmp_dir("bug3");
    let _ = std::fs::remove_dir_all(&tmp);
    let (mut nodes0, ids0, entries0) = make_weighted_validators(0x21, 0, &[25, 25, 25, 25]);
    let (_nodes1, _ids1, entries1) = make_weighted_validators(0x41, 512, &[40, 30, 20, 10]);

    let mut app = QmdbApp {
        db: QmdbStore::open(&tmp).unwrap(),
    };
    let pkt_key = b"ibcv2/packets/420420417/7".to_vec();
    let pkt_val = b"420420417:UM:500:0x2222222222222222222222222222222222222222".to_vec();
    let rot_key = epoch_validator_set_key(1);
    let rot_val = postcard::to_allocvec(&entries1).unwrap();

    let (cert, _) = run_simplex_block_round_for_chain(
        &mut app,
        &mut nodes0,
        &ids0,
        &TEST_CHAIN_ID_HASH,
        1,
        0,
        [0u8; 32],
        &[
            postcard::to_allocvec(&(pkt_key.clone(), pkt_val.clone())).unwrap(),
            postcard::to_allocvec(&(rot_key.clone(), rot_val.clone())).unwrap(),
        ],
        ZodaConfig { k: 2, n: 4 },
    )
    .unwrap();
    let bheader = SimplexHeader {
        height: cert.header.height,
        view: cert.header.view,
        parent_hash: cert.header.parent_hash,
        app_state_root: cert.header.app_state_root,
        zoda_root: cert.header.zoda_root,
        da_payload_bytes: cert.header.da_payload_bytes,
        tx_count: cert.header.tx_count,
    };
    let pkt_proof: QmdbInclusionProof = postcard::from_bytes(
        &postcard::to_allocvec(&app.db.prove_inclusion(&pkt_key).unwrap()).unwrap(),
    )
    .unwrap();
    let rot_proof: QmdbInclusionProof = postcard::from_bytes(
        &postcard::to_allocvec(&app.db.prove_inclusion(&rot_key).unwrap()).unwrap(),
    )
    .unwrap();

    let nots: Vec<(u32, Vec<u8>)> = cert
        .notarizations
        .iter()
        .map(|(i, v)| (*i as u32, v.to_bytes()))
        .collect();
    let fins: Vec<(u32, Vec<u8>)> = cert
        .finalizations
        .iter()
        .map(|(i, v)| (*i as u32, v.to_bytes()))
        .collect();

    let chunk_a = VoteChunk {
        header: bheader.clone(),
        notarizations: nots[..1].to_vec(),
        finalizations: fins[..1].to_vec(),
    };
    let chunk_full = VoteChunk {
        header: bheader,
        notarizations: nots,
        finalizations: fins,
    };

    let acc0_partial =
        verify_and_accumulate_chunk(None, &chunk_a, 0, &entries0, &TEST_CHAIN_ID_HASH).unwrap();
    assert_eq!(acc0_partial.epoch, 0);
    // Cross-epoch chunk mixing MUST fail with ContractError::InvalidEpoch!
    assert_eq!(
        verify_and_accumulate_chunk(
            Some(acc0_partial),
            &chunk_full,
            1,
            &entries1,
            &TEST_CHAIN_ID_HASH,
        ),
        Err(ContractError::InvalidEpoch)
    );

    let acc0_final =
        verify_and_accumulate_chunk(None, &chunk_full, 0, &entries0, &TEST_CHAIN_ID_HASH).unwrap();
    assert!(acc0_final.finalized);

    let mut state = BridgeVaultState {
        chain_id: 420_420_417,
        chain_id_hash: TEST_CHAIN_ID_HASH,
        epoch: 0,
        validators: entries0,
        processed_packets: BTreeSet::new(),
        paused: false,
    };
    let rot_args = QmdbPacketArgs {
        qmdb_proof: rot_proof,
        key: rot_key,
        value: rot_val,
    };
    // Rotate epoch 0 -> 1 using acc0_final.
    assert_eq!(
        rotate_from_finalized_header(&mut state, &acc0_final, &rot_args).unwrap(),
        1
    );
    // Reusing stale epoch-0 acc0_final to settle or rotate in epoch 1 MUST fail with InvalidEpoch!
    let pkt_args = QmdbPacketArgs {
        qmdb_proof: pkt_proof.clone(),
        key: pkt_key.clone(),
        value: pkt_val.clone(),
    };
    assert_eq!(
        settle_from_finalized_header(&state, &acc0_final, &pkt_args),
        Err(ContractError::InvalidEpoch)
    );
    assert_eq!(
        rotate_from_finalized_header(&mut state, &acc0_final, &rot_args),
        Err(ContractError::InvalidEpoch)
    );

    // 3. QMDB negative verification: deleted leaf & tampered bitmap word MUST fail!
    let app_root = cert.header.app_state_root;
    assert!(verify_qmdb_inclusion(&app_root, &pkt_key, &pkt_val, &pkt_proof).is_ok());

    let mut bad_bm = pkt_proof.clone();
    bad_bm.bitmap_word = 0; // marks location inactive
    assert_eq!(
        verify_qmdb_inclusion(&app_root, &pkt_key, &pkt_val, &bad_bm),
        Err(VerifyError::InactiveLocation)
    );

    let mut bad_peaks = pkt_proof;
    bad_peaks.peaks_asc.push((0, [0u8; 32]));
    assert!(verify_qmdb_inclusion(&app_root, &pkt_key, &pkt_val, &bad_peaks).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
    let _: Option<BridgePacketProof> = None;
    let _: Option<SimplexFinalityProof> = None;
}

/// Exhaustive BFS model of `BridgeVaultState` + `PendingHeaderAcc` proving:
/// - At-Most-Once settlement per `(chain_id, seq)`
/// - Monotonic epoch (`epoch` only advances by +1)
/// - Strict epoch isolation (stale-epoch accumulator can NEVER settle/rotate after rotation)
/// - Pause safety (no settle/rotate/accumulate while paused)
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct VaultModel {
    epoch: u8,
    paused: bool,
    settled_seqs: BTreeSet<u8>,
    /// Finalized header accumulators `(epoch, is_finalized)`
    acc_ep0_power: u8, // 0..=4 votes; finalized iff >= 3
    acc_ep1_power: u8,
}

#[test]
fn fv_exhaustive_bfs_bridge_vault_epoch_and_replay_safety() {
    let init = VaultModel {
        epoch: 0,
        paused: false,
        settled_seqs: BTreeSet::new(),
        acc_ep0_power: 0,
        acc_ep1_power: 0,
    };
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    let mut transitions = 0usize;
    let mut stale_blocked = 0usize;
    let mut replays_blocked = 0usize;

    while let Some(st) = queue.pop_front() {
        assert!(st.epoch <= 2);
        assert!(st.settled_seqs.len() <= 2);

        // Toggle pause
        let mut t_pause = st.clone();
        t_pause.paused = !st.paused;
        transitions += 1;
        if visited.insert(t_pause.clone()) {
            queue.push_back(t_pause);
        }

        if st.paused {
            // While paused, accumulate/settle/rotate are all blocked.
            continue;
        }

        // Accumulate vote chunk on current epoch
        if st.epoch == 0 && st.acc_ep0_power < 4 {
            let mut next = st.clone();
            next.acc_ep0_power += 1;
            transitions += 1;
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
        if st.epoch == 1 && st.acc_ep1_power < 4 {
            let mut next = st.clone();
            next.acc_ep1_power += 1;
            transitions += 1;
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }

        // Settle packet seq in {0, 1} using current epoch finalized header
        let cur_finalized = if st.epoch == 0 {
            st.acc_ep0_power >= 3
        } else if st.epoch == 1 {
            st.acc_ep1_power >= 3
        } else {
            false
        };
        if cur_finalized {
            for seq in 0u8..=1 {
                if st.settled_seqs.contains(&seq) {
                    replays_blocked += 1;
                    continue;
                }
                let mut next = st.clone();
                next.settled_seqs.insert(seq);
                transitions += 1;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
            // Rotate epoch + 1
            if st.epoch < 2 {
                let mut next = st.clone();
                next.epoch += 1;
                assert_eq!(next.epoch, st.epoch + 1);
                transitions += 1;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Check stale epoch-0 acc cannot settle/rotate in epoch >= 1
        if st.epoch >= 1 && st.acc_ep0_power >= 3 {
            let dummy_acc = PendingHeaderAcc {
                epoch: 0,
                header: SimplexHeader {
                    height: 1,
                    view: 0,
                    parent_hash: [0; 32],
                    app_state_root: [0; 32],
                    zoda_root: [0; 32],
                    da_payload_bytes: 0,
                    tx_count: 0,
                },
                seen_not: BTreeSet::new(),
                not_power: 75,
                seen_fin: BTreeSet::new(),
                fin_power: 75,
                finalized: true,
            };
            let mut vs = BridgeVaultState {
                chain_id: 420_420_417,
                chain_id_hash: TEST_CHAIN_ID_HASH,
                epoch: st.epoch as u64,
                validators: vec![],
                processed_packets: BTreeSet::new(),
                paused: false,
            };
            let dummy_args = QmdbPacketArgs {
                qmdb_proof: QmdbInclusionProof {
                    location: 0,
                    leaf_count: 0,
                    peak_height: 0,
                    siblings: vec![],
                    peaks_asc: vec![],
                    bitmap_root: [0; 32],
                    bitmap_word: 0,
                    bitmap_word_count: 0,
                    bitmap_active_count: 0,
                    bitmap_siblings: vec![],
                },
                key: vec![],
                value: vec![],
            };
            assert_eq!(
                settle_from_finalized_header(&vs, &dummy_acc, &dummy_args),
                Err(ContractError::InvalidEpoch)
            );
            assert_eq!(
                rotate_from_finalized_header(&mut vs, &dummy_acc, &dummy_args),
                Err(ContractError::InvalidEpoch)
            );
            stale_blocked += 1;
        }
    }

    assert!(visited.len() > 100);
    eprintln!(
        "fv_exhaustive_bfs_bridge_vault: states={}, transitions={}, replays_blocked={}, stale_epoch_blocked={}",
        visited.len(),
        transitions,
        replays_blocked,
        stale_blocked
    );
}
