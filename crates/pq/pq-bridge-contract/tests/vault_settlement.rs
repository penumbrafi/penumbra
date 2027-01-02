//! End-to-end integration tests for `penumbra-pq-bridge-contract` using real
//! `SimplexValidatorNode` and `QmdbStore` cryptography with zero custody committee.

use std::collections::BTreeSet;

use penumbra_consensus_simplex::{
    run_simplex_block_round_for_chain, ConsensusApp, QmdbStore, SimplexValidatorNode,
    ValidatorIdentity, ZodaConfig,
};

const TEST_CHAIN_ID_HASH: [u8; 32] = [0x11u8; 32];
const OTHER_CHAIN_ID_HASH: [u8; 32] = [0x22u8; 32];
use penumbra_pq_bridge_contract::{
    call_rotate_epoch_bytes, call_settle_packet_bytes, epoch_validator_set_key, parse_epoch_key,
    rotate_from_finalized_header, settle_from_finalized_header, verify_and_accumulate_chunk,
    verify_packet_stateless, BridgeVaultState, ContractError, QmdbPacketArgs, VoteChunk,
};
use penumbra_pq_bridge_verifier::{
    BridgePacketProof, QmdbInclusionProof, SimplexFinalityProof, SimplexHeader, ValidatorEntry,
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

fn build_packet_bytes(
    app: &mut QmdbApp,
    nodes: &mut [SimplexValidatorNode],
    identities: &[ValidatorIdentity],
    height: u64,
    view: u64,
    key: &[u8],
    val: &[u8],
) -> Vec<u8> {
    let tx_blob = postcard::to_allocvec(&(key.to_vec(), val.to_vec())).expect("enc tx");
    let (cert, _) = run_simplex_block_round_for_chain(
        app,
        nodes,
        identities,
        &TEST_CHAIN_ID_HASH,
        height,
        view,
        [0u8; 32],
        &[tx_blob],
        ZodaConfig { k: 2, n: 4 },
    )
    .expect("simplex round");
    let qmdb_proof = app.db.prove_inclusion(key).expect("prove inclusion");
    let bridge_qmdb: QmdbInclusionProof =
        postcard::from_bytes(&postcard::to_allocvec(&qmdb_proof).expect("enc")).expect("dec");
    let packet = BridgePacketProof {
        finality: SimplexFinalityProof {
            header: SimplexHeader {
                height: cert.header.height,
                view: cert.header.view,
                parent_hash: cert.header.parent_hash,
                app_state_root: cert.header.app_state_root,
                zoda_root: cert.header.zoda_root,
                da_payload_bytes: cert.header.da_payload_bytes,
                tx_count: cert.header.tx_count,
            },
            notarizations: cert
                .notarizations
                .iter()
                .map(|(i, v)| (*i as u32, v.to_bytes()))
                .collect(),
            finalizations: cert
                .finalizations
                .iter()
                .map(|(i, v)| (*i as u32, v.to_bytes()))
                .collect(),
        },
        qmdb_proof: bridge_qmdb,
        key: key.to_vec(),
        value: val.to_vec(),
    };
    postcard::to_allocvec(&packet).expect("encode packet")
}

fn make_validators(
    seed_base: u8,
    base_view: u64,
) -> (
    Vec<SimplexValidatorNode>,
    Vec<ValidatorIdentity>,
    Vec<ValidatorEntry>,
) {
    let powers = [40u64, 30, 20, 10];
    let nodes: Vec<SimplexValidatorNode> = (0..4usize)
        .map(|i| SimplexValidatorNode::new(i, [seed_base + i as u8; 32], base_view, 2))
        .collect();
    let identities: Vec<ValidatorIdentity> = nodes
        .iter()
        .zip(powers.iter())
        .map(|(n, &p)| n.public_identity().with_voting_power(p))
        .collect();
    let entries: Vec<ValidatorEntry> = identities
        .iter()
        .map(|id| ValidatorEntry {
            validator_id: id.validator_id,
            base_view: id.registration.base_view,
            upper_depth: id.registration.upper_depth,
            epoch_root: id.epoch_root,
            voting_power: id.voting_power,
        })
        .collect();
    (nodes, identities, entries)
}

fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "penumbra2-bridge-contract-{tag}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ))
}

#[test]
fn vault_settle_replay_chain_mismatch_pause_and_chained_pq_epoch_rotation() {
    let tmp = unique_tmp_dir("arbitrum");
    let _ = std::fs::remove_dir_all(&tmp);

    let (mut nodes1, ids1, entries1) = make_validators(0x10, 0);
    let (mut nodes2, ids2, entries2) = make_validators(0x50, 128);

    assert_eq!(parse_epoch_key(b"consensus/epochs/2"), Ok(2));
    assert_eq!(parse_epoch_key(b"consensus/epochs/02"), Err(ContractError::InvalidEpochKey));
    assert_eq!(parse_epoch_key(b"consensus/epochs/2/extra"), Err(ContractError::InvalidEpochKey));

    let state = BridgeVaultState {
        chain_id: 42161, // Arbitrum One
        chain_id_hash: TEST_CHAIN_ID_HASH,
        epoch: 1,
        validators: entries1,
        processed_packets: BTreeSet::new(),
        paused: false,
    };
    let state_bytes = postcard::to_allocvec(&state).expect("encode state");

    let mut app = QmdbApp {
        db: QmdbStore::open(&tmp).expect("open qmdb"),
    };

    // 1. Settle valid Arbitrum outbound packet (ibcv2/packets/42161/0).
    let pkt_ok = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        1,
        5,
        b"ibcv2/packets/42161/0",
        b"USDC:1000000:0xdead",
    );
    let (state_after_1, settled) =
        call_settle_packet_bytes(&state_bytes, &pkt_ok).expect("valid settlement");
    assert_eq!(settled.chain_id, 42161);
    assert_eq!(settled.sequence, 0);
    assert_eq!(settled.height, 1);

    // 2. Replay MUST fail with AlreadyProcessed.
    assert_eq!(
        call_settle_packet_bytes(&state_after_1, &pkt_ok),
        Err(ContractError::AlreadyProcessed)
    );

    // 2b. Different payload reusing the same (chain_id=42161, seq=0) MUST also fail with AlreadyProcessed.
    let pkt_same_seq_diff_val = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        2,
        6,
        b"ibcv2/packets/42161/0",
        b"USDC:999999999:0xevil",
    );
    assert_eq!(
        call_settle_packet_bytes(&state_after_1, &pkt_same_seq_diff_val),
        Err(ContractError::AlreadyProcessed)
    );

    // 3. Cross-chain replay (Polkadot Asset Hub chain_id 1000) MUST fail with ChainIdMismatch.
    let pkt_wrong_chain = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        3,
        7,
        b"ibcv2/packets/1000/0",
        b"DOT:500",
    );
    assert_eq!(
        call_settle_packet_bytes(&state_after_1, &pkt_wrong_chain),
        Err(ContractError::ChainIdMismatch)
    );

    // 3b. Cross-chain replay with mismatched chain_id_hash MUST fail signature verification.
    let other_chain_state = BridgeVaultState {
        chain_id: 42161,
        chain_id_hash: OTHER_CHAIN_ID_HASH,
        epoch: 1,
        validators: postcard::from_bytes::<BridgeVaultState>(&state_bytes)
            .expect("dec")
            .validators,
        processed_packets: BTreeSet::new(),
        paused: false,
    };
    let other_chain_bytes = postcard::to_allocvec(&other_chain_state).expect("enc");
    assert_eq!(
        call_settle_packet_bytes(&other_chain_bytes, &pkt_ok),
        Err(ContractError::Verifier(
            penumbra_pq_bridge_verifier::VerifyError::InvalidNotarizeSignature
        ))
    );

    // 4. Paused vault MUST reject settlement and rotation.
    let mut paused_state: BridgeVaultState = postcard::from_bytes(&state_after_1).expect("dec");
    paused_state.paused = true;
    let paused_bytes = postcard::to_allocvec(&paused_state).expect("enc");
    assert_eq!(
        call_settle_packet_bytes(&paused_bytes, &pkt_ok),
        Err(ContractError::Paused)
    );

    // 5. Negative rotation tests (all MUST fail):
    // 5a. Skipping epoch 1 -> 3.
    let val_entries2 = postcard::to_allocvec(&entries2).expect("enc entries2");
    let skip_rot = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        4,
        8,
        &epoch_validator_set_key(3),
        &val_entries2,
    );
    assert_eq!(
        call_rotate_epoch_bytes(&state_after_1, &skip_rot),
        Err(ContractError::InvalidEpoch)
    );

    // 5b. Wrong signer set (epoch 2 validators trying to self-appoint while vault is on epoch 1).
    let wrong_signer_rot = build_packet_bytes(
        &mut app,
        &mut nodes2,
        &ids2,
        5,
        129,
        &epoch_validator_set_key(2),
        &val_entries2,
    );
    assert!(call_rotate_epoch_bytes(&state_after_1, &wrong_signer_rot).is_err());

    // 5c. Empty validator set committed in consensus/epochs/2.
    let empty_vals = postcard::to_allocvec(&Vec::<ValidatorEntry>::new()).expect("enc empty");
    let empty_rot = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        6,
        9,
        &epoch_validator_set_key(2),
        &empty_vals,
    );
    assert_eq!(
        call_rotate_epoch_bytes(&state_after_1, &empty_rot),
        Err(ContractError::EmptyValidatorSet)
    );

    // 5d. Validator with zero voting_power committed in consensus/epochs/2.
    let mut zero_power_entries = entries2.clone();
    zero_power_entries[3].voting_power = 0;
    let zero_power_val = postcard::to_allocvec(&zero_power_entries).expect("enc zero power");
    let zero_power_rot = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        7,
        10,
        &epoch_validator_set_key(2),
        &zero_power_val,
    );
    assert_eq!(
        call_rotate_epoch_bytes(&state_after_1, &zero_power_rot),
        Err(ContractError::EmptyValidatorSet)
    );

    // 6. Valid pure PQ light-client epoch rotation 1 -> 2 signed by epoch 1 validators.
    let rot_1_to_2 = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        8,
        11,
        &epoch_validator_set_key(2),
        &val_entries2,
    );
    assert_eq!(
        call_rotate_epoch_bytes(&paused_bytes, &rot_1_to_2),
        Err(ContractError::Paused)
    );
    let (state_epoch2, new_ep) =
        call_rotate_epoch_bytes(&state_after_1, &rot_1_to_2).expect("chained epoch rotation");
    assert_eq!(new_ep, 2);

    // 6b. Replaying epoch 1->2 proof after already on epoch 2 MUST fail.
    assert!(call_rotate_epoch_bytes(&state_epoch2, &rot_1_to_2).is_err());

    // 7. Settle a new packet signed by epoch 2 validators under view 130.
    let pkt_ep2 = build_packet_bytes(
        &mut app,
        &mut nodes2,
        &ids2,
        9,
        130,
        b"ibcv2/packets/42161/1",
        b"ETH:250000:0xbeef",
    );
    let (_, settled2) =
        call_settle_packet_bytes(&state_epoch2, &pkt_ep2).expect("epoch 2 settlement");
    assert_eq!(settled2.sequence, 1);
    assert_eq!(settled2.height, 9);

    // 8. Old epoch 1 packet proof is rejected against epoch 2 validator set.
    let pkt_old_ep = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        10,
        12,
        b"ibcv2/packets/42161/2",
        b"OLD",
    );
    assert!(call_settle_packet_bytes(&state_epoch2, &pkt_old_ep).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn chunked_21_validator_quorum_settle_duplicate_rejection_and_rotation() {
    let tmp = unique_tmp_dir("chunked-21");
    let _ = std::fs::remove_dir_all(&tmp);

    let n = 21usize;
    let mut nodes1: Vec<SimplexValidatorNode> = (0..n)
        .map(|i| SimplexValidatorNode::new(i, [0x30u8.wrapping_add(i as u8); 32], 0, 2))
        .collect();
    let ids1: Vec<ValidatorIdentity> = nodes1
        .iter()
        .map(|node| node.public_identity().with_voting_power(1))
        .collect();
    let entries1: Vec<ValidatorEntry> = ids1
        .iter()
        .map(|id| ValidatorEntry {
            validator_id: id.validator_id,
            base_view: id.registration.base_view,
            upper_depth: id.registration.upper_depth,
            epoch_root: id.epoch_root,
            voting_power: id.voting_power,
        })
        .collect();

    let nodes2: Vec<SimplexValidatorNode> = (0..n)
        .map(|i| SimplexValidatorNode::new(i, [0x70u8.wrapping_add(i as u8); 32], 128, 2))
        .collect();
    let entries2: Vec<ValidatorEntry> = nodes2
        .iter()
        .map(|node| {
            let id = node.public_identity().with_voting_power(1);
            ValidatorEntry {
                validator_id: id.validator_id,
                base_view: id.registration.base_view,
                upper_depth: id.registration.upper_depth,
                epoch_root: id.epoch_root,
                voting_power: id.voting_power,
            }
        })
        .collect();

    let mut app = QmdbApp {
        db: QmdbStore::open(&tmp).expect("open qmdb"),
    };
    let pkt_key = b"ibcv2/packets/420420417/42".to_vec();
    let pkt_val = b"420420417:UM:1000000:0xcc3b2e26c744e6bb5c003bdcf92f2f8be384885a".to_vec();
    let rot_key = epoch_validator_set_key(1);
    let rot_val = postcard::to_allocvec(&entries2).expect("enc entries2");

    app.db.put(pkt_key.clone(), pkt_val.clone()).expect("put pkt");
    app.db.put(rot_key.clone(), rot_val.clone()).expect("put rot");
    let qmdb_root = app.db.commit().expect("commit");
    let pkt_proof: QmdbInclusionProof = postcard::from_bytes(
        &postcard::to_allocvec(&app.db.prove_inclusion(&pkt_key).expect("prove pkt")).expect("enc"),
    )
    .expect("dec");
    let rot_proof: QmdbInclusionProof = postcard::from_bytes(
        &postcard::to_allocvec(&app.db.prove_inclusion(&rot_key).expect("prove rot")).expect("enc"),
    )
    .expect("dec");

    let header = penumbra_consensus_simplex::SimplexBlockHeader {
        height: 100,
        view: 5,
        parent_hash: [0u8; 32],
        app_state_root: qmdb_root,
        zoda_root: [0x55; 32],
        da_payload_bytes: 0,
        tx_count: 2,
    };
    let bheader = SimplexHeader {
        height: header.height,
        view: header.view,
        parent_hash: header.parent_hash,
        app_state_root: header.app_state_root,
        zoda_root: header.zoda_root,
        da_payload_bytes: header.da_payload_bytes,
        tx_count: header.tx_count,
    };
    let digest = header.digest_for_chain(&TEST_CHAIN_ID_HASH);
    let mut nots = Vec::new();
    let mut fins = Vec::new();
    for (i, node) in nodes1.iter_mut().enumerate() {
        nots.push((i as u32, node.sign_notarize_digest(header.view, &digest).to_bytes()));
        fins.push((i as u32, node.sign_finalize_digest(header.view, &digest).0.to_bytes()));
    }

    let mut state = BridgeVaultState {
        chain_id: 420_420_417,
        chain_id_hash: TEST_CHAIN_ID_HASH,
        epoch: 0,
        validators: entries1.clone(),
        processed_packets: BTreeSet::new(),
        paused: false,
    };

    // Split 15-of-21 quorum (>2/3 = 15) across 3 chunks of 5 votes each.
    let c1 = VoteChunk {
        header: bheader.clone(),
        notarizations: nots[0..5].to_vec(),
        finalizations: fins[0..5].to_vec(),
    };
    let c2 = VoteChunk {
        header: bheader.clone(),
        notarizations: nots[5..10].to_vec(),
        finalizations: fins[5..10].to_vec(),
    };
    let c3 = VoteChunk {
        header: bheader.clone(),
        notarizations: nots[10..15].to_vec(),
        finalizations: fins[10..15].to_vec(),
    };

    let acc1 = verify_and_accumulate_chunk(
        None,
        &c1,
        state.epoch,
        &entries1,
        &TEST_CHAIN_ID_HASH,
    )
    .expect("chunk 1");
    assert!(!acc1.finalized);
    assert_eq!(acc1.not_power, 5);
    assert_eq!(acc1.fin_power, 5);

    // Duplicate signer across chunks MUST be rejected.
    let dup_err = verify_and_accumulate_chunk(
        Some(acc1.clone()),
        &c1,
        state.epoch,
        &entries1,
        &TEST_CHAIN_ID_HASH,
    );
    assert!(dup_err.is_err());

    // Wrong chain_id_hash MUST be rejected on chunk accumulation.
    assert_eq!(
        verify_and_accumulate_chunk(None, &c1, state.epoch, &entries1, &OTHER_CHAIN_ID_HASH),
        Err(ContractError::Verifier(
            penumbra_pq_bridge_verifier::VerifyError::InvalidNotarizeSignature
        ))
    );

    let acc2 = verify_and_accumulate_chunk(
        Some(acc1),
        &c2,
        state.epoch,
        &entries1,
        &TEST_CHAIN_ID_HASH,
    )
    .expect("chunk 2");
    assert!(!acc2.finalized);
    assert_eq!(acc2.not_power, 10);

    // Premature settle before >2/3 quorum MUST fail.
    let pkt_args = QmdbPacketArgs {
        qmdb_proof: pkt_proof,
        key: pkt_key.clone(),
        value: pkt_val.clone(),
    };
    assert!(settle_from_finalized_header(&state, &acc2, &pkt_args).is_err());

    let acc3 = verify_and_accumulate_chunk(
        Some(acc2),
        &c3,
        state.epoch,
        &entries1,
        &TEST_CHAIN_ID_HASH,
    )
    .expect("chunk 3");
    assert!(acc3.finalized);
    assert_eq!(acc3.not_power, 15);
    assert_eq!(acc3.fin_power, 15);

    // Settle outbound packet from finalized chunked header (stateless; caller stores packet_id).
    let settled = settle_from_finalized_header(&state, &acc3, &pkt_args).expect("settle chunked");
    assert_eq!(settled.sequence, 42);
    assert_eq!(settled.chain_id, 420_420_417);
    assert!(state.processed_packets.is_empty());

    // Stateless single-shot helper leaves processed_packets empty too.
    let full_packet = postcard::to_allocvec(&BridgePacketProof {
        finality: SimplexFinalityProof {
            header: bheader,
            notarizations: nots[0..15].to_vec(),
            finalizations: fins[0..15].to_vec(),
        },
        qmdb_proof: pkt_args.qmdb_proof,
        key: pkt_key,
        value: pkt_val,
    })
    .expect("enc full");
    let st_res = verify_packet_stateless(&state, &full_packet).expect("stateless ok");
    assert_eq!(st_res.packet_id, settled.packet_id);
    assert!(state.processed_packets.is_empty());

    // Chunked epoch rotation 0 -> 1 succeeds!
    let rot_args = QmdbPacketArgs {
        qmdb_proof: rot_proof,
        key: rot_key,
        value: rot_val,
    };
    let next_ep = rotate_from_finalized_header(&mut state, &acc3, &rot_args).expect("rotate ok");
    assert_eq!(next_ep, 1);
    assert_eq!(state.epoch, 1);
    assert_eq!(state.validators, entries2);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn multichain_isolation_polkadot_base_injective_ethereum_and_multi_hop_epoch_chaining() {
    let tmp = unique_tmp_dir("multichain");
    let _ = std::fs::remove_dir_all(&tmp);

    let (mut nodes1, ids1, entries1) = make_validators(0x21, 0);
    let (mut nodes2, ids2, entries2) = make_validators(0x41, 128);
    let (mut nodes3, ids3, entries3) = make_validators(0x61, 256);

    let mut app = QmdbApp {
        db: QmdbStore::open(&tmp).expect("open qmdb"),
    };

    let targets: &[(u64, &[u8], &[u8])] = &[
        (1000, b"ibcv2/packets/1000/0", b"PAS:1000000"), // Polkadot Asset Hub
        (8453, b"ibcv2/packets/8453/0", b"USDC:500000"), // Base
        (1776, b"ibcv2/packets/1776/0", b"INJ:250000"),  // Injective EVM / mapped chain_id
        (1, b"ibcv2/packets/1/0", b"ETH:750000"),        // Ethereum
    ];

    // Pre-build one finalized proof per target chain under epoch 1.
    let mut proofs: Vec<(u64, Vec<u8>)> = Vec::new();
    for (i, &(cid, key, val)) in targets.iter().enumerate() {
        let p = build_packet_bytes(&mut app, &mut nodes1, &ids1, (i + 1) as u64, (i + 1) as u64, key, val);
        proofs.push((cid, p));
    }

    // Build chained epoch rotations 1 -> 2 -> 3.
    let rot_1_2 = build_packet_bytes(
        &mut app,
        &mut nodes1,
        &ids1,
        10,
        10,
        &epoch_validator_set_key(2),
        &postcard::to_allocvec(&entries2).expect("enc ep2"),
    );
    let rot_2_3 = build_packet_bytes(
        &mut app,
        &mut nodes2,
        &ids2,
        11,
        130,
        &epoch_validator_set_key(3),
        &postcard::to_allocvec(&entries3).expect("enc ep3"),
    );
    let ep3_pkt_polkadot = build_packet_bytes(
        &mut app,
        &mut nodes3,
        &ids3,
        12,
        260,
        b"ibcv2/packets/1000/1",
        b"PAS:2000000",
    );

    // Every chain vault accepts ONLY its own packet and rejects all others.
    for &(vault_cid, _, _) in targets {
        let st_bytes = postcard::to_allocvec(&BridgeVaultState {
            chain_id: vault_cid,
            chain_id_hash: TEST_CHAIN_ID_HASH,
            epoch: 1,
            validators: entries1.clone(),
            processed_packets: BTreeSet::new(),
            paused: false,
        })
        .expect("enc state");

        for (pkt_cid, pkt_bytes) in &proofs {
            let res = call_settle_packet_bytes(&st_bytes, pkt_bytes);
            if *pkt_cid == vault_cid {
                assert!(res.is_ok(), "chain {vault_cid} should accept its own packet");
            } else {
                assert_eq!(
                    res,
                    Err(ContractError::ChainIdMismatch),
                    "chain {vault_cid} must reject packet for {pkt_cid}"
                );
            }
        }

        // Chain epoch 1 -> 2 -> 3 purely via PQ Simplex + QMDB proofs.
        let (st_ep2, e2) = call_rotate_epoch_bytes(&st_bytes, &rot_1_2).expect("1->2");
        assert_eq!(e2, 2);
        let (st_ep3, e3) = call_rotate_epoch_bytes(&st_ep2, &rot_2_3).expect("2->3");
        assert_eq!(e3, 3);

        let ep3_res = call_settle_packet_bytes(&st_ep3, &ep3_pkt_polkadot);
        if vault_cid == 1000 {
            assert_eq!(ep3_res.expect("polkadot ep3 ok").1.sequence, 1);
        } else {
            assert_eq!(ep3_res, Err(ContractError::ChainIdMismatch));
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

