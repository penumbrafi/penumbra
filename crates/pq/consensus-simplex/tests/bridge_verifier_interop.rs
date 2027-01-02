//! Bit-exact cross-crate interop tests verifying that the `#![no_std]`
//! `penumbra-pq-bridge-verifier` matches `penumbra-pq-pool` and
//! `penumbra-consensus-simplex` on real cryptographic proofs and rejects all
//! malformed, forged, duplicated, stale, and under-quorum inputs.

use ligerito_wots::bonsai::BonsaiKeyPair;
use penumbra_consensus_simplex::{
    run_simplex_block_round_for_chain, tx_list_root, BlockProofEnvelope as HostBlockProofEnvelope,
    BlockProofKind as HostBlockProofKind, BlockProofStatement as HostBlockProofStatement,
    ConsensusApp, QmdbStore, SimplexBlockHeader, SimplexValidatorNode, ValidatorIdentity,
    ZodaConfig, BLOCK_PROOF_STATEMENT_DOMAIN as HOST_BLOCK_PROOF_STATEMENT_DOMAIN,
    MAX_BLOCK_PROOF_BYTES as HOST_MAX_BLOCK_PROOF_BYTES, PQ_TX_LIST_ROOT_DOMAIN,
    V1_TX_LIST_ROOT_DOMAIN,
};
use penumbra_pq_bridge_verifier::{
    blake3_hash as bridge_blake3_hash, decode_block_proof_envelope_bytes, verify_bonsai_quorum,
    verify_bridge_packet_bytes, verify_bridge_packet_with_qmdb_root, verify_qmdb_inclusion,
    verify_qmdb_inclusion_bytes, verify_simplex_finality,
    BlockProofEnvelope as BridgeBlockProofEnvelope, BlockProofKind as BridgeBlockProofKind,
    BlockProofStatement as BridgeBlockProofStatement, BonsaiOperator, BridgePacketProof,
    QmdbInclusionProof as BridgeQmdbProof, SimplexFinalityProof, SimplexHeader, ValidatorEntry,
    VerifyError, BLOCK_PROOF_STATEMENT_DOMAIN as BRIDGE_BLOCK_PROOF_STATEMENT_DOMAIN,
    MAX_BLOCK_PROOF_BYTES as BRIDGE_MAX_BLOCK_PROOF_BYTES,
};
use penumbra_pq_pool::{blake3_hash as pool_blake3_hash, Hash32};

#[test]
fn blake3_hash_bit_exact_parity_across_lengths_and_domains() {
    let domains: &[&[u8]] = &[
        b"",
        b"penumbra2-qmdb-mmr-leaf-v1",
        b"penumbra2-qmdb-mmr-node-v1",
        b"penumbra2-qmdb-mmr-bag-v1",
        b"penumbra2-qmdb-bm-leaf-v1",
        b"penumbra2-qmdb-bm-node-v1",
        b"penumbra2-qmdb-bitmap-v2",
        b"penumbra2-qmdb-root-v1",
        b"penumbra2-simplex-header-v1",
    ];
    let lengths = [0usize, 1, 7, 32, 63, 64, 65, 127, 128, 200];
    for &dom in domains {
        for &len in &lengths {
            let data: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(37) ^ 0xA5) as u8).collect();
            let expected = pool_blake3_hash(dom, &data);
            let got = bridge_blake3_hash(dom, &data);
            assert_eq!(
                got, expected,
                "blake3_hash mismatch for domain={:?}, len={len}",
                core::str::from_utf8(dom)
            );
        }
    }
}

#[test]
fn qmdb_inclusion_roundtrip_and_dos_rejection() {
    let tmp = std::env::temp_dir().join(format!(
        "penumbra2-bridge-qmdb-interop-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&tmp);

    let mut db = QmdbStore::open(&tmp).expect("open qmdb");
    let pkt_key = b"ibcv2/packets/42161/0".to_vec();
    let pkt_val = b"42161:USDC:1000000:0x000000000000000000000000000000000000dead".to_vec();
    let overwritten_key = b"ibcv2/packets/42161/1".to_vec();
    let deleted_key = b"ibcv2/packets/42161/2".to_vec();

    db.put(pkt_key.clone(), pkt_val.clone()).expect("put pkt");
    db.put(overwritten_key.clone(), b"old".to_vec())
        .expect("put old");
    let stale_proof = db.prove_inclusion(&overwritten_key).expect("stale proof");
    let stale_bytes = postcard::to_allocvec(&stale_proof).expect("encode stale");

    db.put(overwritten_key.clone(), b"new".to_vec())
        .expect("overwrite");
    db.put(deleted_key.clone(), b"gone".to_vec())
        .expect("put del");
    let del_proof = db.prove_inclusion(&deleted_key).expect("del proof");
    let del_bytes = postcard::to_allocvec(&del_proof).expect("encode del");
    db.delete(deleted_key.clone()).expect("delete");

    // Add > 64 entries so active bitmap spans multiple words.
    for i in 0..70u32 {
        db.put(format!("filler/{i}").into_bytes(), vec![i as u8; 8])
            .expect("filler");
    }

    let root = db.commit().expect("commit");
    let proof = db.prove_inclusion(&pkt_key).expect("prove pkt");
    let proof_bytes = postcard::to_allocvec(&proof).expect("encode proof");

    // 1. Valid packet proof passes zero-trust no_std verifier.
    verify_qmdb_inclusion_bytes(&root, &pkt_key, &pkt_val, &proof_bytes)
        .expect("valid QMDB proof must verify");

    // 2. Tampered value MUST fail.
    let mut bad_val = pkt_val.clone();
    bad_val[0] ^= 0x01;
    assert!(verify_qmdb_inclusion_bytes(&root, &pkt_key, &bad_val, &proof_bytes).is_err());

    // 3. Overwritten/stale key proof MUST fail against new root.
    assert!(verify_qmdb_inclusion_bytes(&root, &overwritten_key, b"old", &stale_bytes).is_err());

    // 4. Deleted key proof MUST fail against new root.
    assert!(verify_qmdb_inclusion_bytes(&root, &deleted_key, b"gone", &del_bytes).is_err());

    // 5. Overflowing bitmap_word_count = u64::MAX DoS MUST return Err without panicking.
    let mut dos_proof: BridgeQmdbProof = postcard::from_bytes(&proof_bytes).expect("decode");
    dos_proof.bitmap_word_count = u64::MAX;
    assert_eq!(
        verify_qmdb_inclusion(&root, &pkt_key, &pkt_val, &dos_proof),
        Err(VerifyError::InvalidBitmap)
    );
    // Same check on host qmdb verifier: must return false without panicking.
    let mut host_dos = proof.clone();
    host_dos.bitmap_word_count = u64::MAX;
    assert!(!penumbra_consensus_simplex::verify_qmdb_inclusion(
        &root, &pkt_key, &pkt_val, &host_dos
    ));

    let _ = std::fs::remove_dir_all(&tmp);
}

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
    fn commit(&mut self) -> Result<Hash32, String> {
        self.db.commit().map_err(|e| e.to_string())
    }
}

fn to_bridge_header(h: &SimplexBlockHeader) -> SimplexHeader {
    SimplexHeader {
        height: h.height,
        view: h.view,
        parent_hash: h.parent_hash,
        app_state_root: h.app_state_root,
        zoda_root: h.zoda_root,
        da_payload_bytes: h.da_payload_bytes,
        tx_count: h.tx_count,
    }
}

#[test]
fn simplex_finality_and_end_to_end_bridge_packet_interop() {
    let tmp = std::env::temp_dir().join(format!(
        "penumbra2-bridge-simplex-interop-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&tmp);

    let powers = [40u64, 30, 20, 10]; // total = 100, quorum = 67
    let mut nodes: Vec<SimplexValidatorNode> = (0..4usize)
        .map(|i| SimplexValidatorNode::new(i, [0x20u8 + i as u8; 32], 0, 2))
        .collect();
    let identities: Vec<ValidatorIdentity> = nodes
        .iter()
        .zip(powers.iter())
        .map(|(n, &p)| n.public_identity().with_voting_power(p))
        .collect();
    let validators: Vec<ValidatorEntry> = identities
        .iter()
        .map(|id| ValidatorEntry {
            validator_id: id.validator_id,
            base_view: id.registration.base_view,
            upper_depth: id.registration.upper_depth,
            epoch_root: id.epoch_root,
            voting_power: id.voting_power,
        })
        .collect();

    let mut app = QmdbApp {
        db: QmdbStore::open(&tmp).expect("open qmdb"),
    };
    let pkt_key = b"ibcv2/packets/42161/7".to_vec();
    let pkt_val = b"42161:ETH:5000000000000000:0x000000000000000000000000000000000000beef".to_vec();
    let tx_blob = postcard::to_allocvec(&(pkt_key.clone(), pkt_val.clone())).expect("encode tx");

    let chain_id_hash = bridge_blake3_hash(b"penumbra2-chain-id-v1", b"penumbra-interop-test");
    let (cert, _da) = run_simplex_block_round_for_chain(
        &mut app,
        &mut nodes,
        &identities,
        &chain_id_hash,
        1,
        5,
        [0u8; 32],
        &[tx_blob],
        ZodaConfig { k: 2, n: 4 },
    )
    .expect("simplex round");

    let header = to_bridge_header(&cert.header);
    assert_eq!(header.digest().expect("bridge digest"), cert.header.digest());

    let nots: Vec<(u32, Vec<u8>)> = cert
        .notarizations
        .iter()
        .map(|(idx, v)| (*idx as u32, v.to_bytes()))
        .collect();
    let fins: Vec<(u32, Vec<u8>)> = cert
        .finalizations
        .iter()
        .map(|(idx, v)| (*idx as u32, v.to_bytes()))
        .collect();

    // Subset with 40 + 30 = 70 >= 67 passes.
    let proof_ok = SimplexFinalityProof {
        header: header.clone(),
        notarizations: vec![nots[0].clone(), nots[1].clone()],
        finalizations: vec![fins[0].clone(), fins[1].clone()],
    };
    let root = verify_simplex_finality(&proof_ok, &validators, &chain_id_hash)
        .expect("valid 70/100 finality");
    assert_eq!(root, cert.header.app_state_root);

    // Duplicate validator stuffing (40 + 40) MUST fail.
    let dup = SimplexFinalityProof {
        header: header.clone(),
        notarizations: vec![nots[0].clone(), nots[0].clone()],
        finalizations: vec![fins[0].clone(), fins[1].clone()],
    };
    assert_eq!(
        verify_simplex_finality(&dup, &validators, &chain_id_hash),
        Err(VerifyError::DuplicateSigner)
    );

    // Under-quorum stake (30 + 20 + 10 = 60 < 67) MUST fail.
    let under = SimplexFinalityProof {
        header: header.clone(),
        notarizations: vec![nots[1].clone(), nots[2].clone(), nots[3].clone()],
        finalizations: vec![fins[0].clone(), fins[1].clone()],
    };
    assert_eq!(
        verify_simplex_finality(&under, &validators, &chain_id_hash),
        Err(VerifyError::InsufficientQuorum)
    );

    // Tampered app_state_root MUST fail Notarize signature verification.
    let mut bad_hdr = header.clone();
    bad_hdr.app_state_root[0] ^= 0xFF;
    let tampered_root = SimplexFinalityProof {
        header: bad_hdr,
        notarizations: nots.clone(),
        finalizations: fins.clone(),
    };
    assert_eq!(
        verify_simplex_finality(&tampered_root, &validators, &chain_id_hash),
        Err(VerifyError::InvalidNotarizeSignature)
    );

    // Tampered FinalizeFastVote MUST fail.
    let mut bad_fin = fins[0].1.clone();
    bad_fin[0] ^= 0x01;
    let tampered_fin = SimplexFinalityProof {
        header: header.clone(),
        notarizations: nots.clone(),
        finalizations: vec![(0, bad_fin), fins[1].clone()],
    };
    assert_eq!(
        verify_simplex_finality(&tampered_fin, &validators, &chain_id_hash),
        Err(VerifyError::InvalidFinalizeSignature)
    );

    // Out-of-range view (epoch covers 32 << 2 = 128 views: 0..128) MUST fail.
    let mut oob_hdr = header.clone();
    oob_hdr.view = 500;
    let oob = SimplexFinalityProof {
        header: oob_hdr,
        notarizations: nots,
        finalizations: fins,
    };
    assert_eq!(
        verify_simplex_finality(&oob, &validators, &chain_id_hash),
        Err(VerifyError::ViewOutOfEpoch)
    );

    // End-to-end BridgePacketProof bytes roundtrip against finalized header.app_state_root.
    let host_qmdb_proof = app.db.prove_inclusion(&pkt_key).expect("prove inclusion");
    let bridge_qmdb_proof: BridgeQmdbProof =
        postcard::from_bytes(&postcard::to_allocvec(&host_qmdb_proof).expect("enc")).expect("dec");
    let packet = BridgePacketProof {
        finality: proof_ok,
        qmdb_proof: bridge_qmdb_proof,
        key: pkt_key.clone(),
        value: pkt_val.clone(),
    };
    let packet_bytes = postcard::to_allocvec(&packet).expect("encode packet");
    let (verified_hdr, verified_k, verified_v) =
        verify_bridge_packet_bytes(&packet_bytes, &validators, &chain_id_hash)
            .expect("e2e bridge packet");
    assert_eq!(verified_hdr.app_state_root, cert.header.app_state_root);
    assert_eq!(verified_k, pkt_key);
    assert_eq!(verified_v, pkt_val);

    // verify_bridge_packet_with_qmdb_root accepts matching root and rejects mismatched root.
    verify_bridge_packet_with_qmdb_root(
        &packet,
        &validators,
        &cert.header.app_state_root,
        &chain_id_hash,
    )
    .expect("matching expected_qmdb_root must verify");
    let mut wrong_root = cert.header.app_state_root;
    wrong_root[0] ^= 0x55;
    assert_eq!(
        verify_bridge_packet_with_qmdb_root(&packet, &validators, &wrong_root, &chain_id_hash),
        Err(VerifyError::RootMismatch)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bonsai_quorum_verification_and_rejection() {
    let kps: Vec<BonsaiKeyPair> = (0..4u8)
        .map(|i| BonsaiKeyPair::from_seed(&[0x70 + i; 32]))
        .collect();
    let ops: Vec<BonsaiOperator> = kps
        .iter()
        .map(|kp| BonsaiOperator {
            bonsai_pk: kp.pk.to_bytes(),
            weight: 1,
        })
        .collect();
    let digest = bridge_blake3_hash(b"penumbra2-custody-sign-withdrawal-v1", b"wd-42");
    let sigs: Vec<Vec<u8>> = kps
        .iter()
        .map(|kp| kp.sign_deterministic(&digest).to_bytes().to_vec())
        .collect();

    // 3-of-4 passes.
    let got = verify_bonsai_quorum(
        &digest,
        &ops,
        3,
        &[(0, &sigs[0]), (1, &sigs[1]), (2, &sigs[2])],
    )
    .expect("3-of-4 quorum");
    assert_eq!(got, 3);

    // 2-of-4 fails.
    assert_eq!(
        verify_bonsai_quorum(&digest, &ops, 3, &[(0, &sigs[0]), (1, &sigs[1])]),
        Err(VerifyError::InsufficientQuorum)
    );

    // Duplicate signer fails.
    assert_eq!(
        verify_bonsai_quorum(
            &digest,
            &ops,
            3,
            &[(0, &sigs[0]), (0, &sigs[0]), (1, &sigs[1])]
        ),
        Err(VerifyError::DuplicateSigner)
    );

    // Rogue signature (signed by op 3, claimed as op 0) fails.
    assert_eq!(
        verify_bonsai_quorum(
            &digest,
            &ops,
            3,
            &[(0, &sigs[3]), (1, &sigs[1]), (2, &sigs[2])]
        ),
        Err(VerifyError::InvalidBonsaiSignature)
    );

    // Tampered signature byte fails.
    let mut bad = sigs[2].clone();
    bad[0] ^= 0x80;
    assert_eq!(
        verify_bonsai_quorum(
            &digest,
            &ops,
            3,
            &[(0, &sigs[0]), (1, &sigs[1]), (2, &bad)]
        ),
        Err(VerifyError::InvalidBonsaiSignature)
    );
}

#[test]
fn block_proof_statement_digest_interop_and_bounds() {
    assert_eq!(
        HOST_BLOCK_PROOF_STATEMENT_DOMAIN,
        BRIDGE_BLOCK_PROOF_STATEMENT_DOMAIN
    );
    assert_eq!(HOST_MAX_BLOCK_PROOF_BYTES, BRIDGE_MAX_BLOCK_PROOF_BYTES);

    let cases = [
        (HostBlockProofKind::None, BridgeBlockProofKind::None),
        (
            HostBlockProofKind::LigeritoPqBatchV1,
            BridgeBlockProofKind::LigeritoPqBatchV1,
        ),
        (
            HostBlockProofKind::LigeritoFullBlockV1,
            BridgeBlockProofKind::LigeritoFullBlockV1,
        ),
    ];

    for (host_kind, bridge_kind) in cases {
        let host_stmt = HostBlockProofStatement {
            chain_id_hash: [0x11; 32],
            height: 123,
            view: 129,
            parent_hash: [0x22; 32],
            header_digest: [0x33; 32],
            zoda_root: [0x44; 32],
            slot_time_ms: 1_700_000_123_456,
            prev_app_hash: [0x55; 32],
            post_app_hash: [0x66; 32],
            v1_tx_count: 2,
            pq_tx_count: 3,
            v1_txs_root: [0x77; 32],
            pq_txs_root: [0x88; 32],
            proof_kind: host_kind,
        };
        let bridge_stmt = BridgeBlockProofStatement {
            chain_id_hash: host_stmt.chain_id_hash,
            height: host_stmt.height,
            view: host_stmt.view,
            parent_hash: host_stmt.parent_hash,
            header_digest: host_stmt.header_digest,
            zoda_root: host_stmt.zoda_root,
            slot_time_ms: host_stmt.slot_time_ms,
            prev_app_hash: host_stmt.prev_app_hash,
            post_app_hash: host_stmt.post_app_hash,
            v1_tx_count: host_stmt.v1_tx_count,
            pq_tx_count: host_stmt.pq_tx_count,
            v1_txs_root: host_stmt.v1_txs_root,
            pq_txs_root: host_stmt.pq_txs_root,
            proof_kind: bridge_kind,
        };

        // Byte-identical statement_digest across all BlockProofKind variants.
        assert_eq!(
            host_stmt.statement_digest(),
            bridge_stmt.statement_digest().expect("bridge digest"),
            "statement_digest mismatch for proof_kind={host_kind:?}"
        );

        // Valid envelope round-trips across both crates.
        let host_env = HostBlockProofEnvelope {
            statement: host_stmt.clone(),
            proof_bytes: if host_kind == HostBlockProofKind::None {
                Vec::new()
            } else {
                vec![0xAB; 64]
            },
        };
        let encoded = postcard::to_allocvec(&host_env).expect("encode host envelope");
        let decoded_host =
            HostBlockProofEnvelope::from_bytes_bounded(&encoded).expect("host bounded decode");
        let decoded_bridge =
            decode_block_proof_envelope_bytes(&encoded).expect("bridge bounded decode");
        assert_eq!(decoded_host, host_env);
        assert_eq!(
            decoded_bridge,
            BridgeBlockProofEnvelope {
                statement: bridge_stmt,
                proof_bytes: host_env.proof_bytes,
            }
        );
    }

    // Oversized BlockProofEnvelope (> MAX_BLOCK_PROOF_BYTES) MUST be rejected pre-decode in both crates.
    let oversized_env = HostBlockProofEnvelope {
        statement: HostBlockProofStatement {
            chain_id_hash: [0x11; 32],
            height: 1,
            view: 1,
            parent_hash: [0x22; 32],
            header_digest: [0x33; 32],
            zoda_root: [0x44; 32],
            slot_time_ms: 1,
            prev_app_hash: [0x55; 32],
            post_app_hash: [0x66; 32],
            v1_tx_count: 0,
            pq_tx_count: 0,
            v1_txs_root: [0x77; 32],
            pq_txs_root: [0x88; 32],
            proof_kind: HostBlockProofKind::LigeritoFullBlockV1,
        },
        proof_bytes: vec![0xCD; HOST_MAX_BLOCK_PROOF_BYTES + 1],
    };
    let oversized_encoded = postcard::to_allocvec(&oversized_env).expect("encode oversized");
    assert!(HostBlockProofEnvelope::from_bytes_bounded(&oversized_encoded).is_err());
    assert_eq!(
        decode_block_proof_envelope_bytes(&oversized_encoded),
        Err(VerifyError::PayloadTooLarge)
    );

    let oversized_raw = vec![0xFF; HOST_MAX_BLOCK_PROOF_BYTES + 4096 + 1];
    assert!(HostBlockProofEnvelope::from_bytes_bounded(&oversized_raw).is_err());
    assert_eq!(
        decode_block_proof_envelope_bytes(&oversized_raw),
        Err(VerifyError::PayloadTooLarge)
    );
}

#[test]
fn tx_list_root_distinguishes_empty_singleton_empty_and_order() {
    let a = b"alpha".to_vec();
    let b = b"beta".to_vec();

    for (domain, kind) in [(V1_TX_LIST_ROOT_DOMAIN, 1u8), (PQ_TX_LIST_ROOT_DOMAIN, 2u8)] {
        let r_empty = tx_list_root(domain, kind, &[]);
        let r_one_empty = tx_list_root(domain, kind, &[Vec::new()]);
        let r_ab = tx_list_root(domain, kind, &[a.clone(), b.clone()]);
        let r_ba = tx_list_root(domain, kind, &[b.clone(), a.clone()]);

        assert_ne!(r_empty, r_one_empty);
        assert_ne!(r_empty, r_ab);
        assert_ne!(r_empty, r_ba);
        assert_ne!(r_one_empty, r_ab);
        assert_ne!(r_one_empty, r_ba);
        assert_ne!(r_ab, r_ba);
    }
}
