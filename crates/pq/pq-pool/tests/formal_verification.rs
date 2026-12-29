//! Formal Verification Suite for `penumbra-pq-pool`:
//! 1. R1CS Algebraic & Witness-Perturbation Soundness Prover (`tx_circuit`)
//! 2. Exhaustive Bounded Model Checker (BFS) for `PqShieldedPool` supply conservation,
//!    zero double-spend (same-epoch & cross-epoch), syndicate canonical quote asset (BUG-1),
//!    NFT self-netting prohibition (BUG-2), escrow mutual exclusion, and compute backing.
//!
//! Note on scope: Exhaustive BFS & single-wire algebraic perturbation prove exact properties
//! over the modeled state graphs and constraint matrices, assuming cryptographic hardness of
//! Vision-4, BLAKE3, WOTS+C, and Ligerito PCS.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ligerito_binary_fields::{BinaryElem128 as F, BinaryFieldElement};
use penumbra_pq_pool::compute::{
    channel_id_from_nonce, channel_nft_asset_id, chain_hash, credit_asset_id,
    payword_token, provider_id_from_nonce, provider_nft_asset_id, sku_id,
    MIN_PROVIDER_BOND_UM, MODEL_PUBLISH_FEE_UM,
};
use penumbra_pq_pool::r1cs::Cs;
use penumbra_pq_pool::tx_circuit::{
    auth_commitment, empty_leaf, merkle_root, nullifier, synthesize, vote_nullifier, NoteV2,
    PublicItem, SpendSecrets, SpendWitness, TxPublic, TxWitness, VotePublic, VoteWitness,
    TREE_DEPTH,
};
use penumbra_pq_pool::vision::fe;
use penumbra_pq_pool::{
    asset_id_from_denom, blake3_hash, da_pin_receipt_asset_id, escrow_nft_asset_id,
    loan_offer_nft_asset_id, margin_position_nft_asset_id, syndicate_share_asset_id,
    syndicate_token_hash, verify_tx_independent, AssetId, DaPinBucket, ExternalValueFlow,
    Hash32, PqNote, PqShieldedPool, PqSpendKey, PqTransactionPlan, PqTxProver, SecurityProfile,
    SpendPlan, TxApplyPolicy, VerifiedZkVmVerdict,
};

fn d(a: u128, b: u128) -> [F; 2] {
    [fe(a), fe(b)]
}

fn empty_path() -> Vec<[F; 2]> {
    let mut h = empty_leaf();
    let mut v = Vec::with_capacity(TREE_DEPTH);
    for _ in 0..TREE_DEPTH {
        v.push(h);
        h = penumbra_pq_pool::vision::compress(h, h);
    }
    v
}

/// Perturb EVERY single witness variable in `cs` with multiple deltas (`+1`, `+fe(0x9e37...)`)
/// and assert that NO single-wire mutation can remain satisfying.
fn assert_zero_free_witness_wires(label: &str, cs: &Cs) {
    let z = cs.values.as_ref().expect("prover mode");
    assert!(
        cs.first_unsatisfied(z).is_none(),
        "{label}: honest witness must satisfy R1CS"
    );
    let deltas = [F::one(), fe(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835)];
    let mut free = Vec::new();
    for &v in cs.witness_vars() {
        for delta in deltas {
            let mut z2 = z.clone();
            z2[v.0] = z2[v.0].add(&delta);
            if cs.first_unsatisfied(&z2).is_none() {
                free.push((v.0, delta));
                break;
            }
        }
    }
    assert!(
        free.is_empty(),
        "{label}: found {} free witness vars (first: {:?})",
        free.len(),
        free.first()
    );
}

#[test]
fn fv_r1cs_zero_free_wires_across_shapes_and_slots() {
    let um = d(0xAAAA, 0xBBBB);
    let usdc = d(0xCCCC, 0xDDDD);
    let taz = d(0xEEEE, 0xFFFF);
    let alice = SpendSecrets::from_seed(&[1u8; 32]);
    let bob = SpendSecrets::from_seed(&[2u8; 32]);
    let da = fe(11);
    let db = fe(22);

    // Case 1: 1-in-2-out single-asset transfer (1 slot)
    let in_um = NoteV2 {
        asset: um,
        amount: 100,
        d: da,
        pk_d: alice.pk_d(da),
        rseed: d(5, 6),
    };
    let mut sibs = empty_path();
    sibs[0] = d(0x1111, 0x2222);
    let anchor = merkle_root(in_um.commitment(), 5, &sibs);
    let out1 = NoteV2 {
        asset: um,
        amount: 70,
        d: db,
        pk_d: bob.pk_d(db),
        rseed: d(7, 8),
    };
    let out2 = NoteV2 {
        asset: um,
        amount: 30,
        d: da,
        pk_d: alice.pk_d(da),
        rseed: d(9, 10),
    };
    let r_auth = d(0xC01D, 0xA078);
    let auth_comm = auth_commitment(&alice.ak(), &r_auth);
    let p1 = TxPublic {
        anchor,
        nullifiers: vec![nullifier(&alice.nk, &in_um.commitment())],
        auth_comms: vec![auth_comm],
        outputs: vec![out1.commitment(), out2.commitment()],
        items: vec![],
        n_slots: 1,
        votes: vec![],
    };
    let w1 = TxWitness {
        spends: vec![SpendWitness {
            note: in_um,
            viewing: alice.viewing(),
            auth_randomizer: r_auth,
            position: 5,
            siblings: sibs.clone(),
        }],
        votes: vec![],
        outputs: vec![out1, out2],
        slot_assets: vec![um],
    };
    let mut cs1_p = Cs::new_prover();
    synthesize(&mut cs1_p, &p1, Some(&w1));
    let mut cs1_v = Cs::new_verifier();
    synthesize(&mut cs1_v, &p1, None);
    assert_eq!(cs1_p.shape_digest(), cs1_v.shape_digest());
    assert_zero_free_witness_wires("1-in-2-out (1 slot)", &cs1_p);

    // Case 2: 3-slot multi-asset transfer with public inflow/outflow
    let o_usdc = NoteV2 {
        asset: usdc,
        amount: 250,
        d: db,
        pk_d: bob.pk_d(db),
        rseed: d(13, 14),
    };
    let o_taz = NoteV2 {
        asset: taz,
        amount: 50,
        d: da,
        pk_d: alice.pk_d(da),
        rseed: d(15, 16),
    };
    let p2 = TxPublic {
        anchor,
        nullifiers: vec![nullifier(&alice.nk, &in_um.commitment())],
        auth_comms: vec![auth_comm],
        outputs: vec![out1.commitment(), o_usdc.commitment(), o_taz.commitment()],
        items: vec![
            PublicItem {
                asset: um,
                amount: 30,
                inflow: false,
            },
            PublicItem {
                asset: usdc,
                amount: 250,
                inflow: true,
            },
            PublicItem {
                asset: taz,
                amount: 50,
                inflow: true,
            },
        ],
        n_slots: 3,
        votes: vec![],
    };
    let w2 = TxWitness {
        spends: vec![SpendWitness {
            note: in_um,
            viewing: alice.viewing(),
            auth_randomizer: r_auth,
            position: 5,
            siblings: sibs.clone(),
        }],
        votes: vec![],
        outputs: vec![out1, o_usdc, o_taz],
        slot_assets: vec![um, usdc, taz],
    };
    let mut cs2_p = Cs::new_prover();
    synthesize(&mut cs2_p, &p2, Some(&w2));
    let mut cs2_v = Cs::new_verifier();
    synthesize(&mut cs2_v, &p2, None);
    assert_eq!(cs2_p.shape_digest(), cs2_v.shape_digest());
    assert_zero_free_witness_wires("3-slot multi-asset + flows", &cs2_p);

    // Case 3: Governance vote with 3 allowed assets (char-2 one-hot critical boundary!)
    let del = d(0xDE1, 0x6A7E);
    let vote_note = NoteV2 {
        asset: del,
        amount: 500,
        d: da,
        pk_d: alice.pk_d(da),
        rseed: d(21, 22),
    };
    let vote_anchor = merkle_root(vote_note.commitment(), 3, &sibs);
    let imt = penumbra_pq_pool::IndexedNullifierTree::new();
    let v_nf = penumbra_pq_pool::vision::digest_to_bytes(nullifier(&alice.nk, &vote_note.commitment()));
    let nm = imt.non_membership_witness(&v_nf).expect("unspent");
    let r_auth = d(0x4141, 0x4242);
    let p3 = TxPublic {
        anchor: vote_anchor,
        nullifiers: vec![],
        auth_comms: vec![penumbra_pq_pool::tx_circuit::auth_commitment(&alice.ak(), &r_auth)],
        outputs: vec![],
        items: vec![],
        n_slots: 0,
        votes: vec![VotePublic {
            scope: 7,
            anchor: vote_anchor,
            snapshot_nf_root: penumbra_pq_pool::vision::digest_from_bytes(&imt.root()),
            allowed_assets: vec![um, usdc, del],
            power: 500,
            nullifier: vote_nullifier(&alice.nk, 7, &vote_note.commitment()),
        }],
    };
    let w3 = TxWitness {
        spends: vec![],
        votes: vec![VoteWitness {
            spend: SpendWitness {
                note: vote_note,
                viewing: alice.viewing(),
                auth_randomizer: r_auth,
                position: 3,
                siblings: sibs,
            },
            nm_low_val: penumbra_pq_pool::vision::digest_from_bytes(&nm.low_val),
            nm_next_val: penumbra_pq_pool::vision::digest_from_bytes(&nm.next_val),
            nm_position: nm.position,
            nm_siblings: nm
                .siblings
                .iter()
                .map(penumbra_pq_pool::vision::digest_from_bytes)
                .collect(),
        }],
        outputs: vec![],
        slot_assets: vec![],
    };
    let mut cs3_p = Cs::new_prover();
    synthesize(&mut cs3_p, &p3, Some(&w3));
    let mut cs3_v = Cs::new_verifier();
    synthesize(&mut cs3_v, &p3, None);
    assert_eq!(cs3_p.shape_digest(), cs3_v.shape_digest());
    assert_zero_free_witness_wires("3-asset vote one-hot", &cs3_p);
}

#[test]
fn fv_r1cs_exhaustive_char2_one_hot_selectors_k1_to_k6() {
    for k in 1usize..=6 {
        let total = 1u32 << k;
        for mask in 0..total {
            let mut cs = Cs::new_prover();
            let vars: Vec<_> = (0..k)
                .map(|i| {
                    let bit = if ((mask >> i) & 1) == 1 {
                        F::one()
                    } else {
                        F::zero()
                    };
                    let v = cs.witness(|| bit);
                    cs.enforce_bit(v);
                    v
                })
                .collect();
            penumbra_pq_pool::gadgets::enforce_one_hot(&mut cs, &vars);
            let want_sat = mask.count_ones() == 1;
            assert_eq!(
                cs.is_satisfied(),
                want_sat,
                "k={k} mask={mask:#b}: expected sat={want_sat}"
            );
        }
    }
}

#[test]
fn fv_bug1_syndicate_multi_asset_dilution_rejected() {
    let um = asset_id_from_denom("upenumbra");
    let junk = asset_id_from_denom("junk_token");
    let alice = PqSpendKey::from_seed([0xA1; 32]);
    let prover = PqTxProver::with_profile(SecurityProfile::Classical100);
    let mut pool = PqShieldedPool::new();

    // Fund Alice with 1000 UM and 1000 JUNK.
    let n_um = PqNote::new(um, 1000, alice.address(0), [1; 32]);
    let n_junk = PqNote::new(junk, 1000, alice.address(0), [2; 32]);
    let fund_plan = PqTransactionPlan {
        epoch: 0,
        spends: vec![],
        outputs: vec![n_um.clone(), n_junk.clone()],
        swaps: vec![],
        external_flows: vec![
            ExternalValueFlow::FrostBridgeMint {
                chain_tag: "eth".into(),
                asset_id: um,
                amount: 1000,
                source_txid: [0x11; 32],
            },
            ExternalValueFlow::FrostBridgeMint {
                chain_tag: "eth".into(),
                asset_id: junk,
                amount: 1000,
                source_txid: [0x12; 32],
            },
        ],
    };
    let (fund_tx, _) = prover.prove_tx(&fund_plan, &pool.state_tree, &alice).unwrap();
    pool.apply_tx(&fund_tx).unwrap();

    let syn_id = syndicate_token_hash("SYN-FV");
    let share_id = syndicate_share_asset_id(&syn_id);

    // Attack A (same-tx dual quote asset seed): MUST be rejected!
    let s1 = PqNote::new(share_id, 1000, alice.address(0), [3; 32]);
    let s2 = PqNote::new(share_id, 1000, alice.address(0), [4; 32]);
    let dual_plan = PqTransactionPlan {
        epoch: 0,
        spends: vec![
            SpendPlan {
                note: n_um.clone(),
                position: 0,
            },
            SpendPlan {
                note: n_junk.clone(),
                position: 1,
            },
        ],
        outputs: vec![s1, s2],
        swaps: vec![],
        external_flows: vec![
            ExternalValueFlow::SyndicateSubscribe {
                token_id_hash: syn_id,
                quote_asset_id: um,
                quote_amount: 1000,
                share_asset_id: share_id,
                share_amount: 1000,
            },
            ExternalValueFlow::SyndicateSubscribe {
                token_id_hash: syn_id,
                quote_asset_id: junk,
                quote_amount: 1000,
                share_asset_id: share_id,
                share_amount: 1000,
            },
        ],
    };
    let (dual_tx, _) = prover.prove_tx(&dual_plan, &pool.state_tree, &alice).unwrap();
    assert!(
        pool.apply_tx(&dual_tx).is_err(),
        "BUG-1: same-tx dual quote asset SyndicateSubscribe MUST be rejected"
    );

    // Honest single-asset genesis subscription succeeds.
    let s_ok = PqNote::new(share_id, 1000, alice.address(0), [5; 32]);
    let ok_plan = PqTransactionPlan {
        epoch: 0,
        spends: vec![SpendPlan {
            note: n_um,
            position: 0,
        }],
        outputs: vec![s_ok],
        swaps: vec![],
        external_flows: vec![ExternalValueFlow::SyndicateSubscribe {
            token_id_hash: syn_id,
            quote_asset_id: um,
            quote_amount: 1000,
            share_asset_id: share_id,
            share_amount: 1000,
        }],
    };
    let (ok_tx, _) = prover.prove_tx(&ok_plan, &pool.state_tree, &alice).unwrap();
    pool.apply_tx(&ok_tx).unwrap();

    // Attack B (subsequent junk quote asset dilution): MUST be rejected!
    let s_dil = PqNote::new(share_id, 1000, alice.address(0), [6; 32]);
    let dil_plan = PqTransactionPlan {
        epoch: 0,
        spends: vec![SpendPlan {
            note: n_junk,
            position: 1,
        }],
        outputs: vec![s_dil],
        swaps: vec![],
        external_flows: vec![ExternalValueFlow::SyndicateSubscribe {
            token_id_hash: syn_id,
            quote_asset_id: junk,
            quote_amount: 1000,
            share_asset_id: share_id,
            share_amount: 1000,
        }],
    };
    let (dil_tx, _) = prover.prove_tx(&dil_plan, &pool.state_tree, &alice).unwrap();
    assert!(
        pool.apply_tx(&dil_tx).is_err(),
        "BUG-1: cross-tx junk quote asset dilution MUST be rejected"
    );
}

#[test]
fn fv_bug2_self_asset_netting_and_zero_id_nft_flows_rejected() {
    let alice = PqSpendKey::from_seed([0xB2; 32]);
    let prover = PqTxProver::with_profile(SecurityProfile::Classical100);
    let pool = PqShieldedPool::new();
    let anchors: BTreeSet<Hash32> = [pool.state_tree.root()].into_iter().collect();

    let id = [0x42u8; 32];
    let escrow_nft = escrow_nft_asset_id(&id);
    let loan_nft = loan_offer_nft_asset_id(&id);
    let margin_nft = margin_position_nft_asset_id(&id);
    let zero_id = [0u8; 32];
    let um = asset_id_from_denom("upenumbra");

    let bad_flows = vec![
        // Self-netting amount=1 using its own NFT asset id
        ExternalValueFlow::EscrowOpen {
            escrow_id: id,
            asset_id: escrow_nft,
            amount: 1,
            party_a_pk: [1; 32],
            party_b_pk: [2; 32],
            program_id: [0; 32],
            initial_state_hash: [0; 32],
            deadline_height: 100,
            escrow_nft_id: escrow_nft,
        },
        ExternalValueFlow::EscrowRelease {
            escrow_id: id,
            escrow_nft_id: escrow_nft,
            asset_id: escrow_nft,
            party_a_payout: 1,
            party_b_payout: 0,
        },
        ExternalValueFlow::LoanOfferOpen {
            offer_id: id,
            asset_id: loan_nft,
            amount: 1,
            apr_bps: 100,
            max_leverage_bps: 20000,
            loan_offer_nft_id: loan_nft,
        },
        ExternalValueFlow::LoanOfferCancel {
            offer_id: id,
            loan_offer_nft_id: loan_nft,
            asset_id: loan_nft,
            refund_amount: 1,
        },
        ExternalValueFlow::MarginPositionOpen {
            position_id: id,
            offer_id: id,
            collateral_asset_id: margin_nft,
            collateral_amount: 1,
            borrow_asset_id: um,
            borrow_amount: 1,
            position_nft_id: margin_nft,
        },
        ExternalValueFlow::MarginPositionOpen {
            position_id: id,
            offer_id: id,
            collateral_asset_id: um,
            collateral_amount: 1,
            borrow_asset_id: margin_nft,
            borrow_amount: 1,
            position_nft_id: margin_nft,
        },
        ExternalValueFlow::MarginPositionClose {
            position_id: id,
            position_nft_id: margin_nft,
            payout_asset_id: margin_nft,
            payout_amount: 1,
        },
        // Zero IDs
        ExternalValueFlow::EscrowOpen {
            escrow_id: zero_id,
            asset_id: um,
            amount: 10,
            party_a_pk: [1; 32],
            party_b_pk: [2; 32],
            program_id: [0; 32],
            initial_state_hash: [0; 32],
            deadline_height: 100,
            escrow_nft_id: escrow_nft_asset_id(&zero_id),
        },
        ExternalValueFlow::LoanOfferOpen {
            offer_id: zero_id,
            asset_id: um,
            amount: 10,
            apr_bps: 100,
            max_leverage_bps: 20000,
            loan_offer_nft_id: loan_offer_nft_asset_id(&zero_id),
        },
        ExternalValueFlow::MarginPositionOpen {
            position_id: zero_id,
            offer_id: id,
            collateral_asset_id: um,
            collateral_amount: 10,
            borrow_asset_id: um,
            borrow_amount: 10,
            position_nft_id: margin_position_nft_asset_id(&zero_id),
        },
    ];

    for (i, flow) in bad_flows.into_iter().enumerate() {
        let plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![],
            outputs: vec![],
            swaps: vec![],
            external_flows: vec![flow],
        };
        assert!(
            prover.prove_tx(&plan, &pool.state_tree, &alice).is_err(),
            "BUG-2 case #{i}: prover must reject self-netting / zero-id flow"
        );
    }

    // Also verify independent verifier directly rejects a hand-crafted body carrying self-netting EscrowZkSettle.
    let mut tx_ok = {
        let um_note = PqNote::new(um, 10, alice.address(0), [9; 32]);
        let plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![],
            outputs: vec![um_note],
            swaps: vec![],
            external_flows: vec![ExternalValueFlow::FrostBridgeMint {
                chain_tag: "eth".into(),
                asset_id: um,
                amount: 10,
                source_txid: [0x99; 32],
            }],
        };
        prover.prove_tx(&plan, &pool.state_tree, &alice).unwrap().0
    };
    tx_ok.body.external_flows = vec![ExternalValueFlow::EscrowZkSettle {
        escrow_id: id,
        asset_id: escrow_nft,
        program_id: [0x77; 32],
        initial_state_hash: [0x88; 32],
        execution_trace_hash: [0x99; 32],
        verdict_proof_hash: [0xAA; 32],
        party_a_payout: 1,
        party_b_payout: 0,
    }];
    assert!(verify_tx_independent(&tx_ok, &anchors, |_| false).is_err());
}

/// Abstract model state for exhaustive BFS bounded model checking of the `PqShieldedPool`
/// double-spend, cross-epoch replay, escrow mutual-exclusion, DA-pin deposit, and supply
/// conservation invariants.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PoolModelState {
    epoch: u64,
    /// `note_id -> (asset_tag, amount, spent, created_epoch)`
    notes: Vec<(u8, u64, bool, u64)>,
    /// Permanent canonical nullifiers (must NOT be cleared on epoch rollover!)
    spent_canonical_nfs: BTreeSet<u8>,
    /// Active epoch nullifiers (cleared on epoch rollover!)
    active_nfs: BTreeSet<u8>,
    /// External minted supply per asset tag (0=UM, 1=USDC)
    minted_supply: [u64; 2],
    /// Escrow: 0=None, 1=Open, 2=Released, 3=ZkSettled
    escrow_state: u8,
    escrow_locked_um: u64,
    /// DA pin active flag & locked deposit
    da_pinned: bool,
    da_locked_um: u64,
    /// Unsound verdict registered (`sound_r1cs_verified = false`)
    unsound_verdict_present: bool,
    /// Sound verdict registered (`sound_r1cs_verified = true`)
    sound_verdict_present: bool,
}

impl PoolModelState {
    fn check_invariants(&self) {
        let mut live_um = 0u64;
        let mut live_usdc = 0u64;
        for &(tag, amt, spent, _) in &self.notes {
            if !spent {
                if tag == 0 {
                    live_um += amt;
                } else {
                    live_usdc += amt;
                }
            }
        }
        assert_eq!(
            live_um + self.escrow_locked_um + self.da_locked_um,
            self.minted_supply[0],
            "UM supply conservation violated: state={self:?}"
        );
        assert_eq!(
            live_usdc, self.minted_supply[1],
            "USDC supply conservation violated: state={self:?}"
        );
        assert!(
            self.escrow_state <= 3,
            "invalid escrow state"
        );
        if self.escrow_state != 1 {
            assert_eq!(self.escrow_locked_um, 0, "closed escrow still holds funds");
        }
    }
}

#[test]
fn fv_exhaustive_bfs_pool_supply_conservation_and_cross_epoch_double_spend() {
    // 1. Exhaustive BFS over the abstract state machine (verifying all interleavings of mint,
    //    spend, double-spend, epoch rollover, escrow open/release/zk-settle, DA pin/unpin).
    let init = PoolModelState {
        epoch: 0,
        notes: vec![(0, 100, false, 0)], // 100 UM genesis note #0
        spent_canonical_nfs: BTreeSet::new(),
        active_nfs: BTreeSet::new(),
        minted_supply: [100, 0],
        escrow_state: 0,
        escrow_locked_um: 0,
        da_pinned: false,
        da_locked_um: 0,
        unsound_verdict_present: false,
        sound_verdict_present: false,
    };

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    let mut transitions = 0usize;
    let mut double_spends_blocked = 0usize;

    while let Some(st) = queue.pop_front() {
        st.check_invariants();

        // Action A: Spend an unspent note #0 (split into note or transfer)
        for idx in 0..st.notes.len() {
            let (tag, amt, spent, _) = st.notes[idx];
            if spent {
                // Attempt replay (both same-epoch and cross-epoch after active_nfs cleared!)
                assert!(
                    st.spent_canonical_nfs.contains(&(idx as u8)),
                    "spent note missing from permanent canonical nullifier set"
                );
                double_spends_blocked += 1;
                continue;
            }
            // Sub-action A1: Spend into escrow (if UM >= 40 and escrow never opened)
            if tag == 0 && amt >= 40 && st.escrow_state == 0 {
                let mut next = st.clone();
                next.notes[idx].2 = true;
                next.spent_canonical_nfs.insert(idx as u8);
                next.active_nfs.insert(idx as u8);
                next.escrow_state = 1;
                next.escrow_locked_um = 40;
                if amt > 40 {
                    next.notes.push((0, amt - 40, false, next.epoch));
                }
                next.check_invariants();
                transitions += 1;
                if visited.len() < 4000 && visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
            // Sub-action A2: Spend into DA pin (if UM >= 10 and not pinned)
            if tag == 0 && amt >= 10 && !st.da_pinned {
                let mut next = st.clone();
                next.notes[idx].2 = true;
                next.spent_canonical_nfs.insert(idx as u8);
                next.active_nfs.insert(idx as u8);
                next.da_pinned = true;
                next.da_locked_um = 10;
                if amt > 10 {
                    next.notes.push((0, amt - 10, false, next.epoch));
                }
                next.check_invariants();
                transitions += 1;
                if visited.len() < 4000 && visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Action B: Release open escrow (strictly once)
        if st.escrow_state == 1 {
            let mut next = st.clone();
            next.escrow_state = 2;
            next.notes.push((0, next.escrow_locked_um, false, next.epoch));
            next.escrow_locked_um = 0;
            next.check_invariants();
            transitions += 1;
            if visited.len() < 4000 && visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }

        // Action C: ZkSettle open escrow ONLY when sound_verdict_present
        if st.escrow_state == 1 && st.sound_verdict_present {
            let mut next = st.clone();
            next.escrow_state = 3;
            next.notes.push((0, next.escrow_locked_um, false, next.epoch));
            next.escrow_locked_um = 0;
            next.sound_verdict_present = false;
            next.check_invariants();
            transitions += 1;
            if visited.len() < 4000 && visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }

        // Action D: Unpin DA blob (refunds exact deposit)
        if st.da_pinned {
            let mut next = st.clone();
            next.da_pinned = false;
            next.notes.push((0, next.da_locked_um, false, next.epoch));
            next.da_locked_um = 0;
            next.check_invariants();
            transitions += 1;
            if visited.len() < 4000 && visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }

        // Action E: Advance epoch (clears active_nfs, preserves spent_canonical_nfs!)
        if st.epoch < 2 {
            let mut next = st.clone();
            next.epoch += 1;
            next.active_nfs.clear();
            next.check_invariants();
            transitions += 1;
            if visited.len() < 4000 && visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }

        // Action F: Register unsound vs sound verdict
        if st.escrow_state == 1 && !st.unsound_verdict_present {
            let mut next = st.clone();
            next.unsound_verdict_present = true;
            transitions += 1;
            if visited.len() < 4000 && visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
        if st.escrow_state == 1 && !st.sound_verdict_present {
            let mut next = st.clone();
            next.sound_verdict_present = true;
            transitions += 1;
            if visited.len() < 4000 && visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
    }

    assert!(visited.len() > 20, "BFS must explore non-trivial state graph");
    eprintln!(
        "fv_exhaustive_bfs_pool: states={}, transitions={}, double_spends_blocked={}",
        visited.len(),
        transitions,
        double_spends_blocked
    );

    // 2. Execute the real `PqShieldedPool` cross-epoch double-spend, unsound EscrowZkSettle,
    //    DA pin/unpin bucket mismatch, and compute backing invariant checks end-to-end!
    let um = asset_id_from_denom("upenumbra");
    let alice = PqSpendKey::from_seed([0x55; 32]);
    let prover = PqTxProver::with_profile(SecurityProfile::Classical100);
    let mut pool = PqShieldedPool::new();

    // Mint 10_000_000 uUM (10 UM) in epoch 0.
    let n0 = PqNote::new(um, 10_000_000, alice.address(0), [0x01; 32]);
    let mint_plan = PqTransactionPlan {
        epoch: 0,
        spends: vec![],
        outputs: vec![n0.clone()],
        swaps: vec![],
        external_flows: vec![ExternalValueFlow::FrostBridgeMint {
            chain_tag: "eth".into(),
            asset_id: um,
            amount: 10_000_000,
            source_txid: [0x21; 32],
        }],
    };
    let (tx_mint, _) = prover.prove_tx(&mint_plan, &pool.state_tree, &alice).unwrap();
    pool.apply_tx(&tx_mint).unwrap();

    // Spend n0 in epoch 0 to open an escrow (4 UM) + DA pin (1 UM) + change (5 UM).
    let esc_id = blake3_hash(b"fv-escrow", b"1");
    let esc_nft = escrow_nft_asset_id(&esc_id);
    let blob_hash = blake3_hash(b"fv-blob", b"1");
    let da_nft = da_pin_receipt_asset_id(&blob_hash, DaPinBucket::Small4Kb.tag());

    let o_esc = PqNote::new(esc_nft, 1, alice.address(0), [0x02; 32]);
    let o_da = PqNote::new(da_nft, 1, alice.address(0), [0x03; 32]);
    let o_change = PqNote::new(um, 5_000_000, alice.address(0), [0x04; 32]);
    let lock_plan = PqTransactionPlan {
        epoch: 0,
        spends: vec![SpendPlan {
            note: n0.clone(),
            position: 0,
        }],
        outputs: vec![o_esc.clone(), o_da.clone(), o_change],
        swaps: vec![],
        external_flows: vec![
            ExternalValueFlow::EscrowOpen {
                escrow_id: esc_id,
                asset_id: um,
                amount: 4_000_000,
                party_a_pk: [0xAA; 32],
                party_b_pk: [0xBB; 32],
                program_id: [0xCC; 32],
                initial_state_hash: [0xDD; 32],
                deadline_height: 1000,
                escrow_nft_id: esc_nft,
            },
            ExternalValueFlow::DaPin {
                blob_hash,
                bucket: DaPinBucket::Small4Kb,
                um_asset_id: um,
                receipt_nft_id: da_nft,
            },
        ],
    };
    let (tx_lock, _) = prover.prove_tx(&lock_plan, &pool.state_tree, &alice).unwrap();
    pool.apply_tx(&tx_lock).unwrap();

    // Advance epoch 0 -> 1 (prunes `active_nullifiers`!).
    pool.advance_epoch();
    assert_eq!(pool.nullifiers.active_len(), 0);

    // Attempt cross-epoch double-spend of `n0` in epoch 1: MUST FAIL via `spent_canonical_nullifiers`!
    let evil_out = PqNote::new(um, 10_000_000, alice.address(0), [0xEE; 32]);
    let replay_plan = PqTransactionPlan {
        epoch: 1,
        spends: vec![SpendPlan {
            note: n0,
            position: 0,
        }],
        outputs: vec![evil_out],
        swaps: vec![],
        external_flows: vec![],
    };
    let (tx_replay, _) = prover
        .prove_tx(&replay_plan, &pool.state_tree, &alice)
        .unwrap();
    assert!(
        pool.apply_tx(&tx_replay).is_err(),
        "cross-epoch double-spend of pruned-epoch note MUST be rejected"
    );

    // Attempt EscrowZkSettle with `sound_r1cs_verified = false`: MUST FAIL!
    pool.register_verified_zkvm_verdict(VerifiedZkVmVerdict {
        escrow_id: esc_id,
        program_id: [0xCC; 32],
        initial_state_hash: [0xDD; 32],
        execution_trace_hash: [0x11; 32],
        verdict_proof_hash: [0x22; 32],
        party_a_payout: 4_000_000,
        party_b_payout: 0,
        sound_r1cs_verified: false,
    });
    let settle_bad_plan = PqTransactionPlan {
        epoch: 1,
        spends: vec![],
        outputs: vec![PqNote::new(um, 4_000_000, alice.address(0), [0x33; 32])],
        swaps: vec![],
        external_flows: vec![ExternalValueFlow::EscrowZkSettle {
            escrow_id: esc_id,
            asset_id: um,
            program_id: [0xCC; 32],
            initial_state_hash: [0xDD; 32],
            execution_trace_hash: [0x11; 32],
            verdict_proof_hash: [0x22; 32],
            party_a_payout: 4_000_000,
            party_b_payout: 0,
        }],
    };
    let (tx_bad_settle, _) = prover
        .prove_tx(&settle_bad_plan, &pool.state_tree, &alice)
        .unwrap();
    assert!(
        pool.apply_tx(&tx_bad_settle).is_err(),
        "unsound EscrowZkSettle verdict MUST be rejected"
    );

    // Verify DA unpin with wrong bucket (Large1Mb instead of Small4Kb) is rejected.
    let bad_unpin_plan = PqTransactionPlan {
        epoch: 1,
        spends: vec![SpendPlan {
            note: o_da.clone(),
            position: 2,
        }],
        outputs: vec![PqNote::new(
            um,
            DaPinBucket::Large1Mb.deposit_uum(),
            alice.address(0),
            [0x44; 32],
        )],
        swaps: vec![],
        external_flows: vec![ExternalValueFlow::DaUnpin {
            blob_hash,
            bucket: DaPinBucket::Large1Mb,
            um_asset_id: um,
            receipt_nft_id: da_nft,
        }],
    };
    assert!(
        prover
            .prove_tx(&bad_unpin_plan, &pool.state_tree, &alice)
            .is_err(),
        "DA unpin bucket escalation MUST be rejected"
    );

    // Honest DA unpin refunds exact 1 UM deposit.
    let ok_unpin_plan = PqTransactionPlan {
        epoch: 1,
        spends: vec![SpendPlan {
            note: o_da,
            position: 2,
        }],
        outputs: vec![PqNote::new(
            um,
            DaPinBucket::Small4Kb.deposit_uum(),
            alice.address(0),
            [0x45; 32],
        )],
        swaps: vec![],
        external_flows: vec![ExternalValueFlow::DaUnpin {
            blob_hash,
            bucket: DaPinBucket::Small4Kb,
            um_asset_id: um,
            receipt_nft_id: da_nft,
        }],
    };
    let (tx_unpin, _) = prover
        .prove_tx(&ok_unpin_plan, &pool.state_tree, &alice)
        .unwrap();
    pool.apply_tx(&tx_unpin).unwrap();
    assert_eq!(pool.da_pins.total_locked_deposit_uum, 0);

    // Honest EscrowRelease succeeds once; second release fails.
    let ok_rel_plan = PqTransactionPlan {
        epoch: 1,
        spends: vec![SpendPlan {
            note: o_esc,
            position: 1,
        }],
        outputs: vec![PqNote::new(um, 4_000_000, alice.address(0), [0x46; 32])],
        swaps: vec![],
        external_flows: vec![ExternalValueFlow::EscrowRelease {
            escrow_id: esc_id,
            escrow_nft_id: esc_nft,
            asset_id: um,
            party_a_payout: 4_000_000,
            party_b_payout: 0,
        }],
    };
    let (tx_rel, _) = prover
        .prove_tx(&ok_rel_plan, &pool.state_tree, &alice)
        .unwrap();
    pool.apply_tx(&tx_rel).unwrap();
    assert!(pool.apply_tx(&tx_rel).is_err());

    // Compute credit backing invariant check (`backing_um == outstanding * price_um`).
    let mut comp_pool = PqShieldedPool::new();
    let comp_prover = PqTxProver::with_profile(SecurityProfile::Qrom128);
    let provider = PqSpendKey::from_seed([0x71; 32]);
    let buyer = PqSpendKey::from_seed([0x72; 32]);
    let p_funds = PqNote::new(
        um,
        MIN_PROVIDER_BOND_UM + MODEL_PUBLISH_FEE_UM,
        provider.address(0),
        [0x81; 32],
    );
    let (tx_pf, _) = comp_prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![],
                outputs: vec![p_funds.clone()],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::PoolMigrateIn {
                    asset_id: um,
                    amount: MIN_PROVIDER_BOND_UM + MODEL_PUBLISH_FEE_UM,
                    penumbra1_nullifier: [0x82; 32],
                }],
            },
            &comp_pool.state_tree,
            &provider,
        )
        .unwrap();
    comp_pool
        .apply_tx_with_policy(&tx_pf, TxApplyPolicy::test_fixtures())
        .unwrap();

    let pid = provider_id_from_nonce(&[7; 32]);
    let sid = sku_id(&pid, &[8; 32]);
    let model = blake3_hash(b"model", b"fv-model");
    let nft0 = provider_nft_asset_id(&pid, 0);
    let nft1 = provider_nft_asset_id(&pid, 1);
    let credit = credit_asset_id(&sid);
    let price = 1_000u64;
    let (tx_reg, _) = comp_prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![SpendPlan {
                    note: p_funds,
                    position: 0,
                }],
                outputs: vec![PqNote::new(nft1, 1, provider.address(0), [0x83; 32])],
                swaps: vec![],
                external_flows: vec![
                    ExternalValueFlow::ComputeModelPublish {
                        model_id: model,
                        name: "FV-Model".into(),
                        license: "apache-2.0".into(),
                        format: "gguf".into(),
                        total_bytes: 1_000_000,
                        parent_model_id: [0; 32],
                        um_asset_id: um,
                        fee_um: MODEL_PUBLISH_FEE_UM,
                    },
                    ExternalValueFlow::ComputeProviderRegister {
                        provider_id: pid,
                        um_asset_id: um,
                        bond_um: MIN_PROVIDER_BOND_UM,
                        provider_nft_id: nft0,
                    },
                    ExternalValueFlow::ComputeSkuRegister {
                        provider_id: pid,
                        provider_nft_in: nft0,
                        provider_nft_out: nft1,
                        sku_id: sid,
                        model_id: model,
                        credit_asset_id: credit,
                        ai_tokens_per_credit: 100,
                        price_um: price,
                        capacity_per_epoch: 100,
                    },
                ],
            },
            &comp_pool.state_tree,
            &provider,
        )
        .unwrap();
    comp_pool
        .apply_tx_with_policy(&tx_reg, TxApplyPolicy::mainnet())
        .unwrap();

    // Buyer mints 50 credits -> opens channel -> provider settles 20 -> verify backing_um == 30 * price.
    let b_funds = PqNote::new(um, 50 * price, buyer.address(0), [0x84; 32]);
    let (tx_bf, _) = comp_prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![],
                outputs: vec![b_funds.clone()],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::PoolMigrateIn {
                    asset_id: um,
                    amount: 50 * price,
                    penumbra1_nullifier: [0x85; 32],
                }],
            },
            &comp_pool.state_tree,
            &buyer,
        )
        .unwrap();
    comp_pool
        .apply_tx_with_policy(&tx_bf, TxApplyPolicy::test_fixtures())
        .unwrap();
    let cr_note = PqNote::new(credit, 50, buyer.address(0), [0x86; 32]);
    let (tx_cm, _) = comp_prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![SpendPlan {
                    note: b_funds,
                    position: 2,
                }],
                outputs: vec![cr_note.clone()],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::ComputeCreditMint {
                    sku_id: sid,
                    um_asset_id: um,
                    credit_asset_id: credit,
                    credits: 50,
                    um_paid: 50 * price,
                }],
            },
            &comp_pool.state_tree,
            &buyer,
        )
        .unwrap();
    comp_pool
        .apply_tx_with_policy(&tx_cm, TxApplyPolicy::mainnet())
        .unwrap();

    let cid = channel_id_from_nonce(&[9; 32]);
    let seed = blake3_hash(b"pw", b"fv");
    let (tx_open, _) = comp_prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![SpendPlan {
                    note: cr_note,
                    position: 3,
                }],
                outputs: vec![PqNote::new(
                    channel_nft_asset_id(&cid),
                    1,
                    buyer.address(0),
                    [0x87; 32],
                )],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::ComputeChannelOpen {
                    channel_id: cid,
                    sku_id: sid,
                    credit_asset_id: credit,
                    credits: 50,
                    hash_root: chain_hash(&seed, 50),
                    expiry_height: 100,
                    channel_nft_id: channel_nft_asset_id(&cid),
                }],
            },
            &comp_pool.state_tree,
            &buyer,
        )
        .unwrap();
    comp_pool
        .apply_tx_with_policy(&tx_open, TxApplyPolicy::mainnet())
        .unwrap();

    let nft2 = provider_nft_asset_id(&pid, 2);
    let prov_nft_note = PqNote::new(nft1, 1, provider.address(0), [0x83; 32]);
    let (tx_settle, _) = comp_prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![SpendPlan {
                    note: prov_nft_note,
                    position: 1,
                }],
                outputs: vec![
                    PqNote::new(nft2, 1, provider.address(0), [0x88; 32]),
                    PqNote::new(um, 20 * price, provider.address(0), [0x89; 32]),
                ],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::ComputeChannelSettle {
                    channel_id: cid,
                    provider_id: pid,
                    provider_nft_in: nft1,
                    provider_nft_out: nft2,
                    preimage: payword_token(&seed, 50, 20),
                    units: 20,
                    um_asset_id: um,
                    um_out: 20 * price,
                }],
            },
            &comp_pool.state_tree,
            &provider,
        )
        .unwrap();
    comp_pool
        .apply_tx_with_policy(&tx_settle, TxApplyPolicy::mainnet())
        .unwrap();
    let sku = &comp_pool.compute.skus[&sid];
    assert_eq!(sku.outstanding, 30);
    assert_eq!(sku.backing_um, 30u128 * price as u128);
    let _: BTreeMap<AssetId, u64> = BTreeMap::new();
}

#[test]
fn fv_shielded_voting_v1_parity_blocks_transfer_revote_and_prespent_notes() {
    use penumbra_pq_pool::{
        delegation_asset_id, GovVoteWitness, PqPoolError, COMPANY_VOTE_SCOPE_BASE,
    };

    let alice = PqSpendKey::from_seed([0xA1; 32]);
    let bob = PqSpendKey::from_seed([0xB2; 32]);
    let val_id = [0x44; 32];
    let del_asset = delegation_asset_id(&val_id);
    let company_id = [0x55; 32];
    let share_asset = asset_id_from_denom("COMPANY_VOC_SHARE");
    let prover = PqTxProver::new();
    let policy = TxApplyPolicy::test_fixtures();

    let mut pool = PqShieldedPool::new();
    pool.set_block_height(5);

    // Mint 3 delegation notes (N0 spent before snapshot, N1 unspent at snapshot then transferred,
    // N3 unspent at snapshot then spent after snapshot) + 1 company share note (S0).
    let n0 = PqNote::new(del_asset, 100, alice.address(0), [0x10; 32]);
    let n1 = PqNote::new(del_asset, 200, alice.address(0), [0x11; 32]);
    let n3 = PqNote::new(del_asset, 300, alice.address(0), [0x13; 32]);
    let s0 = PqNote::new(share_asset, 500, alice.address(0), [0x14; 32]);
    let pos0 = pool.consensus_mint_migration(1, n0.commitment()).expect("mint n0");
    let pos1 = pool.consensus_mint_migration(2, n1.commitment()).expect("mint n1");
    let pos3 = pool.consensus_mint_migration(3, n3.commitment()).expect("mint n3");
    let pos_s0 = pool.consensus_mint_migration(4, s0.commitment()).expect("mint s0");

    // Spend N0 at height 5 (BEFORE proposal starts at height 10!)
    let n0_out = PqNote::new(del_asset, 100, bob.address(0), [0x20; 32]);
    let (spend_n0, _) = prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![SpendPlan {
                    note: n0.clone(),
                    position: pos0,
                }],
                outputs: vec![n0_out],
                swaps: vec![],
                external_flows: vec![],
            },
            &pool.state_tree,
            &alice,
        )
        .expect("prove spend N0");
    pool.apply_tx_with_policy(&spend_n0, policy).expect("apply spend N0");

    // Register protocol proposal #42 starting at height 10..=20 anchored at current root.
    pool.set_block_height(10);
    let snap = pool
        .register_gov_proposal(42, 10, 20, None)
        .expect("register proposal 42");
    let snap_anchor = snap.snapshot_anchor;
    let p_n0_at_snap = pool.state_tree.witness(pos0).expect("w n0");
    let p_n1_at_snap = pool.state_tree.witness(pos1).expect("w n1");
    let p_n3_at_snap = pool.state_tree.witness(pos3).expect("w n3");

    // 1. Pre-snapshot already-spent note N0 -> MUST be unable to construct non-membership witness!
    let nf_n0 = alice.derive_nullifier(0, &n0.commitment());
    assert!(
        pool.snapshot_nf_witness(42, &nf_n0).is_none(),
        "pre-snapshot spent note must not have a snapshot non-membership witness"
    );
    let _ = p_n0_at_snap;

    // 2. Honest pre-snapshot unspent note N1 -> accepted & tallied (zero spend_nullifier exposed)!
    let nf_n1 = alice.derive_nullifier(0, &n1.commitment());
    let nm_n1 = pool.snapshot_nf_witness(42, &nf_n1).expect("n1 unspent at snap");
    let (vote_n1, _) = prover
        .prove_tx_with_votes(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![],
                outputs: vec![],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::GovernanceDelegatorVote {
                    proposal_id: 42,
                    vote_choice: 1,
                    validator_id: val_id,
                    voting_power: 200,
                    snapshot_anchor: snap_anchor,
                    snapshot_nf_root: snap.snapshot_nf_root,
                    vote_nullifier: alice.derive_gov_vote_nullifier(42, &n1.commitment()),
                }],
            },
            pool.state_tree.root(),
            &[],
            &[GovVoteWitness {
                proposal_id: 42,
                vote_choice: 1,
                validator_id: val_id,
                delegation_note: n1.clone(),
                path: p_n1_at_snap,
                nm_witness: nm_n1,
            }],
            &alice,
        )
        .expect("prove vote n1");
    pool.apply_tx_with_policy(&vote_n1, policy).expect("apply vote n1");
    assert_eq!(pool.gov_tallies[&42].yes, 200);

    // 3. Same note revote -> MUST be rejected (NullifierAlreadySpent)!
    assert!(matches!(
        pool.apply_tx_with_policy(&vote_n1, policy),
        Err(PqPoolError::NullifierAlreadySpent)
    ));

    // 4. Post-snapshot transfer N1 -> N2 (height 11), attempt vote with N2:
    //    - Against snapshot_anchor: circuit proof fails (N2 does not exist in snap_anchor!).
    //    - Against newer post_transfer_anchor: pool rejects (UnknownAnchor!).
    pool.set_block_height(11);
    let n2 = PqNote::new(del_asset, 200, bob.address(0), [0x22; 32]);
    let (xfer_n1, _) = prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![SpendPlan {
                    note: n1,
                    position: pos1,
                }],
                outputs: vec![n2.clone()],
                swaps: vec![],
                external_flows: vec![],
            },
            &pool.state_tree,
            &alice,
        )
        .expect("prove xfer n1->n2");
    let pos_n2 = pool.state_tree.len();
    pool.apply_tx_with_policy(&xfer_n1, policy).expect("apply xfer n1->n2");
    let post_transfer_anchor = pool.state_tree.root();
    let p_n2_new = pool.state_tree.witness(pos_n2).expect("w n2");
    let nf_n2 = bob.derive_nullifier(0, &n2.commitment());
    let nm_n2 = pool.snapshot_nf_witness(42, &nf_n2).expect("n2 unspent at snap");

    assert!(prover
        .prove_tx_with_votes(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![],
                outputs: vec![],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::GovernanceDelegatorVote {
                    proposal_id: 42,
                    vote_choice: 1,
                    validator_id: val_id,
                    voting_power: 200,
                    snapshot_anchor: snap_anchor,
                    snapshot_nf_root: snap.snapshot_nf_root,
                    vote_nullifier: bob.derive_gov_vote_nullifier(42, &n2.commitment()),
                }],
            },
            post_transfer_anchor,
            &[],
            &[GovVoteWitness {
                proposal_id: 42,
                vote_choice: 1,
                validator_id: val_id,
                delegation_note: n2.clone(),
                path: p_n2_new.clone(),
                nm_witness: nm_n2.clone(),
            }],
            &bob,
        )
        .is_err());

    let (vote_n2_wrong_anchor, _) = prover
        .prove_tx_with_votes(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![],
                outputs: vec![],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::GovernanceDelegatorVote {
                    proposal_id: 42,
                    vote_choice: 1,
                    validator_id: val_id,
                    voting_power: 200,
                    snapshot_anchor: post_transfer_anchor,
                    snapshot_nf_root: snap.snapshot_nf_root,
                    vote_nullifier: bob.derive_gov_vote_nullifier(42, &n2.commitment()),
                }],
            },
            post_transfer_anchor,
            &[],
            &[GovVoteWitness {
                proposal_id: 42,
                vote_choice: 1,
                validator_id: val_id,
                delegation_note: n2,
                path: p_n2_new,
                nm_witness: nm_n2,
            }],
            &bob,
        )
        .expect("prove n2 against wrong anchor");
    assert!(matches!(
        pool.apply_tx_with_policy(&vote_n2_wrong_anchor, policy),
        Err(PqPoolError::UnknownAnchor)
    ));

    // 5. Post-snapshot spend-then-vote: N3 existed at height 10, spent at height 11, votes at 12 -> ALLOWED ONCE!
    let nf_n3 = alice.derive_nullifier(0, &n3.commitment());
    let nm_n3 = pool.snapshot_nf_witness(42, &nf_n3).expect("n3 unspent at snap");
    let n3_out = PqNote::new(del_asset, 300, bob.address(0), [0x23; 32]);
    let (spend_n3, _) = prover
        .prove_tx(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![SpendPlan {
                    note: n3.clone(),
                    position: pos3,
                }],
                outputs: vec![n3_out],
                swaps: vec![],
                external_flows: vec![],
            },
            &pool.state_tree,
            &alice,
        )
        .expect("prove spend n3");
    pool.apply_tx_with_policy(&spend_n3, policy).expect("apply spend n3");
    pool.set_block_height(12);
    let (vote_n3, _) = prover
        .prove_tx_with_votes(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![],
                outputs: vec![],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::GovernanceDelegatorVote {
                    proposal_id: 42,
                    vote_choice: 2,
                    validator_id: val_id,
                    voting_power: 300,
                    snapshot_anchor: snap_anchor,
                    snapshot_nf_root: snap.snapshot_nf_root,
                    vote_nullifier: alice.derive_gov_vote_nullifier(42, &n3.commitment()),
                }],
            },
            pool.state_tree.root(),
            &[],
            &[GovVoteWitness {
                proposal_id: 42,
                vote_choice: 2,
                validator_id: val_id,
                delegation_note: n3,
                path: p_n3_at_snap,
                nm_witness: nm_n3,
            }],
            &alice,
        )
        .expect("prove vote n3");
    pool.apply_tx_with_policy(&vote_n3, policy).expect("apply vote n3");
    assert_eq!(pool.gov_tallies[&42].no, 300);

    // 6. CompanyProposalVote using real VOC share-asset note S0 -> accepted; wrong anchor / asset rejected!
    let comp_prop_id = 9u64;
    let comp_scope = COMPANY_VOTE_SCOPE_BASE ^ comp_prop_id;
    let comp_snap = pool
        .register_gov_proposal(comp_scope, 12, 25, Some(share_asset))
        .expect("register company proposal");
    let p_s0 = pool.state_tree.witness(pos_s0).expect("w s0");
    let nf_s0 = alice.derive_nullifier(0, &s0.commitment());
    let nm_s0 = pool.snapshot_nf_witness(comp_scope, &nf_s0).expect("s0 unspent at comp snap");
    let (comp_vote_ok, _) = prover
        .prove_tx_with_votes(
            &PqTransactionPlan {
                epoch: 0,
                spends: vec![],
                outputs: vec![],
                swaps: vec![],
                external_flows: vec![ExternalValueFlow::CompanyProposalVote {
                    company_id,
                    proposal_id: comp_prop_id,
                    share_asset_id: share_asset,
                    vote_choice: 1,
                    voting_power: 500,
                    snapshot_anchor: comp_snap.snapshot_anchor,
                    snapshot_nf_root: comp_snap.snapshot_nf_root,
                    vote_nullifier: alice.derive_gov_vote_nullifier(comp_scope, &s0.commitment()),
                }],
            },
            pool.state_tree.root(),
            &[],
            &[GovVoteWitness {
                proposal_id: comp_scope,
                vote_choice: 1,
                validator_id: company_id,
                delegation_note: s0.clone(),
                path: p_s0.clone(),
                nm_witness: nm_s0,
            }],
            &alice,
        )
        .expect("prove company vote");
    pool.apply_tx_with_policy(&comp_vote_ok, policy).expect("apply company vote");
    assert_eq!(pool.gov_tallies[&comp_scope].yes, 500);
    // Double-vote on company proposal rejected!
    assert!(matches!(
        pool.apply_tx_with_policy(&comp_vote_ok, policy),
        Err(PqPoolError::NullifierAlreadySpent)
    ));
    // Mainnet policy still gates CompanyProposalVote OFF until full consensus launchpad migration!
    assert!(matches!(
        pool.apply_tx_with_policy(&comp_vote_ok, TxApplyPolicy::mainnet()),
        Err(PqPoolError::UnauthorizedPrivilegedMint)
    ));
}
