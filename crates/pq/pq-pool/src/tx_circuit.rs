//! penumbra-2 transaction circuit v2 (see `docs/design/pq-tx-circuit-v2.md`).
//!
//! Native derivations (Vision-4) and the single synthesizer shared by prover and verifier.
//! Spend authority is knowledge of the spend secret `ask`, proven in-circuit; the proof is bound
//! to the transaction effect hash through the transcript context.

use ligerito_binary_fields::{BinaryElem128 as F, BinaryFieldElement};

use crate::gadgets::{self, add_bits, alloc_bits, const_bits, enforce_bits_eq, extend, select, DigestLc};
use crate::r1cs::{Cs, Lc, Var};
use crate::vision::{self, fe, Digest};

pub const TREE_DEPTH: usize = crate::tree::TREE_DEPTH;
/// Width of per-asset sums: 64-bit amounts, up to 255 items per side without overflow.
pub const SUM_BITS: usize = 72;

// Domain tags (capacity element of the sponge).
pub const D_ASK: u128 = 0x7032_6173_6b00_0000_0000_0000_0000_0001;
pub const D_NK: u128 = 0x7032_6e6b_0000_0000_0000_0000_0000_0002;
pub const D_AK: u128 = 0x7032_616b_0000_0000_0000_0000_0000_0003;
pub const D_IVK: u128 = 0x7032_6976_6b00_0000_0000_0000_0000_0004;
pub const D_PKD: u128 = 0x7032_706b_6400_0000_0000_0000_0000_0005;
pub const D_CM: u128 = 0x7032_636d_0000_0000_0000_0000_0000_0006;
pub const D_NF: u128 = 0x7032_6e66_0000_0000_0000_0000_0000_0007;
pub const D_EMPTY: u128 = 0x7032_656d_7074_7900_0000_0000_0000_0008;
pub const D_VOTE: u128 = 0x7032_766f_7465_0000_0000_0000_0000_0009;
pub const D_AUTH_COMM: u128 = 0x7032_6175_7468_0000_0000_0000_0000_000a;
pub const D_NF_IMT: u128 = crate::tree::D_NF_IMT;

/// Statement domain for the main transaction transcript (hot prover, zero `ask`).
pub const STATEMENT: &[u8] = b"penumbra2-tx-v2";
/// Statement domain for the decoupled cold spend-authorization proof (`ask` -> `ak` -> `auth_comm`).
pub const SPEND_AUTH_STATEMENT: &[u8] = b"penumbra2-spend-auth-v1";

// ---------------------------------------------------------------- native

/// Viewing-only secrets `(ak, nk)` held by the hot prover — contains NO spend secret `ask`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewingSecrets {
    pub ak: Digest,
    pub nk: Digest,
}

impl ViewingSecrets {
    pub fn ivk(&self) -> Digest {
        vision::hash_elems(D_IVK, &[self.ak[0], self.ak[1], self.nk[0], self.nk[1]])
    }
    pub fn pk_d(&self, d: F) -> Digest {
        let ivk = self.ivk();
        vision::hash_elems(D_PKD, &[ivk[0], ivk[1], d])
    }
}

/// Blinding commitment linking a hot-prover spend to a cold-signer `SpendAuthProof`:
/// `auth_comm = Vision4(D_AUTH_COMM, ak, auth_randomizer)`.
pub fn auth_commitment(ak: &Digest, randomizer: &Digest) -> Digest {
    vision::hash_elems(
        D_AUTH_COMM,
        &[ak[0], ak[1], randomizer[0], randomizer[1]],
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendSecrets {
    pub ask: Digest,
    pub nk: Digest,
}

impl SpendSecrets {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let s = vision::digest_from_bytes(seed);
        SpendSecrets { ask: vision::hash_elems(D_ASK, &s), nk: vision::hash_elems(D_NK, &s) }
    }
    pub fn ak(&self) -> Digest {
        vision::hash_elems(D_AK, &self.ask)
    }
    pub fn viewing(&self) -> ViewingSecrets {
        ViewingSecrets { ak: self.ak(), nk: self.nk }
    }
    pub fn ivk(&self) -> Digest {
        let ak = self.ak();
        vision::hash_elems(D_IVK, &[ak[0], ak[1], self.nk[0], self.nk[1]])
    }
    pub fn pk_d(&self, d: F) -> Digest {
        let ivk = self.ivk();
        vision::hash_elems(D_PKD, &[ivk[0], ivk[1], d])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteV2 {
    pub asset: Digest,
    pub amount: u64,
    pub d: F,
    /// 256-bit transmission key (two elements): a 128-bit `pk_d` would allow ~2^64-work
    /// collisions between key sets, i.e. two nullifiers for one note.
    pub pk_d: Digest,
    pub rseed: Digest,
}

impl NoteV2 {
    pub fn commitment(&self) -> Digest {
        vision::hash_elems(
            D_CM,
            &[self.asset[0], self.asset[1], fe(self.amount as u128), self.d, self.pk_d[0], self.pk_d[1], self.rseed[0], self.rseed[1]],
        )
    }
}

pub fn nullifier(nk: &Digest, cm: &Digest) -> Digest {
    vision::hash_elems(D_NF, &[nk[0], nk[1], cm[0], cm[1]])
}

/// Scope-bound vote nullifier: one vote per (note, proposal or LQT round), without spending.
pub fn vote_nullifier(nk: &Digest, scope: u64, cm: &Digest) -> Digest {
    vision::hash_elems(D_VOTE, &[nk[0], nk[1], fe(scope as u128), cm[0], cm[1]])
}

pub fn empty_leaf() -> Digest {
    vision::hash_elems(D_EMPTY, &[])
}

/// Root of the path from `leaf` at `position` with `siblings` (leaf level first).
pub fn merkle_root(leaf: Digest, position: u64, siblings: &[Digest]) -> Digest {
    let mut cur = leaf;
    for (lvl, sib) in siblings.iter().enumerate() {
        cur = if (position >> lvl) & 1 == 0 { vision::compress(cur, *sib) } else { vision::compress(*sib, cur) };
    }
    cur
}

// ---------------------------------------------------------------- statement

/// A public value flow of the transaction body (mint, bridge, DEX, ...), already resolved to
/// `(asset, amount, direction)` from public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicItem {
    pub asset: Digest,
    pub amount: u64,
    /// `true`: value enters the shielded pool (counts with spends).
    pub inflow: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxPublic {
    pub anchor: Digest,
    pub nullifiers: Vec<Digest>,
    /// Blinded spend-authorization commitments `H(D_AUTH_COMM, ak, r_auth)` verified by `SpendAuthProof`.
    pub auth_comms: Vec<Digest>,
    pub outputs: Vec<Digest>,
    pub items: Vec<PublicItem>,
    /// Number of asset slots for the balance check (number of distinct assets).
    pub n_slots: usize,
    /// Non-spending votes (governance, LQT, company) using unlinkable snapshot IMT non-membership.
    pub votes: Vec<VotePublic>,
}

/// A non-spending unlinkable vote: proves an owned note in the tree at `anchor` with
/// `amount == power`, asset in `allowed_assets`, scope-bound `nullifier`, and private
/// non-membership of `spend_nf` inside the snapshot's indexed nullifier tree `snapshot_nf_root`
/// (zero canonical `spend_nullifier` published on-chain!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VotePublic {
    pub scope: u64,
    /// Proposal / epoch snapshot Merkle root (prevents transfer-and-revote after voting starts!).
    pub anchor: Digest,
    /// Snapshot indexed nullifier Merkle tree root (proves unspent-before-start in zero knowledge).
    pub snapshot_nf_root: Digest,
    pub allowed_assets: Vec<Digest>,
    pub power: u64,
    pub nullifier: Digest,
}

#[derive(Clone, Debug)]
pub struct SpendWitness {
    pub note: NoteV2,
    pub viewing: ViewingSecrets,
    pub auth_randomizer: Digest,
    pub position: u64,
    pub siblings: Vec<Digest>,
}

#[derive(Clone, Debug)]
pub struct VoteWitness {
    pub spend: SpendWitness,
    pub nm_low_val: Digest,
    pub nm_next_val: Digest,
    pub nm_position: u64,
    pub nm_siblings: Vec<Digest>,
}

#[derive(Clone, Copy, Debug)]
pub struct SpendAuthWitness {
    pub ask: Digest,
    pub auth_randomizer: Digest,
}

#[derive(Clone, Debug)]
pub struct TxWitness {
    pub spends: Vec<SpendWitness>,
    /// Owned notes proven for `TxPublic::votes` (same shape as a spend, not spent).
    pub votes: Vec<VoteWitness>,
    pub outputs: Vec<NoteV2>,
    pub slot_assets: Vec<Digest>,
}

impl TxWitness {
    fn slot_of(&self, asset: &Digest) -> usize {
        self.slot_assets.iter().position(|a| a == asset).unwrap_or(0)
    }
}

fn witness_digest(cs: &mut Cs, v: Option<Digest>) -> DigestLc {
    let a = cs.witness(|| v.map_or(F::zero(), |d| d[0]));
    let b = cs.witness(|| v.map_or(F::zero(), |d| d[1]));
    [Lc::var(a), Lc::var(b)]
}

fn public_digest(cs: &mut Cs, d: Digest) -> [Var; 2] {
    [cs.public_input(d[0]), cs.public_input(d[1])]
}

fn enforce_digest_eq(cs: &mut Cs, a: &DigestLc, b: [Var; 2]) {
    cs.enforce_eq(a[0].clone(), Lc::var(b[0]));
    cs.enforce_eq(a[1].clone(), Lc::var(b[1]));
}

fn enforce_digest_eq_lc(cs: &mut Cs, a: &DigestLc, b: &DigestLc) {
    cs.enforce_eq(a[0].clone(), b[0].clone());
    cs.enforce_eq(a[1].clone(), b[1].clone());
}

/// A value item in the balance: its asset (as two linear combinations) and amount bits.
struct ValueItem {
    asset: DigestLc,
    bits: Vec<Lc>,
    inflow: bool,
    /// slot chosen by the prover (witness only)
    slot: usize,
}

struct OwnedNote {
    ak: DigestLc,
    nk: DigestLc,
    asset: DigestLc,
    bits: Vec<Lc>,
    cm: DigestLc,
}

/// Decompose a 256-bit `DigestLc` (`[lo, hi]`) into 256 boolean witness bits (LSB-first per limb).
fn alloc_digest_bits(cs: &mut Cs, d: &DigestLc, val_opt: Option<Digest>) -> Vec<Lc> {
    let lo_v = val_opt.map_or(0u128, |x| vision::val(x[0]));
    let hi_v = val_opt.map_or(0u128, |x| vision::val(x[1]));
    let (lo_bits, lo_acc) = alloc_bits(cs, lo_v, 128);
    let (hi_bits, hi_acc) = alloc_bits(cs, hi_v, 128);
    cs.enforce_eq(lo_acc, d[0].clone());
    cs.enforce_eq(hi_acc, d[1].clone());
    let mut all = Vec::with_capacity(256);
    all.extend(lo_bits);
    all.extend(hi_bits);
    all
}

/// Enforce strict unsigned 256-bit inequality `a < b` via `a + diff + 1 = b` with `diff ∈ [0, 2^256)`.
fn enforce_digest_lt(
    cs: &mut Cs,
    a_bits: &[Lc],
    b_bits: &[Lc],
    a_val: Option<Digest>,
    b_val: Option<Digest>,
) {
    debug_assert_eq!(a_bits.len(), 256);
    debug_assert_eq!(b_bits.len(), 256);
    let (d_lo, d_hi) = match (a_val, b_val) {
        (Some(a), Some(b)) => {
            let (a0, a1) = (vision::val(a[0]), vision::val(a[1]));
            let (b0, b1) = (vision::val(b[0]), vision::val(b[1]));
            let (lo, br0) = b0.overflowing_sub(a0);
            let (lo, br1) = lo.overflowing_sub(1);
            let hi = b1.wrapping_sub(a1).wrapping_sub((br0 || br1) as u128);
            (lo, hi)
        }
        _ => (0u128, 0u128),
    };
    let (diff_lo, _) = alloc_bits(cs, d_lo, 128);
    let (diff_hi, _) = alloc_bits(cs, d_hi, 128);
    let mut carry = Lc::constant(F::one());
    for i in 0..256 {
        let di = if i < 128 { &diff_lo[i] } else { &diff_hi[i - 128] };
        let ai = &a_bits[i];
        let bi = &b_bits[i];
        let sum = ai.clone().add(di).add(&carry);
        cs.enforce_eq(sum, bi.clone());
        if i + 1 < 256 {
            let p1 = cs.mul(ai, di);
            let p2 = cs.mul(&carry, &ai.clone().add(di));
            carry = Lc::var(p1).add_term(p2, F::one());
        } else {
            let p1 = cs.mul(ai, di);
            let p2 = cs.mul(&carry, &ai.clone().add(di));
            let c_out = Lc::var(p1).add_term(p2, F::one());
            cs.enforce_eq(c_out, Lc::zero());
        }
    }
}

/// Verify a depth-`TREE_DEPTH` Vision-4 Merkle authentication path in-circuit.
fn verify_merkle_path_in_circuit(
    cs: &mut Cs,
    leaf: &DigestLc,
    position: Option<u64>,
    siblings: Option<&[Digest]>,
    expected_root: &DigestLc,
) {
    let mut cur = leaf.clone();
    for lvl in 0..TREE_DEPTH {
        let p = cs.witness(|| {
            position.map_or(F::zero(), |pos| if (pos >> lvl) & 1 == 1 { F::one() } else { F::zero() })
        });
        cs.enforce_bit(p);
        let sib = witness_digest(cs, siblings.map(|s| s[lvl]));
        let mut l: DigestLc = Default::default();
        let mut r: DigestLc = Default::default();
        for e in 0..2 {
            let diff = cur[e].clone().add(&sib[e]);
            let pd = cs.mul(&Lc::var(p), &diff);
            l[e] = cur[e].clone().add_term(pd, F::one());
            r[e] = diff.add(&l[e]);
        }
        cur = gadgets::compress(cs, &l, &r);
    }
    enforce_digest_eq_lc(cs, &cur, expected_root);
}

/// A note owned by the viewing key `(ak, nk)` and present in the tree at `anchor`.
/// Contains **zero** `ask` secret material so proving runs cleanly on a hot machine!
fn owned_note(cs: &mut Cs, sw: Option<&SpendWitness>, anchor: &DigestLc) -> OwnedNote {
    let ak = witness_digest(cs, sw.map(|s| s.viewing.ak));
    let nk = witness_digest(cs, sw.map(|s| s.viewing.nk));
    let ivk = gadgets::hash_elems(cs, D_IVK, &[ak[0].clone(), ak[1].clone(), nk[0].clone(), nk[1].clone()]);
    let asset = witness_digest(cs, sw.map(|s| s.note.asset));
    let (bits, amount) = alloc_bits(cs, sw.map_or(0, |s| s.note.amount as u128), 64);
    let d = Lc::var(cs.witness(|| sw.map_or(F::zero(), |s| s.note.d)));
    let pk_d = gadgets::hash_elems(cs, D_PKD, &[ivk[0].clone(), ivk[1].clone(), d.clone()]);
    let rseed = witness_digest(cs, sw.map(|s| s.note.rseed));
    let cm = gadgets::hash_elems(
        cs,
        D_CM,
        &[asset[0].clone(), asset[1].clone(), amount, d, pk_d[0].clone(), pk_d[1].clone(), rseed[0].clone(), rseed[1].clone()],
    );
    verify_merkle_path_in_circuit(
        cs,
        &cm,
        sw.map(|s| s.position),
        sw.map(|s| s.siblings.as_slice()),
        anchor,
    );
    OwnedNote { ak, nk, asset, bits, cm }
}

/// Cold-wallet spend authorization circuit: proves knowledge of `ask` matching each public
/// blinded commitment `auth_comms[i] = Vision4(D_AUTH_COMM, Vision4(D_AK, ask), r_auth_i)`.
pub fn synthesize_spend_auth(
    cs: &mut Cs,
    auth_comms: &[Digest],
    witnesses: Option<&[SpendAuthWitness]>,
) {
    // Allocate ALL public inputs before any witness variables (R1CS invariant).
    let comm_pubs: Vec<[Var; 2]> = auth_comms.iter().map(|c| public_digest(cs, *c)).collect();
    for (i, comm_pub) in comm_pubs.into_iter().enumerate() {
        let ask = witness_digest(cs, witnesses.map(|ws| ws[i].ask));
        let r_auth = witness_digest(cs, witnesses.map(|ws| ws[i].auth_randomizer));
        let ak = gadgets::hash_elems(cs, D_AK, &ask);
        let comm = gadgets::hash_elems(
            cs,
            D_AUTH_COMM,
            &[ak[0].clone(), ak[1].clone(), r_auth[0].clone(), r_auth[1].clone()],
        );
        enforce_digest_eq(cs, &comm, comm_pub);
    }
}

/// Public digests that are only known after the spends were synthesized (vote nullifiers) are
/// folded in as constants: the verifier synthesizes them from the same public data.
fn public_digest_late(_cs: &mut Cs, d: Digest) -> DigestLc {
    [Lc::constant(d[0]), Lc::constant(d[1])]
}

/// The circuit. Prover: `w = Some(..)`. Verifier: `w = None`. The shape depends only on `public`.
pub fn synthesize(cs: &mut Cs, public: &TxPublic, w: Option<&TxWitness>) {
    // public inputs first
    let anchor = public_digest(cs, public.anchor);
    let nfs: Vec<[Var; 2]> = public.nullifiers.iter().map(|d| public_digest(cs, *d)).collect();
    let cms: Vec<[Var; 2]> = public.outputs.iter().map(|d| public_digest(cs, *d)).collect();

    let mut items: Vec<ValueItem> = Vec::new();

    let anchor_lc = [Lc::var(anchor[0]), Lc::var(anchor[1])];
    if public.auth_comms.len() != nfs.len() + public.votes.len() {
        cs.enforce_eq(Lc::constant(F::one()), Lc::zero());
        return;
    }
    for (i, nf_pub) in nfs.iter().enumerate() {
        let sw = w.map(|w| &w.spends[i]);
        let owned = owned_note(cs, sw, &anchor_lc);
        let nf = gadgets::hash_elems(cs, D_NF, &[owned.nk[0].clone(), owned.nk[1].clone(), owned.cm[0].clone(), owned.cm[1].clone()]);
        enforce_digest_eq(cs, &nf, *nf_pub);
        // Bind viewing key `ak` to blinded `auth_comms[i]` proven separately on the cold signer!
        let r_auth = witness_digest(cs, sw.map(|s| s.auth_randomizer));
        let auth_comm = gadgets::hash_elems(
            cs,
            D_AUTH_COMM,
            &[owned.ak[0].clone(), owned.ak[1].clone(), r_auth[0].clone(), r_auth[1].clone()],
        );
        let auth_comm_pub = public_digest_late(cs, public.auth_comms[i]);
        enforce_digest_eq_lc(cs, &auth_comm, &auth_comm_pub);
        let slot = w.map_or(0, |w| w.slot_of(&w.spends[i].note.asset));
        items.push(ValueItem { asset: owned.asset, bits: owned.bits, inflow: true, slot });
    }

    for (i, v) in public.votes.iter().enumerate() {
        let vw = w.map(|w| &w.votes[i]);
        let vote_anchor = public_digest_late(cs, v.anchor);
        let owned = owned_note(cs, vw.map(|x| &x.spend), &vote_anchor);
        // Bind viewing key `ak` to blinded `auth_comms[nfs.len() + i]` proven separately on the cold signer!
        let r_auth = witness_digest(cs, vw.map(|x| x.spend.auth_randomizer));
        let auth_comm = gadgets::hash_elems(
            cs,
            D_AUTH_COMM,
            &[owned.ak[0].clone(), owned.ak[1].clone(), r_auth[0].clone(), r_auth[1].clone()],
        );
        let auth_comm_pub = public_digest_late(cs, public.auth_comms[nfs.len() + i]);
        enforce_digest_eq_lc(cs, &auth_comm, &auth_comm_pub);
        // amount == public voting power
        enforce_bits_eq(cs, &owned.bits, &const_bits(v.power as u128, 64));
        // asset ∈ allowed_assets: asset = Σ sel_k·allowed_k with strict one-hot selectors
        // (prefix-disjointness prevents char-2 odd-parity `[1, 1, 1]` forgery when len >= 3).
        if v.allowed_assets.is_empty() {
            cs.enforce_eq(Lc::constant(F::one()), Lc::zero());
            return;
        }
        let mut sels = Vec::with_capacity(v.allowed_assets.len());
        let mut picked: DigestLc = [Lc::zero(), Lc::zero()];
        for a in &v.allowed_assets {
            let sel = cs.witness(|| if vw.map_or(false, |x| x.spend.note.asset == *a) { F::one() } else { F::zero() });
            cs.enforce_bit(sel);
            sels.push(sel);
            for e in 0..2 {
                picked[e] = picked[e].clone().add_term(sel, a[e]);
            }
        }
        gadgets::enforce_one_hot(cs, &sels);
        for e in 0..2 {
            cs.enforce_eq(owned.asset[e].clone(), picked[e].clone());
        }
        let nf = gadgets::hash_elems(
            cs,
            D_VOTE,
            &[owned.nk[0].clone(), owned.nk[1].clone(), Lc::constant(fe(v.scope as u128)), owned.cm[0].clone(), owned.cm[1].clone()],
        );
        let nf_pub = public_digest_late(cs, v.nullifier);
        enforce_digest_eq_lc(cs, &nf, &nf_pub);
        // Unlinkable snapshot non-membership proof: keep `spend_nf` PRIVATE and prove
        // `low_val < spend_nf < next_val` for a leaf `(low_val, next_val)` inside `snapshot_nf_root`!
        let spend_nf = gadgets::hash_elems(
            cs,
            D_NF,
            &[owned.nk[0].clone(), owned.nk[1].clone(), owned.cm[0].clone(), owned.cm[1].clone()],
        );
        let low_val_opt = vw.map(|x| x.nm_low_val);
        let next_val_opt = vw.map(|x| x.nm_next_val);
        let spend_nf_opt = vw.map(|x| nullifier(&x.spend.viewing.nk, &x.spend.note.commitment()));
        let low_val = witness_digest(cs, low_val_opt);
        let next_val = witness_digest(cs, next_val_opt);
        let imt_leaf = gadgets::hash_elems(
            cs,
            D_NF_IMT,
            &[low_val[0].clone(), low_val[1].clone(), next_val[0].clone(), next_val[1].clone()],
        );
        let snap_nf_root = public_digest_late(cs, v.snapshot_nf_root);
        verify_merkle_path_in_circuit(
            cs,
            &imt_leaf,
            vw.map(|x| x.nm_position),
            vw.map(|x| x.nm_siblings.as_slice()),
            &snap_nf_root,
        );
        let low_bits = alloc_digest_bits(cs, &low_val, low_val_opt);
        let nf_bits = alloc_digest_bits(cs, &spend_nf, spend_nf_opt);
        let next_bits = alloc_digest_bits(cs, &next_val, next_val_opt);
        enforce_digest_lt(cs, &low_bits, &nf_bits, low_val_opt, spend_nf_opt);
        enforce_digest_lt(cs, &nf_bits, &next_bits, spend_nf_opt, next_val_opt);
    }

    for (i, cm_pub) in cms.iter().enumerate() {
        let on = w.map(|w| &w.outputs[i]);
        let asset = witness_digest(cs, on.map(|n| n.asset));
        let (bits, amount) = alloc_bits(cs, on.map_or(0, |n| n.amount as u128), 64);
        let d = Lc::var(cs.witness(|| on.map_or(F::zero(), |n| n.d)));
        let pk_d = witness_digest(cs, on.map(|n| n.pk_d));
        let rseed = witness_digest(cs, on.map(|n| n.rseed));
        let cm = gadgets::hash_elems(
            cs,
            D_CM,
            &[asset[0].clone(), asset[1].clone(), amount, d, pk_d[0].clone(), pk_d[1].clone(), rseed[0].clone(), rseed[1].clone()],
        );
        enforce_digest_eq(cs, &cm, *cm_pub);
        let slot = w.map_or(0, |w| w.slot_of(&w.outputs[i].asset));
        items.push(ValueItem { asset, bits, inflow: false, slot });
    }

    for it in &public.items {
        let asset = [Lc::constant(it.asset[0]), Lc::constant(it.asset[1])];
        let slot = w.map_or(0, |w| w.slot_of(&it.asset));
        items.push(ValueItem { asset, bits: const_bits(it.amount as u128, 64), inflow: it.inflow, slot });
    }

    // balance: every item picks exactly one slot whose asset equals its own; per slot,
    // Σ inflows = Σ outflows as integers
    let k = public.n_slots;
    let slot_assets: Vec<DigestLc> = (0..k).map(|s| witness_digest(cs, w.map(|w| w.slot_assets[s]))).collect();
    let zero_sum = vec![Lc::zero(); SUM_BITS];
    let mut sums_in = vec![zero_sum.clone(); k];
    let mut sums_out = vec![zero_sum; k];
    for it in &items {
        let sels: Vec<Var> = (0..k)
            .map(|s| {
                let v = cs.witness(|| if it.slot == s { F::one() } else { F::zero() });
                cs.enforce_bit(v);
                v
            })
            .collect();
        gadgets::enforce_one_hot(cs, &sels);
        for (s, &sel) in sels.iter().enumerate() {
            for e in 0..2 {
                // sel · (asset + slot_asset) = 0
                cs.enforce(Lc::var(sel), it.asset[e].clone().add(&slot_assets[s][e]), Lc::zero());
            }
            let masked: Vec<Lc> = it.bits.iter().map(|b| select(cs, &Lc::var(sel), b)).collect();
            let target = if it.inflow { &mut sums_in[s] } else { &mut sums_out[s] };
            let sum = add_bits(cs, target, &extend(&masked, SUM_BITS));
            // the carry out of a SUM_BITS-wide sum of < 256 64-bit values is always 0
            cs.enforce_eq(sum[SUM_BITS].clone(), Lc::zero());
            *target = sum[..SUM_BITS].to_vec();
        }
    }
    for s in 0..k {
        enforce_bits_eq(cs, &sums_in[s], &sums_out[s]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gadgets::tests::free_witness_vars;
    use crate::r1cs_proof;

    fn d(a: u128, b: u128) -> Digest {
        [fe(a), fe(b)]
    }

    /// Empty-subtree hashes per level.
    fn empty_path() -> Vec<Digest> {
        let mut h = empty_leaf();
        let mut v = Vec::new();
        for _ in 0..TREE_DEPTH {
            v.push(h);
            h = vision::compress(h, h);
        }
        v
    }

    struct Fixture {
        public: TxPublic,
        witness: TxWitness,
    }

    /// Alice spends a 100 UM note and pays 70 to Bob and 30 back to herself.
    fn transfer() -> Fixture {
        let um = d(0xAAAA, 0xBBBB);
        let alice = SpendSecrets::from_seed(&[1u8; 32]);
        let bob = SpendSecrets::from_seed(&[2u8; 32]);
        let (da, db) = (fe(11), fe(22));
        let input = NoteV2 { asset: um, amount: 100, d: da, pk_d: alice.pk_d(da), rseed: d(5, 6) };
        let position = 5u64;
        let mut siblings = empty_path();
        siblings[0] = d(0x1111, 0x2222); // some other note next to ours
        let anchor = merkle_root(input.commitment(), position, &siblings);
        let out_bob = NoteV2 { asset: um, amount: 70, d: db, pk_d: bob.pk_d(db), rseed: d(7, 8) };
        let out_change = NoteV2 { asset: um, amount: 30, d: da, pk_d: alice.pk_d(da), rseed: d(9, 10) };
        let r_auth = d(0xC01D, 0xA078);
        let auth_comm = auth_commitment(&alice.ak(), &r_auth);
        Fixture {
            public: TxPublic {
                anchor,
                nullifiers: vec![nullifier(&alice.nk, &input.commitment())],
                auth_comms: vec![auth_comm],
                outputs: vec![out_bob.commitment(), out_change.commitment()],
                items: vec![],
                n_slots: 1,
                votes: vec![],
            },
            witness: TxWitness {
                spends: vec![SpendWitness {
                    note: input,
                    viewing: alice.viewing(),
                    auth_randomizer: r_auth,
                    position,
                    siblings,
                }],
                votes: vec![],
                outputs: vec![out_bob, out_change],
                slot_assets: vec![um],
            },
        }
    }

    fn prover_cs(p: &TxPublic, w: &TxWitness) -> Cs {
        let mut cs = Cs::new_prover();
        synthesize(&mut cs, p, Some(w));
        cs
    }

    fn verifier_cs(p: &TxPublic) -> Cs {
        let mut cs = Cs::new_verifier();
        synthesize(&mut cs, p, None);
        cs
    }

    /// The attacker's best attempt: synthesize with the witness they want and prove it anyway
    /// (bypassing the satisfaction check). Must not verify.
    fn assert_forgery_rejected(name: &str, p: &TxPublic, w: &TxWitness) {
        let cs = prover_cs(p, w);
        assert!(!cs.is_satisfied(), "{name}: forged witness satisfies the circuit");
        let proof = r1cs_proof::prove_core(&cs, STATEMENT, b"effect", 121).expect("prove_core");
        assert!(!r1cs_proof::verify(&verifier_cs(p), STATEMENT, b"effect", &proof, 121), "{name}: forgery verified");
    }

    #[test]
    fn honest_transfer_proves_and_verifies() {
        let f = transfer();
        let cs = prover_cs(&f.public, &f.witness);
        assert!(cs.is_satisfied(), "honest witness must satisfy");
        let v = verifier_cs(&f.public);
        assert_eq!(cs.shape_digest(), v.shape_digest(), "prover and verifier must build the same circuit");
        let t0 = std::time::Instant::now();
        let proof = r1cs_proof::prove(&cs, STATEMENT, b"effect", 121).expect("prove");
        let tp = t0.elapsed();
        let t0 = std::time::Instant::now();
        assert!(r1cs_proof::verify(&v, STATEMENT, b"effect", &proof, 121));
        eprintln!(
            "1-in-2-out transfer: {} constraints, {} witness vars, log {}, proof {} KB, prove {:?}, verify {:?}",
            cs.constraints.len(),
            cs.n_wit,
            proof.log_size,
            proof.byte_size() / 1024,
            tp,
            t0.elapsed()
        );
        // bound to the effect hash
        assert!(!r1cs_proof::verify(&v, STATEMENT, b"other effect", &proof, 121));
    }

    #[test]
    fn no_unconstrained_witness_variables() {
        let f = transfer();
        let cs = prover_cs(&f.public, &f.witness);
        let free = free_witness_vars(&cs);
        assert!(free.is_empty(), "{} free witness variables, e.g. {:?}", free.len(), &free[..free.len().min(10)]);
    }

    /// Alice votes with her 100-unit delegation note (not spent).
    fn vote() -> Fixture {
        let del = d(0xDE1, 0x6A7E);
        let um = d(0xAAAA, 0xBBBB);
        let alice = SpendSecrets::from_seed(&[1u8; 32]);
        let da = fe(11);
        let note = NoteV2 { asset: del, amount: 100, d: da, pk_d: alice.pk_d(da), rseed: d(5, 6) };
        let position = 9u64;
        let siblings = empty_path();
        let anchor = merkle_root(note.commitment(), position, &siblings);
        let imt = crate::tree::IndexedNullifierTree::new();
        let spend_nf_bytes = vision::digest_to_bytes(nullifier(&alice.nk, &note.commitment()));
        let nm = imt.non_membership_witness(&spend_nf_bytes).expect("unspent at snapshot");
        let snap_nf_root = vision::digest_from_bytes(&imt.root());
        let r_auth = d(0x4141, 0x4242);
        Fixture {
            public: TxPublic {
                anchor,
                nullifiers: vec![],
                auth_comms: vec![auth_commitment(&alice.ak(), &r_auth)],
                outputs: vec![],
                items: vec![],
                n_slots: 0,
                votes: vec![VotePublic {
                    scope: 42,
                    anchor,
                    snapshot_nf_root: snap_nf_root,
                    allowed_assets: vec![um, del],
                    power: 100,
                    nullifier: vote_nullifier(&alice.nk, 42, &note.commitment()),
                }],
            },
            witness: TxWitness {
                spends: vec![],
                votes: vec![VoteWitness {
                    spend: SpendWitness {
                        note,
                        viewing: alice.viewing(),
                        auth_randomizer: r_auth,
                        position,
                        siblings,
                    },
                    nm_low_val: vision::digest_from_bytes(&nm.low_val),
                    nm_next_val: vision::digest_from_bytes(&nm.next_val),
                    nm_position: nm.position,
                    nm_siblings: nm.siblings.iter().map(vision::digest_from_bytes).collect(),
                }],
                outputs: vec![],
                slot_assets: vec![],
            },
        }
    }

    #[test]
    fn honest_vote_and_vote_forgeries() {
        let f = vote();
        let cs = prover_cs(&f.public, &f.witness);
        assert!(cs.is_satisfied());
        assert!(free_witness_vars(&cs).is_empty());
        let proof = r1cs_proof::prove(&cs, STATEMENT, b"effect", 121).unwrap();
        assert!(r1cs_proof::verify(&verifier_cs(&f.public), STATEMENT, b"effect", &proof, 121));

        // inflated voting power
        let mut p = f.public.clone();
        p.votes[0].power = 1_000_000;
        assert_forgery_rejected("inflated power", &p, &f.witness);
        // note of an asset that may not vote
        let mut p = f.public.clone();
        p.votes[0].allowed_assets = vec![d(0xAAAA, 0xBBBB)];
        assert_forgery_rejected("disallowed asset", &p, &f.witness);
        // a fresh nullifier to vote twice in the same scope
        let mut p = f.public.clone();
        p.votes[0].nullifier = d(7, 7);
        assert_forgery_rejected("double vote", &p, &f.witness);
        // tampered snapshot anchor (transfer-and-revote attempt)
        let mut p = f.public.clone();
        p.votes[0].anchor = d(0xDEAD, 0xBEEF);
        assert_forgery_rejected("wrong snapshot anchor", &p, &f.witness);
        // tampered snapshot nullifier IMT root (attempt to vote with already-spent note!)
        let mut p = f.public.clone();
        p.votes[0].snapshot_nf_root = d(0x1337, 0x1337);
        assert_forgery_rejected("wrong snapshot_nf_root", &p, &f.witness);
        // someone else's note
        let mut w = f.witness.clone();
        let mallory = SpendSecrets::from_seed(&[9u8; 32]);
        w.votes[0].spend.viewing = mallory.viewing();
        let mut p = f.public.clone();
        p.votes[0].nullifier = vote_nullifier(&mallory.nk, 42, &w.votes[0].spend.note.commitment());
        assert_forgery_rejected("foreign vote", &p, &w);
    }

    #[test]
    fn cold_spend_auth_proves_and_rejects_wrong_ask() {
        let alice = SpendSecrets::from_seed(&[1u8; 32]);
        let mallory = SpendSecrets::from_seed(&[9u8; 32]);
        let r_auth = d(0xC01D, 0xA078);
        let comm = auth_commitment(&alice.ak(), &r_auth);

        let mut p_cs = Cs::new_prover();
        synthesize_spend_auth(&mut p_cs, &[comm], Some(&[SpendAuthWitness { ask: alice.ask, auth_randomizer: r_auth }]));
        assert!(p_cs.is_satisfied());
        assert!(free_witness_vars(&p_cs).is_empty());
        let proof = r1cs_proof::prove(&p_cs, SPEND_AUTH_STATEMENT, b"effect", 121).unwrap();
        let mut v_cs = Cs::new_verifier();
        synthesize_spend_auth(&mut v_cs, &[comm], None);
        assert!(r1cs_proof::verify(&v_cs, SPEND_AUTH_STATEMENT, b"effect", &proof, 121));
        assert!(!r1cs_proof::verify(&v_cs, SPEND_AUTH_STATEMENT, b"other", &proof, 121));

        let mut bad_cs = Cs::new_prover();
        synthesize_spend_auth(&mut bad_cs, &[comm], Some(&[SpendAuthWitness { ask: mallory.ask, auth_randomizer: r_auth }]));
        assert!(!bad_cs.is_satisfied());
    }

    #[test]
    fn forgeries_are_rejected() {
        let base = transfer();

        // 1. mint: outputs exceed inputs (Bob gets 170)
        let mut w = base.witness.clone();
        w.outputs[0].amount = 170;
        let mut p = base.public.clone();
        p.outputs[0] = w.outputs[0].commitment();
        assert_forgery_rejected("mint", &p, &w);

        // 2. random nullifier (spend the note twice under different nullifiers)
        let mut p = base.public.clone();
        p.nullifiers[0] = d(0xdead, 0xbeef);
        assert_forgery_rejected("random nullifier", &p, &base.witness);

        // 3. note not in the tree (wrong path)
        let mut w = base.witness.clone();
        w.spends[0].siblings[3] = d(1, 2);
        assert_forgery_rejected("wrong merkle path", &base.public, &w);

        // 4. someone else's note: Mallory spends Alice's note with her own keys
        let mut w = base.witness.clone();
        let mallory = SpendSecrets::from_seed(&[9u8; 32]);
        w.spends[0].viewing = mallory.viewing();
        let mut p = base.public.clone();
        p.nullifiers[0] = nullifier(&mallory.nk, &w.spends[0].note.commitment());
        p.auth_comms[0] = auth_commitment(&mallory.ak(), &w.spends[0].auth_randomizer);
        assert_forgery_rejected("foreign note", &p, &w);

        // 5. asset swap: spend UM, output a different asset of equal amount
        let mut w = base.witness.clone();
        let gold = d(0x6060, 0x6060);
        w.outputs[0].asset = gold;
        let mut p = base.public.clone();
        p.outputs[0] = w.outputs[0].commitment();
        assert_forgery_rejected("asset swap", &p, &w);
        // ... also with a second slot for the new asset
        let mut w2 = w.clone();
        w2.slot_assets.push(gold);
        let mut p2 = p.clone();
        p2.n_slots = 2;
        assert_forgery_rejected("asset swap, extra slot", &p2, &w2);

        // 6. amount wraparound: output 2^64 - 1 + change, relying on modular arithmetic
        let mut w = base.witness.clone();
        w.outputs[0].amount = u64::MAX;
        w.outputs[1].amount = 101; // 100 = (2^64 - 1) + 101 mod 2^64
        let mut p = base.public.clone();
        p.outputs = vec![w.outputs[0].commitment(), w.outputs[1].commitment()];
        assert_forgery_rejected("amount wraparound", &p, &w);

        // 7. output commitment mismatch (public cm is not the committed note)
        let mut p = base.public.clone();
        p.outputs[1] = d(3, 4);
        assert_forgery_rejected("output mismatch", &p, &base.witness);

        // 8. public mint flow without matching value: claim an inflow of 50 that the
        //    verifier never pinned (a 'migrate' with outputs exceeding it)
        let mut w = base.witness.clone();
        w.outputs[0].amount = 120;
        let mut p = base.public.clone();
        p.outputs[0] = w.outputs[0].commitment();
        p.items = vec![PublicItem { asset: d(0xAAAA, 0xBBBB), amount: 10, inflow: true }];
        assert_forgery_rejected("inflow short by 40", &p, &w);
    }

    #[test]
    fn attack_char2_three_slot_inflation_rejected() {
        // 1 input of 100 UM vs 3 outputs of 100 UM each (300 UM total) across 3 identical UM slots.
        // An attacker sets the spend's selector witness to [1, 1, 1] (which summed to 1 in char 2!).
        let base = transfer();
        let um = base.witness.spends[0].note.asset;
        let out_note = |amt: u64, seed: u128| NoteV2 {
            asset: um,
            amount: amt,
            d: fe(1),
            pk_d: d(seed, seed + 1),
            rseed: d(seed + 2, seed + 3),
        };
        let outs = vec![out_note(100, 10), out_note(100, 20), out_note(100, 30)];
        let p = TxPublic {
            anchor: base.public.anchor,
            nullifiers: base.public.nullifiers.clone(),
            auth_comms: base.public.auth_comms.clone(),
            outputs: outs.iter().map(NoteV2::commitment).collect(),
            items: vec![],
            n_slots: 3,
            votes: vec![],
        };
        let w = TxWitness {
            spends: base.witness.spends.clone(),
            votes: vec![],
            outputs: outs,
            slot_assets: vec![um, um, um],
        };
        let cs = prover_cs(&p, &w);
        assert!(cs.first_unsatisfied(cs.values.as_ref().unwrap()).is_some());

        // Directly force the spend's 3 slot selectors to [1, 1, 1] and confirm
        // the pairwise prefix-disjointness constraint fails.
        let mut z = cs.values.clone().unwrap();
        let sel_idx: Vec<usize> = cs
            .constraints
            .iter()
            .filter_map(|k| {
                if k.c.0.is_empty() && k.a.0.len() == 2 && k.b.0.len() == 1 {
                    Some(vec![k.a.0[0].0 .0, k.a.0[1].0 .0, k.b.0[0].0 .0])
                } else {
                    None
                }
            })
            .next()
            .expect("must have prefix-disjointness constraint for n_slots=3");
        for i in sel_idx {
            z[i] = F::one();
        }
        assert!(
            cs.first_unsatisfied(&z).is_some(),
            "char-2 [1,1,1] multi-slot inflation MUST be rejected"
        );
    }

    #[test]
    fn mismatched_auth_comms_and_empty_allowed_assets_return_unsat_without_panic() {
        let base = transfer();
        let mut bad_auth = base.public.clone();
        bad_auth.auth_comms.clear();
        let mut vcs = Cs::new_verifier();
        synthesize(&mut vcs, &bad_auth, None);
        assert_eq!(vcs.constraints.len(), 1);
        let mut pcs = Cs::new_prover();
        synthesize(&mut pcs, &bad_auth, Some(&base.witness));
        assert!(!pcs.is_satisfied());

        let vfix = vote();
        let mut bad_vote = vfix.public.clone();
        bad_vote.votes[0].allowed_assets.clear();
        let mut pcs2 = Cs::new_prover();
        synthesize(&mut pcs2, &bad_vote, Some(&vfix.witness));
        assert!(!pcs2.is_satisfied());
        let mut vcs2 = Cs::new_verifier();
        synthesize(&mut vcs2, &bad_vote, None);
        assert!(!vcs2.constraints.is_empty());
    }

    #[test]
    #[ignore]
    fn bench_rate_and_shape_frontier() {
        use ligerito::{prover_config_custom as custom_cfg, prover_config_for_log_size_with_rate, ProverConfig};
        use ligerito_binary_fields::{BinaryElem128 as U, BinaryElem32 as T};

        let f = transfer();
        let cs = prover_cs(&f.public, &f.witness);
        let vcs = verifier_cs(&f.public);
        assert!(cs.is_satisfied());

        let cases: Vec<(&str, ProverConfig<T, U>)> = vec![
            // Current baseline (clamped to 2^20!)
            ("baseline 2^20 (k6,k4) r=1/4  100b-UDR q=148", prover_config_for_log_size_with_rate::<T, U>(20, 2, 148)),
            ("baseline 2^20 (k6,k4) r=1/4  128b-QRM q=220", prover_config_for_log_size_with_rate::<T, U>(20, 2, 220)),
            // Real 2^17 (k6, k4): 2048x64 -> 128x16
            ("real 2^17 (k6,k4)     r=1/4  100b-UDR q=148", prover_config_for_log_size_with_rate::<T, U>(17, 2, 148)),
            ("real 2^17 (k6,k4)     r=1/8  100b-UDR q=121", prover_config_for_log_size_with_rate::<T, U>(17, 3, 121)),
            ("real 2^17 (k6,k4)     r=1/16 100b-UDR q=110", prover_config_for_log_size_with_rate::<T, U>(17, 4, 110)),
            ("real 2^17 (k6,k4)     r=1/32 100b-UDR q=105", prover_config_for_log_size_with_rate::<T, U>(17, 5, 105)),
            // Real 2^17 (k6, k4) at 128-bit UDR
            ("real 2^17 (k6,k4)     r=1/4  128b-UDR q=189", prover_config_for_log_size_with_rate::<T, U>(17, 2, 189)),
            ("real 2^17 (k6,k4)     r=1/8  128b-UDR q=155", prover_config_for_log_size_with_rate::<T, U>(17, 3, 155)),
            ("real 2^17 (k6,k4)     r=1/16 128b-UDR q=141", prover_config_for_log_size_with_rate::<T, U>(17, 4, 141)),
            ("real 2^17 (k6,k4)     r=1/32 128b-UDR q=135", prover_config_for_log_size_with_rate::<T, U>(17, 5, 135)),
            // Real 2^17 narrow rows (k5, k3): 4096x32 -> 512x8
            ("narrow 2^17 (k5,k3)   r=1/4  100b-UDR q=148", custom_cfg(12, 5, &[(9, 3)], 2, 148)),
            ("narrow 2^17 (k5,k3)   r=1/8  100b-UDR q=121", custom_cfg(12, 5, &[(9, 3)], 3, 121)),
            ("narrow 2^17 (k5,k3)   r=1/16 100b-UDR q=110", custom_cfg(12, 5, &[(9, 3)], 4, 110)),
            ("narrow 2^17 (k5,k3)   r=1/8  128b-UDR q=155", custom_cfg(12, 5, &[(9, 3)], 3, 155)),
            ("narrow 2^17 (k5,k3)   r=1/16 128b-UDR q=141", custom_cfg(12, 5, &[(9, 3)], 4, 141)),
            // Real 2^17 narrow (k5, k4): 4096x32 -> 256x16
            ("narrow 2^17 (k5,k4)   r=1/8  100b-UDR q=121", custom_cfg(12, 5, &[(8, 4)], 3, 121)),
            ("narrow 2^17 (k5,k4)   r=1/16 100b-UDR q=110", custom_cfg(12, 5, &[(8, 4)], 4, 110)),
            // Real 2^17 narrow 2-step (k5, k3, k3): 4096x32 -> 512x8 -> 64x8
            ("narrow 2^17 (k5,3,3)  r=1/8  100b-UDR q=121", custom_cfg(12, 5, &[(9, 3), (6, 3)], 3, 121)),
            ("narrow 2^17 (k5,3,3)  r=1/16 100b-UDR q=110", custom_cfg(12, 5, &[(9, 3), (6, 3)], 4, 110)),
        ];

        eprintln!("\n{:<45} | {:>9} | {:>9} | {:>9} | {:>8}", "Configuration", "Proof KB", "Prove ms", "Verify ms", "Sec bits");
        eprintln!("{:-<45}-+-{:-<9}-+-{:-<9}-+-{:-<9}-+-{:-<8}", "", "", "", "", "");
        for (label, cfg) in cases {
            let vcfg = cfg.verifier_config();
            let rep = vcfg.security_report();
            // warmup 1 run, then measure
            let p = r1cs_proof::prove_with_cfg(&cs, &cfg, STATEMENT, b"bench").expect("prove");
            assert!(r1cs_proof::verify_with_cfg(&vcs, &vcfg, STATEMENT, b"bench", &p));
            let t0 = std::time::Instant::now();
            let p = r1cs_proof::prove_with_cfg(&cs, &cfg, STATEMENT, b"bench").expect("prove");
            let tp = t0.elapsed().as_secs_f64() * 1000.0;
            let t1 = std::time::Instant::now();
            assert!(r1cs_proof::verify_with_cfg(&vcs, &vcfg, STATEMENT, b"bench", &p));
            let tv = t1.elapsed().as_secs_f64() * 1000.0;
            eprintln!(
                "{:<45} | {:>6.1} KB | {:>6.1} ms | {:>6.1} ms | {:>6.1} b",
                label,
                p.byte_size() as f64 / 1024.0,
                tp,
                tv,
                rep.total_bits(),
            );
        }
    }
}
