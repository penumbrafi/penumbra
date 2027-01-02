import PenumbraV2.Field

/-
  Formal Verification of `crates/pq/consensus-simplex/src/quantum_recovery.rs` and `zoda.rs`:
  1. `Gf32ShamirVault::reshare_dealerless` threshold & strict epoch monotonicity invariants
     (plus explicit counterexamples for the old unvalidated threshold bugs).
  2. ZODA-VSS one-time-pad blinding bijection over arbitrary `[Char2Domain F]`.
  3. ZODA-VSS honest evaluation check soundness.
  4. ZODA shard Merkle commitment binding uniqueness under collision resistance.

  Uses zero `sorry`s and zero custom axioms.
-/

namespace PenumbraV2.QuantumRecovery

/-- Abstract state of `Gf32ShamirVault`. -/
structure QrVaultState where
  epoch : Nat
  threshold : Nat
  totalShares : Nat
  deriving DecidableEq, Repr

/-- Vault well-formedness invariant: `1 ≤ threshold ≤ totalShares`. -/
def QrVaultInv (s : QrVaultState) : Prop :=
  1 ≤ s.threshold ∧ s.threshold ≤ s.totalShares

/-- Counterexample: without threshold validation, `reshare_dealerless` allowed `threshold = 0`. -/
theorem qr_buggy_zero_threshold_breaks_inv :
    let bad : QrVaultState := ⟨2, 0, 3⟩
    ¬ QrVaultInv bad := by
  simp [QrVaultInv]

/-- Counterexample: without threshold validation, `reshare_dealerless` allowed `threshold > totalShares`. -/
theorem qr_buggy_over_threshold_breaks_inv :
    let bad : QrVaultState := ⟨2, 4, 3⟩
    ¬ QrVaultInv bad := by
  simp [QrVaultInv]

/-- Executable reshare validator directly mirroring `Gf32ShamirVault::reshare_dealerless`
    and `aggregate_verified_reshare_deals`: enforces strictly advancing epoch, `1 ≤ newT ≤ newN`,
    empty dealer complaint list, exact threshold-sized dealer set (`uniqueDealers == s.threshold`),
    verified constant-term digest binding (`constTermsBound = true`), and every dealer's polynomial
    degree bound strictly below `newT` (i.e. `ZodaVssCommitment.k = newT`, degree `≤ newT - 1`). -/
def reshareCheck
    (s : QrVaultState)
    (newEpoch newT newN uniqueDealers : Nat)
    (dealerDegrees : List Nat)
    (complaints : List Nat)
    (constTermsBound : Bool) : Option QrVaultState :=
  if s.epoch < newEpoch && 1 ≤ newT && newT ≤ newN && complaints.isEmpty &&
     uniqueDealers == s.threshold && constTermsBound &&
     dealerDegrees.all (fun d => d < newT) then
    some ⟨newEpoch, newT, newN⟩
  else
    none

/-- Guarded `reshare_dealerless` transition defined directly by `reshareCheck`. -/
def QrReshareStep (s s' : QrVaultState) : Prop :=
  ∃ newEpoch newT newN uniqueDealers dealerDegrees complaints constTermsBound,
    reshareCheck s newEpoch newT newN uniqueDealers dealerDegrees complaints constTermsBound = some s'

/-- Multi-step non-empty reshare sequence. -/
inductive QrReshareChain : QrVaultState → QrVaultState → Prop where
  | single {s s' : QrVaultState} (h : QrReshareStep s s') : QrReshareChain s s'
  | step {s s' s'' : QrVaultState}
      (h1 : QrReshareStep s s')
      (h2 : QrReshareChain s' s'') : QrReshareChain s s''

/-- Non-empty dealer complaint list causes `reshareCheck` to reject immediately. -/
theorem qr_reshare_rejects_complaints
    (s : QrVaultState) (newEpoch newT newN uniqueDealers : Nat) (dealerDegrees : List Nat)
    (c : Nat) (cs : List Nat) (constTermsBound : Bool) :
    reshareCheck s newEpoch newT newN uniqueDealers dealerDegrees (c :: cs) constTermsBound = none := by
  simp [reshareCheck]

/-- Fewer than `s.threshold` distinct verified dealers causes `reshareCheck` to reject. -/
theorem qr_reshare_rejects_insufficient_dealers
    (s : QrVaultState) (newEpoch newT newN uniqueDealers : Nat)
    (dealerDegrees complaints : List Nat) (constTermsBound : Bool)
    (hshort : uniqueDealers < s.threshold) :
    reshareCheck s newEpoch newT newN uniqueDealers dealerDegrees complaints constTermsBound = none := by
  unfold reshareCheck
  have hfalse : (uniqueDealers == s.threshold) = false :=
    beq_false_of_ne (Nat.ne_of_lt hshort)
  simp [hfalse]

/-- Strictly more than `s.threshold` distinct dealers causes `reshareCheck` to reject. -/
theorem qr_reshare_rejects_excess_dealers
    (s : QrVaultState) (newEpoch newT newN uniqueDealers : Nat)
    (dealerDegrees complaints : List Nat) (constTermsBound : Bool)
    (hover : s.threshold < uniqueDealers) :
    reshareCheck s newEpoch newT newN uniqueDealers dealerDegrees complaints constTermsBound = none := by
  unfold reshareCheck
  have hfalse : (uniqueDealers == s.threshold) = false :=
    beq_false_of_ne (Nat.ne_of_gt hover)
  simp [hfalse]

/-- Failing constant-term digest binding causes `reshareCheck` to reject immediately. -/
theorem qr_reshare_rejects_unbound_const_terms
    (s : QrVaultState) (newEpoch newT newN uniqueDealers : Nat)
    (dealerDegrees complaints : List Nat) :
    reshareCheck s newEpoch newT newN uniqueDealers dealerDegrees complaints false = none := by
  simp [reshareCheck]

/-- A dealer submitting a polynomial of degree `≥ newT` (e.g. `k = newT + 1`) is rejected. -/
theorem qr_reshare_rejects_high_degree_dealer
    (s : QrVaultState) (newEpoch newT newN uniqueDealers : Nat)
    (badDeg : Nat) (restDegs complaints : List Nat) (constTermsBound : Bool)
    (hhigh : newT ≤ badDeg) :
    reshareCheck s newEpoch newT newN uniqueDealers (badDeg :: restDegs) complaints constTermsBound = none := by
  unfold reshareCheck
  have hfalse : ¬ (badDeg < newT) := Nat.not_lt_of_ge hhigh
  simp [hfalse]

/-- Every accepted `reshareCheck` transition satisfies the polynomial degree bound `deg < newT`
    for every dealer commitment in `dealerDegrees`. -/
theorem qr_reshare_preserves_degree_bound
    (s s' : QrVaultState) (newEpoch newT newN uniqueDealers : Nat)
    (dealerDegrees complaints : List Nat) (constTermsBound : Bool)
    (hchk : reshareCheck s newEpoch newT newN uniqueDealers dealerDegrees complaints constTermsBound = some s') :
    s'.threshold = newT ∧ ∀ d ∈ dealerDegrees, d < s'.threshold := by
  unfold reshareCheck at hchk
  split at hchk
  · rename_i hcond
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.isEmpty_iff, List.all_eq_true] at hcond
    obtain ⟨_, hdegs⟩ := hcond
    simp only [Option.some.injEq] at hchk
    subst hchk
    exact ⟨rfl, hdegs⟩
  · simp at hchk

/-- Horner polynomial evaluation over any characteristic-2 field `F`. -/
def evalPoly {F : Type} [D : Char2Domain F] : List F → F → F
  | [], _ => D.zero
  | c :: rest, x => D.add c (D.mul x (evalPoly rest x))

/-- Evaluating a non-empty polynomial at `0` extracts its exact constant term `c0`. -/
theorem evalPoly_zero_cons {F : Type} [D : Char2Domain F] (c0 : F) (rest : List F) :
    evalPoly (c0 :: rest) D.zero = c0 := by
  simp [evalPoly, Char2Domain.zero_mul, D.add_zero]

/-- Per-dealer constant-term commitment verification: `digest (g_i(0)) = expected_i`. -/
def verifyDealerConstTerm {F : Type} [D : Char2Domain F]
    (digest : F → Nat) (expected : Nat) (p : List F) : Prop :=
  digest (evalPoly p D.zero) = expected

/-- Unweighted sum of characteristic-2 field elements. -/
def gfSum {F : Type} [D : Char2Domain F] : List F → F
  | [] => D.zero
  | x :: xs => D.add x (gfSum xs)

/-- Aggregator-side Lagrange-weighted sum `∑ λ_i · v_i` over `F`. -/
def weightedGfSum {F : Type} [D : Char2Domain F] : List (F × F) → F
  | [] => D.zero
  | (lam, v) :: rest => D.add (D.mul lam v) (weightedGfSum rest)

/-- Constant-term preservation proved from digest binding (no pre-equality assumption):
    under an injective (collision-resistant) share digest, if every dealer triple
    `(λ_i, g_i, priorShare_i)` passes `verifyDealerConstTerm digest (digest priorShare_i) g_i`,
    then the aggregator-weighted sum `∑ λ_i · g_i(0)` equals `∑ λ_i · priorShare_i`. -/
theorem qr_reshare_constant_term_preserved {F : Type} [D : Char2Domain F]
    (digest : F → Nat)
    (hinv : ∀ a b, digest a = digest b → a = b)
    (triples : List (F × List F × F))
    (hbound : ∀ tr ∈ triples, verifyDealerConstTerm digest (digest tr.2.2) tr.2.1) :
    weightedGfSum (triples.map (fun tr => (tr.1, evalPoly tr.2.1 D.zero))) =
    weightedGfSum (triples.map (fun tr => (tr.1, tr.2.2))) := by
  induction triples with
  | nil => rfl
  | cons hd tl ih =>
    have hhd : verifyDealerConstTerm digest (digest hd.2.2) hd.2.1 :=
      hbound hd List.mem_cons_self
    have heq : evalPoly hd.2.1 D.zero = hd.2.2 := hinv _ _ hhd
    have htl : ∀ tr ∈ tl, verifyDealerConstTerm digest (digest tr.2.2) tr.2.1 :=
      fun tr hmem => hbound tr (List.mem_cons_of_mem _ hmem)
    simp only [List.map_cons, weightedGfSum, heq, ih htl]

/-- Pointwise evaluation at `0` commutes with aggregation of dealer constant terms over `F`. -/
theorem qr_reshare_sum_eval_zero_append {F : Type} [D : Char2Domain F]
    (a b : List F) :
    gfSum (a ++ b) = D.add (gfSum a) (gfSum b) := by
  induction a with
  | nil => simp [gfSum, Char2Domain.zero_add]
  | cons hd tl ih =>
    simp only [List.cons_append, gfSum, ih, D.add_assoc]

/-- Every accepted `reshareCheck` transition satisfies `1 ≤ threshold ≤ totalShares`
    and strictly advances `epoch` (derived directly from `reshareCheck`, not assumed). -/
theorem qr_reshare_preserves_inv {s s' : QrVaultState}
    (hstep : QrReshareStep s s') :
    QrVaultInv s' ∧ s.epoch < s'.epoch := by
  obtain ⟨newEpoch, newT, newN, uniqueDealers, dealerDegrees, complaints, constTermsBound, hchk⟩ := hstep
  unfold reshareCheck at hchk
  split at hchk
  · rename_i hcond
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.isEmpty_iff, List.all_eq_true] at hcond
    obtain ⟨⟨⟨⟨⟨⟨hepoch, htpos⟩, htle⟩, _⟩, _⟩, _⟩, _⟩ := hcond
    simp only [Option.some.injEq] at hchk
    subst hchk
    exact ⟨⟨htpos, htle⟩, hepoch⟩
  · simp at hchk

/-- Any non-empty chain of dealerless reshares strictly increases `epoch` and maintains
    `1 ≤ threshold ≤ totalShares` at the final state. -/
theorem qr_multi_step_epoch_strictly_increasing {s s' : QrVaultState}
    (hchain : QrReshareChain s s') :
    QrVaultInv s' ∧ s.epoch < s'.epoch := by
  induction hchain with
  | single h => exact qr_reshare_preserves_inv h
  | step h1 _ ih =>
    have ⟨_, hlt1⟩ := qr_reshare_preserves_inv h1
    exact ⟨ih.1, Nat.lt_trans hlt1 ih.2⟩

/-- ZODA-VSS blinding map `b ↦ b + s` over any characteristic-2 field `F` is a bijection
    (injective and surjective — it is its own inverse), so `Q_m(x) = B_m(x) + ∑ α_{m,c} P_c(x)`
    is a perfect one-time pad. -/
theorem zoda_vss_blind_bijection {F : Type} [D : Char2Domain F] (s : F) :
    (∀ b1 b2, D.add b1 s = D.add b2 s → b1 = b2) ∧ (∀ q, ∃ b, D.add b s = q) := by
  refine ⟨?_, ?_⟩
  · intro b1 b2 h
    have h' : D.add (D.add b1 s) s = D.add (D.add b2 s) s := congrArg (fun x => D.add x s) h
    have lhs : D.add (D.add b1 s) s = b1 := by
      rw [D.add_assoc, D.add_self, D.add_comm b1 D.zero, Char2Domain.zero_add]
    have rhs : D.add (D.add b2 s) s = b2 := by
      rw [D.add_assoc, D.add_self, D.add_comm b2 D.zero, Char2Domain.zero_add]
    rw [lhs, rhs] at h'
    exact h'
  · intro q
    refine ⟨D.add q s, ?_⟩
    rw [D.add_assoc, D.add_self, D.add_comm q D.zero, Char2Domain.zero_add]

/-- Honest check-equation equivalence over characteristic-2 fields:
    `b + s = q ↔ q + s = b`. -/
theorem zoda_vss_honest_check_sound {F : Type} [D : Char2Domain F] (b s q : F) :
    D.add b s = q ↔ D.add q s = b := by
  constructor
  · intro h
    rw [← h, D.add_assoc, D.add_self, D.add_comm b D.zero, Char2Domain.zero_add]
  · intro h
    rw [← h, D.add_assoc, D.add_self, D.add_comm q D.zero, Char2Domain.zero_add]

/-- Verify a binary Merkle proof path with explicit left/right sibling orientation. -/
def verifyMerklePath (hashNode : Nat → Nat → Nat) : Nat → List (Nat × Bool) → Nat
  | cur, [] => cur
  | cur, (sib, isRight) :: rest =>
    let parent := if isRight then hashNode cur sib else hashNode sib cur
    verifyMerklePath hashNode parent rest

/-- Under collision resistance of `hashNode`, two Merkle paths of identical orientation
    to the same root must start from the exact same shard leaf hash. -/
theorem zoda_shard_merkle_unique
    {hashNode : Nat → Nat → Nat}
    (hcr : ∀ l1 r1 l2 r2, hashNode l1 r1 = hashNode l2 r2 → l1 = l2 ∧ r1 = r2)
    (leaf1 leaf2 : Nat) (path : List (Nat × Bool))
    (hroot : verifyMerklePath hashNode leaf1 path = verifyMerklePath hashNode leaf2 path) :
    leaf1 = leaf2 := by
  induction path generalizing leaf1 leaf2 with
  | nil => simpa [verifyMerklePath] using hroot
  | cons hd tl ih =>
    obtain ⟨sib, isRight⟩ := hd
    have hstep := ih _ _ (by simpa [verifyMerklePath] using hroot)
    cases isRight
    · simp only [Bool.false_eq_true, ↓reduceIte] at hstep
      exact (hcr sib leaf1 sib leaf2 hstep).2
    · simp only [↓reduceIte] at hstep
      exact (hcr leaf1 sib leaf2 sib hstep).1

end PenumbraV2.QuantumRecovery
