/-
  Formal Verification of `crates/pq/consensus-simplex/src/custody.rs` and
  `crates/pq/pq-pool/src/compute.rs`:
  1. Counterexample showing `u32` `2 * total_shares` overflows for `total_shares = 2_147_483_648`.
  2. Fixed `bftThreshold` satisfies `2 * total < 3 * t` and `t ≤ total` (for `total ≥ 1`).
  3. Fixed reshare enforces strictly increasing `epoch` (`epoch < newEpoch`).
  4. Compute credit conservation across mint, refund, and channel settlement.
  5. Compute exact backing invariant (`backingUm = outstanding * priceUm`).
  6. Provider exit requires zero outstanding credit liabilities.

  Uses zero `sorry`s and zero custom axioms.
-/

namespace PenumbraV2.ComputeCustody

def u32Mod : Nat := 2 ^ 32

def buggyU32Threshold (totalShares : Nat) : Nat :=
  ((2 * totalShares) % u32Mod) / 3 + 1

/-- Counterexample: at `totalShares = 2^31`, `2 * totalShares` wraps to `0` mod `2^32`,
    collapsing the BFT threshold from `> 2/3` down to `1`! -/
theorem custody_buggy_u32_threshold_overflow :
    let total := 2 ^ 31
    buggyU32Threshold total = 1 ∧ 3 * buggyU32Threshold total ≤ 2 * total := by
  decide

def fixedBftThreshold (totalShares : Nat) : Option Nat :=
  if totalShares = 0 then none
  else some ((totalShares * 2) / 3 + 1)

/-- Fixed BFT threshold guarantees strict `> 2/3` supermajority and `1 ≤ t ≤ totalShares`. -/
theorem custody_fixed_bft_threshold_sound
    {totalShares t : Nat}
    (h : fixedBftThreshold totalShares = some t) :
    1 ≤ t ∧ t ≤ totalShares ∧ 2 * totalShares < 3 * t := by
  unfold fixedBftThreshold at h
  split at h
  · simp at h
  · simp only [Option.some.injEq] at h
    subst h
    omega

/-- Fixed reshare requires strictly monotonic epoch numbers. -/
def checkReshareEpoch (curEpoch newEpoch : Nat) : Option Nat :=
  if curEpoch < newEpoch then some newEpoch else none

theorem custody_fixed_reshare_epoch_monotonic
    {curEpoch newEpoch out : Nat}
    (h : checkReshareEpoch curEpoch newEpoch = some out) :
    curEpoch < out := by
  unfold checkReshareEpoch at h
  split at h
  · simp only [Option.some.injEq] at h
    subst h
    assumption
  · simp at h

structure SkuState where
  priceUm : Nat
  outstanding : Nat
  backingUm : Nat
  exited : Bool
  deriving DecidableEq, Repr

def SkuInv (s : SkuState) : Prop :=
  s.backingUm = s.outstanding * s.priceUm

def mintCredits (s : SkuState) (credits : Nat) : Option SkuState :=
  if !s.exited && 0 < credits then
    some ⟨s.priceUm, s.outstanding + credits, s.backingUm + credits * s.priceUm, s.exited⟩
  else none

def burnCredits (s : SkuState) (units : Nat) : Option SkuState :=
  let umOut := units * s.priceUm
  if 0 < units && units ≤ s.outstanding && umOut ≤ s.backingUm then
    some ⟨s.priceUm, s.outstanding - units, s.backingUm - umOut, s.exited⟩
  else none

/-- Credit conservation: minting increases `outstanding` by `credits`; refund/settlement decreases
    `outstanding` by `units` with `units ≤ outstanding`. -/
theorem compute_credit_conservation
    {s s' : SkuState} {n : Nat} :
    (mintCredits s n = some s' → s'.outstanding = s.outstanding + n) ∧
    (burnCredits s n = some s' → s'.outstanding + n = s.outstanding) := by
  refine ⟨?_, ?_⟩
  · intro h
    unfold mintCredits at h
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      rfl
    · simp at h
  · intro h
    unfold burnCredits at h
    dsimp only at h
    split at h
    · rename_i hcond
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
      simp only [Option.some.injEq] at h
      subst h
      dsimp only
      omega
    · simp at h

/-- Exact backing invariant: `backingUm = outstanding * priceUm` is preserved across both
    mint and refund/settlement transitions. -/
theorem compute_backing_exact_invariant
    {s s' : SkuState} {n : Nat}
    (hinv : SkuInv s) :
    (mintCredits s n = some s' → SkuInv s') ∧
    (burnCredits s n = some s' → SkuInv s') := by
  refine ⟨?_, ?_⟩
  · intro h
    unfold mintCredits at h
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      unfold SkuInv at hinv ⊢
      dsimp only
      rw [hinv, Nat.add_mul]
    · simp at h
  · intro h
    unfold burnCredits at h
    dsimp only at h
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      unfold SkuInv at hinv ⊢
      dsimp only
      rw [hinv, Nat.sub_mul]
    · simp at h

def exitProvider (s : SkuState) : Option SkuState :=
  if s.outstanding = 0 then some ⟨s.priceUm, s.outstanding, s.backingUm, true⟩ else none

/-- Provider exit requires zero outstanding credits and (under `SkuInv`) zero remaining backing liability. -/
theorem compute_exit_requires_zero_liabilities
    {s s' : SkuState}
    (hinv : SkuInv s)
    (h : exitProvider s = some s') :
    s.outstanding = 0 ∧ s.backingUm = 0 ∧ s'.exited = true := by
  unfold exitProvider at h
  split at h
  · rename_i hzero
    simp only [Option.some.injEq] at h
    subst h
    unfold SkuInv at hinv
    rw [hzero, Nat.zero_mul] at hinv
    exact ⟨hzero, hinv, rfl⟩
  · simp at h

end PenumbraV2.ComputeCustody
