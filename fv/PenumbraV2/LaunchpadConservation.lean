/-
  Formal Verification of `crates/pq/consensus-simplex/src/launchpad.rs`:
  1. Counterexample showing `.max(1)` dust allocation inflates treasury NAV by 80,000x.
  2. Fixed allocation rejects `qty = 0` and guarantees `addedVal ≤ quoteAmount`.
  3. Fixed `BuybackAndBurn` conserves `reserve + circulating + burned = totalSupply`.
  4. Fixed `subscribe_voc_ipo` allocates strictly from `reserve`, conserving total supply.
  5. Fixed `execute_uniform_slot_batch_at` is atomic on sell failure (state unchanged).
  6. Fixed `open_derivative` bounds `treasuryFee < collateral` (zero phantom collateral).

  Uses zero `sorry`s and zero custom axioms.
-/

namespace PenumbraV2.LaunchpadConservation

def buggyAllocQty (quoteAmount markPrice : Nat) : Nat :=
  max ((quoteAmount * 1000000) / markPrice) 1

/-- Counterexample: allocating `1` micro-USDC to `pBTC` (`markPrice = 80_000_000_000`)
    with `.max(1)` mints `1` micro-BTC worth `80_000` micro-USDC (80,000x NAV inflation!). -/
theorem launchpad_buggy_dust_allocation_inflates_nav :
    let mark := 80000000000
    let qty := buggyAllocQty 1 mark
    let val := (qty * mark) / 1000000
    1 < val := by
  decide

/-- Fixed treasury allocation rejects `qty = 0` and records mark-to-market value from `qty`. -/
def fixedAllocVal (quoteAmount markPrice : Nat) : Option Nat :=
  if markPrice = 0 then none
  else
    let qty := (quoteAmount * 1000000) / markPrice
    if qty = 0 then none
    else some ((qty * markPrice) / 1000000)

/-- No NAV inflation: `(floor(q * M / P) * P) / M ≤ q`. -/
theorem launchpad_fixed_allocation_no_nav_inflation
    {quoteAmount markPrice val : Nat}
    (h : fixedAllocVal quoteAmount markPrice = some val) :
    val ≤ quoteAmount := by
  unfold fixedAllocVal at h
  dsimp only at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      have hmul : (quoteAmount * 1000000 / markPrice) * markPrice ≤ quoteAmount * 1000000 :=
        Nat.div_mul_le_self (quoteAmount * 1000000) markPrice
      exact (Nat.div_le_iff_le_mul_add_pred (by decide : 0 < 1000000)).mpr (by omega)

structure SupplyState where
  reserve : Nat
  circulating : Nat
  burned : Nat
  total : Nat
  deriving DecidableEq, Repr

def SupplyInv (s : SupplyState) : Prop :=
  s.reserve + s.circulating + s.burned = s.total

def buybackBurn (s : SupplyState) (burned : Nat) : Option SupplyState :=
  if 0 < burned ∧ burned ≤ s.reserve then
    some ⟨s.reserve - burned, s.circulating, s.burned + burned, s.total⟩
  else none

/-- Fixed `BuybackAndBurn` conserves `reserve + circulating + burned = total`. -/
theorem launchpad_fixed_buyback_conserves_supply
    {s s' : SupplyState} {burned : Nat}
    (hinv : SupplyInv s)
    (hstep : buybackBurn s burned = some s') :
    SupplyInv s' := by
  unfold buybackBurn at hstep
  split at hstep
  · simp only [Option.some.injEq] at hstep
    subst hstep
    unfold SupplyInv at hinv ⊢
    dsimp only
    omega
  · simp at hstep

def subscribeIpo (s : SupplyState) (alloc : Nat) : Option SupplyState :=
  if 0 < alloc ∧ alloc ≤ s.reserve then
    some ⟨s.reserve - alloc, s.circulating + alloc, s.burned, s.total⟩
  else none

/-- Fixed `subscribe_voc_ipo` allocates strictly from `reserve`, never re-minting burned tokens. -/
theorem launchpad_fixed_voc_ipo_conserves_supply
    {s s' : SupplyState} {alloc : Nat}
    (hinv : SupplyInv s)
    (hstep : subscribeIpo s alloc = some s') :
    SupplyInv s' ∧ s'.burned = s.burned := by
  unfold subscribeIpo at hstep
  split at hstep
  · simp only [Option.some.injEq] at hstep
    subst hstep
    unfold SupplyInv at hinv ⊢
    dsimp only
    omega
  · simp at hstep

/-- Atomic mixed slot batch: if the sell leg fails, the buy leg's tentative state is discarded. -/
def atomicSlotBatch (s : SupplyState) (bought : Nat) (sellOk : Bool) : Option SupplyState :=
  if bought ≤ s.reserve then
    let afterBuy := ⟨s.reserve - bought, s.circulating + bought, s.burned, s.total⟩
    if sellOk = true then some afterBuy else none
  else none

theorem launchpad_fixed_slot_batch_atomic
    (s : SupplyState) (bought : Nat) (hinv : SupplyInv s) :
    atomicSlotBatch s bought false = none ∧ SupplyInv s := by
  unfold atomicSlotBatch
  split <;> simp [hinv]

/-- Fixed `open_derivative`: `locked + fee = collateral` with `0 < locked`, zero phantom collateral. -/
def openDerivativeCollateral (collateral fee : Nat) : Option Nat :=
  if fee < collateral then some (collateral - fee) else none

theorem launchpad_fixed_derivative_fee_bounded
    {collateral fee locked : Nat}
    (h : openDerivativeCollateral collateral fee = some locked) :
    0 < locked ∧ locked + fee = collateral := by
  unfold openDerivativeCollateral at h
  split at h
  · simp only [Option.some.injEq] at h
    subst h
    omega
  · simp at h

end PenumbraV2.LaunchpadConservation
