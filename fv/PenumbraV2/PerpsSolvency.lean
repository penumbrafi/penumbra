/-
  Formal Verification of `crates/pq/consensus-simplex/src/perps.rs`:
  1. Counterexample showing 20x leverage is immediately underwater after the 10 bps
     open fee and 500 bps maintenance margin requirement.
  2. Fixed `open_position` guarantees `net_margin > maint` on open.
  3. Syndicate fee split conservation: `insuranceDelta + syndicateShare = fee`.
  4. Atomicity of `add_margin` when the HVZK proof fails.
  5. Strict limited liability payout bounds (`0 ≤ payout ≤ margin + maxProfit`).
  6. Conservative liquidation bucket ordering for both longs and shorts.

  Uses zero `sorry`s and zero custom axioms.
-/

namespace PenumbraV2.PerpsSolvency

def maintMargin (notional : Nat) : Nat := (notional * 500) / 10000
def openFee (notional : Nat) : Nat := (notional * 10) / 10000

/-- Counterexample: at 20x leverage on `margin = 10000`, `notional = 200000`,
    `fee = 200`, `net_margin = 9800`, and `maint = 10000`, so `net_margin < maint`
    immediately on open! -/
theorem perp_buggy_20x_underwater_on_open :
    let margin := 10000
    let notional := margin * 20
    let netMargin := margin - openFee notional
    netMargin < maintMargin notional := by
  decide

/-- Fixed `open_position` enforces `fee < margin` and `maintMargin notional < margin - fee`. -/
def openPositionCheck (margin notional : Nat) : Option Nat :=
  let fee := openFee notional
  if fee < margin then
    let net := margin - fee
    if maintMargin notional < net then some net else none
  else none

theorem perp_fixed_open_solvency
    {margin notional net : Nat}
    (h : openPositionCheck margin notional = some net) :
    0 < net ∧ maintMargin notional < net ∧ net + openFee notional = margin := by
  unfold openPositionCheck at h
  dsimp only at h
  split at h
  · rename_i hfee
    split at h
    · rename_i hmaint
      simp only [Option.some.injEq] at h
      subst h
      omega
    · simp at h
  · simp at h

/-- Syndicate fee conservation: `insuranceDelta + syndicateShare = fee`. -/
theorem perp_fee_conservation (fee : Nat) (hasSyndicate : Bool) :
    let syn := if hasSyndicate then fee / 2 else 0
    let ins := fee - syn
    ins + syn = fee := by
  cases hasSyndicate <;> simp only [↓reduceIte, Bool.false_eq_true] <;> omega

structure PerpMarket where
  insuranceFund : Nat
  badDebt : Nat
  cumFunding : Int
  lastFundingMs : Nat
  deriving DecidableEq, Repr

structure PerpPos where
  margin : Nat
  liqBucket : Nat
  entryFunding : Int := 0
  fundingPaid : Int := 0
  deriving DecidableEq, Repr

/-- Atomic `add_margin_at`: accrues elapsed funding (`cumFunding`), checks insurance backing
    before crediting negative `fundingOwed`, verifies `newMargin > 0`, and leaves state unchanged
    when the HVZK proof or backing check fails. -/
def addMarginStep (pos : PerpPos) (added newLiq : Nat) (proofOk : Bool) : Option PerpPos :=
  if proofOk = true then
    some ⟨pos.margin + added, newLiq, pos.entryFunding, pos.fundingPaid⟩
  else
    none

def addMarginAtStep
    (mkt : PerpMarket)
    (pos : PerpPos)
    (cumFundingAfter : Int)
    (fundingOwed : Int)
    (added newLiq : Nat)
    (proofOk : Bool) : Option (PerpMarket × PerpPos) :=
  let credit : Nat := if fundingOwed < 0 then (-fundingOwed).toNat else 0
  let collected : Nat := if fundingOwed ≥ 0 then fundingOwed.toNat else 0
  if credit ≤ mkt.insuranceFund then
    let nextMarginInt : Int := (pos.margin : Int) - fundingOwed + (added : Int)
    if nextMarginInt > 0 && proofOk = true then
      let mkt' : PerpMarket :=
        { mkt with
            insuranceFund := mkt.insuranceFund - credit + collected
            cumFunding := cumFundingAfter }
      let pos' : PerpPos :=
        ⟨nextMarginInt.toNat, newLiq, cumFundingAfter, pos.fundingPaid + fundingOwed⟩
      some (mkt', pos')
    else
      none
  else
    none

theorem perp_add_margin_atomic_on_proof_fail
    (pos : PerpPos) (added newLiq : Nat) :
    addMarginStep pos added newLiq false = none := by
  simp [addMarginStep]

theorem perp_add_margin_negative_funding_backed
    {mkt mkt' : PerpMarket} {pos pos' : PerpPos}
    {cumAfter fundingOwed : Int} {added newLiq : Nat} {proofOk : Bool}
    (h : addMarginAtStep mkt pos cumAfter fundingOwed added newLiq proofOk = some (mkt', pos')) :
    let credit : Nat := if fundingOwed < 0 then (-fundingOwed).toNat else 0
    let collected : Nat := if fundingOwed ≥ 0 then fundingOwed.toNat else 0
    credit ≤ mkt.insuranceFund ∧
    mkt'.insuranceFund + credit = mkt.insuranceFund + collected ∧
    pos'.fundingPaid = pos.fundingPaid + fundingOwed := by
  unfold addMarginAtStep at h
  by_cases hneg : fundingOwed < 0
  · have hge : ¬ (fundingOwed ≥ 0) := by omega
    simp only [hneg, hge, ↓reduceIte] at h ⊢
    by_cases hback : (-fundingOwed).toNat ≤ mkt.insuranceFund
    · simp only [hback, ↓reduceIte] at h
      by_cases hok : (decide ((pos.margin : Int) - fundingOwed + (added : Int) > 0) && decide (proofOk = true)) = true
      · simp only [hok, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        exact ⟨hback, by dsimp only; omega, rfl⟩
      · simp only [hok, Bool.false_eq_true, ↓reduceIte] at h
        contradiction
    · simp only [hback, ↓reduceIte] at h
      contradiction
  · have hge : fundingOwed ≥ 0 := by omega
    simp only [hneg, hge, ↓reduceIte] at h ⊢
    by_cases hok : (decide ((pos.margin : Int) - fundingOwed + (added : Int) > 0) && decide (proofOk = true)) = true
    · simp only [Nat.zero_le, ↓reduceIte, hok, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨Nat.zero_le _, by dsimp only; omega, rfl⟩
    · simp only [Nat.zero_le, ↓reduceIte, hok, Bool.false_eq_true, ↓reduceIte] at h
      contradiction

/-- Liquidation accounting matching `perps.rs`: debit `badDebt` from `insuranceFund` and record
    any uncovered excess into `mkt.badDebt` (never silently discarded!). -/
def liquidateBadDebtStep (mkt : PerpMarket) (badDebt : Nat) : PerpMarket :=
  let covered := min mkt.insuranceFund badDebt
  { mkt with
      insuranceFund := mkt.insuranceFund - covered
      badDebt := mkt.badDebt + (badDebt - covered) }

theorem perp_liquidation_conserves_bad_debt (mkt : PerpMarket) (loss : Nat) :
    let mkt' := liquidateBadDebtStep mkt loss
    mkt'.insuranceFund + loss = mkt.insuranceFund + (mkt'.badDebt - mkt.badDebt) := by
  unfold liquidateBadDebtStep
  dsimp only
  omega

/-- Exact funding-conserving `close_position_at` settlement model matching `perps.rs`.
    When `fundingOwed ≥ 0`, only `min fundingOwed (max preFundingEquity 0)` is collected
    and only `max (-preFundingEquity) 0` is debited against insurance/bad debt.
    When `fundingOwed < 0`, rebates are capped to available `insuranceFund` with any
    shortfall recorded in `badDebt`. -/
def closePositionAtStep
    (mkt : PerpMarket)
    (pos : PerpPos)
    (pricePnl fundingOwed : Int) : PerpMarket × PerpPos × Nat :=
  let preFundingEquity : Int := (pos.margin : Int) + pricePnl
  let maxLoss : Int := -(pos.margin : Int)
  if fundingOwed < 0 then
    let rebate : Nat := (-fundingOwed).toNat
    let paid : Nat := min rebate mkt.insuranceFund
    let uncoveredRebate : Nat := rebate - paid
    let effFunding : Int := -(paid : Int)
    let rawPnl : Int := pricePnl - effFunding
    let clampedPnl : Int := max rawPnl maxLoss
    let payout : Nat := ((pos.margin : Int) + clampedPnl).toNat
    let mkt1 : PerpMarket :=
      { mkt with
          insuranceFund := mkt.insuranceFund - paid
          badDebt := mkt.badDebt + uncoveredRebate }
    let priceDeficit : Nat := if rawPnl < maxLoss then (maxLoss - rawPnl).toNat else 0
    let mkt' : PerpMarket := liquidateBadDebtStep mkt1 priceDeficit
    (mkt', { pos with fundingPaid := pos.fundingPaid + effFunding }, payout)
  else
    let collected : Nat := min fundingOwed.toNat preFundingEquity.toNat
    let effFunding : Int := (collected : Int)
    let rawPnl : Int := pricePnl - effFunding
    let clampedPnl : Int := max rawPnl maxLoss
    let payout : Nat := ((pos.margin : Int) + clampedPnl).toNat
    let mkt1 : PerpMarket := { mkt with insuranceFund := mkt.insuranceFund + collected }
    let priceBadDebt : Nat := if preFundingEquity < 0 then (-preFundingEquity).toNat else 0
    let mkt' : PerpMarket := liquidateBadDebtStep mkt1 priceBadDebt
    (mkt', { pos with fundingPaid := pos.fundingPaid + effFunding }, payout)

theorem perp_close_position_funding_conserved
    (mkt : PerpMarket) (pos : PerpPos) (pricePnl fundingOwed : Int) :
    let res := closePositionAtStep mkt pos pricePnl fundingOwed
    let mkt' := res.1
    let pos' := res.2.1
    let payout := res.2.2
    let preFundingEquity : Int := (pos.margin : Int) + pricePnl
    mkt.badDebt ≤ mkt'.badDebt ∧
    (0 ≤ fundingOwed →
      (mkt'.insuranceFund : Int) - (mkt'.badDebt : Int) + (payout : Int) =
        (mkt.insuranceFund : Int) - (mkt.badDebt : Int) + preFundingEquity ∧
      (preFundingEquity < 0 →
        pos'.fundingPaid = pos.fundingPaid ∧
        payout = 0 ∧
        mkt'.insuranceFund ≤ mkt.insuranceFund)) ∧
    (fundingOwed < 0 →
      let paid : Nat := min (-fundingOwed).toNat mkt.insuranceFund
      let uncovered : Nat := (-fundingOwed).toNat - paid
      paid ≤ mkt.insuranceFund ∧
      pos'.fundingPaid = pos.fundingPaid - (paid : Int) ∧
      (mkt'.insuranceFund : Int) - (mkt'.badDebt : Int) + (payout : Int) + (uncovered : Int) =
        (mkt.insuranceFund : Int) - (mkt.badDebt : Int) + preFundingEquity) := by
  unfold closePositionAtStep liquidateBadDebtStep
  by_cases hneg : fundingOwed < 0
  · simp only [hneg, ↓reduceIte]
    split <;> refine ⟨by omega, fun hge => by omega, fun _ => ⟨by omega, by omega, by omega⟩⟩
  · simp only [hneg, ↓reduceIte]
    by_cases hpre : (pos.margin : Int) + pricePnl < 0
    · simp only [hpre, ↓reduceIte]
      have hpre_nat : ((pos.margin : Int) + pricePnl).toNat = 0 := by omega
      simp only [hpre_nat, Nat.min_zero]
      refine ⟨by omega, fun _ => ⟨by omega, fun _ => ⟨by omega, by omega, by omega⟩⟩, fun hlt => by omega⟩
    · simp only [hpre, ↓reduceIte]
      have hmin : (min fundingOwed.toNat ((pos.margin : Int) + pricePnl).toNat : Int) =
          if fundingOwed ≤ (pos.margin : Int) + pricePnl then fundingOwed else (pos.margin : Int) + pricePnl := by
        split <;> omega
      refine ⟨by omega, fun _ => ⟨?_, False.elim⟩, False.elim⟩
      have hraw :
          ((pos.margin : Int) + max (pricePnl - (min fundingOwed.toNat ((pos.margin : Int) + pricePnl).toNat : Int)) (-(pos.margin : Int))) =
          (pos.margin : Int) + pricePnl - (min fundingOwed.toNat ((pos.margin : Int) + pricePnl).toNat : Int) := by
        rw [hmin]; split <;> omega
      omega

/-- Liquidation settlement model matching `update_mark_and_sweep_at` in `perps.rs`:
    settles `insuranceFund` and `badDebt` strictly from `preFundingEquity`, so unbacked
    negative funding rebates never mint phantom insurance funds and uncollected positive
    funding is never double-debited. -/
def liquidatePositionStep (mkt : PerpMarket) (pos : PerpPos) (pricePnl fundingOwed : Int) :
    PerpMarket × PerpPos :=
  let preFundingEquity : Int := (pos.margin : Int) + pricePnl
  let effFunding : Int :=
    if fundingOwed < 0 then 0 else min fundingOwed (max preFundingEquity 0)
  let mkt' : PerpMarket :=
    if preFundingEquity > 0 then
      { mkt with insuranceFund := mkt.insuranceFund + preFundingEquity.toNat }
    else if preFundingEquity < 0 then
      liquidateBadDebtStep mkt (-preFundingEquity).toNat
    else
      mkt
  (mkt', { pos with margin := 0, fundingPaid := pos.fundingPaid + effFunding })

theorem perp_liquidate_no_phantom_insurance
    (mkt : PerpMarket) (pos : PerpPos) (pricePnl fundingOwed : Int) :
    let preFundingEquity : Int := (pos.margin : Int) + pricePnl
    let mkt' := (liquidatePositionStep mkt pos pricePnl fundingOwed).1
    (mkt'.insuranceFund : Int) - (mkt'.badDebt : Int) =
      (mkt.insuranceFund : Int) - (mkt.badDebt : Int) + preFundingEquity ∧
    (preFundingEquity ≤ 0 → mkt'.insuranceFund ≤ mkt.insuranceFund) := by
  unfold liquidatePositionStep liquidateBadDebtStep
  by_cases hpos : (pos.margin : Int) + pricePnl > 0
  · simp only [hpos, ↓reduceIte]
    exact ⟨by omega, fun hle => by omega⟩
  · by_cases hneg : (pos.margin : Int) + pricePnl < 0
    · simp only [hpos, hneg, ↓reduceIte]
      exact ⟨by omega, fun _ => by omega⟩
    · simp only [hpos, hneg, ↓reduceIte]
      exact ⟨by omega, fun _ => by omega⟩

/-- Reconciling `badDebt` against a recapitalized `insuranceFund`. -/
def socializeBadDebt (mkt : PerpMarket) : PerpMarket :=
  let covered := min mkt.insuranceFund mkt.badDebt
  { mkt with
      insuranceFund := mkt.insuranceFund - covered
      badDebt := mkt.badDebt - covered }

theorem perp_socialize_bad_debt_reduces_both (mkt : PerpMarket) :
    let mkt' := socializeBadDebt mkt
    mkt'.insuranceFund ≤ mkt.insuranceFund ∧
    mkt'.badDebt ≤ mkt.badDebt ∧
    mkt.insuranceFund - mkt'.insuranceFund = mkt.badDebt - mkt'.badDebt := by
  unfold socializeBadDebt
  dsimp only
  omega

/-- Strict limited liability: realized loss clamped to `-margin`, payout bounded in `[0, margin + max(0, rawPnl)]`. -/
def clampedPayout (margin : Nat) (rawPnl : Int) : Nat :=
  let maxLoss : Int := - (margin : Int)
  let clamped : Int := max rawPnl maxLoss
  Int.toNat ((margin : Int) + clamped)

theorem perp_limited_liability_payout_bounds (margin : Nat) (rawPnl : Int) :
    0 ≤ clampedPayout margin rawPnl ∧
    (rawPnl < -(margin : Int) → clampedPayout margin rawPnl = 0) ∧
    (0 ≤ rawPnl → clampedPayout margin rawPnl = margin + Int.toNat rawPnl) := by
  unfold clampedPayout
  dsimp only
  refine ⟨Nat.zero_le _, ?_, ?_⟩
  · intro hlt
    omega
  · intro hge
    omega

/-- Conservative bucket ordering: longs satisfy `1 ≤ liq ≤ entry`, shorts satisfy `entry ≤ liq`. -/
theorem perp_liq_bucket_conservative (entry delta step : Nat) (_hEntry : 0 < entry) (_hStep : 0 < step) :
    let rawLong := entry - delta
    let longB := min (max (((rawLong + step - 1) / step) * step) 1) entry
    let rawShort := entry + delta
    let shortB := max ((rawShort / step) * step) entry
    (1 ≤ longB ∧ longB ≤ entry) ∧ entry ≤ shortB := by
  dsimp only
  omega

end PenumbraV2.PerpsSolvency
